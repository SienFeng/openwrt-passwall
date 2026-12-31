#!/usr/bin/lua

-- 把旧版本留下的设置改成现在的写法。安装、升级和还原备份之后运行，重复运行结果不变。
-- 每份配置全部改完才写入，中途出错时保持原样。
-- 用法：lua migrate.lua [配置目录] [UCI 临时目录]，省略时使用系统的默认位置

local cursor = require("uci").cursor(unpack(arg))
local config -- 正在处理的配置：passwall 或 passwall_server

-- 先把同类型的段全部取出来再处理，避免一边遍历一边修改；不指定类型时返回全部
local function sections(stype)
	local list = {}
	cursor:foreach(config, stype, function(s) list[#list + 1] = s end)
	return list
end

local function each(stype, fn)
	for _, s in ipairs(sections(stype)) do fn(s) end
end

-- 值为 nil 时删除
local function set(s, option, value)
	if value == nil and s[option] == nil then return end
	s[option] = value
	if value == nil then
		cursor:delete(config, s[".name"], option)
	else
		cursor:set(config, s[".name"], option, value)
	end
end

local function convert(s, option, fn)
	local value = s[option]
	if value == nil then return end
	local new = fn(value)
	if new ~= value then set(s, option, new) end
end

-- 选项改名；已经有新选项时只删除旧的
local function move(s, old, new, fn)
	local value = s[old]
	if value == nil then return end
	set(s, old, nil)
	if s[new] ~= nil then return end
	if fn then value = fn(value) end
	if value ~= nil then set(s, new, value) end
end

-- 写入正在处理的配置；写不进去（例如存储空间已满）时报错，由调用者写入日志。
-- 必须在打开下一份配置之前写入：同时打开两份时，libuci 写入失败也可能返回成功
local function commit()
	if cursor:get_all(config) then assert(cursor:commit(config)) end
end

local function map(values)
	return function(value) return values[value] or value end
end

local function random(length)
	local chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	local f = assert(io.open("/dev/urandom", "rb"))
	local bytes = f:read(length)
	f:close()
	return (bytes:gsub(".", function(c)
		local i = c:byte() % #chars + 1
		return chars:sub(i, i)
	end))
end

local function random_uuid()
	local f = assert(io.open("/dev/urandom", "rb"))
	local hex = f:read(16):gsub(".", function(c) return ("%02x"):format(c:byte()) end)
	f:close()
	return ("%s-%s-4%s-8%s-%s"):format(hex:sub(1, 8), hex:sub(9, 12), hex:sub(14, 16), hex:sub(18, 20), hex:sub(21, 32))
end

local function rename(s, prefix)
	local name
	repeat name = prefix .. random(5) until not cursor:get(config, name)
	cursor:rename(config, s[".name"], name)
	return name
end

local function url_encode(text)
	return (text:gsub("[^%w%-_%.~]", function(c) return ("%%%02X"):format(c:byte()) end))
end

local function base64_decode(text)
	local chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	local value, bits, out = 0, 0, {}
	for c in text:gmatch("[%w+/]") do
		value, bits = value * 64 + chars:find(c, 1, true) - 1, bits + 6
		if bits >= 8 then
			bits = bits - 8
			out[#out + 1] = string.char(math.floor(value / 2 ^ bits))
			value = value % 2 ^ bits
		end
	end
	return table.concat(out)
end

-- 客户端、服务端都有的 Hysteria2 混淆：原来只有 salamander 一种，只存密码
local function migrate_obfs(s)
	if s.hysteria2_obfs and not s.hysteria2_obfs_type then set(s, "hysteria2_obfs_type", "salamander") end
	move(s, "hysteria2_obfs", "hysteria2_obfs_password")
end

------------------------------------------------------------------------------------------------------------------------
config = "passwall"

-- Socks 段统一以 socks_ 开头，引用它的地方（包括列表）跟着改；访问控制规则和订阅都要有名字
do
	local names = {}
	each("socks", function(s)
		if not s[".name"]:find("^socks_") then names["Socks_" .. s[".name"]] = rename(s, "socks_") end
	end)
	if next(names) then
		each(nil, function(s)
			for option, value in pairs(s) do
				if type(value) == "table" then
					local list, changed = {}, false
					for i, v in ipairs(value) do
						list[i] = names[v] or v
						changed = changed or names[v] ~= nil
					end
					if changed then set(s, option, list) end
				elseif names[value] and not option:find("^%.") then
					set(s, option, names[value])
				end
			end
		end)
	end
	each("acl_rule", function(s) if s[".anonymous"] then rename(s, "acl_") end end)
	each("subscribe_list", function(s) if s[".anonymous"] then rename(s, "sub_") end end)
end

local nodes = {}
each("nodes", function(s) nodes[s[".name"]] = s end)
local function is_section(id)
	return (id or "") ~= "" and cursor:get(config, id) ~= nil
end

local rule_names = { "default" }
each("shunt_rules", function(s) rule_names[#rule_names + 1] = s[".name"] end)
local function rule_target(node, name)
	return node[name == "default" and "default_node" or name] or ""
end

-- 规则前置：原来一个分流节点只有一个前置 main_node，规则用 main 表示要经过它；现在每条规则直接写前置节点。
-- 没有启用、前置已不存在，或目标不能接前置时，旧版会忽略前置，照样去掉
local function migrate_rule_front(node)
	local front = node.preproxy_enabled == "1" and is_section(node.main_node) and node.main_node or nil
	-- 前置是负载均衡时，它的成员（包括后备）不再接它
	local members, group = {}, front and nodes[front]
	while group and group.protocol == "_balancing" and not members[group[".name"]] do
		members[group[".name"]] = true
		for _, id in ipairs(group.balancing_node or {}) do members[id] = true end
		if group.fallback_node then
			group = nodes[group.fallback_node]
			if group and group.protocol ~= "_balancing" then members[group[".name"]] = true end
		else
			group = nil
		end
	end
	for _, name in ipairs(rule_names) do
		if node[name .. "_proxy_tag"] == "main" then
			local target = nodes[rule_target(node, name)]
			local usable = front and target and target[".name"] ~= front and not members[target[".name"]]
				and not (target.protocol or ""):find("^_")
			set(node, name .. "_proxy_tag", usable and front or nil)
		end
	end
	set(node, "preproxy_enabled", nil)
	set(node, "main_node", nil)
end

local TIME_UNIT = function(value) return value:match("^(%d+)s$") or value end
local FINGERPRINT = function(value) return #value:gsub(":", "") == 64 and not value:find("[^%x:]") and value or nil end
local MEGABYTES = function(value)
	local bytes = tonumber(value)
	return bytes and ("%d"):format(math.min(math.max(math.floor(bytes / 1048576), 1), 1000)) or nil
end

for _, node in pairs(nodes) do
	if node.protocol == "_shunt" then migrate_rule_front(node) end
	move(node, "add_from", "group")
	migrate_obfs(node)
	move(node, "hysteria2_tls_pinSHA256", "tls_pinSHA256")
	move(node, "hysteria2_recv_window", "hysteria2_stream_recv_win", MEGABYTES)
	move(node, "hysteria2_recv_window_conn", "hysteria2_conn_recv_win", MEGABYTES)
	convert(node, "hysteria2_hop_interval", TIME_UNIT)
	convert(node, "hysteria2_idle_timeout", TIME_UNIT)
	convert(node, "hysteria_hop_interval", TIME_UNIT)
	move(node, "hysteria_alpn", "alpn")
	move(node, "tls_CertSha", "tls_pinSHA256")
	-- 更早的版本在这里存的是整条证书链的哈希，和证书指纹不是一回事，只能重新获取
	move(node, "tls_chain_fingerprint", "tls_pinSHA256", FINGERPRINT)
	if node.type == "SS-Rust" or node.type == "SSR" then
		convert(node, "tcp_fast_open", map({ ["true"] = "1", ["false"] = "0" }))
	end
	if node.type == "SS-Rust" then move(node, "ss_method", "method") end
	-- sing-box 的 WebSocket 提前数据改为写在路径里
	if node.type == "sing-box" then
		local length, header = tonumber(node.ws_maxEarlyData), node.ws_earlyDataHeaderName
		if length then
			local path = node.ws_path or "/"
			path = path .. (path:find("?", 1, true) and "&" or "?") .. "ed=" .. length
			if header and header ~= "Sec-WebSocket-Protocol" then path = path .. "&eh=" .. url_encode(header) end
			set(node, "ws_path", path)
		end
		set(node, "ws_enableEarlyData", nil)
		set(node, "ws_maxEarlyData", nil)
		set(node, "ws_earlyDataHeaderName", nil)
	end
end

-- 端口集合：不代理的端口 = 全部端口，去掉原来仍要屏蔽的（屏蔽端口中不属于“不代理”的部分）
local function all_except(drop, excluded)
	local blocked = {}
	local function mark(ports, value)
		for item in ports:gmatch("[^,]+") do
			local first, last = item:match("^%s*(%d+)[:-](%d+)%s*$")
			first = first or item:match("^%s*(%d+)%s*$")
			for port = tonumber(first) or 1, tonumber(last or first) or 0 do blocked[port] = value end
		end
	end
	mark(drop, true)
	mark(excluded, nil)
	local list, first = {}, 1
	for port = 1, 65536 do
		if blocked[port] or port == 65536 then
			if first < port then list[#list + 1] = first == port - 1 and tostring(first) or first .. ":" .. port - 1 end
			first = port + 1
		end
	end
	return table.concat(list, ",")
end

-- 分开选择的 TCP、UDP 节点合并成一个。原来没有选节点的协议不经过代理，改用“不代理端口”表示；
-- UDP 选了另一个节点时无法保留，改用同一个节点
local function merge_nodes(global, forwarding)
	local function off(value, inherited) return value == "" or value == "default" and inherited end
	local tcp, udp = global.tcp_node or "", global.udp_node or ""
	if udp == "tcp" then udp = tcp end
	local node = tcp ~= "" and tcp or udp
	local global_off = { tcp = tcp == "", udp = udp == "" }
	if node ~= "" then set(global, "tcp_node", node) end

	for proto, default_drop in pairs({ tcp = "disable", udp = "80,443" }) do
		local key, drop_key = proto .. "_no_redir_ports", proto .. "_proxy_drop_ports"
		local global_ports, global_drop = forwarding[key] or "disable", forwarding[drop_key] or default_drop
		local rewritten = node ~= "" and global_off[proto]
		if rewritten then set(forwarding, key, all_except(global_drop, global_ports)) end

		each("acl_rule", function(acl)
			local own_tcp, own_udp = acl.tcp_node or "", acl.udp_node or ""
			if acl.use_global_config == "1" then own_tcp, own_udp = "default", "default" end
			if own_tcp == "" then return end
			if own_udp == "tcp" then own_udp = own_tcp end
			local ports, drop = acl[key], acl[drop_key]
			if ports == "" or ports == "default" then ports = nil end
			if drop == "" or drop == "default" then drop = nil end
			if off(proto == "tcp" and own_tcp or own_udp, global_off[proto]) then
				if ports or drop or not rewritten then set(acl, key, all_except(drop or global_drop, ports or global_ports)) end
			elseif rewritten and not ports then
				set(acl, key, global_ports)
			end
		end)
	end
end

-- 分流的 FakeDNS 原来由全局开关控制，现在由每条规则决定
local function migrate_fakedns(global)
	local shunt = global.remote_fakedns == "1" and nodes[global.tcp_node or ""]
	if not shunt or shunt.protocol ~= "_shunt" or shunt.fakedns then return end
	set(shunt, "fakedns", "1")
	for _, name in ipairs(rule_names) do
		local target = rule_target(shunt, name)
		if target ~= "" and target ~= "_direct" and target ~= "_blackhole" then set(shunt, name .. "_fakedns", "1") end
	end
end

local function migrate_mode(s)
	convert(s, "v2ray_dns_mode", map({ ["tcp+doh"] = "doh" }))
	convert(s, "loglevel", map({ warning = "warn" }))
	-- 没有这个选项的是有预设之前的配置，标为自定义才不会被预设改掉；使用全局配置的规则没有自己的模式
	if not s.proxy_mode_preset and s.use_global_config ~= "1" then set(s, "proxy_mode_preset", "custom") end
end

each("global", function(s)
	-- 只有合并之前的配置才转换与合并有关的设置，之后用户自己的修改不会被覆盖
	if s.tcp_node or s.udp_node or s.tcp_node_socks_port or s.log_tcp or s.log_udp then
		each("global_forwarding", function(forwarding) merge_nodes(s, forwarding) end)
		migrate_fakedns(s)
	end
	move(s, "tcp_node", "node")
	set(s, "udp_node", nil)
	move(s, "tcp_node_socks_port", "node_socks_port")
	move(s, "tcp_node_http_port", "node_http_port")
	move(s, "tcp_node_socks_bind_local", "node_socks_bind_local")
	move(s, "log_tcp", "log_node")
	set(s, "log_udp", nil)
	migrate_mode(s)
	if s.dns_shunt == "smartdns" and not s.smartdns_default_dns and s.use_default_dns then
		set(s, "smartdns_default_dns", s.use_default_dns)
	end
end)

-- 26.9.16 到 26.12.26 的规则选了与全局相同的节点时，页面不保存它自己的模式，运行时用全局的。
-- 现在规则只按自己的设置运行，所以改成“使用全局配置”；总开关没有打开时这样会变成不代理，改为抄下全局的模式。
-- 其他没有模式的规则写明一直在用的默认值，以后再运行时就不会被当成这种规则
local MODE_OPTIONS = { "proxy_mode_preset", "use_direct_list", "use_proxy_list", "use_block_list", "use_gfw_list", "chn_list", "tcp_proxy_mode", "udp_proxy_mode" }
local MODE_DEFAULTS = { chn_list = "direct", tcp_proxy_mode = "proxy", udp_proxy_mode = "proxy" }
local function migrate_rule_mode(s, global)
	if s.use_global_config == "1" or s.mode == "0" or (s.node or s.tcp_node or "") == "" then return end
	if s.chn_list or s.tcp_proxy_mode or s.udp_proxy_mode then return end
	-- 更早的版本还是 tcp_node，一直按规则自己的设置运行
	local same = s.node ~= nil and s.node == global.node
	if same and global.enabled == "1" then
		set(s, "use_global_config", "1")
		set(s, "node", nil)
		set(s, "proxy_mode_preset", nil)
		return
	end
	for _, option in ipairs(MODE_OPTIONS) do
		set(s, option, same and global[option] or s[option] or MODE_DEFAULTS[option])
	end
end

local global = sections("global")[1] or {}
each("acl_rule", function(s)
	migrate_rule_mode(s, global)
	move(s, "tcp_node", "node")
	set(s, "udp_node", nil)
	-- 增加“不代理”模式之前，规则都是代理；没有写明时会被当作不代理
	if not s.mode then set(s, "mode", "1") end
	migrate_mode(s)
end)

each("global_forwarding", function(s) move(s, "use_nft", "prefer_nft") end)
each("global_haproxy", function(s) convert(s, "health_check_type", map({ passwall_logic = "script_logic" })) end)
each("global_app", function(s)
	move(s, "github_proxy", "gh_proxy_url", function(value) return value == "1" and "https://gh-proxy.org/" or nil end)
end)
each("global_xray", function(s)
	if s.sniffing == "1" and s.route_only ~= "1" then set(s, "sniffing_override_dest", "1") end
	set(s, "sniffing", nil)
	set(s, "route_only", nil)
	move(s, "fragment_interval", "fragment_delays")
	move(s, "fragment_delay", "fragment_delays")
	move(s, "fragment_length", "fragment_lengths")
end)

-- 定时更新：开关与周期合并成一个选项，时间改为“时:分”
local function migrate_schedule(s)
	if s.auto_update == "1" and not s.update_week_mode then
		local week = s.week_update or "7"
		set(s, "update_week_mode", week)
		if week == "8" then
			set(s, "update_interval_mode", s.interval_update or "2")
		else
			set(s, "update_time_mode", (s.time_update or "0") .. ":00")
		end
	end
	for _, option in ipairs({ "auto_update", "week_update", "time_update", "interval_update" }) do set(s, option, nil) end
end
each("global_rules", migrate_schedule)
each("global_delay", function(s)
	for _, action in ipairs({ "stop", "start", "restart" }) do
		convert(s, action .. "_time_mode", function(value) return value:find("^%d+$") and value .. ":00" or value end)
		-- 循环关闭、循环启动已经取消
		if action ~= "restart" and s[action .. "_week_mode"] == "8" then
			set(s, action .. "_week_mode", nil)
			set(s, action .. "_interval_mode", nil)
		end
	end
end)

-- 订阅的域名解析策略改名，并取消了全局设置
local STRATEGY = { prefer_ipv4 = "UseIPv4v6", prefer_ipv6 = "UseIPv6v4", ipv4_only = "UseIPv4", ipv6_only = "UseIPv6" }
local subscribe = sections("global_subscribe")[1] or {}
each("subscribe_list", function(s)
	migrate_schedule(s)
	if s.domain_strategy == "global" or not s.domain_strategy and subscribe.domain_strategy then
		set(s, "domain_strategy", STRATEGY[subscribe.domain_strategy or ""])
	else
		convert(s, "domain_strategy", map(STRATEGY))
	end
end)
if subscribe.domain_strategy then set(subscribe, "domain_strategy", nil) end

commit()

------------------------------------------------------------------------------------------------------------------------
config = "passwall_server"

local users = sections("user")

-- 找一个账号相同的用户，没有就新建。account 中没有的项由随机值补齐，以便在页面上编辑，也避免留空被直接使用
local function get_user(account)
	local taken = {}
	for _, user in ipairs(users) do
		if not user.type then
			local same = next(account) ~= nil
			for key, value in pairs(account) do same = same and user[key] == value end
			if same then return user[".name"] end
			if user.username then taken[user.username] = true end
		end
	end
	local user, number = { [".name"] = nil }, 1
	repeat user[".name"] = random(8) until not cursor:get(config, user[".name"])
	while not account.username and taken["user" .. number] do number = number + 1 end
	cursor:set(config, user[".name"], "user")
	set(user, "username", account.username or "user" .. number)
	set(user, "password", account.password or random(16))
	set(user, "uuid", account.uuid or random_uuid())
	users[#users + 1] = user
	return user[".name"]
end

-- 只使用一个用户的类型，其余的可以选多个
local SINGLE = { Socks = true, ["SS-Rust"] = true, SSR = true, SS = true }

-- 旧版把账号写在每个服务端里，返回其中的账号；没有认证时返回空表
local function get_accounts(s)
	local kind = (s.type == "Xray" or s.type == "sing-box") and s.protocol or s.type
	local username, password = s.username ~= "" and s.username or nil, s.password ~= "" and s.password or nil
	local list = {}
	local function add(name, pass, uuid) list[#list + 1] = { username = name, password = pass, uuid = uuid } end
	if kind == "Socks" then
		-- 没有填写完整时旧版不启用认证
		if s.auth == "1" and username and password then add(username, password) end
	elseif kind == "socks" or kind == "http" or kind == "mixed" then
		if s.auth == "1" then add(username, password) end
	elseif kind == "naive" then
		if username or password then add(username, password) end
	elseif kind == "SS-Rust" or kind == "SSR" or kind == "SS" or kind == "anytls" then
		if password then add(nil, password) end
	elseif kind == "hysteria" then
		if s.hysteria_auth_password and s.hysteria_auth_type ~= "disable" then
			add(nil, s.hysteria_auth_type == "base64" and base64_decode(s.hysteria_auth_password) or s.hysteria_auth_password)
		end
	elseif kind == "hysteria2" then
		if s.hysteria2_auth_password then add(nil, s.hysteria2_auth_password) end
	else
		for _, value in ipairs(type(s.uuid) == "table" and s.uuid or { s.uuid }) do
			if kind == "vmess" or kind == "vless" then
				add(nil, nil, value)
			elseif kind == "tuic" then
				add(nil, password, value)
			elseif kind == "trojan" or kind == "Trojan" or kind == "Trojan-Plus" then
				add(nil, value)
			end
		end
	end
	return list
end

local function migrate_server(s, was_user)
	local open = was_user and s.bind_local ~= "1"
	if not s.users and not s.user then
		if s.protocol == "shadowsocks" then move(s, "password", "ss_password") end
		local list, seen = {}, {}
		for _, account in ipairs(get_accounts(s)) do
			local id = get_user(account)
			if not seen[id] then
				seen[id] = true
				list[#list + 1] = id
			end
		end
		if #list > 0 then set(s, SINGLE[s.type] and "user" or "users", SINGLE[s.type] and list[1] or list) end
	end
	-- 旧版自动对所有区域放行端口。没有认证的服务不再自动放行，以免对外暴露
	if open and not s.firewall_allow and (s.users or s.user or s.ss_password or s.hysteria2_auth_password) then
		set(s, "firewall_allow", "1")
		set(s, "firewall_allow_src", "*")
	end
	if s.type ~= "Socks" then set(s, "auth", nil) end
	-- Hysteria2 核心的单个密码与“用户名:密码”不能互换，保留原来的密码，客户端才不用改
	if s.type ~= "Hysteria2" then set(s, "hysteria2_auth_password", nil) end
	for _, option in ipairs({ "username", "password", "uuid", "hysteria_auth_type", "hysteria_auth_password", "bind_local" }) do
		set(s, option, nil)
	end
	move(s, "hysteria_alpn", "alpn")
	migrate_obfs(s)
	convert(s, "protocol", map({ ["dokodemo-door"] = "tunnel" }))
end

each("server", function(s) migrate_server(s, false) end)
-- 旧版的服务端和现在的用户用了同一种段类型，有 type 选项的是服务端
for _, s in ipairs(sections("user")) do
	if s.type then
		cursor:set(config, s[".name"], "server")
		migrate_server(s, true)
	end
end

commit()
