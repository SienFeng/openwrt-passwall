-- 随机组合各种链式设置，用真实的生成器生成配置，核对：
-- 1. 每条流量实际经过的各跳与设置完全一致，不会少一跳、走错节点或直连；
-- 2. 页面显示的阻断原因与实际一致，文字与日志逐字相同；
-- 3. 界面删除节点前列出的设置，就是删除后新增的被阻断的设置。
-- 用法：在仓库根目录执行 lua5.1 tests/combination_test.lua [随机设置的组数] [随机数种子]
package.path = "tests/?.lua;" .. package.path
local ROUNDS, SEED = tonumber((...)) or 300, tonumber((select(2, ...))) or 1
local H = require "harness"
H.set_language("zh-cn")
local api = require "luci.passwall.api"
getmetatable("").__mod = function(a, b) return a:format(unpack(type(b) == "table" and b or { b })) end
-- 节点的自定义 JSON 字段直接携带 Lua 表：字段里存编号，解析时按编号取表。已删除节点的记录写出时记下，解析时取回
local JSON = { download = { downloadSettings = { address = "d.example.com", port = 443 } } }
local jsonc = package.loaded["luci.jsonc"]
local stringify = jsonc.stringify
local base64Decode = api.base64Decode
api.base64Decode = function(text, ...) return JSON[text] and text or base64Decode(text, ...) end
jsonc.parse = function(text) return JSON[text] and api.clone(JSON[text]) end
jsonc.stringify = function(t, ...)
	local text = stringify(t, ...)
	if t[".name"] then JSON[text] = api.clone(t) end
	return text
end
-- 不属于两种核心、又带有前置的节点由哪个核心串联
local chain_core = "xray"
api.finded_com = function(name) return name == chain_core and "/usr/bin/" .. name or nil end

local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then
		failed = failed + 1
		if failed <= 30 then print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want))) end
	end
end

local UUID = "11111111-1111-4111-8111-111111111111"
local function with(n, extra) for k, v in pairs(extra or {}) do n[k] = v end return n end
local function node(type_name, id, extra)
	return with({ type = type_name, protocol = "vmess", address = id .. ".example.com", port = "443", uuid = UUID, security = "auto", remarks = id,
		transport = type_name == "Xray" and "raw" or "tcp" }, extra)
end
local function external(type_name, id, extra) return with({ type = type_name, address = id .. ".example.com", port = "443", password = "p", remarks = id }, extra) end
local function front(id) return { chain_proxy = "1", preproxy_node = id } end
local function landing(id) return { chain_proxy = "2", to_node = id } end
local function balancing(id, members, extra) return with({ type = "Xray", protocol = "_balancing", remarks = id, balancing_node = members }, extra) end
local function urltest(id, members, extra) return with({ type = "sing-box", protocol = "_urltest", remarks = id, urltest_node = members }, extra) end
local function iface(type_name, id, name) return { type = type_name, protocol = "_iface", remarks = id, iface = name } end
local function socks(extra) return with({ [".type"] = "socks", port = "1081" }, extra) end
local function shunt(type_name, extra) return with({ type = type_name, protocol = "_shunt", remarks = "s", default_node = "_direct" }, extra) end
local function rule(name) return { [".type"] = "shunt_rules", remarks = name, domain_list = "domain:" .. name .. ".example.org" } end

-- 控制器里真实的删除接口
local f = assert(io.open("luci-app-passwall/luasrc/controller/passwall.lua"))
local source = f:read("*a")
local controller = source:match("\n(local function get_selected_nodes%(%).-\nend)\n") .. "\n" .. source:match("\n(function delete_select_nodes%(%).-\nend)\n")
f:close()
local function delete(ids)
	setfenv(assert(loadstring(controller .. "\ndelete_select_nodes()")), setmetatable({ api = api, uci_get = api.uci_get_c, uci_set = api.uci_set_c, uci_del = api.uci_del_c,
		uci_foreach = api.uci_foreach_c, uci_save = function() end, http = { formvalue = function(name) return name == "ids" and table.concat(ids, ",") or nil end },
		luci = { dispatcher = { test_post_security = function() return true end } } }, { __index = _G }))()
end

-- 启动一个进程，返回它的配置、写出的日志，以及它另起的进程（以 Socks 端口为键）
local function run(sections, core, id, extra)
	local conf = H.gen(core, id, extra)
	local result = { id = id, core = core, conf = conf, relay = (extra or {}).server_port, logs = {}, children = {} }
	for _, line in ipairs(H.logs) do result.logs[(line:gsub("^[%s%-]+", ""))] = true end
	for _, call in ipairs(H.calls) do
		local child_id, port = call:match("node=(%S+)"), call:match("socks_port=(%d+)")
		if call:find("run_socks", 1, true) and child_id then
			result.children[port] = { id = child_id, relay = call:match("relay_port=(%d+)"), as_hop = call:find(" as_hop=1", 1, true) and "1" or nil }
		end
	end
	for _, child in pairs(result.children) do
		local type_name = sections[child.id].type
		-- 其他类型由自己的程序运行，没有这些检查
		if type_name == "Xray" or type_name == "sing-box" then
			child.run = run(sections, type_name:lower(), child.id, { server_host = child.relay and "127.0.0.1", server_port = child.relay, as_hop = child.as_hop })
			for line in pairs(child.run.logs) do result.logs[line] = true end
		end
	end
	return result
end

-- 节点单独使用时的进程；由自己的程序直接运行时返回空值
local function run_main(sections, id)
	local type_name = sections[id].type
	if type_name == "Xray" or type_name == "sing-box" then return run(sections, type_name:lower(), id) end
	return sections[id].chain_proxy == "1" and run(sections, chain_core, id) or nil
end

-- 出站的标签：domain 为空时是默认出口
local function get_tag(result, domain)
	local rules = (result.conf.routing or result.conf.route).rules
	if domain then
		for _, r in ipairs(rules) do
			if H.encode(r):find(domain, 1, true) then return r.action == "reject" and "block" or r.outboundTag or r.outbound end
		end
		return nil
	end
	if result.core == "xray" then
		local last = rules[#rules]
		return last and not last.domain and not last.domains and last.outboundTag or nil
	end
	if result.conf.route.final then return result.conf.route.final end
	return H.encode(rules[#rules]) == '{"action":"reject"}' and "block" or nil
end

-- Socks 服务由单独的进程运行，选定的节点或自动切换的后备节点有一个能通就可以使用。
-- services：已经查过的服务，以及它们的进程写出的日志
local services, get_paths
local function is_up(sections, id)
	if services[id] ~= nil then return services[id] end
	services[id] = false -- 互相使用的服务都不通
	local s, up = sections[id], false
	local ids = { s.node }
	for backup_id in (s.enable_autoswitch == "1" and api.get_socks_backup_nodes(id) or ""):gmatch("%S+") do ids[#ids + 1] = backup_id end
	for _, node_id in ipairs(ids) do
		local node = sections[node_id]
		if not node then
			-- 服务不会启动，日志由 app.sh 写出
			services.logs[api.i18n.translatef("Node [%s] is blocked: it no longer exists.", (api.get_lost_node(s, "node") or {}).remarks or node_id)] = true
		elseif node.protocol == "_shunt" then
			up = true
		else
			local result = run_main(sections, node_id)
			for line in pairs(result and result.logs or {}) do services.logs[line] = true end
			up = up or not result or #get_paths(sections, result, get_tag(result)) > 0
		end
	end
	services[id] = up
	return up
end

-- 从出站 tag 逐跳追踪，列出流量可能走的各条路线，例如 "a>b>c"；被阻断的不列出。
-- 分组的每个成员和后备各是一条；另起的进程接着追踪它的配置。"网卡" 是从指定网卡直接发出，"k1" 之类是 Socks 服务
function get_paths(sections, result, tag, depth)
	depth = (depth or 0) + 1
	assert(depth < 50, "死循环")
	if tag == "blackhole" or tag == "block" then return {} end
	if not tag or tag == "direct" then return { "直连" } end
	local conf, out = result.conf, nil
	for _, list in ipairs({ conf.outbounds, conf.endpoints or {} }) do
		for _, o in ipairs(list) do if o.tag == tag then out = o end end
	end
	assert(out, "没有这个出站：" .. tag)
	local function get_all(tags)
		local paths = {}
		for _, t in ipairs(tags) do
			for _, path in ipairs(get_paths(sections, result, t, depth)) do paths[#paths + 1] = path end
		end
		return paths
	end
	if out.type == "urltest" then return get_all(out.outbounds) end
	if out.protocol == "loopback" then
		for _, r in ipairs(conf.routing.rules) do
			if r.balancerTag and r.inboundTag[1] == out.settings.inboundTag then
				for _, b in ipairs(conf.routing.balancers) do
					if b.tag == r.balancerTag then return get_all({ b.fallbackTag, unpack(b.selector) }) end
				end
			end
		end
		error("分组没有路由：" .. tag)
	end

	local s, sockopt = out.settings or {}, (out.streamSettings or {}).sockopt or {}
	local next_tag = out.detour or sockopt.dialerProxy
	if next_tag == "direct" then next_tag = nil end
	if out.type == "direct" or out.protocol == "direct" then
		assert(out.bind_interface or sockopt.interface, "没有绑定网卡的直连：" .. tag)
		return { "网卡" }
	end
	local peer = (out.peers or s.peers or {})[1]
	local address = peer and (peer.address or peer.endpoint:match("^[^:]+")) or out.server or s.address
	local port = tostring(peer and (peer.port or peer.endpoint and peer.endpoint:match(":(%d+)$")) or out.server_port or s.port)
	local names = { address and address:match("^(%w+)%.example%.com$") or "Realms" }
	if names[1] == "r" then names[1] = "Realms" end -- Xray 的 Realms 节点，地址是 Realm 服务器
	if address == "127.0.0.1" then
		local child = result.children[port]
		if child then
			-- 经转发口连接的进程只连接这个转发口，前置和落地由这里负责
			names = child.run and get_paths(sections, child.run, get_tag(child.run), depth) or { child.id }
		end
		for _, i in ipairs(conf.inbounds) do
			if tostring(i.port or i.listen_port) == (child and child.relay or not child and port) then
				local target = (i.override_address or i.settings.rewriteAddress):match("^(%w+)%.example%.com$")
				if child then assert(target == child.id, "转发口的目标不是这个节点：" .. child.id) else names = { target } end
				for _, r in ipairs((conf.routing or conf.route).rules) do
					local tags = r.inboundTag or r.inbound
					if type(tags) == "table" and tags[1] == i.tag then next_tag = r.outboundTag or r.outbound; break end
				end
				assert(next_tag, "转发口没有路由")
			end
		end
		if names[1] == "Realms" then
			-- 既不是另起的进程，也不是本进程的转发口：Socks 服务，或者当前进程本身就是经转发口连接的
			for id, e in pairs(sections) do if e[".type"] == "socks" and e.port == port then names = is_up(sections, id) and { id } or {} end end
			if port == result.relay then names = { result.id } end
		end
	end
	if not next_tag then return names end
	local paths = {}
	for _, before in ipairs(get_paths(sections, result, next_tag, depth)) do
		for _, name in ipairs(names) do paths[#paths + 1] = before .. ">" .. name end
	end
	return paths
end

-- 按设置应当走的全部路线，以路线为键。front：规则级前置；as_front：后面还要接其他节点；no_direct：不能使用直连后备
local function get_expected(sections, id, front_id, as_front, no_direct, seen)
	local e, paths = sections[id], {}
	seen = seen or {}
	if not e or seen[id] then return paths end
	if e[".type"] == "socks" then return { [id] = true } end
	-- 规则级前置只对这一条规则生效，链路上再用到这个节点时走它自己的前置，不算循环
	local trail = front_id and seen or setmetatable({ [id] = true }, { __index = seen })
	local function add(list, suffix) for path in pairs(list) do paths[path .. (suffix or "")] = true end end
	local has_landing = e.chain_proxy == "2"
	if e.protocol == "_balancing" or e.protocol == "_urltest" then
		local members = e.balancing_node or e.urltest_node or {}
		if e.node_add_mode == "batch" then members = { "a", "b", "c", "d", "e", "f" } end
		for _, member in ipairs(members) do add(get_expected(sections, member, nil, nil, nil, trail)) end
		no_direct = no_direct or as_front or has_landing
		if e.fallback_node == "_direct" then
			if not no_direct then paths["直连"] = true end
		elseif e.fallback_node then
			add(get_expected(sections, e.fallback_node, nil, nil, no_direct, trail))
		end
	elseif e.protocol == "_iface" then
		paths["网卡"] = true
	else
		local name = e.hysteria2_realms == "1" and "Realms" or id
		front_id = front_id or e.chain_proxy == "1" and e.preproxy_node
		if front_id then add(get_expected(sections, front_id, nil, true, nil, trail), ">" .. name) else paths[name] = true end
	end
	if as_front or not has_landing then return paths end
	local landed = {}
	for path in pairs(paths) do landed[path .. ">" .. (sections[e.to_node] and sections[e.to_node].hysteria2_realms == "1" and "Realms" or e.to_node)] = true end
	return landed
end

local function is_node(s) return (s[".type"] or "nodes") == "nodes" end

-- 核对一组设置里每个节点单独使用、每条分流规则的结果，不一致时显示这组设置。返回其中被阻断的数量，以及各项是否被阻断
local function compare(name, sections)
	local before = failed
	H.load(sections)
	services = { logs = {} }
	local check, count, blocked = api.get_blocked_checker(), 0, {}
	local ids = {}
	for id, s in pairs(sections) do if is_node(s) then ids[#ids + 1] = id end end
	table.sort(ids)
	local function verify(label, result, tag, reasons, expected)
		local paths = result and get_paths(sections, result, tag) or { "直连" }
		blocked[label] = #paths == 0
		if blocked[label] then count = count + 1 end
		for _, path in ipairs(result and paths or {}) do eq(name .. " " .. label .. " 经过的各跳", expected[path] and path or path .. " 不在设置中", path) end
		eq(name .. " " .. label .. " 是否阻断", #reasons > 0 and table.concat(reasons, "；") or "通", blocked[label] and (#reasons > 0 and table.concat(reasons, "；") or "已阻断") or "通")
		for _, reason in ipairs(blocked[label] and reasons or {}) do
			eq(name .. " " .. label .. " 原因与日志相同：" .. reason, result.logs[reason] or services.logs[reason] or next(result.logs), true)
		end
	end
	for _, id in ipairs(ids) do
		local result = run_main(sections, id)
		local section = api.uci_get_c(id)
		if section.protocol == "_shunt" then
			for option in pairs(section) do
				-- 使用默认出口的规则看默认出口；特意选择阻断的不需要说明
				if (option == "default_node" or sections[option] and sections[option][".type"] == "shunt_rules") and section[option] ~= "_default" and section[option] ~= "_blackhole" then
					local target, front_id = section[option], section[(option == "default_node" and "default" or option) .. "_proxy_tag"]
					local expected = target == "_direct" and { ["直连"] = true } or get_expected(sections, target, front_id ~= target and front_id or nil)
					local tag = get_tag(result, option ~= "default_node" and option .. ".example.org")
					-- 目标已删除、又没有用到链式设置的规则照官方行为不生成，流量使用默认出口
					if not tag and not target:find("^_") and not sections[target] then expected = { ["直连"] = true } end
					verify(id .. "." .. option, result, tag, check(section, option), expected)
				end
			end
		else
			verify(id, result, result and get_tag(result), check(section), get_expected(sections, id))
		end
	end
	if failed > before and failed <= 30 then
		for id, s in pairs(sections) do print("    " .. id .. " = " .. H.encode(s)) end
	end
	return count, blocked
end

-- 被阻断的各项设置，用删除前提示中的名称。blocked：compare 的结果
local function get_blocked_names(sections, blocked)
	local names, is_on = {}, sections["@global[0]"].socks_enabled == "1"
	-- section 引用的节点不能用；引用的是分流节点时，各条规则另外列出
	local function is_lost(section)
		local target = sections[section.node]
		if not target then return api.get_lost_node(section, "node") ~= nil end
		if is_node(target) then return blocked[section.node] end
		local result = run(sections, chain_core, section.node)
		return #get_paths(sections, result, get_tag(result)) == 0
	end
	for id, s in pairs(sections) do
		local name, lost
		if s[".type"] == "global" then name, lost = "代理节点", is_lost(s)
		elseif s[".type"] == "acl_rule" then name, lost = "访问控制: " .. s.remarks, s.enabled == "1" and is_lost(s)
		elseif s[".type"] == "subscribe_list" then name, lost = "节点订阅: " .. s.remark, blocked.x -- x 的链式设置与订阅组相同
		elseif s[".type"] == "server" then name, lost = "服务端: " .. s.remarks, api.get_server_blocked(s) ~= nil
		elseif s[".type"] == "socks" then name, lost = "Socks 配置 [" .. s.port .. "]", not is_on or s.enabled == "0" or not is_up(sections, id)
		elseif is_node(s) and s.protocol == "_shunt" then
			for _, option in ipairs({ "r1", "r2", "default_node" }) do
				names["分流规则 [" .. s.remarks .. "]: " .. (option == "default_node" and "默认" or option)] = blocked[id .. "." .. option] or nil
			end
		elseif is_node(s) then name, lost = s.remarks, blocked[id] end
		if name then names[name] = lost or nil end
	end
	return names
end

-- 删除节点前的提示与删除后新增的被阻断设置一致。删除后的设置也照样逐项核对
local function compare_deletion(name, sections, blocked, ids)
	local failures, selected, got, want = failed, {}, {}, {}
	local before = get_blocked_names(sections, blocked)
	for _, id in ipairs(ids) do selected[id] = true end
	for _, text in ipairs((api.get_blocked_by(selected))) do got[#got + 1] = text end
	delete(ids)
	local rest = H.dump()
	local _, rest_blocked = compare(name .. "，删除 " .. table.concat(ids, "、") .. " 后", rest)
	for text in pairs(get_blocked_names(rest, rest_blocked)) do if not before[text] then want[#want + 1] = text end end
	table.sort(got); table.sort(want)
	eq(name .. " 删除 " .. table.concat(ids, "、") .. " 前的提示", table.concat(got, "，"), table.concat(want, "，"))
	if failed > failures and failed <= 30 then
		for id, s in pairs(sections) do print("    删除前 " .. id .. " = " .. H.encode(s)) end
	end
	return #want
end

for _, c in ipairs({ "xray", "sing-box" }) do
	chain_core = c
	local T, O = c == "xray" and "Xray" or "sing-box", c == "xray" and "sing-box" or "Xray"
	local function group(id, members, extra) return (c == "xray" and balancing or urltest)(id, members, extra) end
	local function other_group(id, members, extra) return (c == "xray" and urltest or balancing)(id, members, extra) end
	-- 设置不完整
	eq(c .. " 设置不完整", compare(c .. " 设置不完整", { a = node(T, "a", { port = false }), b = node(T, "b", front("a")), c = node(O, "c", front("a")), d = external("Hysteria2", "d", front("a")), e = node(T, "e", landing("a")) }), 5)
end

-- 随机组合各种设置逐一核对。自己生成随机数，结果不随 Lua 版本变化
do
	local state = SEED
	local function random(n)
		state = (state * 16807) % 2147483647
		return state % n + 1
	end
	local function chance(percent) return random(100) <= percent end
	local function pick(list) return list[random(#list)] end
	local NODES = { "a", "b", "c", "d", "e", "f" }
	local blocked, lost = 0, 0
	for round = 1, ROUNDS do
		chain_core = pick({ "xray", "sing-box" })
		local sections = { r1 = rule("r1"), r2 = rule("r2") }
		local any = { "a", "b", "c", "d", "e", "f", "a", "b", "c", "d", "e", "f", "g1", "g2", "i", "gone", "k1", "k2" }
		local function target() return chance(15) and "s" or pick(any) end
		-- Socks 服务可以选用除了 Socks 服务以外的节点
		local function service_node() return chance(15) and "s" or any[random(#any - 2)] end
		sections["@global[0]"] = { [".type"] = "global", enabled = "1", socks_enabled = chance(90) and "1" or "0", node = target() }
		sections.c = { [".type"] = "acl_rule", enabled = chance(80) and "1" or "0", mode = "1", remarks = "c", node = target() }
		sections.v = { [".type"] = "server", enable = "1", remarks = "v", outbound_node = pick(any) }
		local function chained()
			local kind = random(10)
			if kind <= 4 then return front(pick(any)) end
			if kind <= 6 then return landing(pick(any)) end
			return kind == 7 and { chain_proxy = "3", outbound_iface = "eth1" } or {}
		end
		for _, id in ipairs(NODES) do
			local kind, n = random(12), nil
			if kind <= 3 then n = node("Xray", id)
			elseif kind <= 6 then n = node("sing-box", id)
			elseif kind == 7 then n = node(pick({ "Xray", "sing-box" }), id, { protocol = "socks", uot = chance(50) and "1" or nil })
			elseif kind == 8 then n = external("Hysteria2", id, { protocol = "udp" })
			elseif kind == 9 then n = external("SS-Rust", id, { method = "aes-256-gcm" })
			elseif kind == 10 then n = external("Socks", id)
			elseif kind == 11 then n = node("Xray", id, { transport = "xhttp", use_xhttp_extra = "1", xhttp_extra = chance(60) and "download" or nil })
			else n = node(pick({ "Xray", "sing-box" }), id, { protocol = "hysteria2", tls = "1", hysteria2_realms = chance(50) and "1" or nil, hysteria2_realm_url = "realm://u@r.example.com/x", hysteria2_realm_stun = { "s.example.com:3478" } })
			end
			if chance(12) then n.uuid, n.hysteria2_realm_url = "", nil end
			if chance(8) then n.port = pick({ false, "70000" }) or nil end
			sections[id] = with(n, chained())
		end
		for _, id in ipairs({ "g1", "g2" }) do
			local members = {}
			for i = 1, random(3) do members[i] = pick({ "a", "b", "c", "d", "e", "f", "gone" }) end
			local g = pick({ balancing, urltest })(id, members, chance(25) and landing(pick(any)) or {})
			if chance(25) then g.node_add_mode, g.node_group, g.node_match_rule = "batch", "default", pick({ "a", "b", "zzz" }) end
			if g.protocol == "_balancing" and chance(50) then g.fallback_node = pick({ "_direct", "a", "b", "g1", "g2" }) end
			sections[id] = g
		end
		sections.i = with(iface(pick({ "Xray", "sing-box" }), "i", chance(60) and "eth1" or nil), chance(25) and landing(pick(any)) or {})
		for i, id in ipairs({ "k1", "k2" }) do
			local k = socks({ port = tostring(1080 + i), node = service_node(), enabled = chance(85) and "1" or "0" })
			if k.node ~= "s" and chance(40) then
				k.enable_autoswitch = "1"
				if chance(30) then k.backup_node_add_mode, k.backup_node_group, k.backup_node_match_rule = "batch", "default", pick({ "a", "b", "zzz" })
				else k.autoswitch_backup_node = { any[random(#any - 2)], any[random(#any - 2)] } end
			end
			sections[id] = k
		end
		-- 订阅组的链式设置会写给新订阅的节点
		local extra = chained()
		sections.g = with({ [".type"] = "subscribe_list", remark = "g" }, extra)
		sections.x = node("Xray", "x", extra)
		local s = shunt(pick({ "Xray", "sing-box" }), { default_node = pick({ "a", "b", "g1", "k1", "_direct" }) })
		for _, name in ipairs({ "r1", "r2" }) do
			s[name] = pick({ "a", "b", "c", "d", "e", "f", "g1", "g2", "k1", "k2", "i", "_direct", "_blackhole", "_default" })
			if chance(40) then s[name .. "_proxy_tag"] = pick(any) end
		end
		if chance(30) then s.default_proxy_tag = pick(any) end
		sections.s = s
		local name = ("随机设置 %d/%d"):format(SEED, round)
		local count, results = compare(name, sections)
		blocked = blocked + count
		local ids = {}
		for i = 1, random(3) do ids[i] = pick({ "a", "b", "c", "d", "e", "f", "g1", "g2", "i", "s" }) end
		lost = lost + compare_deletion(name, sections, results, ids)
	end
	-- 两种结果都要有足够多，才说明真的核对过
	eq("随机设置中有阻断的", blocked > ROUNDS, true)
	eq("删除节点后有新增阻断的", lost > ROUNDS, true)
end

print(("combination_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
