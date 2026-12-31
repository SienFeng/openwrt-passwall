-- 用法：在仓库根目录执行 lua5.1 tests/gen_test.lua [导出目录]
package.path = "tests/?.lua;" .. package.path
local dump_dir = (...)
local H = require "harness"
local UUID = "11111111-1111-4111-8111-111111111111"
local failed, total, dumped = 0, 0, 0
local core
-- luci.util 在真实系统里给字符串加了 % 运算
getmetatable("").__mod = function(a, b) return a:format(unpack(type(b) == "table" and b or { b })) end
-- 节点的自定义 JSON 字段直接携带 Lua 表：字段里存编号，解析时按编号取表
local api, JSON = require "luci.passwall.api", {}
api.base64Decode = function(text) return text end
package.loaded["luci.jsonc"].parse = function(text) return JSON[text] and api.clone(JSON[text]) end
local function json(t)
	local id = "json" .. tostring(t)
	JSON[id] = t
	return id
end

local function eq(name, got, want)
	total = total + 1
	if got ~= want then
		failed = failed + 1
		print(("FAIL [%s] %s\n  got:  %s\n  want: %s"):format(core, name, tostring(got), tostring(want)))
	end
end

local function with(n, extra) for k, v in pairs(extra or {}) do n[k] = v end return n end
local function host(id) return id .. ".example.com" end
local function front(id) return { chain_proxy = "1", preproxy_node = id } end
local TYPE = { ["xray"] = "Xray", ["sing-box"] = "sing-box" }
local function native(id, extra)
	return with({ type = TYPE[core], protocol = "vmess", address = host(id), port = "443", uuid = UUID, security = "auto",
		remarks = id, transport = core == "xray" and "raw" or "tcp" }, extra)
end
local function other(id, extra)
	local n = native(id, extra)
	n.type = core == "xray" and "sing-box" or "Xray"
	return n
end
local function socks(id, extra) return with({ type = "Socks", address = host(id), port = "1080", username = "u", password = "p", remarks = id }, extra) end
local function hy2(id, extra) return with({ type = "Hysteria2", protocol = "udp", address = host(id), port = "8443", remarks = id }, extra) end
local function shunt(extra) return with({ type = TYPE[core], protocol = "_shunt", remarks = "s", default_node = "_direct" }, extra) end
local function rule(domain) return { [".type"] = "shunt_rules", remarks = domain, domain_list = "domain:" .. domain } end

local function gen(sections, node, extra)
	H.load(sections)
	local conf, json = H.gen(core, node, extra)
	if dump_dir and conf then
		dumped = dumped + 1
		local f = assert(io.open(("%s/%s-%02d.json"):format(dump_dir, core, dumped), "w"))
		f:write(json)
		f:close()
	end
	-- 任何配置都不允许出现重复的出站标签或悬空引用
	local seen, dup, dangling = {}, nil, nil
	for _, o in ipairs(conf.outbounds) do
		if seen[o.tag] then dup = o.tag end
		seen[o.tag] = true
	end
	for _, o in ipairs(conf.outbounds) do
		local next_tag = o.detour or (((o.streamSettings or {}).sockopt) or {}).dialerProxy
		if next_tag and not seen[next_tag] then dangling = next_tag end
	end
	for _, i in ipairs(conf.inbounds) do
		if seen["in:" .. tostring(i.tag)] then dup = i.tag end
		seen["in:" .. tostring(i.tag)] = true
	end
	eq("标签不重复 " .. node, dup, nil)
	eq("引用不悬空 " .. node, dangling, nil)
	return conf
end

-- 从出站 tag 追到最前一跳，返回 "第一跳>…>出口"
local function trace(conf, tag)
	local names = {}
	local guard = 0
	while tag do
		guard = guard + 1
		if guard > 20 then return "死循环" end
		if tag == "blackhole" or tag == "direct" then return tag end
		local out
		for _, o in ipairs(conf.outbounds) do if o.tag == tag then out = o end end
		if not out then return "未定义:" .. tag end
		local s = out.settings or {}
		local addr = out.server or s.address or (s.servers and s.servers[1].address)
		local prt = out.server_port or s.port or (s.servers and s.servers[1].port)
		if out.protocol == "loopback" then table.insert(names, 1, "组"); break end
		if out.type == "urltest" then table.insert(names, 1, "组"); break end
		local next_tag = out.detour or ((out.streamSettings or {}).sockopt or {}).dialerProxy
		if next_tag == "direct" then next_tag = nil end
		if addr == "127.0.0.1" then
			-- 由外部进程承接：找到进程对应的节点，再看它是否经转发口回到核心
			local node, relay
			for _, c in ipairs(H.calls) do
				if c:find("socks_port=" .. prt .. " ", 1, true) then
					node, relay = c:match("node=(%S+)"), c:match('relay_port=(%d+)')
				end
			end
			table.insert(names, 1, (node or "?") .. "*")
			next_tag = nil
			if relay then
				for _, i in ipairs(conf.inbounds) do
					if tostring(i.port or i.listen_port) == relay then
						local target = i.override_address or (i.settings or {}).rewriteAddress
						if target ~= host(node) then return "转发目标错误:" .. tostring(target) end
						for _, r in ipairs((conf.routing or conf.route).rules) do
							local tags = r.inboundTag or r.inbound
							if type(tags) == "table" and tags[1] == i.tag then next_tag = r.outboundTag or r.outbound; break end
						end
						if not next_tag then return "转发口没有路由" end
					end
				end
			end
		else
			table.insert(names, 1, ((addr or "?"):gsub("%.example%.com$", "")))
		end
		tag = next_tag
	end
	return table.concat(names, ">")
end

local function main_tag(conf)
	if core == "xray" then
		local rules = conf.routing and conf.routing.rules or {}
		return rules[#rules] and rules[#rules].outboundTag
	end
	if conf.route.final then return conf.route.final end
	-- 末尾也可能是只拒绝 QUIC 的规则，没有附加条件的才算阻断
	return H.encode(conf.route.rules[#conf.route.rules]) == '{"action":"reject"}' and "blackhole" or nil
end
local function rule_tag(conf, domain)
	for _, r in ipairs((conf.routing or conf.route).rules) do
		if H.encode(r):find(domain, 1, true) then
			if r.action == "reject" then return "blackhole" end
			return r.outboundTag or r.outbound
		end
	end
end
local function main(sections, node) local c = gen(sections, node); return trace(c, main_tag(c)), c end

for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	eq("单节点", main({ a = native("a") }, "a"), "a")
	eq("一层", main({ a = native("a"), b = native("b", front("a")) }, "b"), "a>b")
	eq("四层", main({ a = native("a"), b = native("b", front("a")), c = native("c", front("b")), d = native("d", front("c")) }, "d"), "a>b>c>d")
	eq("Socks 作出口（三跳）", main({ a = native("a"), b = native("b", front("a")), w = socks("w", front("b")) }, "w"), "a>b>w")
	eq("Socks 在中间", main({ a = native("a"), w = socks("w", front("a")), c = native("c", front("w")) }, "c"), "a>w>c")
	eq("Socks 在最前", main({ w = socks("w"), b = native("b", front("w")) }, "b"), "w>b")
	eq("外部类型作出口", main({ a = native("a"), b = native("b", front("a")), h = hy2("h", front("b")) }, "h"), "a>b>h*")
	eq("外部类型在中间", main({ a = native("a"), h = hy2("h", front("a")), c = native("c", front("h")) }, "c"), "a>h*>c")
	eq("外部类型在最前", main({ h = hy2("h"), c = native("c", front("h")) }, "c"), "h*>c")
	eq("连续两个外部类型", main({ a = native("a"), h = hy2("h", front("a")), i = hy2("i", front("h")) }, "i"), "a>h*>i*")
	eq("端口跳跃节点经首个端口转发", main({ a = native("a"), h = with(hy2("h", front("a")), { hysteria2_hop = "20000:30000" }) }, "h"), "a>h*")
	-- 另一核心的节点由自己的进程处理自身前置，这里只负责接入
	eq("另一核心在最前", main({ o = other("o"), c = native("c", front("o")) }, "c"), "o*>c")
	eq("前置绑定出口网卡", main({ a = native("a", { chain_proxy = "3", outbound_iface = "eth1" }), b = native("b", front("a")) }, "b"), "a>b")
	eq("前置自带落地时不带入落地", main({ a = native("a", { chain_proxy = "2", to_node = "x" }), x = native("x"), b = native("b", front("a")) }, "b"), "a>b")
	eq("落地模式不变", main({ a = native("a", { chain_proxy = "2", to_node = "x" }), x = native("x") }, "a"), "a>x")

	-- 阻断
	eq("前置缺失阻断", main({ b = native("b", front("gone")) }, "b"), "blackhole")
	eq("深层前置缺失阻断", main({ b = native("b", front("gone")), c = native("c", front("b")) }, "c"), "blackhole")
	eq("循环阻断", main({ a = native("a", front("b")), b = native("b", front("a")) }, "a"), "blackhole")
	eq("阻断写日志", #H.logs > 0, true)
	eq("外部类型缺失前置时不启动进程", main({ h = hy2("h", front("gone")) }, "h"), "blackhole")
	eq("  进程调用数", #H.calls, 0)
	eq("另一核心循环时不启动进程", main({ a = other("a", front("b")), b = native("b", front("a")) }, "b"), "blackhole")
	eq("  进程调用数", #H.calls, 0)

	-- 分流规则
	local base = { a = native("a"), b = native("b", front("a")), w = socks("w", front("b")), h = hy2("h"), o = other("o", front("a")), x = native("x"),
		R1 = rule("one.test"), R2 = rule("two.test"), R3 = rule("three.test"), R4 = rule("four.test"), R5 = rule("five.test") }
	local function S(extra) local t = with({}, base); t.s = shunt(extra); return t end
	local conf = gen(S({ default_node = "b", R1 = "w", R2 = "w", R3 = "b", R4 = "_default" }), "s")
	eq("规则：三跳 Socks", trace(conf, rule_tag(conf, "one.test")), "a>b>w")
	eq("规则：同一节点用于两条规则", trace(conf, rule_tag(conf, "two.test")), "a>b>w")
	eq("规则：共用前置", trace(conf, rule_tag(conf, "three.test")), "a>b")
	if core == "xray" then eq("默认节点排在首位", trace(conf, conf.outbounds[1].tag), "a>b") end

	conf = gen(S({ R1 = "x", R1_proxy_tag = "b", R2 = "w", R2_proxy_tag = "x", R3 = "h", R3_proxy_tag = "b", R4 = "o", R4_proxy_tag = "x", R5 = "w" }), "s")
	eq("规则级前置带上前置自己的链路", trace(conf, rule_tag(conf, "one.test")), "a>b>x")
	eq("规则级前置替换节点自己的前置", trace(conf, rule_tag(conf, "two.test")), "x>w")
	eq("规则级前置：外部类型", trace(conf, rule_tag(conf, "three.test")), "a>b>h*")
	eq("规则级前置：另一核心", trace(conf, rule_tag(conf, "four.test")), "x>o*")
	eq("替换只影响本条规则", trace(conf, rule_tag(conf, "five.test")), "a>b>w")

	conf = gen(S({ R1 = "h", R1_proxy_tag = "a", R2 = "h", R3 = "h", R3_proxy_tag = "x" }), "s")
	eq("同一外部节点不同前置互不串用 1", trace(conf, rule_tag(conf, "one.test")), "a>h*")
	eq("同一外部节点不同前置互不串用 2", trace(conf, rule_tag(conf, "two.test")), "h*")
	eq("同一外部节点不同前置互不串用 3", trace(conf, rule_tag(conf, "three.test")), "x>h*")

	conf = gen(S({ R1 = "x", R1_proxy_tag = "gone", R2 = "a", R2_proxy_tag = "b", R3 = "x" }), "s")
	eq("规则级前置缺失阻断", trace(conf, rule_tag(conf, "one.test")), "blackhole")
	eq("规则级前置成环阻断", trace(conf, rule_tag(conf, "two.test")), "blackhole")
	eq("其他规则不受影响", trace(conf, rule_tag(conf, "three.test")), "x")

	-- 负载均衡
	local gp, gl = "_balancing", "balancing_node"
	if core == "sing-box" then gp, gl = "_urltest", "urltest_node" end
	local function group(list) return { type = TYPE[core], protocol = gp, remarks = "g", [gl] = list } end
	eq("组作最前一跳", main({ g = group({ "a", "x" }), a = native("a"), x = native("x"), b = native("b", front("g")), c = native("c", front("b")) }, "c"), "组>b>c")
	eq("经组成环阻断", main({ g = group({ "a", "x" }), a = native("a", front("g")), x = native("x") }, "a"), "blackhole")
	conf = gen({ g = group({ "bad", "loop", "w", "x" }), bad = native("bad", front("gone")), loop = native("loop", front("g")),
		x = native("x"), a = native("a"), w = socks("w", front("a")) }, "g")
	local members
	if core == "xray" then members = conf.routing.balancers[1].selector
	else for _, o in ipairs(conf.outbounds) do if o.type == "urltest" then members = o.outbounds end end end
	local list = {}
	for _, t in ipairs(members) do list[#list + 1] = trace(conf, t) end
	eq("组剔除失效成员", table.concat(list, " | "), "a>w | x")
	eq("组成员全部失效时阻断", main({ g = group({ "bad" }), bad = native("bad", front("gone")), b = native("b", front("g")) }, "b"), "blackhole")
end

-- 节点测试：子进程须带测试标记，才能随测试一起清理
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	H.load({ a = native("a"), h = hy2("h", front("a")) })
	H.gen(core, "h", { flag = "url_test_h_99" })
	eq("测试子进程带标记", H.calls[1]:match("flag=(url_test_h_99_)%d+") and H.calls[1]:match("config_file=(url_test_h_99_nodesocks_)"), "url_test_h_99_nodesocks_")
end

-- ShadowTLS：前置必须挂在最外层的 shadowtls 连接上
core = "sing-box"
local conf = gen({ a = native("a"), s = native("s", with(front("a"), { shadowtls = "1", shadowtls_version = "3", shadowtls_password = "p", shadowtls_serverName = "sni.example.com" })) }, "s")
eq("ShadowTLS 节点带前置（内层出站没有地址）", trace(conf, main_tag(conf)), "a>s>?")

-- 失败时必须断开：组成员全部失效、默认链路失效时，流量和 DNS 都不得直连
local DNS = { dns_listen_port = "15353", redir_port = "1041", tcp_proxy_way = "redirect", remote_dns_tcp_server = "8.8.8.8", remote_dns_tcp_port = "53", remote_dns_query_strategy = "UseIPv4",
	direct_dns_udp_server = "223.5.5.5", direct_dns_port = "53" }
local function remote_dns(conf)
	for _, s in ipairs(conf.dns.servers) do if s.tag == "remote" then return s.type, s.detour end end
end
local function dns_out_last(conf)
	for _, o in ipairs(conf.outbounds) do
		if o.tag == "dns-out" then return o.settings.rules[#o.settings.rules].action, o.streamSettings.sockopt.dialerProxy end
	end
end
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local gp, gl = "_balancing", "balancing_node"
	if core == "sing-box" then gp, gl = "_urltest", "urltest_node" end
	local function S(extra) return { g = { type = TYPE[core], protocol = gp, remarks = "g", [gl] = { "bad" } }, bad = native("bad", front("gone")), a = native("a"),
		s = shunt(extra), R1 = rule("one.test") } end
	for name, case in pairs({ ["组作主节点"] = { S(), "g" }, ["组作默认节点"] = { S({ default_node = "g", R1 = "a" }), "s" }, ["主节点缺少前置"] = { S(), "bad" } }) do
		local conf = gen(case[1], case[2], DNS)
		eq(name .. "全部失效时阻断", trace(conf, main_tag(conf)), "blackhole")
		if core == "sing-box" then
			local kind, detour = remote_dns(conf)
			eq(name .. "失效时远程 DNS 不联网", kind .. tostring(detour), "hostsnil")
		else
			local action, dialer = dns_out_last(conf)
			eq(name .. "失效时其他类型的查询不直连", action .. "," .. dialer, "return,blackhole")
			for _, r in ipairs(conf.routing.rules) do
				if type(r.inboundTag) == "table" and r.inboundTag[1] == "dns-global" then eq(name .. "失效时默认 DNS 阻断", r.outboundTag, "blackhole") end
			end
		end
		if case[2] == "s" then eq("其他规则不受影响（带 DNS）", trace(conf, rule_tag(conf, "one.test")), "a") end
	end
	local conf = gen(S({ R1 = "g" }), "s", DNS)
	eq("规则指向失效的组时阻断", trace(conf, rule_tag(conf, "one.test")), "blackhole")
	conf = gen(S({ default_node = "a" }), "s", DNS)
	if core == "sing-box" then eq("正常节点的远程 DNS 不变", (remote_dns(conf)), "tcp")
	else eq("正常节点的 DNS 不变", (dns_out_last(conf)), "direct") end
	if core == "xray" then
		conf = gen(S({ default_node = "_blackhole" }), "s", DNS)
		local action, dialer = dns_out_last(conf)
		eq("用户主动阻断时 DNS 沿用官方行为", action .. "," .. dialer, "direct,direct")
	end
	-- 切换 Socks 节点时要能清理经转发口的子进程
	H.load({ svc = { [".type"] = "socks" }, a = native("a"), h = hy2("h", front("a")) })
	H.gen(core, "h", { flag = "svc" })
	eq("Socks 服务的转发子进程带服务标记", H.calls[1]:match("config_file=(svc_nodesocks_)"), "svc_nodesocks_")
	H.load({ svc = { [".type"] = "socks" }, h = hy2("h") })
	H.gen(core, "h", { flag = "svc" })
	eq("共用的子进程不带服务标记", H.calls[1]:match("config_file=(nodesocks_)"), "nodesocks_")
	-- 经转发口连接时没有端口跳跃
	core = c
	H.load({ h = core == "xray" and { type = "Xray", protocol = "hysteria2", address = host("h"), port = "443", hysteria2_hop = "2000-3000", hysteria2_auth_password = "p", tls = "1", remarks = "h" }
		or { type = "sing-box", protocol = "hysteria2", address = host("h"), port = "443", hysteria2_hop = "2000-3000", hysteria2_auth_password = "p", tls = "1", remarks = "h" } })
	local _, direct_json = H.gen(core, "h", {})
	local _, relay_json = H.gen(core, "h", { server_host = "127.0.0.1", server_port = "40001" })
	eq("直连时保留端口跳跃", direct_json:find("2000", 1, true) ~= nil, true)
	eq("经转发口时去掉端口跳跃", relay_json:find("2000", 1, true), nil)
end

-- Xray 后备节点恰好也是某个成员的前置时，不得选中经过它的出站
core = "xray"
do
	local conf = gen({ g = { type = "Xray", protocol = "_balancing", remarks = "g", balancing_node = { "x" }, fallback_node = "a" }, x = native("x"),
		a = native("a"), b = native("b", front("a")), s = shunt({ R1 = "b", R2 = "g" }), R1 = rule("one.test"), R2 = rule("two.test") }, "s")
	eq("后备节点取它自己的出站", trace(conf, conf.routing.balancers[1].fallbackTag), "a")
	-- XHTTP 单独的下行地址必须经过同一个前置
	local parse, decode = package.loaded["luci.jsonc"].parse, require("luci.passwall.api").base64Decode
	package.loaded["luci.jsonc"].parse = function() return { downloadSettings = { address = "192.0.2.9", port = 443, network = "xhttp" } } end
	require("luci.passwall.api").base64Decode = function(v) return v end
	conf = gen({ a = native("a"), x = native("x", with(front("a"), { transport = "xhttp", xhttp_path = "/", xhttp_mode = "auto", use_xhttp_extra = "1", xhttp_extra = "e" })) }, "x")
	package.loaded["luci.jsonc"].parse, require("luci.passwall.api").base64Decode = parse, decode
	local down, up
	for _, o in ipairs(conf.outbounds) do
		local x = (o.streamSettings or {}).xhttpSettings
		if x and x.extra then down = x.extra.downloadSettings.sockopt.dialerProxy; up = o.streamSettings.sockopt.dialerProxy end
	end
	eq("XHTTP 下行经过前置", down ~= nil and down == up and trace(conf, down), "a")
end

-- 规则或默认节点设了前置，但目标节点或前置节点已不存在：必须阻断并写日志，不能落到默认出口
local function dns_blocked(conf)
	if core == "sing-box" then
		local kind, detour = remote_dns(conf)
		return kind == "hosts" and detour == nil
	end
	local action, dialer = dns_out_last(conf)
	return action == "return" and dialer == "blackhole"
end
local function logged(text)
	for _, l in ipairs(H.logs) do if l:find(text, 1, true) then return true end end
	return false
end
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local function S(extra)
		return { a = native("a"), x = native("x"), i = { type = TYPE[core], protocol = "_iface", iface = "eth1", remarks = "i" },
			R1 = rule("one.test"), R2 = rule("two.test"), s = shunt(extra) }
	end
	local conf = gen(S({ default_node = "x", R1 = "gone", R1_proxy_tag = "a", R2 = "gone" }), "s", DNS)
	eq("规则的目标缺失但有前置时阻断", trace(conf, rule_tag(conf, "one.test")), "blackhole")
	eq("  日志写明规则名", logged("【one.test】"), true)
	eq("  默认 DNS 不受影响", dns_blocked(conf), false)
	eq("规则的目标缺失且没有前置时沿用官方行为", rule_tag(conf, "two.test"), nil)
	conf = gen(S({ default_node = "x", R1 = "i", R1_proxy_tag = "gone" }), "s", DNS)
	eq("规则的目标为网卡节点、前置缺失时阻断", trace(conf, rule_tag(conf, "one.test")), "blackhole")
	for name, extra in pairs({
		["默认目标缺失"] = { default_node = "gone", default_proxy_tag = "a" },
		["默认目标和前置都缺失"] = { default_node = "gone", default_proxy_tag = "lost" },
		["默认目标为网卡节点、前置缺失"] = { default_node = "i", default_proxy_tag = "lost" },
	}) do
		extra.R1 = "x"
		conf = gen(S(extra), "s", DNS)
		eq(name .. "时阻断", trace(conf, main_tag(conf)), "blackhole")
		eq(name .. "时 DNS 不直连", dns_blocked(conf), true)
		eq(name .. "时写日志", logged("已阻断"), true)
		eq(name .. "时其他规则不受影响", trace(conf, rule_tag(conf, "one.test")), "x")
	end
	conf = gen(S({ default_node = "gone", R1 = "x" }), "s", DNS)
	eq("默认目标缺失且没有前置时沿用官方行为", main_tag(conf) ~= "blackhole" and not dns_blocked(conf) and not logged("已阻断"), true)
end

-- 节点自带的设置会绕开上一跳：无论作规则目标、普通节点还是落地节点都要阻断，且不启动进程
local function bypass(name, node, text, own_front)
	local id = node.remarks
	local conf = gen({ a = native("a"), [id] = node, R1 = rule("one.test"), s = shunt({ R1 = id, R1_proxy_tag = "a" }) }, "s")
	eq(name .. "：规则级前置时阻断", trace(conf, rule_tag(conf, "one.test")), "blackhole")
	eq("  不启动进程", #H.calls, 0)
	eq("  日志写明原因", logged(text), true)
	eq(name .. "：作落地节点时阻断", main({ a = native("a", { chain_proxy = "2", to_node = id }), [id] = node }, "a"), "blackhole")
	eq("  不启动进程", #H.calls, 0)
	eq("  日志写明原因", logged(text), true)
	if own_front then
		eq(name .. "：自己有前置时阻断", main({ a = native("a"), [id] = with(api.clone(node), front("a")) }, id), "blackhole")
	end
	-- 上一跳的出站不能留下来，被第二个组当成完整的成员
	local gp, gl = "_balancing", "balancing_node"
	if core == "sing-box" then gp, gl = "_urltest", "urltest_node" end
	local function group(remarks) return { type = TYPE[core], protocol = gp, remarks = remarks, [gl] = { "a", "x" } } end
	conf = gen({ a = native("a", { chain_proxy = "2", to_node = id }), [id] = node, x = native("x"), g1 = group("g1"), g2 = group("g2"),
		R1 = rule("one.test"), R2 = rule("two.test"), s = shunt({ R1 = "g1", R2 = "g2" }) }, "s")
	local list = {}
	for _, b in ipairs(conf.routing and conf.routing.balancers or {}) do for _, t in ipairs(b.selector) do list[#list + 1] = trace(conf, t) end end
	for _, o in ipairs(conf.outbounds) do for _, t in ipairs(o.type == "urltest" and o.outbounds or {}) do list[#list + 1] = trace(conf, t) end end
	eq(name .. "：落地被阻断的成员从每个组中剔除", table.concat(list, " | "), "x | x")
end
local DOWN = { address = "192.0.2.9", port = 443 }
local XICMP = { udp = { { type = "xicmp", settings = {} } } }
local function xray(id, extra) return with({ type = "Xray", protocol = "vmess", address = host(id), port = "443", uuid = UUID, security = "auto", remarks = id, transport = "raw" }, extra) end
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local realms = { hysteria2_realms = "1", hysteria2_realm_url = "realm://t@192.0.2.5/abc" }
	local h = hy2("h", realms)
	eq("独立 Realms 节点单独使用不受影响", main({ h = h }, "h"), "h*")
	bypass("独立 Realms 残留旧地址", h, "Realms")
	h.address, h.port = nil, nil
	bypass("独立 Realms 没有地址", h, "Realms")
	bypass("外部类型缺少端口", { type = "SS-Rust", address = host("r"), remarks = "r" }, "缺少服务器地址或端口")
	-- xicmp 由核心直接收发，与核心、连接方式无关
	eq("xicmp 节点单独使用不受影响", main({ k = xray("k", { finalmask = json(XICMP) }) }, "k"), core == "xray" and "k" or "k*")
	bypass("xicmp", xray("k", { finalmask = json(XICMP) }), "xicmp", core == "xray")
	bypass("xicmp（名称大小写不同）", xray("k", { finalmask = json({ UDP = { { Type = "x\196\176CMP" } } }) }), "xicmp", core == "xray")
	bypass("XHTTP 下行里的 xicmp", xray("k", { transport = "xhttp", xhttp_extra = json({ downloadSettings = { address = "192.0.2.9", finalmask = XICMP } }) }), "xicmp", core == "xray")
end
-- 转发口只能承接一个地址，XHTTP 单独的下行地址会绕开它
core = "sing-box"
eq("XHTTP 节点可以经转发口连接", main({ a = native("a", { chain_proxy = "2", to_node = "k" }), k = xray("k", { transport = "xhttp", xhttp_extra = json({ xmux = { maxConnections = 1 } }) }) }, "a"), "a>k*")
for name, extra in pairs({ ["独立下行"] = { downloadSettings = DOWN }, ["独立下行（键名大小写不同）"] = { DownloadSETTINGS = DOWN },
	["独立下行（键名含特殊字母）"] = { ["download\197\191ettings"] = DOWN }, ["独立下行（在 extra 里）"] = { extra = { downloadSettings = DOWN } } }) do
	bypass(name, xray("k", { transport = "xhttp", xhttp_extra = json(extra) }), "XHTTP 的下行")
end

-- XHTTP 下行的键名不区分大小写：无论怎么写，都要连同防环路标记一起经过前置
core = "xray"
local function extra_json(extra, more)
	local conf = gen({ a = native("a"), k = xray("k", with({ transport = "xhttp", xhttp_extra = json(extra) }, more)) }, "k")
	for _, o in ipairs(conf.outbounds) do
		local x = (o.streamSettings or {}).xhttpSettings
		if x then return H.encode(x.extra) end
	end
end
local function down(sockopt, key) return with({ port = 443, [key or "address"] = "192.0.2.9" }, sockopt) end
for name, extra in pairs({
	["标准写法"] = { downloadSettings = down() },
	["首字母大写"] = { DownloadSettings = down({ Sockopt = { DialerProxy = "direct" } }, "Address") },
	["全小写"] = { downloadsettings = down({ sockopt = { dialerproxy = "direct" } }) },
	["混合大小写"] = { downloadSETTINGS = down({ sockOpt = { dialerProxy = "direct" } }, "ADDRESS") },
	["含特殊字母"] = { ["download\197\191ettings"] = down({ ["\197\191oc\226\132\170opt"] = { dialerProxy = "direct" } }, "addre\197\191s") },
	["同时有两种写法"] = { downloadSettings = down({ sockopt = { dialerProxy = "direct", dialerproxy = "direct" }, sockOpt = { dialerProxy = "direct" } }), downloadsettings = { address = "192.0.2.10" } },
	["在 extra 里"] = { extra = { downloadsettings = down() } },
}) do
	eq("XHTTP 下行经过前置：" .. name, extra_json(extra, front("a")), '{"downloadSettings":{"address":"192.0.2.9","port":443,"sockopt":{"dialerProxy":"a:a","mark":255}}}')
end
eq("没有前置时保留用户自己的 dialerProxy", extra_json({ downloadSettings = down({ sockopt = { dialerProxy = "my", mark = 1 } }) }),
	'{"downloadSettings":{"address":"192.0.2.9","port":443,"sockopt":{"dialerProxy":"my","mark":1}}}')

-- 经上一跳连接时 Xray 不能跳跃端口
local function hy(extra) return with({ type = "Xray", protocol = "hysteria2", address = host("h"), port = "443", hysteria2_hop = "2000:3000", hysteria2_auth_password = "p", remarks = "h" }, extra) end
local function hop(sections, node)
	local list = {}
	for _, o in ipairs(gen(sections, node).outbounds) do
		if o.settings.address == host("h") then
			local kinds = {}
			for _, m in ipairs(((o.streamSettings or {}).finalmask or {}).udp or {}) do kinds[#kinds + 1] = m.type end
			list[#list + 1] = tostring(o.settings.port) .. ":" .. table.concat(kinds, ",")
		end
	end
	table.sort(list)
	return table.concat(list, " ")
end
eq("没有前置时照常跳跃", hop({ h = hy() }, "h"), "443:udphop")
eq("自己的前置：固定端口", hop({ a = native("a"), h = hy(front("a")) }, "h"), "443:")
eq("规则级前置：固定端口，其他规则照常跳跃", hop({ a = native("a"), h = hy(), R1 = rule("one.test"), R2 = rule("two.test"), s = shunt({ R1 = "h", R1_proxy_tag = "a", R2 = "h" }) }, "s"), "443: 443:udphop")
eq("落地节点：固定端口", hop({ a = native("a", { chain_proxy = "2", to_node = "h" }), h = hy() }, "a"), "443:")
eq("自定义 FinalMask：只去掉端口跳跃", hop({ a = native("a"), h = hy(with(front("a"), { finalmask = json({ udp = { { type = "salamander" }, { type = "udphop" } } }) })) }, "h"), "443:salamander")
local only = hy(front("a"))
only.port = nil
eq("只填了跳跃范围时用第一个端口", hop({ a = native("a"), h = only }, "h"), "2000:")
eq("XHTTP 单独的下行也固定端口", extra_json({ downloadSettings = down({ finalmask = { udp = { { type = "udphop" } } } }) }, front("a")),
	'{"downloadSettings":{"address":"192.0.2.9","port":443,"sockopt":{"dialerProxy":"a:a","mark":255}}}')
local child = gen({ h = hy({ finalmask = json({ udp = { { type = "salamander" }, { type = "UDPHop" } } }) }) }, "h", { server_host = "127.0.0.1", server_port = "40001" })
eq("经转发口的子进程只去掉端口跳跃", H.encode(child.outbounds[1].streamSettings.finalmask), '{"udp":[{"type":"salamander"}]}')
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local h = hy2("h", { hysteria2_hop = "20000:30000" })
	h.port = nil
	local result, conf = main({ a = native("a", { chain_proxy = "2", to_node = "h" }), h = h }, "a")
	eq("外部类型的落地节点只填了跳跃范围", result, "a>h*")
	for _, i in ipairs(conf.inbounds) do
		local t = i.settings or i
		if (t.rewriteAddress or t.override_address) == host("h") then eq("  转发到第一个端口", t.rewritePort or t.override_port, 20000) end
	end
end

-- 经 Socks 服务形成的循环：服务使用的分流节点、自动切换的后备节点又用到本节点
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local function L(extra, sock)
		return { a = native("a", front("S")), x = native("x"), g = shunt(with({ default_node = "x" }, extra)), R1 = rule("one.test"), R2 = with(rule("two.test"), { group = "旧规则组" }),
			S = with({ [".type"] = "socks", port = "1081", node = "g" }, sock) }
	end
	eq("服务的分流默认节点是本节点时阻断", main(L({ default_node = "a" }), "a"), "blackhole")
	eq("  日志写明路径", logged("a -> s -> Socks:1081 -> a"), true)
	eq("服务的分流规则用到本节点时阻断", main(L({ R1 = "a" }), "a"), "blackhole")
	eq("服务自己的配置也要阻断", (function() local conf = gen(L({ default_node = "a" }), "g", { flag = "S" }); return trace(conf, main_tag(conf)) end)(), "blackhole")
	eq("服务的分流与本节点无关", main(L(), "a"), "?*>a")
	eq("换掉的规则组里残留的规则不算", main(L({ R2 = "a" }), "a"), "?*>a")
	local backup = { node = "x", enable_autoswitch = "1", autoswitch_backup_node = { "a" } }
	eq("服务的后备节点是本节点时阻断", main(L(nil, backup), "a"), "blackhole")
	backup.enable_autoswitch = "0"
	eq("关闭自动切换后残留的后备节点不算", main(L(nil, backup), "a"), "?*>a")
	-- 规则级前置只影响这条规则，服务里再用到目标节点时直接连接，不是循环
	local sections = L({ default_node = "a" })
	sections.a, sections.s = native("a"), shunt({ R1 = "a", R1_proxy_tag = "S" })
	local conf = gen(sections, "s")
	eq("规则级前置的服务也用到目标节点", trace(conf, rule_tag(conf, "one.test")), "?*>a")

	-- 落地节点的子进程也要带标记，切换节点和测试结束时才能清理
	H.load({ svc = { [".type"] = "socks" }, a = native("a", { chain_proxy = "2", to_node = "h" }), h = hy2("h") })
	H.gen(core, "a", { flag = "svc" })
	eq("落地节点的子进程带服务标记", H.calls[1]:match("config_file=(svc_nodesocks_h_)"), "svc_nodesocks_h_")
	H.gen(core, "a", { flag = "url_test_a_99" })
	eq("落地节点的子进程带测试标记", H.calls[1]:match("flag=(url_test_a_99_)%d+") and H.calls[1]:match("config_file=(url_test_a_99_nodesocks_h_)"), "url_test_a_99_nodesocks_h_")
	H.gen(core, "a", { flag = "global" })
	eq("主节点的子进程名称不变", H.calls[1]:match("flag=(%d+) ") == H.calls[1]:match("config_file=nodesocks_h_(%d+)%.json"), true)
end

-- 空分组：Xray 一律阻断；sing-box 只在成员因链路问题被剔除时阻断，作前置时一律阻断
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local gp, gl = "_balancing", "balancing_node"
	if core == "sing-box" then gp, gl = "_urltest", "urltest_node" end
	for name, list in pairs({ ["没有成员"] = {}, ["成员已删除"] = { "gone" } }) do
		local function S(extra) return { g = { type = TYPE[core], protocol = gp, remarks = "g", [gl] = list }, x = native("x"), b = native("b", front("g")), R1 = rule("one.test"), s = shunt(extra) } end
		local want = core == "xray" and "blackhole" or nil
		local conf = gen(S({ default_node = "x", R1 = "g" }), "s")
		eq("空分组作规则目标：" .. name, rule_tag(conf, "one.test"), want)
		conf = gen(S({ default_node = "g", R1 = "x" }), "s", DNS)
		eq("空分组作默认节点：" .. name, main_tag(conf), want)
		eq("  DNS", dns_blocked(conf), core == "xray")
		eq("空分组作主节点：" .. name, main_tag(gen(S(), "g")), want)
		eq("空分组作前置时阻断：" .. name, main(S(), "b"), "blackhole")
		eq("  写日志", logged("已阻断"), true)
	end
end

-- 前置节点同时是别人的落地节点：前置应直接连接，不能多经过那个节点
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	for name, t in pairs({ ["外部类型"] = hy2("t"), ["Socks"] = socks("t") }) do
		local conf = gen({ a = native("a", { chain_proxy = "2", to_node = "t" }), b = native("b", front("t")), t = t,
			R1 = rule("one.test"), R2 = rule("two.test"), s = shunt({ R1 = "a", R2 = "b" }) }, "s")
		eq(name .. "前置不复用落地出站", trace(conf, rule_tag(conf, "two.test")), name == "Socks" and "t>b" or "t*>b")
	end
end

-- 后备节点先作为别人的前置生成过，仍要带上它自己的落地节点
core = "xray"
do
	local function G(list) return { type = "Xray", protocol = "_balancing", remarks = "g", balancing_node = list, fallback_node = "a" } end
	local conf = gen({ g1 = G({ "b" }), g2 = G({ "x" }), a = native("a", { chain_proxy = "2", to_node = "t" }), t = native("t"), x = native("x"), b = native("b", front("a")),
		R1 = rule("one.test"), R2 = rule("two.test"), s = shunt({ R1 = "g1", R2 = "g2" }) }, "s")
	local b = conf.routing.balancers
	eq("后备节点带上落地节点", trace(conf, b[1].fallbackTag), "a>t")
	eq("第二个组的后备节点相同", trace(conf, b[2].fallbackTag), "a>t")
	eq("成员的前置不带落地节点", trace(conf, b[1].selector[1]), "a>b")
	conf = gen({ g = G({ "b" }), a = native("a", { chain_proxy = "2", to_node = "t" }), t = native("t", front("a")), b = native("b", front("t")) }, "g")
	eq("落地路径已作为前置链生成过时直接复用", trace(conf, conf.routing.balancers[1].fallbackTag) .. " " .. trace(conf, conf.routing.balancers[1].selector[1]), "a>t a>t>b")
end

-- sing-box 的 Realms 由单独的 HTTP 客户端联系 Realm 服务器，也要经过上一跳
core = "sing-box"
do
	local r = { type = "sing-box", protocol = "hysteria2", remarks = "r", hysteria2_realms = "1", hysteria2_realm_url = "realm://t@192.0.2.5/abc", hysteria2_auth_password = "p" }
	local function client(sections, node)
		for _, o in ipairs(gen(sections, node).outbounds) do
			if o.realm then return type(o.realm.http_client) == "table" and o.realm.http_client.detour .. "," .. o.detour or o.realm.http_client end
		end
	end
	eq("Realms 单独使用不变", client({ r = r }, "r"), "direct_http_client")
	eq("Realms 有规则级前置", client({ a = native("a"), r = r, R1 = rule("one.test"), s = shunt({ R1 = "r", R1_proxy_tag = "a" }) }, "s"), "a:a,a:a")
	eq("Realms 作落地节点", client({ a = native("a", { chain_proxy = "2", to_node = "r" }), r = r }, "a"), "a:a,a:a")
end

-- 按组批量添加：带前置的节点与手动选入的成员一样接上前置；会绕回分组自身的节点不加入，其他成员照常
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local gp, gl = "_balancing", "balancing_node"
	if core == "sing-box" then gp, gl = "_urltest", "urltest_node" end
	local function batch(match) return { type = TYPE[core], protocol = gp, remarks = "g", node_add_mode = "batch", node_group = "sub", node_match_rule = match } end
	local function sub(n) n.group = "sub" return n end
	local function members(conf, id)
		local tags, list = {}, {}
		for _, b in ipairs(conf.routing and conf.routing.balancers or {}) do if b.tag == "balancer-" .. id then tags = b.selector end end
		for _, o in ipairs(conf.outbounds) do if o.tag == "urltest-" .. id then tags = o.outbounds end end
		for _, t in ipairs(tags) do list[#list + 1] = trace(conf, t) end
		return table.concat(list, " | ")
	end
	local x = function() return sub(native("x")) end
	local S = function(extra) return with({ [".type"] = "socks", port = "1081", node = "x" }, extra) end

	eq("批量成员接上前置", members(gen({ p = native("p"), q = native("q", front("p")), a = sub(native("a", front("p"))), b = sub(hy2("b", front("p"))), w = sub(socks("w", front("q"))), x = x(),
		l = sub(native("l", { chain_proxy = "2", to_node = "p" })), n = sub(native("n", { chain_proxy = "3", outbound_iface = "eth1" })), other = native("other", front("p")), g = batch() }, "g"), "g"),
		"p>a | p>b* | p>q>w | x")
	eq("前置缺失的批量成员单独剔除", members(gen({ a = sub(native("a", front("gone"))), x = x(), g = batch() }, "g"), "g"), "x")
	eq("前置是另一个批量分组", members(gen({ y = with(native("y"), { group = "relay" }), h = with(batch(), { node_group = "relay" }), a = sub(native("a", front("h"))), x = x(), g = batch() }, "g"), "g"), "组>a | x")

	-- 节点以分组为前置，自己又匹配这个分组
	for name, case in pairs({
		["直接"] = { { a = sub(native("a", front("g"))) }, "组>a" },
		["外部类型"] = { { a = sub(hy2("a", front("g"))) }, "组>a*" },
		["经其他节点"] = { { a = sub(native("a", front("b"))), b = sub(native("b", front("g"))) }, "组>b>a" },
		["经手动分组"] = { { a = sub(native("a", front("h"))), h = { type = TYPE[core], protocol = gp, remarks = "h", [gl] = { "d" } }, d = native("d", front("g")) }, "组>a" },
		["经批量分组"] = { { a = sub(native("a", front("h"))), h = with(batch(), { node_group = "relay" }), d = with(native("d", front("g")), { group = "relay" }), y = with(native("y"), { group = "relay" }) }, "组>a" },
		["经只有绕回成员的批量分组"] = { { a = sub(native("a", front("h"))), h = with(batch(), { node_group = "relay" }), d = with(native("d", front("g")), { group = "relay" }) }, "blackhole" },
		["经 Socks 服务"] = { { a = sub(native("a", front("S"))), S = S({ node = "g" }) }, "?*>a" },
		["经 Socks 服务的批量后备"] = { { a = sub(native("a", front("S"))), S = S({ enable_autoswitch = "1", backup_node_add_mode = "batch", backup_node_group = "relay" }), d = with(native("d", front("g")), { group = "relay" }) }, "?*>a" },
		["两个分组互相引用"] = { { a = sub(native("a", front("h"))), b = sub(native("b", front("g"))), h = batch() }, "组>a" },
	}) do
		local t = with({ x = x(), g = batch() }, case[1])
		local result, conf = main(t, "a")
		eq("以分组为前置的节点：" .. name, result, case[2])
		if case[2] ~= "?*>a" and not t.h then eq("  前置分组的成员", members(conf, "g"), "x") end
		conf = gen(t, "g")
		eq("  分组不含会绕回来的节点", members(conf, "g"), "x")
	end

	-- 匹配到节点，但因链式设置一个都用不了：流量和 DNS 都不能直连
	for name, nodes in pairs({
		["前置缺失"] = { a = sub(native("a", front("gone"))) },
		["落地节点"] = { a = sub(native("a", { chain_proxy = "2", to_node = "y" })) },
		["出口网卡"] = { a = sub(native("a", { chain_proxy = "3", outbound_iface = "eth1" })) },
		["都以分组为前置"] = { a = sub(native("a", front("g"))), b = sub(hy2("b", front("a"))) },
		["Realms 设了前置"] = { a = sub(hy2("a", { hysteria2_realms = "1", hysteria2_realm_url = "realm://t@192.0.2.5/abc", chain_proxy = "1" })) },
	}) do
		local function T(extra) return with({ g = batch(), y = native("y"), b1 = native("b1", front("g")), R1 = rule("one.test"), s = shunt(extra) }, nodes) end
		for where, case in pairs({ ["主节点"] = { T(), "g" }, ["默认节点"] = { T({ default_node = "g", R1 = "y" }), "s" }, ["前置"] = { T(), "b1" } }) do
			local conf = gen(case[1], case[2], DNS)
			eq("批量分组作" .. where .. "时阻断：" .. name, trace(conf, main_tag(conf)), "blackhole")
			eq("  DNS 不直连", dns_blocked(conf), true)
			eq("  写日志", logged("已阻断"), true)
			if case[2] == "s" then eq("  其他规则不受影响", trace(conf, rule_tag(conf, "one.test")), "y") end
		end
		local conf = gen(T({ default_node = "y", R1 = "g" }), "s", DNS)
		eq("批量分组作规则目标时阻断：" .. name, trace(conf, rule_tag(conf, "one.test")), "blackhole")
		eq("  写日志", logged("已阻断"), true)
		eq("  默认 DNS 不受影响", dns_blocked(conf), false)
	end
	local conf = gen({ g = batch("没有这样的节点"), a = sub(native("a", front("gone"))), x = x() }, "g", DNS)
	eq("没有匹配到节点时沿用原有约定", main_tag(conf), core == "xray" and "blackhole" or nil)

	-- 自动切换的后备节点取法相同
	local function backup(t) H.load(with({ S = S({ enable_autoswitch = "1", backup_node_add_mode = "batch", backup_node_group = "sub" }), x = x(), p = native("p") }, t)); return api.get_socks_backup_nodes("S") end
	eq("批量后备含带前置的节点", backup({ a = sub(native("a", front("p"))), b = sub(hy2("b", front("p"))), l = sub(native("l", { chain_proxy = "2", to_node = "p" })) }), "a b")
	eq("以本服务为前置的节点不作后备", backup({ a = sub(native("a", front("S"))), b = sub(native("b", front("a"))), d = sub(native("d", front("p"))) }), "d")
end

print(("gen_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
