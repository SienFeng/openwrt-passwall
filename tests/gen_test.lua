-- 用法：在仓库根目录执行 lua5.1 tests/gen_test.lua [导出目录]
package.path = "tests/?.lua;" .. package.path
local dump_dir = (...)
local H = require "harness"
local UUID = "11111111-1111-4111-8111-111111111111"
local failed, total, dumped = 0, 0, 0
local core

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
						local target = i.override_address or i.settings.rewriteAddress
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
	local last = conf.route.rules[#conf.route.rules]
	return last.action == "reject" and "blackhole" or nil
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

print(("gen_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
