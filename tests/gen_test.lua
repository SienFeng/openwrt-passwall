-- 用法：在仓库根目录执行 lua5.1 tests/gen_test.lua [导出目录]
package.path = "tests/?.lua;" .. package.path
local dump_dir = (...)
local H = require "harness"
H.set_language("zh-cn")
local UUID = "11111111-1111-4111-8111-111111111111"
local failed, total, dumped = 0, 0, 0
local core
-- luci.util 在真实系统里给字符串加了 % 运算
getmetatable("").__mod = function(a, b) return a:format(unpack(type(b) == "table" and b or { b })) end
-- 节点的自定义 JSON 字段直接携带 Lua 表：字段里存编号，解析时按编号取表
local api, JSON = require "luci.passwall.api", {}
local base64Decode = api.base64Decode
api.base64Decode = function(text, ...) return JSON[text] and text or base64Decode(text, ...) end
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

-- 导出生成的配置，由真实核心检查
local function dump(core, json)
	if not dump_dir or json:find('"path":"/etc/', 1, true) or json:find('"certificateFile":"/etc/', 1, true) then return end -- 引用了路由器上的文件时，这里没有这个文件可用
	dumped = dumped + 1
	-- 旧版本的配置要用对应版本的核心检查，文件名中写明版本
	local version = core == "sing-box" and api.get_app_version(core):match("^1%.13")
	local f = assert(io.open(("%s/%s%s-%02d.json"):format(dump_dir, core, version and version .. "_" or "", dumped), "w"))
	f:write(json)
	f:close()
end

local function gen(sections, node, extra)
	-- 值为 false 的节点表示不存在
	for id, s in pairs(sections) do if not s then sections[id] = nil end end
	H.load(sections)
	local conf, json = H.gen(core, node, extra)
	if conf then dump(core, json) end
	-- 任何配置都不允许出现重复的出站标签或悬空引用
	local seen, dup, dangling = {}, nil, nil
	for _, list in ipairs({ conf.outbounds, conf.endpoints or {} }) do
		for _, o in ipairs(list) do
			if seen[o.tag] then dup = o.tag end
			seen[o.tag] = true
		end
	end
	for _, list in ipairs({ conf.outbounds, conf.endpoints or {} }) do
		for _, o in ipairs(list) do
			local next_tag = o.detour or (((o.streamSettings or {}).sockopt) or {}).dialerProxy
			if next_tag and not seen[next_tag] then dangling = next_tag end
		end
	end
	-- 承接节点流量的转发口都要用到：由核心的出站直接连接，或交给另起的进程
	local calls, unused = table.concat(H.calls, "\n"), nil
	for _, i in ipairs(conf.inbounds) do
		if seen["in:" .. tostring(i.tag)] then dup = i.tag end
		seen["in:" .. tostring(i.tag)] = true
		if (i.override_address or (i.settings or {}).rewriteAddress or ""):find("%.example%.com$") then
			local used = calls:find("relay_port=" .. tostring(i.port or i.listen_port), 1, true)
			for _, list in ipairs({ conf.outbounds, conf.endpoints or {} }) do
				for _, o in ipairs(list) do
					local s = o.settings or {}
					local peer = (o.peers or s.peers or {})[1] or {}
					used = used or (o.server_port or s.port or peer.port or tonumber((peer.endpoint or ""):match(":(%d+)$"))) == (i.port or i.listen_port)
				end
			end
			if not used then unused = i.tag end
		end
	end
	eq("标签不重复 " .. node, dup, nil)
	eq("转发口都用到了 " .. node, unused, nil)
	eq("引用不悬空 " .. node, dangling, nil)
	-- 同一张表用在两处时，路由器上第二处会写成 null
	eq("没有空值 " .. node, json:match("[%[:,]null"), nil)
	-- 空的入口列表会匹配所有入口；分组的入口规则前面不能有会匹配到它的规则
	local empty, open, late
	for _, r in ipairs((conf.routing or conf.route or {}).rules or {}) do
		local tags = r.inboundTag or r.inbound
		if type(tags) == "table" and #tags == 0 and not r.invert then empty = r.ruleTag or r.action end
		if r.balancerTag and open then late = r.balancerTag end
		if not tags or #tags == 0 then open = true end
	end
	eq("没有空的入口列表 " .. node, empty, nil)
	eq("分组的路由不会被截走 " .. node, late, nil)
	return conf
end

-- 从出站 tag 追到最前一跳，返回 "第一跳>…>出口"。
-- expand：把负载均衡 / URLTest 展开成 "(成员|成员~后备)"，否则只写“组”
local trace
local function expand_group(conf, out, depth)
	local list, fallback = out.outbounds, ""
	if out.protocol == "loopback" then
		for _, r in ipairs(conf.routing.rules) do
			if r.balancerTag and r.inboundTag[1] == out.settings.inboundTag then
				for _, b in ipairs(conf.routing.balancers) do
					if b.tag == r.balancerTag then list, fallback = b.selector, "~" .. trace(conf, b.fallbackTag, true, depth + 1) end
				end
				break
			end
		end
	end
	local names = {}
	for i, t in ipairs(list or {}) do names[i] = trace(conf, t, true, depth + 1) end
	return "(" .. table.concat(names, "|") .. fallback .. ")"
end
function trace(conf, tag, expand, depth)
	depth = depth or 0
	if depth > 10 then return "死循环" end
	local names = {}
	local guard = 0
	while tag do
		guard = guard + 1
		if guard > 20 then return "死循环" end
		if tag == "blackhole" or tag == "direct" then return tag end
		local out
		for _, list in ipairs({ conf.outbounds, conf.endpoints or {} }) do
			for _, o in ipairs(list) do if o.tag == tag then out = o end end
		end
		if not out then return "未定义:" .. tag end
		local s = out.settings or {}
		local peer = (out.peers or s.peers or {})[1]
		local addr = peer and (peer.address or peer.endpoint:match("^[^:]+")) or out.server or s.address or (s.servers and s.servers[1].address)
		local prt = out.server_port or s.port or (s.servers and s.servers[1].port)
		if out.protocol == "loopback" or out.type == "urltest" then table.insert(names, 1, expand and expand_group(conf, out, depth) or "组"); break end
		local next_tag = out.detour or ((out.streamSettings or {}).sockopt or {}).dialerProxy
		if next_tag == "direct" then next_tag = nil end
		if addr == "127.0.0.1" then
			-- 由外部进程承接：找到进程对应的节点，再看它是否经转发口回到核心。没有进程时可能是直接连接转发口的 Socks 节点
			local node, relay
			local hop = ""
			for _, c in ipairs(H.calls) do
				if c:find("socks_port=" .. prt .. " ", 1, true) then
					node, relay = c:match("node=(%S+)"), c:match('relay_port=(%d+)')
					-- 只供作前置使用的进程
					if c:find(" as_hop=1", 1, true) then hop = "(hop)" end
				end
			end
			for _, i in ipairs(node and {} or conf.inbounds) do
				local target = i.override_address or (i.settings or {}).rewriteAddress
				if target and (i.port or i.listen_port) == prt then node, relay = target:match("^(%w+)%.example%.com$"), tostring(prt) end
			end
			table.insert(names, 1, (node or "?") .. (relay == tostring(prt) and "" or "*") .. hop)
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
	-- 网卡节点由当前核心直接使用，不另起进程，因此另一核心的也要在这里接上落地节点。"?" 是网卡
	for _, type_name in ipairs({ "Xray", "sing-box" }) do
		local sections = { i = { type = type_name, protocol = "_iface", iface = "eth1", remarks = "i", chain_proxy = "2", to_node = "x" }, x = native("x"), o = other("o"),
			c = native("c", front("i")), R1 = rule("one.test"), R2 = rule("two.test"), s = shunt({ R1 = "i", R2 = "c" }) }
		local conf = gen(sections, "s")
		eq(type_name .. " 类型的网卡节点接上落地节点", trace(conf, rule_tag(conf, "one.test")), "?>x")
		eq("  同时作前置时不带入", trace(conf, rule_tag(conf, "two.test")), "?>c")
		sections.i.to_node = "o"
		conf = gen(sections, "s")
		eq("  落地节点属于另一核心", trace(conf, rule_tag(conf, "one.test")), "?>o*")
		sections.i.to_node = "gone"
		conf = gen(sections, "s")
		eq("  落地节点缺失时阻断", trace(conf, rule_tag(conf, "one.test")), "blackhole")
	end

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
	for name, id in pairs({ ["后备为直连"] = "_direct", ["还有后备节点"] = "x" }) do
		eq("  " .. name .. "时也阻断", main({ g = with(group({ "bad" }), { fallback_node = id }), bad = native("bad", front("gone")), x = native("x") }, "g"), "blackhole")
	end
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

-- 上一跳和出口网卡要设在真正对外连接的那一层：ShadowTLS 是单独的 shadowtls 出站，WireGuard 在 sing-box 中是 endpoint
local STLS = { shadowtls = "1", shadowtls_version = "3", shadowtls_password = "p", shadowtls_serverName = "sni.example.com" }
local function wg(id, extra)
	local key = ("A"):rep(43) .. "="
	return native(id, with({ protocol = "wireguard", port = "51820", wireguard_public_key = key, wireguard_secret_key = key, wireguard_local_address = { "192.0.2.20/32" } }, extra))
end
-- 从出口逐层往前列出 "服务器@网卡"，没有服务器的一层写作 -
local function dials(conf, tag)
	local all, list = {}, {}
	for _, items in ipairs({ conf.outbounds, conf.endpoints or {} }) do for _, o in ipairs(items) do all[o.tag] = o end end
	while tag ~= "direct" and all[tag] and #list < 9 do
		local o = all[tag]
		local settings, sockopt = o.settings or {}, (o.streamSettings or {}).sockopt or {}
		local peer = (o.peers or settings.peers or {})[1]
		local address = peer and (peer.address or peer.endpoint) or o.server or settings.address or ""
		local iface = o.bind_interface or sockopt.interface
		list[#list + 1] = (address:match("^(%w+)%.example%.com") or "-") .. (iface and "@" .. iface or "")
		tag = o.detour or sockopt.dialerProxy
	end
	return table.concat(list, " < ")
end
local IFACE = { chain_proxy = "3", outbound_iface = "eth1" }
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	-- sing-box 的 endpoint 经单独的直连出站绑定，网卡不存在时不影响其他节点
	local bound = core == "xray" and "w@eth1" or "w < -@eth1"
	local conf = gen({ w = wg("w", IFACE), b = native("b", front("w")), R1 = rule("one.test"), s = shunt({ R1 = "w", default_node = "b" }) }, "s")
	eq("WireGuard 绑定出口网卡", dials(conf, rule_tag(conf, "one.test")) .. " " .. dials(conf, main_tag(conf)), bound .. " b < " .. bound)
	conf = gen({ w = wg("w"), a = native("a") }, "w")
	eq("  没有绑定时不变", dials(conf, main_tag(conf)), "w")
	conf = gen({ w = wg("w", front("a")), a = native("a", IFACE) }, "w")
	eq("  带前置时只有最前一跳绑定", dials(conf, main_tag(conf)), "w < a@eth1")
end
do
	local conf = gen({ t = native("t", with({ chain_proxy = "3", outbound_iface = "eth1" }, STLS)), b = native("b", front("t")), R1 = rule("one.test"), s = shunt({ R1 = "t", default_node = "b" }) }, "s")
	eq("ShadowTLS 节点绑定出口网卡", dials(conf, rule_tag(conf, "one.test")) .. " " .. dials(conf, main_tag(conf)), "- < t@eth1 b < - < t@eth1")
	local function land(id, extra) return native(id, with({ chain_proxy = "2", to_node = "t" }, extra)) end
	conf = gen({ t = native("t", STLS), a = land("a"), b = land("b", STLS), p = native("p"), R1 = rule("one.test"), R2 = rule("two.test"), s = shunt({ R1 = "b", R2 = "t", default_node = "a", default_proxy_tag = "p" }) }, "s")
	eq("ShadowTLS 节点作落地", dials(conf, rule_tag(conf, "one.test")), "- < t < - < b")
	eq("  加上规则级前置", dials(conf, main_tag(conf)), "- < t < a < p")
	eq("  同时单独使用", dials(conf, rule_tag(conf, "two.test")), "- < t")
end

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
	-- 没有出口的规则会让核心拒绝整份配置
	conf = gen(S({ default_node = "gone", R1 = "_default", R2 = "x" }), "s", DNS)
	local without_exit = 0
	for _, r in ipairs((conf.route or conf.routing).rules) do
		if core == "xray" and not (r.outboundTag or r.balancerTag) or r.action == "route" and not r.outbound then without_exit = without_exit + 1 end
	end
	eq("  规则使用默认目标时不写没有出口的规则", without_exit, 0)
	eq("  其他规则不受影响", trace(conf, rule_tag(conf, "two.test")), "x")
	-- 其他规则用到链式节点时，核心会让没有出口的流量走第一个出站，它可能只是链路中的一跳
	conf = gen(with(S({ default_node = "gone", R1 = "_default", R2 = "x" }), { x = native("x", { chain_proxy = "2", to_node = "a" }) }), "s", DNS)
	eq("默认目标缺失，其他规则走链：默认流量阻断", trace(conf, main_tag(conf)), "blackhole")
	eq("  使用默认目标的规则一同阻断", trace(conf, rule_tag(conf, "one.test") or main_tag(conf)), "blackhole")
	eq("  其他规则不受影响", trace(conf, rule_tag(conf, "two.test")), "x>a")
	eq("  DNS 不直连", dns_blocked(conf), true)
	eq("  写日志", logged("分流规则【默认】的目标节点已不存在，而其他规则用到链式代理，已阻断"), true)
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
	bypass("独立 Realms 残留旧地址", h, "Realms", true)
	h.address, h.port = nil, nil
	bypass("独立 Realms 没有地址", h, "Realms", true)
	-- Xray 不能让 Realms 经过上一跳，核心也不报错；其他节点残留的 Realms 选项不影响
	local xr = { type = "Xray", protocol = "hysteria2", remarks = "xr", hysteria2_realms = "1", hysteria2_realm_url = "realm://t@192.0.2.5/abc", hysteria2_realm_stun = { "192.0.2.6:3478" }, hysteria2_auth_password = "p" }
	bypass("Xray 的 Realms", xr, "Realms", core == "xray")
	if core == "xray" then eq("Xray 的 Realms 单独使用不受影响", main({ xr = xr }, "xr"), "192.0.2.5") end
	eq("不是 Hysteria2 的节点残留 Realms 选项", main({ a = native("a"), b = native("b", with(front("a"), { hysteria2_realms = "1" })) }, "b"), "a>b")
	bypass("外部类型缺少端口", { type = "SS-Rust", address = host("r"), remarks = "r" }, "没有填写服务器地址或端口，或端口无效")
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

-- 节点已不存在：没有出口时核心会用第一个出站直连，必须明确阻断，DNS 也不直连
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	for name, extra in pairs({ ["主节点"] = with({ redir_port = "1041", tcp_proxy_way = "redirect" }, DNS), ["Socks 服务"] = {} }) do
		local conf = gen({ a = native("a") }, "gone", extra)
		eq(name .. "已不存在时阻断", trace(conf, main_tag(conf)), "blackhole")
		eq("  写日志", logged("节点【gone】已不存在，已阻断"), true)
		if extra.redir_port then eq("  DNS 不直连", dns_blocked(conf), true) end
	end
	-- 引用它的设置里保留了记录时，日志用记录里的名称
	JSON.main, JSON.front = { [".name"] = "gone", remarks = "原节点" }, { [".name"] = "gone", remarks = "原前置" }
	gen({ ["@global[0]"] = { [".type"] = "global", node = "gone", node_lost = "main" }, a = native("a") }, "gone", { redir_port = "1041", tcp_proxy_way = "redirect" })
	eq("已不存在的节点用保留的名称", logged("节点【原节点】已不存在，已阻断"), true)
	gen({ a = native("a"), R1 = rule("one.test"), s = shunt({ R1 = "a", R1_proxy_tag = "gone", R1_proxy_tag_lost = "front" }) }, "s", DNS)
	eq("  规则级前置", logged("缺少前置节点，已阻断：?原前置 -> a"), true)
end

-- 空分组没有出口，两个核心都一律阻断：清空订阅后分组可能变空，生成时已无法得知原来的成员是否带有链式设置
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local gp, gl = "_balancing", "balancing_node"
	if core == "sing-box" then gp, gl = "_urltest", "urltest_node" end
	for name, list in pairs({ ["没有成员"] = {}, ["成员已删除"] = { "gone" } }) do
		local function S(extra) return { g = { type = TYPE[core], protocol = gp, remarks = "g", [gl] = list }, x = native("x"), b = native("b", front("g")), R1 = rule("one.test"), s = shunt(extra) } end
		local want = "blackhole"
		local conf = gen(S({ default_node = "x", R1 = "g" }), "s")
		eq("空分组作规则目标：" .. name, rule_tag(conf, "one.test"), want)
		conf = gen(S({ default_node = "g", R1 = "x" }), "s", DNS)
		eq("空分组作默认节点：" .. name, main_tag(conf), want)
		eq("  DNS 不直连", dns_blocked(conf), true)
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
	eq("Realms 有自己的前置", client({ a = native("a"), r = with(api.clone(r), front("a")) }, "r"), "a:a,a:a")
	eq("Realms 的前置缺失时阻断", main({ r = with(api.clone(r), front("gone")) }, "r"), "blackhole")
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
		["Realms 没有选择前置"] = { a = sub(hy2("a", { hysteria2_realms = "1", hysteria2_realm_url = "realm://t@192.0.2.5/abc", chain_proxy = "1" })) },
		["Realms 设了前置"] = { a = sub(hy2("a", with({ hysteria2_realms = "1", hysteria2_realm_url = "realm://t@192.0.2.5/abc" }, front("y")))) },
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
	eq("没有匹配到节点时阻断", main_tag(conf), "blackhole")
	eq("  DNS 不直连", dns_blocked(conf), true)

	-- 自动切换的后备节点取法相同
	local function backup(t) H.load(with({ S = S({ enable_autoswitch = "1", backup_node_add_mode = "batch", backup_node_group = "sub" }), x = x(), p = native("p") }, t)); return api.get_socks_backup_nodes("S") end
	eq("批量后备含带前置的节点", backup({ a = sub(native("a", front("p"))), b = sub(hy2("b", front("p"))), l = sub(native("l", { chain_proxy = "2", to_node = "p" })) }), "a b")
	eq("以本服务为前置的节点不作后备", backup({ a = sub(native("a", front("S"))), b = sub(native("b", front("a"))), d = sub(native("d", front("p"))) }), "d")
end

-- 不能得到完整链路时必须阻断：落地节点缺失、规则级前置后面接的是分组或网卡节点
local function group_of(list, extra)
	local xray = core == "xray"
	return with({ type = TYPE[core], protocol = xray and "_balancing" or "_urltest", remarks = "g", [xray and "balancing_node" or "urltest_node"] = list }, extra)
end
local function landing(id) return { chain_proxy = "2", to_node = id } end
local function full(conf, tag) return trace(conf, tag, true) end
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	for name, to in pairs({ ["已删除"] = "gone", ["是分组"] = "g", ["是网卡节点"] = "i" }) do
		local function S(extra)
			return { a = native("a", landing(to)), g = group_of({ "x" }), i = { type = TYPE[core], protocol = "_iface", iface = "eth1", remarks = "i" }, x = native("x"),
				h = group_of({ "x" }, with({ remarks = "h" }, landing(to))), b = native("b", front("a")), R1 = rule("one.test"), s = shunt(extra) }
		end
		eq("落地节点" .. name .. "时阻断", main(S(), "a"), "blackhole")
		eq("  写日志", logged("落地节点"), true)
		eq("  分组的落地节点" .. name .. "时阻断", main(S(), "h"), "blackhole")
		local conf = gen(S({ default_node = "x", R1 = "a" }), "s", DNS)
		eq("  作规则目标时阻断", trace(conf, rule_tag(conf, "one.test")), "blackhole")
		eq("  默认 DNS 不受影响", dns_blocked(conf), false)
		conf = gen(S({ default_node = "a", R1 = "x" }), "s", DNS)
		eq("  作默认节点时阻断", trace(conf, main_tag(conf)), "blackhole")
		eq("  DNS 不直连", dns_blocked(conf), true)
		eq("  其他规则不受影响", trace(conf, rule_tag(conf, "one.test")), "x")
		-- 作前置时本来就不带入落地节点
		eq("  作前置时不受影响", main(S(), "b"), "a>b")
	end
	for name, to in pairs({ ["没有选择"] = false, ["选择为空"] = "" }) do
		eq("落地节点" .. name .. "时行为不变", main({ a = native("a", { chain_proxy = "2", to_node = to or nil }) }, "a"), "a")
	end

	-- 分组和网卡节点只能排在最前
	for name, target in pairs({ ["分组"] = group_of({ "a" }), ["网卡节点"] = { type = TYPE[core], protocol = "_iface", iface = "eth1", remarks = "g" },
		["另一核心的分组"] = core == "xray" and { type = "sing-box", protocol = "_urltest", remarks = "g", urltest_node = { "a" } } or { type = "Xray", protocol = "_balancing", remarks = "g", balancing_node = { "a" } },
		["分流节点"] = { type = TYPE[core], protocol = "_shunt", remarks = "g", default_node = "a" } }) do
		local function S(extra) return { p = native("p"), a = native("a"), x = native("x"), g = target, R1 = rule("one.test"), s = shunt(extra) } end
		local conf = gen(S({ default_node = "x", R1 = "g", R1_proxy_tag = "p" }), "s", DNS)
		eq("规则的目标是" .. name .. "又有前置时阻断", trace(conf, rule_tag(conf, "one.test")), "blackhole")
		eq("  日志写明规则名", logged("【one.test】"), true)
		eq("  不启动进程", table.concat(H.calls):find("run_socks", 1, true), nil)
		conf = gen(S({ default_node = "g", default_proxy_tag = "p", R1 = "x" }), "s", DNS)
		eq("默认节点是" .. name .. "又有前置时阻断", trace(conf, main_tag(conf)), "blackhole")
		eq("  DNS 不直连", dns_blocked(conf), true)
		eq("  其他规则不受影响", trace(conf, rule_tag(conf, "one.test")), "x")
		conf = gen(S({ default_node = "x", R1 = "a", R1_proxy_tag = "" }), "s")
		eq("  前置为空值时按没有设置处理", trace(conf, rule_tag(conf, "one.test")), "a")
	end

	-- 规则直接使用的节点又是别人的落地节点：不能复用经过那个节点的出站
	for name, t in pairs({ ["外部类型"] = hy2("t"), ["Socks"] = socks("t"), ["另一核心"] = other("t") }) do
		local exit = name == "Socks" and "t" or "t*"
		local conf = gen({ a = native("a", landing("t")), t = t, R1 = rule("one.test"), R2 = rule("two.test"), R3 = rule("three.test"), s = shunt({ default_node = "a", R1 = "a", R2 = "t", R3 = "a" }) }, "s")
		eq(name .. "：规则直接使用别人的落地节点", trace(conf, rule_tag(conf, "two.test")), exit)
		-- 每个入站标签只能出现一次（gen 里统一检查），几条规则都要各自经过上一跳
		eq("  默认节点", trace(conf, main_tag(conf)), "a>" .. exit)
		eq("  使用上一跳的规则", trace(conf, rule_tag(conf, "one.test")) .. " " .. trace(conf, rule_tag(conf, "three.test")), "a>" .. exit .. " a>" .. exit)
		conf = gen({ a = native("a", landing("t")), b = native("b", landing("t")), t = t, g = group_of({ "a", "b", "t" }) }, "g")
		local tags = {}
		for _, b in ipairs(conf.routing and conf.routing.balancers or {}) do tags = b.selector end
		for _, o in ipairs(conf.outbounds) do if o.type == "urltest" then tags = o.outbounds end end
		eq(name .. "：同一分组里共用落地节点", trace(conf, tags[1]) .. " " .. trace(conf, tags[2]) .. " " .. trace(conf, tags[3]), "a>" .. exit .. " b>" .. exit .. " " .. exit)
	end

	-- 规则级前置只替换目标节点的前置，它自己的落地节点要保留
	for name, l in pairs({ ["核心类型"] = native("l"), ["外部类型"] = hy2("l"), ["Socks"] = socks("l") }) do
		local exit = name == "外部类型" and "l*" or "l"
		local conf = gen({ p = native("p"), q = native("q", front("p")), a = native("a", landing("l")), l = l, R1 = rule("one.test"), R2 = rule("two.test"), R3 = rule("three.test"),
			s = shunt({ R1 = "a", R1_proxy_tag = "q", R2 = "a", R3 = "p" }) }, "s")
		eq("规则级前置保留目标的落地节点：" .. name, trace(conf, rule_tag(conf, "one.test")), "p>q>a>" .. exit)
		eq("  没有前置的规则", trace(conf, rule_tag(conf, "two.test")), "a>" .. exit)
		eq("  直接使用前置节点的规则", trace(conf, rule_tag(conf, "three.test")), "p")
	end
	local conf = gen({ p = native("p"), a = native("a", landing("gone")), R1 = rule("one.test"), s = shunt({ R1 = "a", R1_proxy_tag = "p" }) }, "s")
	eq("规则级前置：目标的落地节点缺失时阻断", trace(conf, rule_tag(conf, "one.test")), "blackhole")
end

-- 另一核心的节点由自己的进程处理落地节点和出口网卡，父进程不能再做一遍；经转发口接入时改由父进程接上落地节点
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local iface = { chain_proxy = "3", outbound_iface = "eth1" }
	local conf = gen({ p = native("p"), l = native("l"), o = other("o", landing("l")), i = other("i", iface), n = native("n", iface), R1 = rule("one.test"), R2 = rule("two.test"), R3 = rule("three.test"), R4 = rule("four.test"),
		s = shunt({ default_node = "p", R1 = "o", R2 = "o", R2_proxy_tag = "p", R3 = "i", R4 = "n" }) }, "s")
	eq("另一核心：落地只接一次", trace(conf, rule_tag(conf, "one.test")), "o*")
	eq("  有规则级前置时由父进程接落地", trace(conf, rule_tag(conf, "two.test")), "p>o*>l")
	local function bound(domain)
		for _, o in ipairs(conf.outbounds) do
			if o.tag == rule_tag(conf, domain) then return tostring(o.bind_interface or ((o.streamSettings or {}).sockopt or {}).interface) end
		end
	end
	eq("  连接子进程的出站不绑定网卡", bound("three.test"), "nil")
	eq("  核心内的节点仍绑定网卡", bound("four.test"), "eth1")
end

-- 真实系统会记下节点进程的端口，再次用到时直接连接，不另起进程
local function port_cache(enabled)
	local cache = {}
	api.get_socks_port_by_cache = function(id) return enabled and cache[id] or nil end
	api.set_socks_port_to_cache = function(id, port) cache[id] = port end
end

-- sing-box 链路用 Xray 负载均衡分组作前置：分组在另一个进程里，要告诉它后面还接有节点
do
	core = "sing-box"
	local function T(fallback, extra) return with({ g = { type = "Xray", protocol = "_balancing", remarks = "g", balancing_node = { "k" }, fallback_node = fallback }, k = xray("k"), m = native("m", front("g")),
		R1 = rule("one.test"), R2 = rule("two.test"), s = shunt({ default_node = "_direct", R1 = "g", R2 = "m" }) }, extra) end
	local function runs()
		local list = {}
		for _, c in ipairs(H.calls) do local id = c:match("node=(%S+)"); if id then list[#list + 1] = id .. (c:find(" as_hop=1", 1, true) and "(hop)" or "") end end
		return table.concat(list, " ")
	end
	for _, order in ipairs({ { "g", "m" }, { "m", "g" } }) do
		port_cache(true)
		local conf = gen(T("_direct", { s = shunt({ R1 = order[1], R2 = order[2] }) }), "s")
		local want = { g = "g*", m = "g*(hop)>m" }
		eq("Xray 分组作 sing-box 的前置：两种用法各用一个进程", trace(conf, rule_tag(conf, "one.test")) .. " " .. trace(conf, rule_tag(conf, "two.test")), want[order[1]] .. " " .. want[order[2]])
		eq("  只有作前置的带标记", runs(), order[1] == "g" and "g g(hop)" or "g(hop) g")
	end
	port_cache(false)
	gen(T("h", { h = { type = "Xray", protocol = "_balancing", remarks = "h", balancing_node = { "k" }, fallback_node = "_direct" } }), "m")
	eq("  后备的后备是直连", runs(), "g(hop)")
	gen(T("k"), "s")
	eq("  后备不是直连时共用进程", runs(), "g")
	core = "xray"
	local conf = gen(T("_direct"), "g", { as_hop = "1" })
	eq("  带标记的进程不直连", full(conf, main_tag(conf)), "(k~blackhole)")
	conf = gen(T("_direct"), "g")
	eq("  不带标记的进程照用户设置", full(conf, main_tag(conf)), "(k~direct)")

	-- 没有成员的 URLTest 由它自己的进程阻断
	local function U(list) return with(T("u"), { u = { type = "sing-box", protocol = "_urltest", remarks = "u", urltest_node = list }, b = xray("b", front("u")), v = { type = "sing-box", protocol = "_urltest", remarks = "v", urltest_node = list, chain_proxy = "2", to_node = "k" } }) end
	eq("URLTest 作 Xray 的前置", main(U({ "k" }), "b"), "u*>b")
	conf = gen(with(U({ "k" }), { m = xray("m", front("g")) }), "m")
	eq("  作后备，分组又作前置", full(conf, main_tag(conf)), "(k~u*)>m")
	core = "sing-box"
	eq("  没有成员时它的进程阻断", main(U({ "gone" }), "u"), "blackhole")
	eq("空的 URLTest 设了落地节点时阻断", main(U({ "gone" }), "v"), "blackhole")
end

-- 节点作前置时不带入它自己的落地节点；另一核心的节点由它的进程照此处理，与单独使用时各用一个进程
for i, c in ipairs({ "xray", "sing-box" }) do
	local function T(extra) return with({ k = native("k"), o = other("o", { chain_proxy = "2", to_node = "k" }), m = native("m", front("o")), n = native("n", front("o")),
		R1 = rule("one.test"), R2 = rule("two.test"), R3 = rule("three.test"), s = shunt({ R1 = "o", R2 = "m", R3 = "n" }) }, extra) end
	local function runs()
		local list = {}
		for _, call in ipairs(H.calls) do local id = call:match("node=(%S+)"); if id then list[#list + 1] = id .. (call:find(" as_hop=1", 1, true) and "(hop)" or "") end end
		return table.concat(list, " ")
	end
	core = c
	port_cache(true)
	local conf = gen(T(), "s")
	eq("另一核心带落地的节点又作前置", trace(conf, rule_tag(conf, "one.test")) .. " " .. trace(conf, rule_tag(conf, "two.test")) .. " " .. trace(conf, rule_tag(conf, "three.test")), "o* o*(hop)>m o*(hop)>n")
	eq("  两种用法各用一个进程", runs(), "o o(hop)")
	port_cache(true)
	gen(T({ s = shunt({ R1 = "m", R2 = "o" }) }), "s")
	eq("  与先后无关", runs(), "o(hop) o")
	port_cache(true)
	gen(T({ o = other("o") }), "s")
	eq("  没有落地时共用进程", runs(), "o")
	port_cache(true)
	gen(T({ k = false }), "m")
	eq("  落地节点已不存在", runs(), "o(hop)")
	-- 只有 Xray 的负载均衡有后备：同一节点作后备时仍带落地
	for _, order in ipairs(core == "xray" and { { "g", "m" }, { "m", "g" } } or {}) do
		port_cache(true)
		conf = gen(T({ g = { type = "Xray", protocol = "_balancing", remarks = "g", balancing_node = { "k" }, fallback_node = "o" }, s = shunt({ R1 = order[1], R2 = order[2] }) }), "s")
		eq("  又作后备", full(conf, rule_tag(conf, "one.test")) .. " " .. full(conf, rule_tag(conf, "two.test")), order[1] == "g" and "(k~o*) o*(hop)>m" or "o*(hop)>m (k~o*)")
		eq("  各用一个进程", runs(), order[1] == "g" and "o o(hop)" or "o(hop) o")
	end
	port_cache(false)
	local sections = T()
	core = i == 1 and "sing-box" or "xray"
	conf = gen(sections, "o", { as_hop = "1" })
	eq("  作前置的进程不带落地", trace(conf, main_tag(conf)), "o")
	conf = gen(sections, "o")
	eq("  单独使用的进程带落地", trace(conf, main_tag(conf)), "o>k*")
end

-- 负载均衡的后备：互相指回时断开，带上后备分组自己的落地节点，作前置时不能直连
core = "xray"
do
	local function base(extra) return with({ a = native("a"), b = native("b"), c = native("c"), x = native("x"), R1 = rule("one.test"), R2 = rule("two.test"), R3 = rule("three.test") }, extra) end
	local function G(member, fallback, extra) return group_of({ member }, with({ fallback_node = fallback }, extra)) end
	-- 每个分组都从自己出发完整走一圈，结果与规则顺序无关
	local pair = function(extra) return base(with({ g1 = G("a", "g2"), g2 = G("b", "g1") }, extra)) end
	local conf = gen(pair(), "g1")
	eq("两个分组互为后备", full(conf, main_tag(conf)), "(a~(b~blackhole))")
	eq("  写日志", logged("循环"), true)
	for name, order in pairs({ ["正序"] = { "g1", "g2" }, ["倒序"] = { "g2", "g1" } }) do
		conf = gen(pair({ s = shunt({ R1 = order[1], R2 = order[2] }) }), "s")
		local want = { g1 = "(a~(b~blackhole))", g2 = "(b~(a~blackhole))" }
		eq("  两条规则各用一个：" .. name, full(conf, rule_tag(conf, "one.test")) .. full(conf, rule_tag(conf, "two.test")), want[order[1]] .. want[order[2]])
	end
	conf = gen(base({ g1 = G("a", "g2"), g2 = G("b", "g3"), g3 = G("c", "g1"), g4 = G("x", "g1"), s = shunt({ R1 = "g3", R2 = "g4", R3 = "g1" }) }), "s")
	eq("三个分组成环", full(conf, rule_tag(conf, "one.test")), "(c~(a~(b~blackhole)))")
	eq("  环外的分组以环内的为后备", full(conf, rule_tag(conf, "two.test")), "(x~(a~(b~(c~blackhole))))")
	eq("  环内的另一个分组", full(conf, rule_tag(conf, "three.test")), "(a~(b~(c~blackhole)))")
	eq("后备是自己", full(gen(base({ g1 = G("a", "g1") }), "g1"), "g1"), "(a~blackhole)")
	conf = gen(pair({ m = native("m", front("g1")) }), "m")
	eq("互为后备的分组作前置", full(conf, main_tag(conf)), "(a~(b~blackhole))>m")

	-- 后备分组自己的落地节点；与它先作前置还是先作后备无关
	local function L(order, extra)
		local t = base({ g1 = G("a", "g2"), g2 = G("b", nil, landing("t")), t = native("t"), m = native("m", front("g2")), s = shunt({ R1 = order[1], R2 = order[2], R3 = order[3] }) })
		return with(t, extra)
	end
	local want = { g1 = "(a~(b~blackhole)>t)", g2 = "(b~blackhole)>t", m = "(b~blackhole)>m" }
	for _, order in ipairs({ { "g1", "g2", "m" }, { "m", "g1", "g2" }, { "g2", "m", "g1" } }) do
		conf = gen(L(order), "s")
		eq("后备分组带上落地节点：" .. table.concat(order, ","), full(conf, rule_tag(conf, "one.test")) .. " " .. full(conf, rule_tag(conf, "two.test")) .. " " .. full(conf, rule_tag(conf, "three.test")),
			want[order[1]] .. " " .. want[order[2]] .. " " .. want[order[3]])
	end
	conf = gen(L({ "g1", "g2", "m" }, { t = hy2("t") }), "s")
	eq("  落地节点是外部类型", full(conf, rule_tag(conf, "one.test")), "(a~(b~blackhole)>t*)")
	conf = gen(L({ "g1", "x", "m" }, { t = false }), "s")
	eq("  落地节点缺失时后备阻断", full(conf, rule_tag(conf, "one.test")), "(a~blackhole)")
	eq("  作前置时不受影响", full(conf, rule_tag(conf, "three.test")), "(b~blackhole)>m")

	-- 后备为直连：单独使用时保留，后面还要接其他节点时不能带入
	local function D(order) return base({ g1 = G("a", "_direct"), g2 = G("b", "g1"), m = native("m", front("g1")), n = native("n", front("g2")), k = G("c", "_direct", landing("x")), s = shunt({ R1 = order[1], R2 = order[2], R3 = order[3] }) }) end
	want = { g1 = "(a~direct)", g2 = "(b~(a~direct))", m = "(a~blackhole)>m", n = "(b~(a~blackhole))>n", k = "(c~blackhole)>x" }
	for node, path in pairs(want) do
		conf = gen(D({ "x", "x", "x" }), node)
		eq("后备为直连，主节点 " .. node, full(conf, main_tag(conf)), path)
	end
	for _, order in ipairs({ { "g1", "m", "g2" }, { "n", "g2", "g1" }, { "m", "n", "g1" }, { "k", "g1", "m" } }) do
		conf = gen(D(order), "s")
		eq("后备为直连，两种用法各自正确：" .. table.concat(order, ","), full(conf, rule_tag(conf, "one.test")) .. " " .. full(conf, rule_tag(conf, "two.test")) .. " " .. full(conf, rule_tag(conf, "three.test")),
			want[order[1]] .. " " .. want[order[2]] .. " " .. want[order[3]])
	end
	conf = gen(with(D({ "m" }), { m = false, h = hy2("h", front("g1")), s = shunt({ R1 = "h", R2 = "x", R2_proxy_tag = "g1", R3 = "g1" }) }), "s")
	eq("  外部类型经转发口接在分组之后", full(conf, rule_tag(conf, "one.test")), "(a~blackhole)>h*")
	eq("  分组作规则级前置", full(conf, rule_tag(conf, "two.test")) .. " " .. full(conf, rule_tag(conf, "three.test")), "(a~blackhole)>x (a~direct)")

	-- 分组后面的一跳要重新经过路由：分流规则匹配到节点服务器的地址时，不能抢在分组前面
	conf = gen(base({ g1 = G("a"), k = G("c", nil, landing("x")), m = native("m", front("g1")), R1 = { [".type"] = "shunt_rules", remarks = "net", ip_list = "192.0.2.0/24", port = "443" },
		s = shunt({ default_node = "x", R1 = "_direct", R2 = "m", R3 = "k" }) }), "s")
	local seen
	for _, r in ipairs(conf.routing.rules) do
		if r.balancerTag then eq("分组的路由排在分流规则之前：" .. r.balancerTag, seen, nil) end
		if not r.inboundTag then seen = true end
	end
end

-- 分流规则可以限定入口。本实例没有这个入口时不能输出：空的入口列表会匹配所有入口，
-- 其他入口的连接、分组后面连接下一跳的连接都会被它截走
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local SOCKS, REDIRECT, TPROXY = {}, { local_socks_port = false, redir_port = "1041", tcp_proxy_way = "redirect" }, { local_socks_port = false, redir_port = "1041", tcp_proxy_way = "tproxy" }
	local BOTH = { redir_port = "1041", tcp_proxy_way = "tproxy" }
	local redirect = core == "xray" and "tcp_redir udp_redir" or "redirect_tcp tproxy_udp"
	local tproxy = core == "xray" and "tcp_redir udp_redir" or "tproxy"
	for _, case in ipairs({
		{ "只有 Socks 入口", SOCKS, "tproxy", nil }, { "只有 Socks 入口", SOCKS, "socks", "socks-in" }, { "只有 Socks 入口", SOCKS, "tproxy socks", "socks-in" },
		{ "只有重定向入口", REDIRECT, "socks", nil }, { "只有重定向入口", REDIRECT, "tproxy", redirect }, { "只有透明代理入口", TPROXY, "socks", nil }, { "只有透明代理入口", TPROXY, "tproxy", tproxy },
		{ "两种入口都有", BOTH, "tproxy", tproxy }, { "两种入口都有", BOTH, "socks", "socks-in" }, { "两种入口都有", BOTH, "tproxy socks", tproxy .. " socks-in" },
	}) do
		for kind, extra in pairs({ ["网络"] = {}, ["端口"] = { port = "443" }, ["地址"] = { ip_list = "192.0.2.0/24" }, ["域名"] = { domain_list = "domain:one.test" } }) do
			local conf = gen({ a = native("a"), g = group_of({ "a" }), m = native("m", front("g")), R2 = rule("two.test"),
				R1 = with({ [".type"] = "shunt_rules", remarks = "one.test", network = "tcp,udp", inbound = case[3] }, extra), s = shunt({ default_node = "_blackhole", R1 = "_direct", R2 = "m" }) }, "s", case[2])
			local found
			for _, r in ipairs((conf.routing or conf.route).rules) do
				if r.outboundTag == "direct" or r.action == "route" and r.outbound == "direct" then found = table.concat(r.inboundTag or r.inbound or { "不限入口" }, " ") end
			end
			eq(("限定入口 %s 的规则（%s），%s"):format(case[3], kind, case[1]), found, case[4])
			eq("  另一条规则仍经过链路", full(conf, rule_tag(conf, "two.test")), core == "xray" and "(a~blackhole)>m" or "(a)>m")
		end
	end
end
-- 反选的规则在没有这个入口时仍然成立
do
	local conf = gen({ a = native("a"), R1 = { [".type"] = "shunt_rules", remarks = "one.test", inbound = "tproxy", network = "tcp,udp", domain_list = "domain:one.test", invert = "1" }, s = shunt({ default_node = "_blackhole", R1 = "a" }) }, "s")
	local found
	for _, r in ipairs(conf.route.rules) do if r.invert then found = r.outbound end end
	eq("限定入口的反选规则", found, "R1:a")
end
-- 列表被清空或只有 Xray 不支持的写法时，规则一直不起作用，不能变成截走全部流量；确实设了条件的才生效
do
	core = "xray"
	for name, case in pairs({
		["没有条件"] = { {}, false }, ["没有保存网络"] = { { network = false }, false },
		["只有注释"] = { { domain_list = "# geosite:x\n\n" }, false }, ["只有 sing-box 的规则集"] = { { domain_list = "rule-set:remote:https://example.com/a.srs\nrs:local:/a.srs" }, false },
		["端口加 sing-box 的规则集"] = { { port = "443", domain_list = "rule-set:remote:https://example.com/a.srs" }, false }, ["IP 都不支持"] = { { ip_list = "ext:a.dat:cn" }, false },
		["部分支持"] = { { domain_list = "rs:local:/a.srs\ndomain:one.test" }, true }, ["协议加 sing-box 的规则集"] = { { protocol = "bittorrent", domain_list = "rule-set:remote:https://example.com/a.srs" }, true },
		["只有 UDP"] = { { network = "udp" }, true }, ["只有端口"] = { { port = "443" }, true }, ["只有协议"] = { { protocol = "bittorrent" }, true },
		["只有协议，没有保存网络"] = { { protocol = "bittorrent", network = false }, true }, ["只有来源"] = { { source = "192.0.2.5" }, true }, ["只有入口"] = { { inbound = "socks" }, true },
	}) do
		local r = with({ [".type"] = "shunt_rules", remarks = "one.test", network = "tcp,udp" }, case[1])
		for k, v in pairs(r) do if v == false then r[k] = nil end end
		local conf = gen({ a = native("a", front("b")), b = native("b"), R1 = r, s = shunt({ default_node = "a", R1 = "_direct" }) }, "s")
		local found = false
		for _, x in ipairs(conf.routing.rules) do found = found or x.outboundTag == "direct" end
		eq("Xray 分流规则" .. name, found, case[2])
	end
end

api.get_app_path = function(name) return "/usr/bin/" .. name end
-- 生成配置时另起的节点进程数
local function run_count()
	local count = 0
	for _, call in ipairs(H.calls) do if call:find("run_socks", 1, true) then count = count + 1 end end
	return count
end
-- 链路中的 SOCKS5 节点：它的 UDP 要发往服务器另外返回的地址，经转发口时会绕开上一跳。
-- 无论节点属于哪个核心，都由当前核心直接连接，TCP、UDP 一起经过上一跳
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local S5 = { protocol = "socks", port = "1080", username = "u", password = "p" }
	local kinds = {
		["Socks 类型"] = function(id, extra) return socks(id, extra) end,
		["本核心的 socks 协议"] = function(id, extra) return native(id, with(api.clone(S5), extra)) end,
		["另一核心的 socks 协议"] = function(id, extra) return other(id, with(api.clone(S5), extra)) end,
	}
	local relayed
	local function path(sections, domain)
		local conf = gen(sections, "s", DNS)
		relayed = 0
		for _, i in ipairs(conf.inbounds) do
			if (i.override_address or (i.settings or {}).rewriteAddress or ""):find("example.com", 1, true) then relayed = relayed + 1 end
		end
		return trace(conf, domain and rule_tag(conf, domain) or main_tag(conf)), conf
	end
	for name, K in pairs(kinds) do
		local function T(extra) return with({ a = native("a", landing("k")), k = K("k"), p = native("p"), x = native("x"), R1 = rule("one.test"), R2 = rule("two.test") }, extra) end
		local function direct(name2, want, sections, domain)
			eq(name .. "：" .. name2, path(sections, domain), want)
			eq("  不经转发口，也不另起进程", relayed .. " " .. run_count(), "0 0")
		end
		direct("作落地", "a>k", T({ s = shunt({ default_node = "a" }) }))
		direct("作落地，再加规则级前置", "p>a>k", T({ s = shunt({ R1 = "a", R1_proxy_tag = "p" }) }), "one.test")
		direct("作规则目标，有规则级前置", "p>k", T({ s = shunt({ R1 = "k", R1_proxy_tag = "p" }) }), "one.test")
		direct("作默认节点，有前置", "p>k", T({ s = shunt({ default_node = "k", default_proxy_tag = "p" }) }))
		local _, conf = path(T({ s = shunt({ default_node = "x", R1 = "a", R2 = "k", R2_proxy_tag = "p" }) }))
		for _, domain in ipairs({ "one.test", "two.test" }) do
			for _, o in ipairs(conf.outbounds) do
				if o.tag == rule_tag(conf, domain) then
					eq("  账号不变", (o.username or o.settings.user) .. ":" .. (o.password or o.settings.pass) .. "@" .. (o.server or o.settings.address) .. ":" .. (o.server_port or o.settings.port), "u:p@k.example.com:1080")
				end
			end
		end
		local function two(list) return group_of(list, { remarks = list[1] .. list[2] }) end
		conf = gen(T({ g = two({ "a", "x" }), h = two({ "x", "a" }), s = shunt({ R1 = "g", R2 = "h" }) }), "s")
		eq(name .. "：落地是它的成员被两个分组共用", full(conf, rule_tag(conf, "one.test")):gsub("~blackhole", "") .. full(conf, rule_tag(conf, "two.test")):gsub("~blackhole", ""), "(a>k|x)(x|a>k)")
		-- 自己带前置、排在中间或作前置时，另一核心的节点由它自己的进程连接前置
		local own = name:find("另一核心") and "k*" or "a>k"
		eq(name .. "：自己带前置", main({ a = native("a"), k = K("k", front("a")) }, "k"), own)
		eq(name .. "：排在中间", main({ a = native("a"), k = K("k", front("a")), c = native("c", front("k")) }, "c"), own .. ">c")
	end
	-- 开启了 UDP over TCP 的节点，UDP 也在原来的连接里，可以经转发口；只有 sing-box 支持
	local uot = with(api.clone(S5), { type = "sing-box", address = host("k"), remarks = "k", uot = "1" })
	eq("UDP over TCP 的 SOCKS5 作落地", main({ a = native("a", landing("k")), k = uot }, "a"), core == "xray" and "a>k*" or "a>k")
	uot.type = "Xray"
	eq("Xray 节点残留的 uot 选项不起作用", main({ a = native("a", landing("k")), k = uot }, "a"), "a>k")
end

-- Socks 服务由单独的进程运行。分组、分流规则用到它，而它的流量又会回来时，会在本机无限循环，必须切断并写日志
local function svc(node, extra) return with({ [".type"] = "socks", port = "1070", node = node }, extra) end
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local function T(extra) return with({ x = native("x"), y = native("y"), R1 = rule("one.test"), R2 = rule("two.test") }, extra) end
	local function members(conf, tag) return (full(conf, tag):gsub("~blackhole", "")) end
	local conf = gen(T({ S = svc("g"), g = group_of({ "S", "x" }) }), "g")
	eq("服务使用的分组里有该服务：剔除", members(conf, main_tag(conf)), "(x)")
	eq("  日志写明路径", logged("Socks:1070 -> g -> Socks:1070"), true)
	eq("分组里只有该服务时阻断", main(T({ S = svc("g"), g = group_of({ "S" }) }), "g"), "blackhole")
	eq("分组带落地节点时同样检查", main(T({ S = svc("g"), g = group_of({ "S" }, landing("y")) }), "g"), "blackhole")
	conf = gen(T({ S = svc("s"), s = shunt({ default_node = "x", R1 = "S", R2 = "y" }) }), "s", DNS)
	eq("分流规则指向使用该分流的服务时阻断", trace(conf, rule_tag(conf, "one.test")), "blackhole")
	eq("  其他规则和默认 DNS 不受影响", trace(conf, rule_tag(conf, "two.test")) .. " " .. tostring(dns_blocked(conf)), "y false")
	conf = gen(T({ S = svc("s"), s = shunt({ default_node = "S" }) }), "s", DNS)
	eq("默认节点指向使用该分流的服务时阻断", trace(conf, main_tag(conf)) .. " " .. tostring(dns_blocked(conf)), "blackhole true")
	conf = gen(T({ S = svc("x", { enable_autoswitch = "1", autoswitch_backup_node = { "y", "g" } }), g = group_of({ "S", "x" }) }), "g")
	eq("自动切换的后备又用到该服务", members(conf, main_tag(conf)), "(x)")
	local pair = { S = svc("g"), Q = svc("h", { port = "1071" }), g = group_of({ "Q", "x" }), h = group_of({ "S", "y" }, { remarks = "h" }) }
	conf = gen(T(pair), "g")
	eq("两个服务互相引用", members(conf, main_tag(conf)), "(x)")
	eq("  日志写明路径", logged("Socks:1071 -> g -> Socks:1070 -> h -> Socks:1071"), true)
	conf = gen(T(pair), "h")
	eq("  在另一个服务里同样切断", members(conf, main_tag(conf)), "(y)")
	-- 只切断循环本身：不在循环上的进程照常使用该服务，它的其他流量不受影响
	conf = gen(T({ S = svc("s2"), s2 = shunt({ default_node = "x", R1 = "S" }), s = shunt({ default_node = "S" }) }), "s", DNS)
	eq("别处使用有循环的服务时照常转发", trace(conf, main_tag(conf)) .. " " .. tostring(logged("已阻断")), "?* false")
	-- 限定了透明代理入口的规则对 Socks 服务不起作用，不是循环
	conf = gen(T({ S = svc("s"), R1 = with(rule("one.test"), { inbound = "tproxy" }), s = shunt({ default_node = "x", R1 = "S" }) }), "s", DNS)
	eq("只限透明代理的规则指向使用该分流的服务", trace(conf, rule_tag(conf, "one.test")), "?*")

	-- 停用的服务没有监听端口：阻断并写日志
	local off = { ["服务已停用"] = { S = svc("x", { enabled = "0" }) }, ["Socks 总开关已关闭"] = { S = svc("x"), ["@global[0]"] = { [".type"] = "global", socks_enabled = "0" } } }
	for name, more in pairs(off) do
		local function O(extra) return with(T(more), extra) end
		conf = gen(O({ s = shunt({ default_node = "x", R1 = "S" }) }), "s", DNS)
		eq(name .. "：作规则目标时阻断", trace(conf, rule_tag(conf, "one.test")) .. " " .. tostring(logged("1070")), "blackhole true")
		eq(name .. "：作前置时阻断", main(O({ b = native("b", front("S")) }), "b") .. " " .. tostring(logged("1070")), "blackhole true")
		conf = gen(O({ b = native("b"), s = shunt({ default_node = "b", default_proxy_tag = "S" }) }), "s", DNS)
		eq(name .. "：作默认节点的前置时阻断", trace(conf, main_tag(conf)) .. " " .. tostring(dns_blocked(conf)), "blackhole true")
		conf = gen(O({ g = group_of({ "S", "x" }) }), "g")
		eq(name .. "：从分组中剔除", members(conf, main_tag(conf)), "(x)")
	end

	-- 服务监听在路由器自己的端口上，不能接在其他节点之后：前置会去连接它自己的 127.0.0.1
	conf = gen(T({ S = svc("y"), s = shunt({ default_node = "x", R1 = "S", R1_proxy_tag = "x", R2 = "S" }) }), "s", DNS)
	eq("规则级前置后面是 Socks 服务时阻断", trace(conf, rule_tag(conf, "one.test")) .. " " .. tostring(logged("【one.test】")), "blackhole true")
	eq("  没有前置时照常使用", trace(conf, rule_tag(conf, "two.test")), "?*")
	conf = gen(T({ S = svc("y"), s = shunt({ default_node = "S", default_proxy_tag = "x" }) }), "s", DNS)
	eq("默认级前置后面是 Socks 服务时阻断", trace(conf, main_tag(conf)) .. " " .. tostring(dns_blocked(conf)), "blackhole true")
	eq("落地节点是 Socks 服务时阻断", main(T({ S = svc("y"), a = native("a", landing("S")) }), "a") .. " " .. tostring(logged("落地节点")), "blackhole true")

	-- 服务可能由不支持 UDP over TCP 的程序运行
	conf = gen(T({ S = svc("x"), s = shunt({ default_node = "S" }) }), "s")
	for _, o in ipairs(conf.outbounds) do
		if o.tag == main_tag(conf) then eq("使用 Socks 服务时不开启 UDP over TCP", o.udp_over_tcp, nil) end
	end
end

-- 前置是启用自动切换的 Socks 服务：主节点的链路不完整时，后备可用就不算断开
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local function T(list, extra) return with({ S = svc("c", { enable_autoswitch = "1", autoswitch_backup_node = list }), c = native("c", front("gone")), x = native("x"), z = native("z", front("gone")), b = native("b", front("S")) }, extra) end
	eq("服务的主节点缺前置，后备可用", main(T({ "z", "x" }), "b"), "?*>b")
	eq("  没有可用的后备", main(T({ "z" }), "b") .. " " .. tostring(logged("缺少前置节点")), "blackhole true")
	eq("  后备绕回本节点", main(T({ "x", "b" }), "b") .. " " .. tostring(logged("循环")), "blackhole true")
	eq("  没有启用自动切换", main(T({ "x" }, { S = svc("c", { autoswitch_backup_node = { "x" } }) }), "b"), "blackhole")
	local batch = { enable_autoswitch = "1", backup_node_add_mode = "batch", backup_node_group = "one" }
	eq("  后备按组批量添加", main(T(nil, { S = svc("c", batch), x = native("x", { group = "one" }) }), "b"), "?*>b")
	eq("  这一组没有可用的节点", main(T(nil, { S = svc("c", batch), z = native("z", with(front("gone"), { group = "one" })) }), "b"), "blackhole")
	eq("服务的主节点已删除，后备可用", main(T({ "x" }, { c = false }), "b"), "?*>b")
end

-- 几个分组共用成员和后备：编号互为前缀的节点不能弄混，落地节点、ShadowTLS 每个分组都要完整
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local function T(extra) return with({ n1 = native("n1"), n10 = native("n10"), t = native("t"), R1 = rule("one.test"), R2 = rule("two.test") }, extra) end
	local function both(sections)
		local conf = gen(sections, "s")
		return full(conf, rule_tag(conf, "one.test")) .. full(conf, rule_tag(conf, "two.test"))
	end
	local function G(list, extra) return group_of(list, with({ remarks = table.concat(list) }, extra)) end
	eq("成员编号互为前缀", (both(T({ g = G({ "n10" }), h = G({ "n1" }), s = shunt({ R1 = "g", R2 = "h" }) })):gsub("~blackhole", "")), "(n10)(n1)")
	if core == "xray" then
		eq("后备编号互为前缀", both(T({ g = G({ "t" }, { fallback_node = "n10" }), h = G({ "t" }, { fallback_node = "n1" }), s = shunt({ R1 = "g", R2 = "h" }) })), "(t~n10)(t~n1)")
		local function F(extra) return T(with({ g = G({ "t" }, { fallback_node = "n1" }), h = G({ "n10" }, { fallback_node = "n1" }), s = shunt({ R1 = "g", R2 = "h" }) }, extra)) end
		eq("两个分组共用带落地节点的后备", both(F({ n1 = native("n1", landing("t")) })), "(t~n1>t)(n10~n1>t)")
		eq("  后备带前置", both(F({ n1 = native("n1", front("t")) })), "(t~t>n1)(n10~t>n1)")
		eq("  后备是外部类型", both(F({ n1 = hy2("n1") })) .. " " .. run_count(), "(t~n1*)(n10~n1*) 1")
		eq("  后备被阻断", both(F({ n1 = native("n1", front("gone")) })), "(t~blackhole)(n10~blackhole)")
		eq("  后备已不存在", both(F({ n1 = false })), "(t~blackhole)(n10~blackhole)")
		eq("  后备是 Socks 服务", both(F({ n1 = svc("t") })), "(t~?*)(n10~?*)")
	else
		local conf = gen(T({ n1 = native("n1", landing("t")), t = native("t", STLS), g = G({ "n1", "n10" }), h = G({ "n10", "n1" }), s = shunt({ R1 = "g", R2 = "h" }) }), "s")
		local list = {}
		for _, domain in ipairs({ "one.test", "two.test" }) do
			for _, o in ipairs(conf.outbounds) do
				if o.tag == rule_tag(conf, domain) then for _, tag in ipairs(o.outbounds) do list[#list + 1] = dials(conf, tag) end end
			end
		end
		eq("两个分组共用落地是 ShadowTLS 的成员", table.concat(list, " | "), "- < t < n1 | n10 | n10 | - < t < n1")
	end
end

-- 几条规则共用同一个由其他程序运行的节点时，只有一个进程和一个转发口
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	for name, h in pairs({ ["自己带前置"] = hy2("h", front("a")), ["有规则级前置"] = hy2("h"), ["另一核心的节点"] = other("h") }) do
		local tag = not h.chain_proxy and "a" or nil
		local conf = gen({ a = native("a"), h = h, R1 = rule("one.test"), R2 = rule("two.test"), s = shunt({ R1 = "h", R2 = "h", default_node = "h", R1_proxy_tag = tag, R2_proxy_tag = tag, default_proxy_tag = tag }) }, "s")
		local relays = 0
		for _, i in ipairs(conf.inbounds) do
			if (i.override_address or (i.settings or {}).rewriteAddress or "") == host("h") then relays = relays + 1 end
		end
		eq("几条规则共用一个节点，" .. name, ("%s %s %d %d"):format(trace(conf, rule_tag(conf, "one.test")), trace(conf, rule_tag(conf, "two.test")), run_count(), relays), "a>h* a>h* 1 1")
	end
end

-- 分片和噪声只作用于真正对外连接的最前一跳
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local SET = core == "xray" and { ["@global_xray[0]"] = { [".type"] = "global_xray", fragment = "1", noise = "1" }, n1 = { [".type"] = "xray_noise_packets", enabled = "1", type = "rand", packet = "10-20" } }
		or { ["@global_singbox[0]"] = { [".type"] = "global_singbox", fragment = "1", record_fragment = "1" } }
	local TLS = { tls = "1" }
	-- 从最前一跳到出口，列出分片了的服务器
	local function split(sections, node, extra)
		local conf = gen(with(sections, SET), node, extra)
		local list = {}
		for _, o in ipairs(conf.outbounds) do
			local mask = (o.streamSettings or {}).finalmask or {}
			if (o.tls or {}).fragment or (o.tls or {}).record_fragment or H.encode(mask):find('"fragment"', 1, true) or H.encode(mask):find('"noise"', 1, true) then
				list[#list + 1] = (o.server or o.settings.address):match("^%w+")
			end
		end
		table.sort(list)
		return table.concat(list, " ")
	end
	local function A(id, extra) return native(id, with({ tls = "1" }, extra)) end
	eq("没有前置时照常分片", split({ a = A("a") }, "a"), "a")
	eq("两层前置：只有最前一跳分片", split({ a = A("a"), b = A("b", front("a")), c = A("c", front("b")) }, "c"), "a")
	eq("落地节点不分片", split({ a = A("a", landing("b")), b = A("b") }, "a"), "a")
	eq("规则级前置", split({ a = A("a"), b = A("b"), R1 = rule("one.test"), s = shunt({ R1 = "b", R1_proxy_tag = "a" }) }, "s"), "a")
	eq("分组的成员带前置", split({ a = A("a"), b = A("b", front("a")), g = group_of({ "a", "b" }) }, "g"), "a a")
	eq("分组作前置", split({ a = A("a"), b = A("b", front("g")), g = group_of({ "a" }) }, "b"), "a")
	eq("经转发口的进程不分片", split({ b = A("b") }, "b", { server_host = "127.0.0.1", server_port = "40001" }), "")
	if core == "xray" then
		local kcp = { transport = "mkcp" }
		eq("噪声也只在最前一跳", split({ a = native("a", kcp), b = native("b", with(front("a"), kcp)) }, "b"), "a")
	end
end

-- 一个节点的设置不完整时，只阻断这个节点，不能让整份配置都生成不了；它在链路中时整条链路断开
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local cases = {
		["TLS 证书没有内容"] = native("z", { tls = "1", tls_certificate = "1" }),
		["没有填写出口网卡"] = { type = TYPE[core], protocol = "_iface", remarks = "z" },
		["Socks 类型的节点端口超出范围"] = { type = "Socks", address = host("z"), port = "70000", remarks = "z" },
	}
	if core == "xray" then
		cases["Hysteria2 混淆没有密码"] = { type = "Xray", protocol = "hysteria2", address = host("z"), port = "443", remarks = "z", hysteria2_obfs_type = "gecko" }
		cases["WireGuard 没有端口"] = { type = "Xray", protocol = "wireguard", address = host("z"), remarks = "z" }
	end
	for name, z in pairs(cases) do
		local function T(extra) return with({ z = z, x = native("x"), R1 = rule("one.test"), R2 = rule("two.test") }, extra) end
		local ok, err = pcall(function()
			local conf = gen(T({ s = shunt({ default_node = "x", R1 = "z", R2 = "x" }) }), "s", DNS)
			eq(name .. "：作规则目标时只阻断这条规则", trace(conf, rule_tag(conf, "one.test")) .. " " .. trace(conf, rule_tag(conf, "two.test")) .. " " .. trace(conf, main_tag(conf)), "blackhole x x")
			eq("  日志写明节点", logged("节点【z】"), true)
			conf = gen(T({ s = shunt({ default_node = "z", R1 = "x" }) }), "s", DNS)
			eq("  作默认节点时 DNS 也不直连", trace(conf, main_tag(conf)) .. " " .. tostring(dns_blocked(conf)) .. " " .. trace(conf, rule_tag(conf, "one.test")), "blackhole true x")
			eq("  作主节点时阻断", main(T(), "z"), "blackhole")
			conf = gen(T({ g = group_of({ "z", "x" }) }), "g")
			eq("  从分组中剔除", (full(conf, main_tag(conf)):gsub("~blackhole", "")), "(x)")
			eq("  作前置时断开", main(T({ b = native("b", front("z")) }), "b"), "blackhole")
			conf = gen(T({ s = shunt({ R1 = "x", R1_proxy_tag = "z" }) }), "s")
			eq("  作规则级前置时断开", trace(conf, rule_tag(conf, "one.test")), "blackhole")
			eq("  作落地节点时断开", main(T({ a = native("a", landing("z")) }), "a"), "blackhole")
			if z.protocol ~= "_iface" then
				eq("  带前置时断开", main(T({ z = with(api.clone(z), front("x")) }), "z"), "blackhole")
			end
		end)
		eq(name .. "：生成配置不报错", ok or err, true)
	end
	-- 经本地转发口连接的节点，端口会写进当前核心的入口；另一核心的 SOCKS5 节点由当前核心连接。端口超出范围时核心拒绝整份配置，也要只阻断这个节点
	local relayed = {
		["外部类型"] = with(hy2("z", front("x")), { port = "70000" }),
		["另一核心的节点"] = other("z", { port = "70000" }),
		["另一核心的 SOCKS5 节点"] = other("z", { protocol = "socks", port = "70000" }),
	}
	for name, z in pairs(relayed) do
		local conf = gen({ z = z, x = native("x"), a = native("a", landing("z")), R1 = rule("one.test"), R2 = rule("two.test"), s = shunt({ default_node = "x", R1 = "z", R1_proxy_tag = "x", R2 = "a" }) }, "s")
		eq(name .. "端口超出范围：带前置、作落地时阻断", trace(conf, rule_tag(conf, "one.test")) .. " " .. trace(conf, rule_tag(conf, "two.test")) .. " " .. trace(conf, main_tag(conf)), "blackhole blackhole x")
		eq("  配置中没有这个端口", H.encode(conf):find("70000", 1, true), nil)
	end
end

-- 一条分流规则或 DNS 规则（sing-box 的写法）是否匹配这个连接或查询。at 为 { domain=, qtype=, inbound= }
local function match_rule(conf, r, at)
	if r.type == "logical" then
		for _, x in ipairs(r.rules) do if not match_rule(conf, x, at) then return false end end
		return true
	end
	local function any(list, check) for _, v in ipairs(type(list) == "table" and list or { list }) do if check(v) then return true end end return false end
	local hit = not r.preferred_by and not r.ip_accept_any and not r.protocol
	if r.query_type then hit = hit and any(r.query_type, function(v) return v == at.qtype end) end
	if r.inbound then hit = hit and any(r.inbound, function(v) return v == (at.inbound or "socks-in") end) end
	if r.network then hit = hit and any(r.network, function(v) return v == "tcp" end) end
	if r.port or r.port_range then hit = hit and any(r.port or {}, function(v) return v == 443 end) or any(r.port_range or {}, function(v) return v == "0:65535" end) end
	local checks = {
		domain = function(v) return v == at.domain end,
		domain_suffix = function(v) return v == at.domain or at.domain:sub(-#v - 1) == "." .. v end,
		domain_keyword = function(v) return at.domain:find(v, 1, true) ~= nil end,
		domain_regex = function(v) return at.domain:find((v:gsub("%.%*", ".-"))) ~= nil end,
		ip_cidr = function() return false end,
		rule_set = function(tag)
			for _, v in ipairs(conf.route.rule_set) do
				-- 下载成功的远程规则集只含 one.test；没有下载时使用内置或初始的内容
				if v.tag == tag then return any(v.rules or v.initial_path and { tag:find("_all$") and { domain_regex = { ".*" } } or nil } or { { domain_suffix = { "one.test" } } }, function(x) return match_rule(conf, x, at) end) end
			end
			error("没有这个规则集：" .. tag)
		end,
	}
	local limited, found = false, false
	for key, check in pairs(checks) do
		if r[key] then limited = true; found = found or any(r[key], check) end
	end
	hit = hit and (not limited or found)
	if r.invert then return not hit end
	return hit
end
-- 连接某个域名时实际经过的节点
local function route_exit(conf, domain, inbound)
	if core == "xray" then
		for _, r in ipairs(conf.routing.rules) do
			local found = not r.inboundTag
			for _, tag in ipairs(r.inboundTag or {}) do found = found or tag == (inbound or "socks-in") end
			if found and r.domain then
				found = false
				for _, v in ipairs(r.domain) do found = found or v == "domain:" .. domain end
			end
			if found then return trace(conf, r.outboundTag) end
		end
		return trace(conf, conf.outbounds[1].tag)
	end
	for _, r in ipairs(conf.route.rules) do
		if (r.action == "route" or r.action == "reject") and match_rule(conf, r, { domain = domain, inbound = inbound }) then
			return r.action == "reject" and "blackhole" or trace(conf, r.outbound)
		end
	end
	return trace(conf, conf.route.final or conf.outbounds[1].tag)
end
-- 查询某个域名时 DNS 请求经过的节点；直接返回空时为 blackhole。kind 为 A、AAAA、TXT 等
local function dns_exit(conf, domain, kind)
	if core == "xray" then
		if kind ~= "A" and kind ~= "AAAA" then
			for _, o in ipairs(conf.outbounds) do
				if o.tag == "dns-out" then
					for _, r in ipairs(o.settings.rules) do
						if not r.qType and (not r.domain or H.encode(r.domain):find('"domain:' .. domain .. '"', 1, true)) then
							return r.action == "return" and "blackhole" or trace(conf, o.streamSettings.sockopt.dialerProxy)
						end
					end
				end
			end
			return "没有 DNS 入口"
		end
		local server
		for _, v in ipairs(conf.dns and conf.dns.servers or {}) do
			if type(v) == "table" and v.domains and H.encode(v.domains):find('"domain:' .. domain .. '"', 1, true) then server = v; break end
		end
		for _, v in ipairs(conf.dns and conf.dns.servers or {}) do
			if not server and not (type(v) == "table" and v.domains) then server = v end
		end
		if not server then return "系统 DNS" end
		if server == "localhost" or server.address == "localhost" then return "direct" end
		local tag = server.tag or conf.dns.tag
		for _, r in ipairs(conf.routing.rules) do
			for _, v in ipairs(r.inboundTag or {}) do if v == tag then return trace(conf, r.outboundTag) end end
		end
		return "没有路由"
	end
	local tag = conf.dns.final
	for _, r in ipairs(conf.dns.rules or {}) do
		if match_rule(conf, r, { domain = domain, qtype = kind }) then
			if r.action == "predefined" then return "blackhole" end
			tag = r.server
			break
		end
	end
	for _, v in ipairs(conf.dns.servers) do
		if v.tag == (tag or "direct") then return v.type == "hosts" and "blackhole" or v.type == "local" and "系统 DNS" or trace(conf, v.detour) end
	end
	return "没有这个 DNS：" .. tostring(tag)
end

-- 走链路的域名，所有类型的 DNS 查询都要经过同一条链路。Xray 不能按规则转发 A、AAAA 以外的查询，返回空，不能跟随默认出口
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local function T(extra) return with({ a = native("a"), d = native("d", front("a")), x = native("x"), e = native("e"), S = svc("d"), R1 = rule("one.test"), R2 = rule("two.test") }, extra) end
	local function kinds(conf, domain)
		local a, txt, https = dns_exit(conf, domain, "A"), dns_exit(conf, domain, "TXT"), dns_exit(conf, domain, "HTTPS")
		return a .. " " .. (txt == https and txt or txt .. " " .. https)
	end
	local empty = core == "xray" and "blackhole"
	for name, case in pairs({
		["节点带前置"] = { { R1 = "d" }, "a>d" },
		["节点带落地"] = { { R1 = "l" }, "a>x", { l = native("a", landing("x")) } },
		["规则级前置"] = { { R1 = "x", R1_proxy_tag = "a" }, "a>x" },
		["前置缺失"] = { { R1 = "z" }, "blackhole", { z = native("z", front("gone")) } },
		["规则级前置缺失"] = { { R1 = "x", R1_proxy_tag = "gone" }, "blackhole" },
		["成员带前置的分组"] = { { R1 = "g" }, "组", { g = group_of({ "d" }) } },
		["节点带前置的 Socks 服务"] = { { R1 = "S" }, "?*" },
	}) do
		for default, want in pairs({ _direct = "direct", e = "e" }) do
			local conf = gen(T(with({ s = shunt(with({ default_node = default }, case[1])) }, case[3])), "s", DNS)
			eq(("规则的%s，默认 %s：各类 DNS 查询"):format(name, want), kinds(conf, "one.test"), case[2] .. " " .. (empty or case[2]))
			eq("  其他域名", kinds(conf, "two.test"), want .. " " .. want)
		end
	end
	local conf = gen(T({ s = shunt({ R1 = "x" }) }), "s", DNS)
	eq("没有链式节点时沿用官方行为", kinds(conf, "one.test"), "x " .. (empty and "direct" or "x"))
	conf = gen(T({ s = shunt({ R1 = "_direct", default_node = "d" }) }), "s", DNS)
	eq("默认走链，规则直连", kinds(conf, "two.test") .. " " .. dns_exit(conf, "one.test", "A"), "a>d a>d direct")
	conf = gen(T({ s = shunt({ R1 = "d", default_node = "d" }) }), "s", DNS)
	eq("规则与默认是同一个节点", kinds(conf, "one.test"), "a>d a>d")
end

-- FakeDNS 只用于走代理的域名。目标是直连时页面不显示这个选项，旧配置里留下的设置不能生效
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local function T(extra) return with({ a = native("a"), x = native("x"), d = native("d", front("a")), R1 = rule("one.test"), R2 = rule("two.test") }, extra) end
	local function fake(conf, domain)
		if core == "xray" then
			local server
			for _, v in ipairs(conf.dns.servers) do
				if v.domains and H.encode(v.domains):find('"domain:' .. domain .. '"', 1, true) then server = v; break end
			end
			for _, v in ipairs(conf.dns.servers) do if not server and not v.domains then server = v end end
			return server.address == "fakedns" and "fake" or "real"
		end
		local tag = conf.dns.final
		for _, r in ipairs(conf.dns.rules) do
			if match_rule(conf, r, { domain = domain, qtype = "A" }) then tag = r.server; break end
		end
		for _, v in ipairs(conf.dns.servers) do if v.tag == tag then return v.type == "fakeip" and "fake" or "real" end end
	end
	local function all(conf) return fake(conf, "one.test") .. " " .. fake(conf, "two.test") .. " " .. fake(conf, "other.test") end
	local ON = { fakedns = "1", R1_fakedns = "1", R2_fakedns = "1", default_fakedns = "1", R1 = "x" }
	local GLOBAL = { remote_dns_fake = "1" } -- 全局的 FakeDNS 选项。换成分流节点后页面不再显示它
	local function check(name, want, main, extra, saved)
		local n = shunt(with(with({}, ON), main))
		if saved == false then n.default_node = nil end
		local conf = gen(T({ s = n }), "s", with(with({}, DNS), extra))
		eq("FakeDNS，" .. name, all(conf), want)
		if n.default_node == nil or n.default_node == "_direct" then eq("  默认的 DNS", dns_exit(conf, "other.test", "A"), "direct") end
	end
	for name, saved in pairs({ ["默认直连"] = true, ["没有保存默认节点"] = false }) do
		check(name .. "，旧配置留下默认规则的设置", "fake fake real", { R2 = "x" }, nil, saved)
		check(name .. "，规则直连", "fake real real", { R2 = "_direct" }, nil, saved)
		check(name .. "，规则跟随默认", "fake real real", { R2 = "_default" }, nil, saved)
		check(name .. "，规则走链", "fake real real", { R1 = "d" }, nil, saved)
		check(name .. "，旧配置留下全局的设置", "real real real", { fakedns = "0" }, GLOBAL, saved)
		check(name .. "，两处都留下", "fake real real", {}, GLOBAL, saved)
	end
	check("默认走代理", "fake fake fake", { default_node = "x" })
	check("默认走链", "fake fake fake", { default_node = "d" })
	check("默认走代理，默认规则没有开启", "fake real real", { default_node = "x", default_fakedns = "0" })
	eq("FakeDNS，不是分流节点", fake(gen(T(), "x", with(with({}, DNS), GLOBAL)), "other.test"), "fake")
	H.load(T())
	local conf = H.gen(core, nil, { dns_listen_port = "15353", remote_dns_tcp_server = "8.8.8.8", remote_dns_tcp_port = "53", remote_dns_query_strategy = "UseIPv4",
		direct_dns_udp_server = "223.5.5.5", direct_dns_port = "53", dns_socks_address = "127.0.0.1", dns_socks_port = "1070", remote_dns_fake = "1" })
	eq("FakeDNS，单独的 DNS 进程", fake(conf, "other.test"), "fake")
end

-- Socks 服务等进程没有 DNS 参数。按 IP 分流、用 WireGuard 作最后一跳时要先解析域名：走链路的域名要经链路查询，不能交给路由器的 DNS
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local function T(extra) return with({ a = native("a"), d = native("d", front("a")), x = native("x"), R1 = rule("one.test"), R2 = rule("two.test") }, extra) end
	local function both(conf) return dns_exit(conf, "one.test", "A") .. " " .. dns_exit(conf, "two.test", "A") end
	for name, extra in pairs({ ["Socks 服务"] = {}, ["主进程的 DNS 由其他程序负责"] = { redir_port = "1041", tcp_proxy_way = "redirect" } }) do
		with(extra, { direct_dns_udp_server = "223.5.5.5", direct_dns_port = "53" }) -- app.sh 总会传入直连 DNS
		local function path(sections, node) return both((gen(T(sections), node or "s", extra))) end
		eq(name .. "：规则走链，默认直连", path({ s = shunt({ R1 = "d", domainStrategy = "IPOnDemand" }) }), "a>d direct")
		eq("  规则级前置", path({ s = shunt({ R1 = "x", R1_proxy_tag = "a", R2 = "d" }) }), "a>x a>d")
		eq("  默认走链", path({ s = shunt({ default_node = "d", R1 = "_direct" }) }), "direct a>d")
		eq("  规则的链路断开", path({ s = shunt({ R1 = "z" }), z = native("z", front("gone")) }), "blackhole direct")
		eq("  默认的链路断开", path({ s = shunt({ default_node = "z", R1 = "x" }), z = native("z", front("gone")) }), "x blackhole")
		eq("  最后一跳是 WireGuard", path({ w = wg("w", front("a")) }, "w"), "a>w a>w")
		-- 不用 FakeDNS：客户端拿不到这个进程分配的地址
		local conf = gen(T({ s = shunt({ R1 = "d", fakedns = "1", R1_fakedns = "1", default_fakedns = "1", default_node = "d" }) }), "s", extra)
		eq("  不使用 FakeDNS", H.encode(conf.dns):find("fake", 1, true) or conf.fakedns, nil)
		-- 没有链式节点时不变
		conf = gen(T({ s = shunt({ R1 = "x" }) }), "s", extra)
		eq("  没有链式节点时沿用官方行为", core == "xray" and tostring(conf.dns) or #conf.dns.servers .. " " .. #conf.dns.rules, core == "xray" and "nil" or "2 1")
	end
	-- 使用全局设置中的远程 DNS
	for name, case in pairs({
		["TCP"] = { { remote_dns = "9.9.9.9:5353" }, core == "xray" and "tcp://9.9.9.9:5353 5353" or "tcp 9.9.9.9:5353" },
		["没有端口"] = { { remote_dns = "9.9.9.9" }, core == "xray" and "tcp://9.9.9.9:53 53" or "tcp 9.9.9.9:53" },
		["DoH"] = { { v2ray_dns_mode = "doh", remote_dns_doh = "https://9.9.9.9/dns-query" }, core == "xray" and "https://9.9.9.9/dns-query 443" or "https 9.9.9.9:443" },
		["没有设置"] = { {}, core == "xray" and "tcp://1.1.1.1:53 53" or "tcp 1.1.1.1:53" },
	}) do
		local conf = gen(T({ ["@global[0]"] = with({ [".type"] = "global" }, case[1]) }), "d")
		local found
		for _, v in ipairs(conf.dns.servers) do
			if core == "xray" and type(v) == "table" and v.address ~= "localhost" then found = v.address .. " " .. v.port
			elseif core == "sing-box" and v.tag == "remote" then found = v.type .. " " .. v.server .. ":" .. v.server_port end
		end
		eq("使用全局的远程 DNS：" .. name, found, case[2])
	end
end

-- DNS 不分入口。规则限定的入口不是发出查询的客户端所用的入口时，这些域名按默认的 DNS 解析；走链路的规则除外，宁可多用链路
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	for _, case in ipairs({
		{ "只限 Socks", "socks", "_direct", "a", "a" }, { "只限 Socks", "socks", "x", "_direct", "direct" }, { "只限 Socks，走链", "socks", "d", "_direct", "a>d" },
		{ "只限透明代理", "tproxy", "_direct", "a", "direct" }, { "两种都有", "tproxy socks", "_direct", "a", "direct" },
	}) do
		local conf = gen({ a = native("a"), x = native("x"), d = native("d", front("a")), R1 = with(rule("one.test"), { inbound = case[2] }), s = shunt({ default_node = case[4], R1 = case[3] }) }, "s", DNS)
		eq(("规则%s，目标 %s，默认 %s：域名的 DNS"):format(case[1], case[3], case[4]), dns_exit(conf, "one.test", "A"), case[5])
	end
end

-- 远程 DNS 的地址以 10.、fd 等开头却是域名时，不能当成局域网地址而直接连接
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	for address, want in pairs({ ["https://fdns.example.com/dns-query"] = "a>d", ["https://10.dns.example.com/dns-query"] = "a>d", ["https://192.168.1.5/dns-query"] = "direct", ["https://[fd00::5]/dns-query"] = "direct" }) do
		local conf = gen({ a = native("a"), d = native("d", front("a")) }, "d", with(with({}, DNS), { remote_dns_tcp_server = false, remote_dns_tcp_port = false, remote_dns_doh = address }))
		eq("远程 DNS " .. address, dns_exit(conf, "one.test", "A"), want)
	end
end

-- 以指定版本的 sing-box 生成配置；版本在加载模块时确定，前后都要重新加载
local function with_singbox(version, run)
	local old, name = api.get_app_version, "luci.passwall.util_sing-box"
	api.get_app_version = function(app) return app == "sing-box" and version or old(app) end
	package.loaded[name] = nil
	run()
	api.get_app_version, package.loaded[name] = old, nil
end
-- 远程规则集（只有 sing-box 支持）由核心启动时下载。用到链式节点时只能经过完整的链路下载，不能由路由器直接下载，也不能让核心启动不了；
-- 认不出哪些流量属于规则集时，走链路的规则宁可多匹配，不能让它们的流量落到后面的规则
do
	core = "sing-box"
	local RS = "rule-set:remote:https://rs.example.com/one.srs"
	local function T(extra, r) return with({ a = native("a"), d = native("d", front("a")), x = native("x"), z = native("z", front("gone")), y = hy2("y"), l = native("a", landing("y")),
		w = wg("w"), R1 = with({ [".type"] = "shunt_rules", remarks = "one.test", domain_list = RS }, r), R2 = rule("two.test") }, extra) end
	-- 下载的出口；有初始内容时写“启动后”，表示核心不必等它下载完才启动
	local function download(conf)
		local list = {}
		for _, v in ipairs(conf.route.rule_set or {}) do
			if v.type == "remote" then
				local tag = v.download_detour
				for _, client in ipairs(conf.http_clients or {}) do if client.tag == v.http_client then tag = client.detour end end
				list[#list + 1] = (tag and trace(conf, tag) or "direct") .. (v.initial_path and "，启动后" or "")
			end
		end
		return #list > 0 and table.concat(list, " ") or "不下载"
	end
	local function check(name, want, sections, exits)
		local conf = gen(sections, "s", DNS)
		eq("远程规则集，" .. name, download(conf), want)
		local got = {}
		for _, domain in ipairs({ "one.test", "two.test" }) do got[#got + 1] = route_exit(conf, domain) .. "/" .. dns_exit(conf, domain, "A") end
		eq("  连接和 DNS 的出口", table.concat(got, " "), exits)
		return conf
	end
	local function run(is_old)
		local after = function(exit) return is_old and "不下载" or exit .. "，启动后" end
		local v = is_old and "（1.13）" or ""
		check("规则走链，默认直连" .. v, "a>d", T({ s = shunt({ R1 = "d" }) }), "a>d/a>d direct/direct")
		check("规则直连，默认走链" .. v, "a>d", T({ s = shunt({ R1 = "_direct", default_node = "d" }) }), "direct/direct a>d/a>d")
		check("规则级前置" .. v, "a>x", T({ s = shunt({ R1 = "x", R1_proxy_tag = "a" }) }), "a>x/a>x direct/direct")
		check("默认走链，另一条规则走普通节点" .. v, "a>d", T({ s = shunt({ R1 = "x", default_node = "d" }) }), "x/x a>d/a>d")
		-- 链路断开：没有可用的出口时不下载
		check("规则的链断开，默认直连" .. v, "不下载", T({ s = shunt({ R1 = "z" }) }), "blackhole/blackhole blackhole/blackhole")
		eq("  写日志", logged("【one.test】：远程规则集无法经代理链路下载，因此可能属于它们的全部流量都按这条规则处理"), true)
		check("默认的链断开，规则直连" .. v, "不下载", T({ s = shunt({ R1 = "_direct", default_node = "z" }) }), "blackhole/blackhole blackhole/blackhole")
		eq("  写日志", logged("【one.test】：远程规则集无法经代理链路下载，因此不使用它们"), true)
		check("默认的链断开，规则走普通节点" .. v, "x", T({ s = shunt({ R1 = "x", default_node = "z" }) }), "x/x blackhole/blackhole")
		check("规则的链断开，另一条规则正常" .. v, "a>d", T({ s = shunt({ R1 = "z", R2 = "d" }) }), "blackhole/blackhole a>d/a>d")
		check("规则的链断开，还限定了端口" .. v, "不下载", T({ s = shunt({ R1 = "z" }) }, { port = "80" }), "direct/blackhole direct/blackhole")
		check("反选规则的链断开" .. v, "不下载", T({ s = shunt({ R1 = "z" }) }, { invert = "1" }), "blackhole/blackhole blackhole/blackhole")
		check("反选规则的链断开，另有域名" .. v, "不下载", T({ s = shunt({ R1 = "z" }) }, { invert = "1", domain_list = RS .. "\ndomain:two.test" }), "blackhole/blackhole direct/direct")
		check("默认的链断开，反选规则直连" .. v, "不下载", T({ s = shunt({ R1 = "_direct", default_node = "z" }) }, { invert = "1" }), "blackhole/blackhole blackhole/blackhole")
		check("用户自己阻断的规则，另一条规则的链断开" .. v, "不下载", T({ s = shunt({ R1 = "_blackhole", R2 = "z" }) }), "direct/direct blackhole/blackhole")
		-- 出口要经过本进程的转发口，或是 WireGuard：核心启动之后才能用
		check("落地节点在外部程序" .. v, after("a>y*"), T({ s = shunt({ R1 = "l" }) }), "a>y*/a>y* a>y*/a>y*")
		eq("  旧版本写日志", logged("【one.test】"), is_old or false)
		check("前置后面是外部程序" .. v, after("a>h*"), T({ h = hy2("h", front("a")), s = shunt({ R1 = "h" }) }), "a>h*/a>h* a>h*/a>h*")
		check("最后一跳是 WireGuard" .. v, after("a>w"), T({ w = wg("w", front("a")), s = shunt({ R1 = "w" }) }), "a>w/a>w a>w/a>w")
		check("WireGuard 作前置" .. v, after("w>d"), T({ d = native("d", front("w")), s = shunt({ R1 = "d" }) }), "w>d/w>d w>d/w>d")
		check("落地节点在外部程序，默认走链，规则直连" .. v, after("a>y*"), T({ s = shunt({ R1 = "_direct", default_node = "l" }) }), "a>y*/a>y* a>y*/a>y*")
		check("有启动时就能用的出口时优先" .. v, "a>d", T({ s = shunt({ R1 = "l", R2 = "d" }) }), "a>y*/a>y* a>d/a>d")
		-- 没有链式节点时与官方一致，只是不再因为 WireGuard 而启动不了
		check("没有链式节点，规则走普通节点" .. v, is_old and "direct" or "x", T({ s = shunt({ R1 = "x" }) }), "x/x direct/direct")
		check("没有链式节点，默认阻断" .. v, "direct", T({ s = shunt({ R1 = "_direct", default_node = "_blackhole" }) }), "direct/direct blackhole/blackhole")
		if not is_old then check("没有链式节点，默认是 WireGuard", "w，启动后", T({ s = shunt({ R1 = "_direct", default_node = "w" }) }), "w/w w/w") end
	end
	run()
	with_singbox("1.13.9", function() run(true) end)
	-- 初始内容的格式必须与规则集相同
	gen(T({ s = shunt({ R1 = "l", R2 = "l" }), R2 = with(rule("two.test"), { domain_list = "rule-set:remote:https://rs.example.com/two.json" }) }), "s", DNS)
	local formats = {}
	for path, text in pairs(H.files) do formats[path:match("[^/]+$")] = text:sub(1, 3) end
	eq("初始内容的格式", (formats["singbox_t_all.srs"] or "") .. " " .. (formats["singbox_t_all.json"] or ""), 'SRS {"r')
end

-- 反选作用于一条 DNS 规则的全部条件。过滤 IPv6 时按查询类型返回空的规则不能也被反选，否则所有域名都解析不了
do
	core = "sing-box"
	local function T(extra) return with({ a = native("a"), d = native("d", front("a")), x = native("x"), R1 = with(rule("two.test"), { invert = "1" }) }, extra) end
	local function kinds(conf, domain) return dns_exit(conf, domain, "A") .. " " .. dns_exit(conf, domain, "AAAA") .. " " .. dns_exit(conf, domain, "TXT") end
	for target, want in pairs({ x = "x", d = "a>d" }) do
		for strategy, filter in pairs({ UseIPv4 = "%s blackhole %s", UseIPv6 = "blackhole %s %s", UseIP = "%s %s %s" }) do
			local conf = gen(T({ s = shunt({ R1 = target }) }), "s", with(with({}, DNS), { remote_dns_query_strategy = strategy }))
			eq(("反选规则走 %s，%s：匹配的域名"):format(want, strategy), kinds(conf, "one.test"), (filter:gsub("%%s", want)))
			eq("  不匹配的域名", kinds(conf, "two.test"), "direct direct direct")
			conf = gen(T({ s = shunt({ R1 = target, fakedns = "1", R1_fakedns = "1" }) }), "s", with(with({}, DNS), { remote_dns_query_strategy = strategy }))
			eq("  用 FakeDNS 时其他类型的查询", dns_exit(conf, "one.test", "TXT") .. " " .. kinds(conf, "two.test"), want .. " direct direct direct")
		end
	end
	for strategy, filter in pairs({ UseIPv4 = "direct blackhole direct", UseIPv6 = "blackhole direct direct" }) do
		local conf = gen(T({ s = shunt({ R1 = "_direct", default_node = "d" }) }), "s", with(with({}, DNS), { remote_dns_query_strategy = "UseIP", direct_dns_query_strategy = strategy }))
		eq("反选规则直连，" .. strategy .. "：匹配的域名", kinds(conf, "one.test"), filter)
		eq("  不匹配的域名走默认的链", kinds(conf, "two.test"), "a>d a>d a>d")
	end
end

-- 规则集可能同时含有域名和 IP。没有限定 query_type 的 DNS 规则时，核心会让每个域名先向这样的规则查询一次：走链路的域名会被直连 DNS 看到，
-- 阻断规则则匹配全部域名
do
	core = "sing-box"
	local function T(extra, r) return with({ a = native("a"), d = native("d", front("a")), x = native("x"), R1 = with({ [".type"] = "shunt_rules", remarks = "one.test", domain_list = "rs:local:/etc/one.srs" }, r), R2 = rule("two.test") }, extra) end
	local function query_types(conf)
		local found = false
		for _, r in ipairs(conf.dns.rules) do for _, m in ipairs(r.rules or { r }) do found = found or m.query_type ~= nil end end
		return found
	end
	local function match_source(conf)
		local list = {}
		for _, r in ipairs(conf.dns.rules) do if r.rule_set then list[#list + 1] = r.action .. " " .. tostring(r.rule_set_ip_cidr_match_source) end end
		return table.concat(list, ",")
	end
	local ANY = with(with({}, DNS), { remote_dns_query_strategy = "UseIP" })
	H.exists["/etc/one.srs"] = true
	local conf = gen(T({ s = shunt({ R1 = "_direct", R2 = "d" }) }), "s", ANY)
	eq("用到链式节点时 DNS 规则只比较域名", query_types(conf), true)
	eq("  不改变各个域名的 DNS", dns_exit(conf, "two.test", "A") .. " " .. dns_exit(conf, "one.test", "A") .. " " .. dns_exit(conf, "other.test", "A"), "a>d direct direct")
	conf = gen(T({ s = shunt({ R1 = "_direct", default_node = "d" }) }), "s", ANY)
	eq("  默认走链", tostring(query_types(conf)) .. " " .. dns_exit(conf, "other.test", "A"), "true a>d")
	conf = gen(T({ s = shunt({ R1 = "_blackhole", R2 = "x" }) }), "s", ANY)
	eq("没有链式节点：阻断规则不匹配规则集中的 IP", tostring(query_types(conf)) .. " " .. match_source(conf), "false predefined true")
	conf = gen(T({ s = shunt({ R1 = "x" }) }), "s", ANY)
	eq("  其他规则沿用官方行为", tostring(query_types(conf)) .. " " .. match_source(conf), "false route nil")
	-- 1.14 之前没有只比较域名的方式，改为把规则集中的 IP 与来源地址比较
	with_singbox("1.13.9", function()
		conf = gen(T({ s = shunt({ R1 = "_direct", R2 = "d" }) }), "s", DNS)
		eq("1.13 用到链式节点时不匹配规则集中的 IP", match_source(conf), "route true")
		conf = gen(T({ s = shunt({ R1 = "x" }) }), "s", DNS)
		eq("  没有链式节点时沿用官方行为", match_source(conf), "predefined true,route nil")
	end)
	H.exists = {}
end

-- 直接连接的节点才需要在防火墙中放行，链路中后面的节点不由路由器直接连接
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	local function listed()
		local ids = {}
		for _, cmd in ipairs(H.calls) do ids[#ids + 1] = cmd:match("^echo '(.-)' >> .*/direct_node_list$") end
		table.sort(ids)
		return table.concat(ids, " ")
	end
	for name, case in pairs({ ["普通节点"] = { {}, "n" }, ["带前置"] = { front("a"), "a" }, ["带落地"] = { landing("a"), "n" } }) do
		gen({ n = native("n", case[1]), a = native("a") }, "n")
		eq("直接连接的节点：" .. name, listed(), case[2])
	end
end

-- 规则集（sing-box）：名称取自文件名，不同的规则集可能同名；本地文件不存在时核心会拒绝整份配置
do
	core = "sing-box"
	local function T(extra, r) return with({ a = native("a"), d = native("d", front("a")), x = native("x"), z = native("z", front("gone")), R1 = with({ [".type"] = "shunt_rules", remarks = "one.test" }, r), R2 = rule("two.test") }, extra) end
	local function sources(conf, domain)
		local list, where = {}, {}
		for _, v in ipairs(conf.route.rule_set or {}) do where[v.tag] = v.url or v.path end
		for _, r in ipairs(conf.route.rules) do for _, tag in ipairs(r.action ~= "resolve" and r.rule_set or {}) do list[#list + 1] = (where[tag] or "未定义"):gsub("^.*example.com/", "") end end
		return table.concat(list, " ")
	end
	local conf = gen(T({ s = shunt({ R1 = "x", R2 = "d" }), R2 = with(rule("two.test"), { domain_list = "rs:remote:https://rs.example.com/b/one.srs" }) },
		{ domain_list = "rs:remote:https://rs.example.com/geosite/one.srs\nrs:remote:https://rs.example.com/geosite/one.srs", ip_list = "rs:remote:https://rs.example.com/geoip/one.srs" }), "s", DNS)
	eq("同名的规则集各自使用", sources(conf), "geosite/one.srs geosite/one.srs geoip/one.srs b/one.srs")
	eq("  没有重复", #conf.route.rule_set, 3)
	-- 本地文件
	local LOCAL = { domain_list = "rs:local:/etc/one.srs" }
	local function check(name, extra, r, exits, log, no_rule_set)
		conf = gen(T(extra, with(with({}, LOCAL), r)), "s", DNS)
		local got = {}
		for _, domain in ipairs({ "one.test", "two.test" }) do got[#got + 1] = route_exit(conf, domain) .. "/" .. dns_exit(conf, domain, "A") end
		eq("本地规则集的文件不存在，" .. name, table.concat(got, " "), exits)
		for _, v in ipairs(conf.route.rule_set or {}) do eq("  不使用不存在的文件", v.type, "inline") end
		eq("  写日志", logged("【one.test】：规则集文件 /etc/one.srs 不存在，因此" .. log), true)
	end
	check("规则走链", { s = shunt({ R1 = "d" }) }, {}, "a>d/a>d a>d/a>d", "可能属于它的全部流量都按这条规则处理")
	check("规则的链断开", { s = shunt({ R1 = "z" }) }, {}, "blackhole/blackhole blackhole/blackhole", "可能属于它的全部流量都按这条规则处理")
	check("规则直连，默认走链", { s = shunt({ R1 = "_direct", default_node = "d" }) }, {}, "a>d/a>d a>d/a>d", "不使用它")
	check("没有链式节点", { s = shunt({ R1 = "x", R2 = "_blackhole" }) }, {}, "direct/direct blackhole/blackhole", "不使用它")
	check("反选规则走链", { s = shunt({ R1 = "d" }) }, { invert = "1" }, "a>d/a>d a>d/a>d", "可能属于它的全部流量都按这条规则处理")
	H.exists["/etc/one.srs"] = true
	conf = gen(T({ s = shunt({ R1 = "d" }) }, LOCAL), "s", DNS)
	eq("本地规则集的文件存在时照常使用", sources(conf) .. " " .. route_exit(conf, "two.test"), "/etc/one.srs direct")
	-- 只生成配置、不运行时，文件可能还没有转换
	H.exists = {}
	conf = gen(T({ s = shunt({ R1 = "d" }) }, LOCAL), "s", with({ no_run = "1" }, DNS))
	eq("  只生成配置时不检查", sources(conf), "/etc/one.srs")
	-- geosite、geoip 先转换成规则集；规则中的文字不能当作命令执行
	local old_finded, old_exec = api.finded_com, api.exec_call
	local command
	api.finded_com = function() return "/usr/bin/geoview" end
	api.exec_call = function(cmd) command = cmd; return 0, "" end
	H.exists = { ["/usr/share/v2ray/geosite.dat"] = true }
	package.loaded["luci.passwall.util_sing-box"] = nil -- 模块会记住 geoview 是否可用
	gen(T({ s = shunt({ R1 = "x" }) }, { domain_list = "geosite:$(id)`id`" }), "s", DNS)
	eq("转换 geosite 时规则名只作为参数", command and command:find("-list '$(id)`id`'", 1, true) ~= nil, true)
	api.finded_com, api.exec_call = old_finded, old_exec
	H.exists, package.loaded["luci.passwall.util_sing-box"] = {}, nil
end

-- 生成的设置要符合核心的格式要求：核心不接受其中一项时，整份配置都无法使用
do
	local function first(node, extra) local conf = gen({ n = node, x = native("x") }, "n", extra); for _, o in ipairs(conf.outbounds) do if o.tag == main_tag(conf) then return o, conf end end end
	core = "xray"
	local PEM = "-----BEGIN CERTIFICATE-----\\nQUJD\\n-----END CERTIFICATE-----"
	local out = first(native("n", { tls = "1", tls_certificate = "1", tls_certificate_pem = PEM }))
	eq("Xray 的自定义证书是数组", H.encode(out.streamSettings.tlsSettings.certificates), '[{"certificate":["-----BEGIN CERTIFICATE-----","QUJD","-----END CERTIFICATE-----"],"usage":"verify"}]')
	local function masque(extra) return with({ type = "Xray", protocol = "masque", address = host("n"), port = "443", remarks = "n", transport = "masque", tls = "1" }, extra) end
	out = first(masque())
	eq("MASQUE 没有其他设置时不写空表", out and out.streamSettings.masqueSettings, nil)
	out = first(masque({ masque_path = "/p" }))
	eq("  有设置时照常写入", out and H.encode(out.streamSettings.masqueSettings), '{"path":"/p"}')
	-- 只填了端口跳跃、地址是 IP 的节点经转发口连接
	local hop = { type = "Xray", protocol = "hysteria2", address = "192.0.2.7", hysteria2_hop = "20000-30000", hysteria2_auth_password = "p", tls = "1", tls_allowInsecure = "1", remarks = "n" }
	local ok, err = pcall(first, hop, { server_host = "127.0.0.1", server_port = "40001" })
	eq("只填端口跳跃的节点经转发口连接", ok or err, true)
	-- 节点自己指定的 DNS
	for _, c in ipairs({ "xray", "sing-box" }) do
		core = c
		for _, case in ipairs({ { "udp", "9.9.9.9", "9.9.9.9", 53 }, { "udp", "9.9.9.9:5353", "9.9.9.9", 5353 }, { "udp", "2001:db8::1", "2001:db8::1", 53 }, { "udp", "[2001:db8::1]:5353", "2001:db8::1", 5353 },
			{ "tcp", "[2001:db8::1]:5353", core == "xray" and "tcp://[2001:db8::1]:5353" or "2001:db8::1", 5353 }, { "tcp", "9.9.9.9", core == "xray" and "tcp://9.9.9.9:53" or "9.9.9.9", 53 } }) do
			local _, conf = first(native("n", { domain_resolver = case[1], domain_resolver_dns = case[2] }))
			local found
			for _, v in ipairs(conf.dns.servers) do
				if type(v) == "table" and (v.server or v.address) and v.tag ~= "direct" and v.address ~= "localhost" then found = (v.server or v.address) .. " " .. (v.server_port or v.port or "") end
			end
			eq(("节点单独使用的 DNS：%s %s"):format(case[1], case[2]), found, case[3] .. " " .. case[4])
		end
		ok, err = pcall(first, native("n", { domain_resolver = "https", domain_resolver_dns = "9.9.9.9" }))
		eq("节点的 DNS 类型与地址不对应时忽略", ok or err, true)
		-- 节点单独使用 DNS，又没有远程 DNS 的分流
		ok, err = pcall(gen, { n = native("n", { domain_resolver = "udp", domain_resolver_dns = "9.9.9.9" }), R1 = rule("one.test"), s = shunt({ R1 = "n" }) }, "s")
		eq("  分流里没有远程 DNS", ok or err, true)
		-- WireGuard 在 sing-box 中是 endpoint，在 Xray 中没有其他传输设置，域名解析的设置同样要写入
		local function resolve(extra)
			local conf = gen({ n = wg("n", extra) }, "n")
			if core == "xray" then
				local sockopt = (conf.outbounds[1].streamSettings or {}).sockopt or {}
				return tostring(sockopt.domainStrategy) .. " " .. tostring(sockopt.mark)
			end
			local resolver = conf.endpoints[1].domain_resolver or {}
			return tostring(resolver.server):gsub("^dns%-node%-.*", "节点的 DNS") .. " " .. tostring(resolver.strategy)
		end
		eq("WireGuard 节点没有指定域名策略", resolve(), core == "xray" and "UseIP 255" or "direct nil")
		eq("  指定了域名策略", resolve({ domain_strategy = core == "xray" and "UseIPv4" or "ipv4_only" }), core == "xray" and "UseIPv4 255" or "direct ipv4_only")
		eq("  指定了 DNS", resolve({ domain_resolver = "udp", domain_resolver_dns = "9.9.9.9" }), core == "xray" and "UseIP 255" or "节点的 DNS nil")
		if core == "xray" then
			-- 从其他协议改过来时留下的传输方式和 TLS 不能写入
			local conf = gen({ n = wg("n", { transport = "ws", ws_host = host("h"), tls = "1", reality = "1", alpn = "h2" }) }, "n")
			eq("  没有其他传输设置", H.encode(conf.outbounds[1].streamSettings), '{"sockopt":{"domainStrategy":"UseIP","mark":255}}')
		end
		eq("  两项都指定", resolve({ domain_resolver = "udp", domain_resolver_dns = "9.9.9.9", domain_strategy = core == "xray" and "UseIPv6" or "ipv6_only" }), core == "xray" and "UseIPv6 255" or "节点的 DNS ipv6_only")
	end
	core = "sing-box"
	for name, case in pairs({ ["单个端口"] = { "8443", '["8443:8443"]' }, ["单个端口和范围"] = { "8443, 9000-9100", '["8443:8443","9000:9100"]' } }) do
		out = first(native("n", { protocol = "hysteria2", hysteria2_hop = case[1], hysteria2_auth_password = "p", tls = "1" }))
		eq("端口跳跃只填" .. name, H.encode(out.server_ports) .. " " .. tostring(out.server_port), case[2] .. " nil")
	end
	-- NaïveProxy 不支持的 TLS 设置（从其他协议改过来时会留下）
	out = first(native("n", { protocol = "naive", username = "u", password = "p", tls = "1", tls_serverName = "sni.example.com", alpn = "h2", utls = "1", fingerprint = "chrome", tls_allowInsecure = "1", tls_disable_sni = "1", cipherSuites = "TLS_AES_128_GCM_SHA256", shadowtls = "1", shadowtls_version = "3", shadowtls_password = "p" }))
	eq("NaïveProxy 只写支持的 TLS 设置", out and out.server .. H.encode(out.tls), host("n") .. '{"disable_sni":false,"enabled":true,"server_name":"sni.example.com"}')
end

-- 纯 IPv6 的 WireGuard 出口先按 IPv6 解析目标域名。走链路的规则只能用它自己的远程 DNS 解析，不能交给默认出口或路由器
do
	core = "sing-box"
	local V6 = { wireguard_local_address = { "2001:db8::2/128" } }
	local function resolver(sections, extra)
		local conf = gen(with({ a = native("a"), e = native("e"), R1 = rule("one.test") }, sections), "s", extra)
		for _, r in ipairs(conf.route.rules) do
			if r.action == "resolve" then
				for _, v in ipairs(conf.dns.servers) do if v.tag == r.server then return v.type == "local" and "系统 DNS" or trace(conf, v.detour) end end
				return "没有这个 DNS：" .. tostring(r.server)
			end
		end
	end
	local function W(extra) return wg("w", with(with({}, V6), extra)) end
	local V6DNS = with(with({}, DNS), { remote_dns_tcp_server = "2001:db8::53" })
	eq("纯 IPv6 WireGuard 带前置", resolver({ w = W(front("a")), s = shunt({ R1 = "w" }) }, V6DNS), "a>w")
	eq("  默认走另一节点", resolver({ w = W(front("a")), s = shunt({ R1 = "w", default_node = "e" }) }, V6DNS), "a>w")
	eq("  远程 DNS 是 IPv4 时也不用默认出口", resolver({ w = W(front("a")), s = shunt({ R1 = "w", default_node = "e" }) }, DNS) .. " " .. tostring(logged("请改用 IPv6 远程 DNS")), "a>w true")
	eq("  Socks 服务里", resolver({ w = W(front("a")), s = shunt({ R1 = "w" }), ["@global[0]"] = { [".type"] = "global", remote_dns = "[2001:db8::53]:53" } }), "a>w")
	eq("  没有链式节点时沿用官方行为", resolver({ w = W(), s = shunt({ R1 = "w", default_node = "e" }) }, DNS), "e")
	eq("  没有链式节点的 Socks 服务改用可用的 DNS", resolver({ w = W(), s = shunt({ R1 = "w" }) }, { direct_dns_udp_server = "223.5.5.5", direct_dns_port = "53" }), "系统 DNS")
end

-- 服务端选用一个节点作出口：节点已不存在，或它自己还要经过其他节点时阻断，不能直连或少经过一跳
for _, c in ipairs({ "xray", "sing-box" }) do
	core = c
	for name, case in pairs({
		["普通节点"] = { { n = native("n") }, "n" },
		["关闭"] = { {}, "direct", false },
		["自定义 Socks"] = { {}, "out", "_socks" },
		["绑定出口网卡的节点"] = { { n = native("n", { chain_proxy = "3", outbound_iface = "eth9" }) }, "n eth9" },
		["节点已不存在"] = { {}, "阻断", nil, "已不存在" },
		["带前置"] = { { n = native("n", front("a")), a = native("a") }, "阻断", nil, "前置或落地" },
		["启用了前置但没有选择"] = { { n = native("n", { chain_proxy = "1" }) }, "阻断", nil, "前置或落地" },
		["带落地"] = { { n = native("n", { chain_proxy = "2", to_node = "a" }), a = native("a") }, "阻断", nil, "前置或落地" },
		["没有选择落地节点"] = { { n = native("n", { chain_proxy = "2" }) }, "n" },
		["不是单个节点"] = { { n = shunt() }, "阻断", nil, "不是单个节点" },
		["选择了网卡但没有填写"] = { {}, "阻断", "_iface", "没有填写网络接口" },
	}) do
		H.load(case[1])
		local server = { [".name"] = "srv", type = TYPE[c], protocol = "vmess", port = "8443", uuid = { UUID }, outbound_node = case[3] or case[3] == nil and "n" or nil, outbound_node_address = "out.example.com", outbound_node_port = "1080" }
		local conf = require("luci.passwall.util_" .. c).gen_config_server(server)
		if dump_dir then
			dumped = dumped + 1
			local f = assert(io.open(("%s/%s-%02d.json"):format(dump_dir, c, dumped), "w"))
			f:write(H.encode(conf))
			f:close()
		end
		local out, rules = conf.outbounds[1], (conf.route or conf.routing).rules
		local settings = out.settings or {}
		local address = out.server or settings.address or (settings.servers and settings.servers[1].address) or (settings.vnext and settings.vnext[1].address) or out.tag
		local iface = out.bind_interface or ((out.streamSettings or {}).sockopt or {}).interface
		local blocked = out.protocol == "blackhole" or #rules == 2 and H.encode(rules[2]) == '{"action":"reject"}'
		eq("服务端的出口：" .. name, blocked and "阻断" or address:gsub("%.example%.com$", "") .. (iface and " " .. iface or ""), case[2])
		-- 真实的启动脚本：把原因写进服务端自己的日志
		local logs = {}
		H.load(with({ ["@global[0]"] = { [".type"] = "global", enable = "1" }, srv = with(server, { [".type"] = "server", enable = "1", remarks = "SRV" }) }, case[1]))
		setfenv(assert(loadfile("luci-app-passwall/luasrc/passwall/server_app.lua")), setmetatable({ arg = { "start" },
			io = { open = function(path) return { write = function(_, text) if path:find("%.log$") then logs[#logs + 1] = text end end, close = function() end } end } }, { __index = _G }))()
		logs = table.concat(logs)
		eq("  生成配置并运行", logs:find("SRV 生成配置文件并运行", 1, true) ~= nil, true)
		eq("  日志写明原因", logs:find("已阻断", 1, true) and logs:find(case[4] or "没有原因", 1, true) ~= nil, case[4] and true or nil)
	end
	-- 这两种节点在 sing-box 中另有一层
	local is_xray, eth9 = core == "xray", { chain_proxy = "3", outbound_iface = "eth9" }
	for name, case in pairs({
		["WireGuard"] = { wg("n"), "n" },
		["WireGuard 绑定出口网卡"] = { wg("n", eth9), is_xray and "n@eth9" or "n < -@eth9" },
		["ShadowTLS"] = not is_xray and { native("n", STLS), "- < n" } or nil,
		["ShadowTLS 绑定出口网卡"] = not is_xray and { native("n", with(with({}, eth9), STLS)), "- < n@eth9" } or nil,
	}) do
		H.load({ n = case[1] })
		local conf = require("luci.passwall.util_" .. c).gen_config_server({ [".name"] = "srv", type = TYPE[c], protocol = "vmess", port = "8443", uuid = { UUID }, outbound_node = "n" })
		if dump_dir then
			dumped = dumped + 1
			local f = assert(io.open(("%s/%s-%02d.json"):format(dump_dir, c, dumped), "w"))
			f:write(H.encode(conf))
			f:close()
		end
		eq("服务端的出口：" .. name, dials(conf, is_xray and conf.outbounds[1].tag or conf.route.final), case[2])
		for _, o in ipairs(conf.outbounds) do if o.type == "wireguard" then eq("  不使用已移除的写法", o.type, "endpoint") end end
	end
end

-- 真实的服务端启动脚本：返回按顺序执行的命令
local function run_servers(sections, action)
	H.load(sections)
	H.calls = {}
	setfenv(assert(loadfile("luci-app-passwall/luasrc/passwall/server_app.lua")), setmetatable({ arg = { action or "start" },
		io = { open = function() return { write = function() end, close = function() end } end } }, { __index = _G }))()
	return H.calls
end
local function find_call(calls, text)
	for i, cmd in ipairs(calls) do if cmd:find(text, 1, true) then return i, cmd end end
	return nil
end
local CLEAN = "pgrep -f '^/tmp/etc/passwall_server/bin/' | xargs -r kill -9"
local ENABLED = { [".type"] = "global", enable = "1" }
local socks = { [".type"] = "server", enable = "1", remarks = "S", type = "Socks", port = "1080", auth = "1", user = "u1" }
local person = { [".type"] = "user", username = "me", password = "a b;$(id)'c" }
local calls = run_servers({ ["@global[0]"] = ENABLED, srv = socks, u1 = person })
local start_at, command = find_call(calls, "/microsocks_srv -i")
eq("启动前先结束上次留下的服务端进程", (find_call(calls, CLEAN) or 99) < (start_at or 0), true)
eq("用户名和密码作为一个参数传入", command and command:find("-u " .. api.util.shellquote("me") .. " -P " .. api.util.shellquote(person.password), 1, true) ~= nil, true)
calls = run_servers({ ["@global[0]"] = { [".type"] = "global", enable = "0" }, srv = socks, u1 = person })
eq("总开关关闭时也结束留下的进程，且不启动", tostring(find_call(calls, CLEAN) ~= nil) .. tostring(find_call(calls, "/microsocks_srv -i")), "truenil")
eq("停止时结束进程", find_call(run_servers({}, "stop"), CLEAN) ~= nil, true)
-- 一个服务端的设置不完整，不能让其他服务端都启动不了
for name, broken in pairs({
	["Trojan 没有用户但设置了回落"] = { protocol = "trojan", fallback = "1", fallback_list = { "80" } },
	["VLESS 开启回落但没有填写"] = { protocol = "vless", fallback = "1", users = { "u1" } },
	["Hysteria2 混淆没有密码"] = { protocol = "hysteria2", hysteria2_obfs_type = "gecko" },
	["Hysteria 没有填写带宽"] = { type = "sing-box", protocol = "hysteria" },
	["自定义配置不是 JSON"] = { custom = "1", config_str = "eA==" },
	["没有端口"] = { type = "Socks", port = false },
	["没有备注"] = { protocol = "vmess", remarks = false },
}) do
	local first = with({ [".type"] = "server", enable = "1", remarks = "A", type = "Xray", port = "8443", firewall_allow = "1" }, broken)
	for key, value in pairs(first) do if value == false then first[key] = nil end end
	local ok, result = pcall(run_servers, { ["@global[0]"] = ENABLED, a = first, srv = socks, u1 = person })
	eq(name .. "：其他服务端照常启动", ok and find_call(result, "/microsocks_srv -i") ~= nil or result, true)
end
-- 启用了认证但用户已不存在或不完整时不启动，不能变成不需要密码
for name, user in pairs({ ["已删除"] = false, ["没有密码"] = { [".type"] = "user", username = "me" }, ["没有用户名"] = { [".type"] = "user", password = "p" } }) do
	local result = run_servers({ ["@global[0]"] = ENABLED, srv = socks, u1 = user or nil, srv2 = with(with({}, socks), { auth = "0" }) })
	eq("Socks 服务端的用户" .. name .. "：不启动", find_call(result, "/microsocks_srv -i"), nil)
	eq("  没有启用认证的照常启动", find_call(result, "/microsocks_srv2 -i") ~= nil, true)
end
for name, server in pairs({ ["Xray Socks"] = { type = "Xray", protocol = "socks" }, ["Xray HTTP"] = { type = "Xray", protocol = "http" }, ["sing-box Mixed"] = { type = "sing-box", protocol = "mixed" } }) do
	local first = with({ [".type"] = "server", enable = "1", remarks = "A", port = "8443", users = { "gone" } }, server)
	local bin = (server.type == "Xray" and "xray" or "sing-box") .. " run -c /tmp/etc/passwall_server/"
	eq(name .. " 服务端的用户都不存在：不启动", find_call(run_servers({ ["@global[0]"] = ENABLED, srv = first }), bin), nil)
	eq("  没有选择用户时照常启动", find_call(run_servers({ ["@global[0]"] = ENABLED, srv = with(with({}, first), { users = {} }) }), bin) ~= nil, true)
end
-- 在页面上删除用户：选用他的服务端不能变成不需要密码。执行页面真实的删除代码，再执行真实的启动脚本
local function is_started(calls)
	for _, cmd in ipairs(calls) do if cmd:find("^/tmp/etc/passwall_server/bin/") then return "启动" end end
	return "不启动"
end
do
	local file = assert(io.open("luci-app-passwall/luasrc/model/cbi/passwall/server/index.lua"))
	local code = file:read("*a"); file:close()
	code = "local s_user = { sectiontype = 'user' }\n" .. assert(code:match("\n(s_user%.remove = function.-\nend)\n")) .. "\nreturn s_user"
	local m = { foreach = function(_, t, f) api.uci_foreach_s(t, f) end, set = function(_, ...) return api.uci_set_s(...) end, del = function(_, ...) return api.uci_del_s(...) end }
	function m:get(id, option) return option and api.uci_get_s(id, option) or not option and api.uci_get_s(id) or nil end
	package.loaded["luci.dispatcher"] = { build_url = function() return "" end }
	local s_user = setfenv(assert(loadstring(code)), setmetatable({ m = m, api = api, luci = { http = { redirect = function() end } } }, { __index = _G }))()
	local two = with(with({}, person), { username = "you" })
	-- 返回删除 u1 之后选用的用户，以及是否启动
	local function remove(server, others)
		H.load(with({ ["@global[0]"] = ENABLED, srv = with({ [".type"] = "server", enable = "1", remarks = "A", port = "8443" }, server), u1 = person }, others))
		s_user:remove("u1")
		local srv = api.uci_get_s("srv")
		return tostring(type(srv.users) == "table" and table.concat(srv.users, ",") or srv.users or srv.user) .. " " .. is_started(run_servers({ ["@global[0]"] = ENABLED, srv = srv, u2 = api.uci_get_s("u2") }))
	end
	for name, server in pairs({
		["Socks"] = { type = "Socks", auth = "1" }, ["SS-Rust"] = { type = "SS-Rust", method = "aes-256-gcm" }, ["SSR"] = { type = "SSR", method = "aes-256-cfb", protocol = "origin" },
	}) do eq("删除用户：" .. name .. " 服务端", remove(with({ user = "u1" }, server)), "u1 不启动") end
	for name, server in pairs({
		["Xray Socks"] = { type = "Xray", protocol = "socks" }, ["Xray HTTP"] = { type = "Xray", protocol = "http" }, ["Xray VMess"] = { type = "Xray", protocol = "vmess" }, ["sing-box Mixed"] = { type = "sing-box", protocol = "mixed" },
		["sing-box Naive"] = { type = "sing-box", protocol = "naive" }, ["Hysteria2"] = { type = "Hysteria2", hysteria2_auth_password = "old" },
	}) do
		eq("删除唯一的用户：" .. name .. " 服务端", remove(with({ users = { "u1" } }, server)), "u1 不启动")
		eq("  还有其他用户", remove(with({ users = { "u1", "u2" } }, server), { u2 = with({ uuid = UUID }, two) }), "u2 启动")
		eq("  其余的用户早已不存在", remove(with({ users = { "u1", "gone" } }, server)), "u1,gone 不启动")
		eq("  手工写成单个值", remove(with({ users = "u1" }, server)), "u1 不启动")
	end
	eq("删除用户：没有用到他的服务端", remove({ type = "Xray", protocol = "socks", users = { "u2" } }, { u2 = two }) .. "," .. remove({ type = "Xray", protocol = "socks" }), "u2 启动,nil 启动")
end
-- 旧版本删除用户时已把 user 清空：SS-Rust 和 SSR 不能改用空密码；不加密的方式本来就不用密码
local parse = api.jsonc.parse
api.jsonc.parse = function() return {} end
for name, case in pairs({
	["SS-Rust 的用户已清空"] = { { type = "SS-Rust", method = "aes-256-gcm", user = "" }, "不启动" }, ["SS-Rust 没有选择用户"] = { { type = "SS-Rust", method = "2022-blake3-aes-128-gcm" }, "不启动" },
	["SS-Rust 的用户没有密码"] = { { type = "SS-Rust", method = "aes-256-gcm", user = "u2" }, "不启动" }, ["SSR 的用户已清空"] = { { type = "SSR", method = "chacha20", user = "" }, "不启动" },
	["SS-Rust 不加密"] = { { type = "SS-Rust", method = "none" }, "启动" }, ["SS-Rust 的用户正常"] = { { type = "SS-Rust", method = "aes-256-gcm", user = "u1" }, "启动" },
	["SSR 的用户正常"] = { { type = "SSR", method = "chacha20", user = "u1" }, "启动" }, ["SS-Rust 自定义配置"] = { { type = "SS-Rust", custom = "1", config_str = "e30=" }, "启动" },
	["没有密码的用户不算"] = { { type = "Xray", protocol = "http", users = { "u2" } }, "不启动" }, ["VMess 的用户只有 UUID"] = { { type = "Xray", protocol = "vmess", users = { "u3" } }, "启动" },
	["转发不用用户"] = { { type = "Xray", protocol = "tunnel", users = { "gone" } }, "启动" }, ["没有启用认证时不看用户"] = { { type = "Socks", auth = "0", users = { "gone" }, user = "gone" }, "启动" },
}) do
	eq("服务端的用户：" .. name, is_started(run_servers({ ["@global[0]"] = ENABLED, srv = with({ [".type"] = "server", enable = "1", remarks = "A", port = "8443" }, case[1]), u1 = person, u2 = { [".type"] = "user", username = "me" }, u3 = { [".type"] = "user", username = "me", uuid = UUID } })), case[2])
end
api.jsonc.parse = parse
-- sing-box 转发服务端：同时转发 TCP 和 UDP 时不能写 network，否则 sing-box 拒绝启动
for value, want in pairs({ ["tcp,udp"] = "没有", tcp = '"tcp"', udp = '"udp"' }) do
	H.load({})
	local conf = require("luci.passwall.util_sing-box").gen_config_server({ [".name"] = "srv", type = "sing-box", protocol = "direct", port = "8443", d_protocol = value, d_address = "192.0.2.9", d_port = "53" })
	eq("sing-box 转发协议 " .. value, H.encode(conf.inbounds[1].network or "没有"):gsub('^"没有"$', "没有"), want)
end
-- 只填必填项的服务端也要能启动：空表会写成数组，核心不接受。这里的各个配置同样导出，由真实核心检查
do
	local function inbound(server)
		H.load({ u1 = with({ uuid = UUID }, person) })
		local conf = require("luci.passwall.util_" .. (server.type == "Xray" and "xray" or "sing-box")).gen_config_server(with({ [".name"] = "srv", port = "8443", users = { "u1" } }, server))
		dump(server.type == "Xray" and "xray" or "sing-box", H.encode(conf))
		return conf.inbounds[1]
	end
	local function masque(path) return inbound({ type = "Xray", protocol = "masque", masque_path = path, masque_address = { "192.0.2.1/24" }, tls_certificateFile = "/etc/ssl/a.crt", tls_keyFile = "/etc/ssl/a.key" }) end
	eq("Xray MASQUE 服务端没有填写路径", masque("").streamSettings.masqueSettings, nil)
	eq("  填写了路径", H.encode(masque("/x").streamSettings.masqueSettings), '{"path":"/x"}')
	for _, transport in ipairs({ "raw", "mkcp", "ws", "grpc", "httpupgrade", "xhttp" }) do
		local stream = inbound({ type = "Xray", protocol = "vmess", transport = transport, tcp_guise = "none", mkcp_guise = "none" }).streamSettings
		eq("Xray 服务端只选了传输方式 " .. transport, stream.method .. " " .. (H.encode(stream):match('"%w+Settings":%[%]') or "没有空表"), transport .. " 没有空表")
	end
	eq("  没有选择伪装", H.encode(inbound({ type = "Xray", protocol = "vmess", transport = "raw" }).streamSettings.rawSettings), '{"header":{"type":"none"}}')
	eq("  WebSocket 没有填写路径时使用默认值", H.encode(inbound({ type = "Xray", protocol = "vmess", transport = "ws" }).streamSettings.wsSettings), '{"path":"/"}')
	for _, transport in ipairs({ "tcp", "ws", "http", "httpupgrade", "grpc" }) do
		eq("sing-box 服务端只选了传输方式 " .. transport, inbound({ type = "sing-box", protocol = "vmess", transport = transport }).type, "vmess")
	end
	-- mKCP 自己要用这个 UDP 端口，Shadowsocks 不能再监听它，否则客户端连不上
	for _, t in ipairs({ { "mkcp", "tcp,udp", "tcp" }, { "mkcp", nil, "tcp" }, { "mkcp", "tcp", "tcp" }, { "mkcp", "udp", "udp" }, { "ws", "tcp,udp", "tcp,udp" }, { "raw", nil, "tcp,udp" } }) do
		eq("  Shadowsocks 经 " .. t[1] .. "，选择 " .. tostring(t[2]), inbound({ type = "Xray", protocol = "shadowsocks", method = "aes-256-gcm", transport = t[1], ss_network = t[2] }).settings.network, t[3])
	end
	-- 这些协议固定使用 TLS，页面没有 TLS 开关，ECH 同样要写入；AnyTLS 关闭 TLS 时不能留下没有证书的 TLS 设置，否则无法启动
	local function server_tls(extra)
		H.load({ u1 = with({ uuid = UUID }, person) })
		return require("luci.passwall.util_sing-box").gen_config_server(with({ [".name"] = "srv", type = "sing-box", port = "8443", users = { "u1" }, tls_certificateFile = "/etc/ssl/a.crt", tls_keyFile = "/etc/ssl/a.key",
			hysteria_up_mbps = "10", hysteria_down_mbps = "10" }, extra)).inbounds[1].tls
	end
	for _, protocol in ipairs({ "naive", "hysteria", "tuic", "hysteria2", "trojan", "anytls" }) do
		local tls = (protocol == "trojan" or protocol == "anytls") and "1" or nil
		eq("sing-box " .. protocol .. " 服务端的 ECH", H.encode(server_tls({ protocol = protocol, tls = tls, ech = "1", ech_key = "K1\\nK2" }).ech or "没有"), '{"enabled":true,"key":["K1","K2"]}')
		eq("  没有开启 ECH", server_tls({ protocol = protocol, tls = tls, ech = "0" }).ech, nil)
		if tls then eq("  关闭 TLS", server_tls({ protocol = protocol, tls = "0" }), nil) end
	end
	-- 服务端的直连出站没有其他设置，核心不允许指向它，否则无法向 realm 服务器注册
	H.load({ u1 = person })
	eq("sing-box Hysteria2 服务端的 realm", H.encode(require("luci.passwall.util_sing-box").gen_config_server({ [".name"] = "srv", type = "sing-box", protocol = "hysteria2", port = "8443", users = { "u1" }, hysteria2_realms = "1", hysteria2_realm_url = "realm://t@realm.example.com/a", hysteria2_realm_stun = { "192.0.2.3:3478" } }).inbounds[1].realm),
		'{"realm_id":"a","server_url":"https://realm.example.com","stun_domain_resolver":"direct","stun_servers":["192.0.2.3:3478"],"token":"t"}')
	-- 出口节点自己指定的 DNS：sing-box 找不到它就无法启动，Xray 则会改用系统的 DNS。各个服务端在同一个进程中生成，不能混入其他服务端的 DNS
	for _, c in ipairs({ "xray", "sing-box" }) do
		core = c
		local function server_dns(node)
			H.load({ u1 = with({ uuid = UUID }, person), n = node })
			local conf = require("luci.passwall.util_" .. c).gen_config_server({ [".name"] = "srv", type = TYPE[c], protocol = "socks", port = "8443", users = { "u1" }, outbound_node = "n" })
			dump(c, H.encode(conf))
			local list, tag = {}
			for _, server in ipairs(conf.dns and conf.dns.servers or {}) do
				if type(server) == "table" and tostring(server.tag):find("^dns%-node%-") then
					list[#list + 1] = (server.server or server.address) .. ":" .. (server.server_port or server.port)
					tag = server.tag
				end
			end
			if c == "sing-box" then
				local out = conf.outbounds[1].type == "direct" and conf.endpoints[1] or conf.outbounds[1]
				list[#list + 1] = out.domain_resolver.server == tag and "节点使用" or out.domain_resolver.server
			elseif tag then
				-- 查询不能再经过这个节点自己，也不能被禁止访问内网的规则拦下
				local out
				for _, rule in ipairs(conf.routing.rules) do
					if rule.ip then break end
					if rule.inboundTag and rule.inboundTag[1] == tag then out = rule.outboundTag end
				end
				list[#list + 1] = out or "没有规则"
			end
			return table.concat(list, " ")
		end
		local own = { domain_resolver = "udp", domain_resolver_dns = "9.9.9.9:5353" }
		local used = c == "sing-box" and "节点使用" or "direct"
		eq("服务端的出口节点指定了 DNS", server_dns(native("n", own)), "9.9.9.9:5353 " .. used)
		eq("  WireGuard", server_dns(wg("n", own)), "9.9.9.9:5353 " .. used)
		eq("  DNS 的地址是域名", server_dns(native("n", { domain_resolver = "https", domain_resolver_dns_https = "https://dns.example.net/dns-query" })), (c == "sing-box" and "dns.example.net" or "https://dns.example.net/dns-query") .. ":443 " .. used)
		eq("  后一个服务端没有指定", server_dns(native("n")), c == "sing-box" and "direct" or "")
		if c == "sing-box" then
			-- 查询 ECH 配置也会增加 DNS。有多个 DNS 时必须写明默认使用哪一个，否则无法启动
			eq("  出口节点要查询 ECH 配置", server_dns(native("n", { tls = "1", ech = "1" })), "ech-dns")
			eq("  默认使用的 DNS", H.encode(require("luci.passwall.util_sing-box").gen_config_server({ [".name"] = "srv", type = "sing-box", protocol = "direct", port = "8443" }).route.default_domain_resolver or "没有"), '{"server":"direct"}')
		end
	end
	-- 有多个用户的 Shadowsocks：Xray 要求每个用户写明加密方式，2022 系列则不能写
	local function shadowsocks(method, password)
		person.password = password
		return H.encode(inbound({ type = "Xray", protocol = "shadowsocks", transport = "raw", tcp_guise = "none", method = method, ss_password = password }).settings.users[1].method or "没有")
	end
	local password = person.password
	eq("Xray Shadowsocks 服务端的用户", shadowsocks("aes-256-gcm", "p") .. shadowsocks("chacha20-poly1305", "p"), '"aes-256-gcm""chacha20-poly1305"')
	eq("  2022 系列", shadowsocks("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA=="), '"没有"')
	person.password = password
end
-- Hysteria2 服务端：旧版本只有一个密码，没有用户。继续使用原来的密码，客户端不用改
local function hy2_auth(server) H.load({ u1 = person }); return H.encode(require("luci.passwall.util_hysteria2").gen_config_server(with(server, { port = "8443" })).auth or "没有") end
eq("Hysteria2 服务端沿用旧版本的密码", hy2_auth({ hysteria2_auth_password = "old" }), '{"password":"old","type":"password"}')
eq("  选择了用户时不再使用", hy2_auth({ hysteria2_auth_password = "old", users = { "u1" } }), H.encode({ type = "userpass", userpass = { me = person.password } }))
eq("  都没有时不变", hy2_auth({}), '"没有"')

-- 把 Socks 节点转成本地的 Socks、HTTP 入口。只装了 Xray 时，Socks 节点的 Socks 服务和 SSR、NaiveProxy 的 HTTP 端口都靠它。
-- 已移除的写法核心会拒绝，导出后由真实核心检查
for _, c in ipairs({ "xray", "sing-box" }) do
	for name, user in pairs({ ["有用户名"] = "u", ["没有用户名"] = "" }) do
		H.load({})
		local conf = H.run("util_" .. c, { local_socks_address = "127.0.0.1", local_socks_port = "1070", local_http_address = "127.0.0.1", local_http_port = "1071",
			server_proto = "socks", server_address = host("a"), server_port = "1080", server_username = user, server_password = user }, "gen_proto_config")
		if dump_dir then
			dumped = dumped + 1
			local f = assert(io.open(("%s/%s-%02d.json"):format(dump_dir, c, dumped), "w"))
			f:write(H.encode(conf))
			f:close()
		end
		local out = conf.outbounds[1]
		local server = out.settings or out
		eq(c .. " 协议转换，" .. name .. "：两个入口", #conf.inbounds, 2)
		eq("  连接上游", ("%s:%s"):format(server.address or server.server or "没有", server.port or server.server_port or "没有"), host("a") .. ":1080")
		eq("  带上用户名", server.user or server.username or "", user)
	end
end

-- SS 插件由核心执行一个脚本来启动。插件名可能来自订阅，只能作为命令名，不能带入其他命令
do
	local dir = os.tmpname()
	os.remove(dir)
	os.execute("mkdir -p " .. dir)
	local script, mark = dir .. "/n_plugin.sh", dir .. "/mark"
	local function run(plugin)
		H.load({ n = { type = "SS-Rust", address = host("n"), port = "443", method = "aes-128-gcm", password = "p", plugin = plugin, plugin_opts = "obfs=http" } })
		local sys = require "luci.sys"
		local old_parse, old_call = api.jsonc.parse, sys.call
		api.jsonc.parse = function() return { node = "n", local_socks_port = "1070", plugin_sh = script } end
		sys.call = function(cmd) return os.execute(cmd) end
		setfenv(assert(loadfile("luci-app-passwall/luasrc/passwall/util_shadowsocks.lua")), setmetatable({ arg = { "gen_config", "{}" }, print = function() end, module = function() end, luci = { sys = sys } }, { __index = _G }))()
		api.jsonc.parse, sys.call = old_parse, old_call
		os.execute(("cd %s && PLUGIN_DIR=%s sh -c '. ./n_plugin.sh' sh 'a b' >/dev/null 2>&1"):format(dir, dir))
	end
	local function read(path) local f = io.open(path); local text = f and f:read("*a"); if f then f:close() end return text end
	local f = io.open(dir .. "/obfs-local", "w"); f:write(('#!/bin/sh\necho "$#:$1:$SS_PLUGIN_OPTIONS" > %s\n'):format(mark)); f:close()
	os.execute("chmod +x " .. dir .. "/obfs-local")
	run(dir .. "/obfs-local")
	eq("SS 插件照常启动，参数原样传入", read(mark), "1:a b:\n")
	os.remove(mark)
	for name, plugin in pairs({ ["分号"] = "obfs-local;touch mark #", ["命令替换"] = "$(touch mark)", ["反引号"] = "`touch mark`", ["换行"] = "x\ntouch mark\n", ["引号"] = "x'; touch mark; '" }) do
		run(plugin)
		eq("SS 插件名中的" .. name .. "不会执行", read(mark), nil)
		os.remove(mark)
	end
	for _, name in ipairs({ "n_plugin.sh", "n_plugin.pid", "obfs-local" }) do os.remove(dir .. "/" .. name) end
	os.remove(dir)
end

print(("gen_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
