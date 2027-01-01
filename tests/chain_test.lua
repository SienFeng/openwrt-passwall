-- 用法：在仓库根目录执行 lua5.1 tests/chain_test.lua
package.preload["luci.passwall.chain"] = assert(loadfile("luci-app-passwall/luasrc/passwall/chain.lua"))
local chain = require "luci.passwall.chain"

local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then
		failed = failed + 1
		print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want)))
	end
end
local function nodes(t)
	for id, n in pairs(t) do
		n[".name"] = id
		n[".type"] = n[".type"] or "nodes"
	end
	return function(id) return t[id] end
end
local function N(front, extra)
	local n = { type = "Xray", protocol = "vmess", chain_proxy = front and "1" or nil, preproxy_node = front }
	for k, v in pairs(extra or {}) do n[k] = v end
	return n
end
local function check(id, get, opts)
	local ok, err, ids = chain.check(id, get, opts)
	if ok then return "ok" end
	return err .. ":" .. table.concat(ids, ",")
end
local function members(n) return n.balancing_node end

local get = nodes({ a = N(), b = N("a"), c = N("b"), d = N("c") })
eq("单节点", check("a", get), "ok")
eq("四层", check("d", get), "ok")
eq("路径：最前一跳在首位", table.concat(chain.path("d", get), ">"), "a>b>c>d")
eq("路径：规则级前置替换节点自己的前置", table.concat(chain.path("d", get, "b"), ">"), "a>b>d")

eq("前置缺失", check("b", nodes({ b = N("x") })), "missing:x,b")
eq("深层前置缺失", check("c", nodes({ b = N("x"), c = N("b") })), "missing:x,b,c")
eq("自环", check("a", nodes({ a = N("a") })), "loop:a,a")
eq("互环", check("a", nodes({ a = N("b"), b = N("a") })), "loop:a,b,a")
eq("规则级前置避开原有循环", check("a", nodes({ a = N("b"), b = N("a"), c = N() }), { front = "c" }), "ok")
eq("规则级前置形成循环", check("a", nodes({ a = N(), b = N("a") }), { front = "b" }), "loop:a,b,a")
eq("规则级前置缺失", check("a", nodes({ a = N() }), { front = "x" }), "missing:x,a")

local grp = nodes({ a = N("g"), b = N(), g = N(nil, { protocol = "_balancing", balancing_node = { "b", "a" } }) })
eq("经组成员成环", check("a", grp, { members = members }), "loop:a,g,a")
eq("组本身可用", check("g", grp, { members = members }), "ok")
eq("组内健康成员可用", check("b", grp, { members = members }), "ok")
eq("组成员缺失不影响使用该组的节点", check("a", nodes({ a = N("g"), g = N(nil, { protocol = "_balancing", balancing_node = { "gone" } }) }), { members = members }), "ok")
eq("经嵌套组和多层前置成环", check("a", nodes({ a = N("g"), b = N("a"), g = N(nil, { protocol = "_urltest", balancing_node = { "h" } }), h = N(nil, { protocol = "_balancing", balancing_node = { "b" } }) }), { members = members }), "loop:a,g,a")
eq("经 Socks 服务成环", check("a", nodes({ a = N("s"), s = { [".type"] = "socks", node = "a" } })), "loop:a,s,a")
eq("前置为正常 Socks 服务", check("a", nodes({ a = N("s"), b = N(), s = { [".type"] = "socks", node = "b" } })), "ok")

eq("前置为空字符串视为缺失", check("a", nodes({ a = N("") })), "missing:,a")
eq("chain_proxy 关闭时忽略残留前置", chain.front_id({ chain_proxy = "", preproxy_node = "b" }), nil)
eq("落地模式没有前置", chain.front_id({ chain_proxy = "2", preproxy_node = "b" }), nil)
eq("Realms 的前置不能忽略，能否连接由生成器判断", chain.front_id({ chain_proxy = "1", preproxy_node = "b", hysteria2_realms = "1" }), "b")

for _, t in ipairs({ "SS-Rust", "SSR", "Hysteria2", "Naiveproxy" }) do eq("外部类型 " .. t, chain.is_external({ type = t }), true) end
for _, t in ipairs({ "Xray", "sing-box", "Socks" }) do eq("非外部类型 " .. t, chain.is_external({ type = t }), false) end

eq("转发端口：普通", chain.relay_port({ port = "443" }), 443)
eq("转发端口：端口跳跃", chain.relay_port({ hysteria2_hop = "20000:30000,40000" }), 20000)
eq("转发端口：无端口", chain.relay_port({}), nil)
eq("转发端口：超出范围", chain.relay_port({ port = "70000" }), nil)
eq("转发端口：0", chain.relay_port({ port = "0" }), nil)

-- 按组批量添加的负载均衡，后备节点也要参与循环检查
local batch = { protocol = "_balancing", node_add_mode = "batch", fallback_node = "b" }
local batch_opts = { members = function(n) return chain.members(n, function() return { "x" } end) end }
eq("批量组成员含后备节点", table.concat(batch_opts.members(batch), ","), "x,b")
eq("批量组后备节点成环", check("b", nodes({ g = batch, x = N(), b = N("g") }), batch_opts), "loop:b,g,b")

-- Socks 服务使用的分流节点、自动切换的后备节点也要参与循环检查
local sections
local opts = { members = function(n)
	if n[".type"] == "socks" then return n.backup or {} end
	return chain.members(n, function() return {} end, function() return { "R1", "R2" } end, function(id) return sections[id] end)
end }
local function via_shunt(shunt, extra, front)
	local t = { a = N("s"), b = N("a"), c = N(), s = { [".type"] = "socks", node = "g" }, g = N(nil, { protocol = "_shunt" }) }
	for k, v in pairs(shunt) do t.g[k] = v end
	for k, v in pairs(extra or {}) do t[k] = v end
	sections = t
	return check("a", nodes(t), { members = opts.members, front = front })
end
eq("分流的默认节点是本节点", via_shunt({ default_node = "a" }), "loop:a,g,s,a")
eq("分流的规则目标是本节点", via_shunt({ default_node = "c", R2 = "a" }), "loop:a,g,s,a")
eq("分流的规则目标以本节点为前置", via_shunt({ default_node = "c", R1 = "b" }), "loop:a,g,s,a")
eq("分流的规则级前置用到本节点", via_shunt({ R1 = "c", R1_proxy_tag = "b" }), "loop:a,g,s,a")
eq("分流的默认前置用到本节点", via_shunt({ default_node = "c", default_proxy_tag = "a" }), "loop:a,g,s,a")
eq("分流里的组含本节点", via_shunt({ default_node = "h" }, { h = N(nil, { protocol = "_balancing", balancing_node = { "c" }, fallback_node = "a" }) }), "loop:a,g,s,a")
eq("分流只用到其他节点", via_shunt({ default_node = "_direct", R1 = "c", R2 = "_blackhole" }), "ok")
eq("分流的目标或前置已删除", via_shunt({ default_node = "gone", R1 = "c", R1_proxy_tag = "gone" }), "ok")
eq("目标已删除的规则没有流量", via_shunt({ default_node = "gone", default_proxy_tag = "a", R1 = "gone", R1_proxy_tag = "b" }), "ok")
eq("分流的规则级前置替换了目标自己的前置", via_shunt({ default_node = "c", R1 = "b", R1_proxy_tag = "c", R2 = "a", R2_proxy_tag = "c" }), "ok")
eq("前置与目标相同时不算规则级前置", via_shunt({ R1 = "b", R1_proxy_tag = "b" }), "loop:a,g,s,a")
eq("规则级前置为空时不算设置", via_shunt({ R1 = "b", R1_proxy_tag = "" }), "loop:a,g,s,a")
local group = { h = N(nil, { protocol = "_balancing", balancing_node = { "a" } }) }
eq("目标是分组又设了前置的规则会被阻断，没有流量", via_shunt({ default_node = "h", default_proxy_tag = "a", R1 = "h", R1_proxy_tag = "b" }, group), "ok")
eq("目标是分组、前置与目标相同时不算设置", via_shunt({ R1 = "h", R1_proxy_tag = "h" }, group), "loop:a,g,s,a")
eq("目标是 Socks 服务又设了前置的规则会被阻断，没有流量", via_shunt({ default_node = "h", default_proxy_tag = "a", R1 = "h", R1_proxy_tag = "b" }, { h = { [".type"] = "socks", node = "a" } }), "ok")
eq("规则级前置只对本条规则生效", via_shunt({ default_node = "a" }, { a = N() }, "s"), "ok")
eq("从别处回到本节点时走它自己的前置", via_shunt({ default_node = "a" }, nil, "s"), "loop:s,g,s,a")

local function via_backup(backup, extra)
	local t = { a = N("s"), b = N("a"), c = N(), s = { [".type"] = "socks", node = "c", backup = backup } }
	for k, v in pairs(extra or {}) do t[k] = v end
	return check("a", nodes(t), opts)
end
eq("自动切换的后备含本节点", via_backup({ "c", "a" }), "loop:a,s,a")
eq("自动切换的后备以本节点为前置", via_backup({ "b" }), "loop:a,s,a")
eq("自动切换的后备与本节点无关", via_backup({ "c", "gone" }), "ok")
eq("未启用自动切换", via_backup(nil), "ok")
-- 服务的主节点不可用时会切换到后备节点，有一个可用就不算断开
local bad = { c = N("gone") }
eq("服务的主节点缺前置，没有后备", via_backup(nil, bad), "missing:gone,c,s,a")
eq("服务的主节点缺前置，后备可用", via_backup({ "x", "y" }, { c = N("gone"), x = N("gone"), y = N("z"), z = N() }), "ok")
eq("服务的主节点缺前置，后备也都缺", via_backup({ "x", "gone" }, { c = N("gone"), x = N("gone") }), "missing:gone,c,s,a")
eq("服务的主节点缺前置，后备绕回本节点", via_backup({ "x", "b" }, { c = N("gone"), x = N() }), "loop:a,s,a")
eq("服务的主节点自己成环，后备可用", via_backup({ "x" }, { c = N("d"), d = N("c"), x = N() }), "ok")
eq("服务的主节点自己成环，没有后备", via_backup(nil, { c = N("d"), d = N("c") }), "loop:c,d,c,s,a")
eq("服务的主节点以本节点为前置", via_backup({ "x" }, { c = N("a"), x = N() }), "loop:a,c,s,a")
eq("服务的主节点已删除，没有后备", check("a", nodes({ a = N("s"), s = { [".type"] = "socks", node = "gone" } }), opts), "missing:gone,s,a")
eq("服务的主节点已删除，后备可用", check("a", nodes({ a = N("s"), c = N(), s = { [".type"] = "socks", node = "gone", backup = { "c" } } }), opts), "ok")
eq("服务没有选择节点时不会启动", check("a", nodes({ a = N("s"), c = N(), s = { [".type"] = "socks", backup = { "c" } } }), opts), "missing:,s,a")
eq("后备又经另一个服务，那个服务的主节点不可用", via_backup({ "x" }, { c = N("gone"), x = N("s2"), s2 = { [".type"] = "socks", node = "c", backup = { "y" } }, y = N() }), "ok")
eq("前置链更深处的 Socks 服务", check("d", nodes({ d = N("a"), a = N("s"), s = { [".type"] = "socks", node = "c", backup = { "d" } }, c = N() }), opts), "loop:d,s,a,d")
-- 与本节点无关的环不能让检查停不下来，也不能算作本节点的循环
eq("互相引用的组和 Socks 服务", via_shunt({ default_node = "h" }, {
	h = N(nil, { protocol = "_balancing", balancing_node = { "x" }, fallback_node = "i" }), i = N(nil, { protocol = "_balancing", balancing_node = { "x" }, fallback_node = "h" }),
	x = N("s2"), s2 = { [".type"] = "socks", node = "x", backup = { "h" } } }), "ok")

-- 分组的后备互相指回时由生成器断开，用它作前置的节点不算成环；经成员或 Socks 服务绕回来的仍然算
local function via_fallback(extra)
	local t = { b = N("g1"), x = N(), g1 = N(nil, { protocol = "_balancing", balancing_node = { "x" }, fallback_node = "g2" }), g2 = N(nil, { protocol = "_balancing", balancing_node = { "x" }, fallback_node = "g1" }) }
	for k, v in pairs(extra or {}) do t[k] = v end
	return check("b", nodes(t), opts)
end
eq("分组互为后备", via_fallback(), "ok")
eq("后备是分组自己", via_fallback({ g1 = N(nil, { protocol = "_balancing", balancing_node = { "x" }, fallback_node = "g1" }) }), "ok")
eq("三个分组的后备成环", via_fallback({ g2 = N(nil, { protocol = "_balancing", balancing_node = { "x" }, fallback_node = "g3" }), g3 = N(nil, { protocol = "_balancing", balancing_node = { "x" }, fallback_node = "g2" }) }), "ok")
eq("后备的成员以本节点为前置", via_fallback({ x = N("b") }), "loop:b,g1,b")
eq("后备的成员以这个分组为前置", via_fallback({ g2 = N(nil, { protocol = "_balancing", balancing_node = { "y" }, fallback_node = "g1" }), y = N("g1") }), "loop:g1,g1,b")
eq("经 Socks 服务到另一个分组再指回", via_fallback({ g1 = N(nil, { protocol = "_balancing", balancing_node = { "s" } }), s = { [".type"] = "socks", node = "g2" } }), "loop:g1,g1,b")

-- 按组批量添加：前置会绕回分组自身的节点不能作为成员。edges 列出每个 id 的流量接下来可能去往哪里
local function loops(owner, ids, edges)
	local found, list = chain.find_loops(owner, ids, function(id) return edges[id] or {} end), {}
	for _, id in ipairs(ids) do if found[id] then list[#list + 1] = id end end
	return table.concat(list, ",")
end
eq("直接以分组为前置", loops("G", { "a", "c" }, { a = { "G" }, c = { "p" } }), "a")
eq("经其他节点绕回", loops("G", { "a", "c" }, { a = { "b" }, b = { "G" }, c = { "p" } }), "a")
eq("经另一个分组绕回", loops("G", { "a", "c" }, { a = { "H" }, H = { "x", "d" }, d = { "G" }, c = { "K" }, K = { "x" } }), "a")
eq("两个分组互相以对方的成员为前置", loops("G", { "a", "b" }, { a = { "H" }, b = { "G" }, H = { "a", "b" } }), "a,b")
eq("与分组无关的环", loops("G", { "a", "c" }, { a = { "b" }, b = { "a" }, c = { "p" } }), "")
eq("前置缺失", loops("G", { "a" }, { a = { "gone" } }), "")
-- 从自己出发又回到自己的路径，最前一跳在首位；与自己或 via 无关的环不算
local function cycle(id, via, edges) return table.concat(chain.find_cycle(id, via, function(x) return edges[x] or {} end) or {}, ">") end
eq("经分组回到自己", cycle("S", "g", { S = { "g" }, g = { "x", "S" } }), "S>g>S")
eq("取最短的一条", cycle("S", "h", { S = { "g", "h" }, g = { "h" }, h = { "a" }, a = { "S" } }), "S>a>h>S")
eq("从环外来的不算", cycle("S", "m", { m = { "S" }, S = { "g" }, g = { "x", "S" } }), "")
eq("只经过别处的环", cycle("S", "g", { S = { "g" }, g = { "x", "T" }, T = { "g" } }), "")
eq("没有环", cycle("S", "g", { S = { "g" }, g = { "x", "gone" } }), "")

-- 另一核心的 SOCKS5 节点也由当前核心连接，经转发口时 UDP 会绕开上一跳
for _, core in ipairs({ "Xray", "sing-box" }) do
	local other = core == "Xray" and "sing-box" or "Xray"
	local function native(node) return tostring(chain.is_native(node, core)) .. " " .. node.type end
	eq(core .. "：本核心的节点", native({ type = core, protocol = "socks" }), "true " .. core)
	eq(core .. "：Socks 类型", native({ type = "Socks" }), "true Socks")
	eq(core .. "：另一核心的 SOCKS5 节点", native({ type = other, protocol = "socks" }), "true Socks")
	eq(core .. "：另一核心的其他节点", native({ type = other, protocol = "vmess" }), "false " .. other)
	eq(core .. "：外部类型", native({ type = "SS-Rust" }), "false SS-Rust")
end
eq("UDP over TCP 仍交给 sing-box", tostring(chain.is_native({ type = "sing-box", protocol = "socks", uot = "1" }, "Xray")), "false")

eq("Socks 服务的去向", table.concat(chain.next_ids({ [".type"] = "socks", node = "x" }, function() return { "y" } end), ","), "x,y")
eq("普通节点的去向", table.concat(chain.next_ids(N("x"), function() return { "y" } end), ","), "x")
do
	-- 穷举三个节点的全部前置组合：两个分组都匹配这三个节点，按 next_ids 的结果逐个核对
	local ids, choices, bad = { "a", "b", "c" }, { false, "a", "b", "c", "G", "H" }, {}
	local function reaches(from, goal, edges)
		local seen, stack = {}, { from }
		while #stack > 0 do
			for _, id in ipairs(edges(table.remove(stack))) do
				if id == goal then return true end
				if not seen[id] then seen[id] = true; stack[#stack + 1] = id end
			end
		end
		return false
	end
	for i = 0, 6 ^ 3 - 1 do
		local t = { G = N(nil, { protocol = "_urltest", node_add_mode = "batch" }), H = N(nil, { protocol = "_balancing", node_add_mode = "batch" }) }
		for k, id in ipairs(ids) do t[id] = N(choices[math.floor(i / 6 ^ (k - 1)) % 6 + 1] or nil) end
		local get, kept = nodes(t), {}
		local function edges(list)
			return function(id) return chain.next_ids(t[id], function() return list and list[id] or ids end) end
		end
		for _, g in ipairs({ "G", "H" }) do
			local found = chain.find_loops(g, ids, edges())
			kept[g] = {}
			for _, id in ipairs(ids) do
				if found[id] ~= reaches(id, g, edges()) and (found[id] or reaches(id, g, edges())) then bad[#bad + 1] = i .. g .. id end
				if not found[id] then table.insert(kept[g], id) end
			end
		end
		for _, g in ipairs({ "G", "H" }) do
			for _, id in ipairs(kept[g]) do if reaches(id, g, edges(kept)) then bad[#bad + 1] = i .. g .. id .. " 仍成环" end end
		end
		-- 校验链路时不必展开批量成员：展开与否结论相同
		for _, id in ipairs(ids) do
			local full = check(id, get, { members = function(n) return kept[n[".name"]] end })
			if full ~= check(id, get, { members = function() return {} end }) then bad[#bad + 1] = i .. id .. " 校验结论不同" end
		end
	end
	eq("三个节点、两个分组的全部组合", table.concat(bad, " "), "")
end

print(("chain_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
