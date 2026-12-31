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
eq("Realms 不支持前置", chain.front_id({ chain_proxy = "1", preproxy_node = "b", hysteria2_realms = "1" }), nil)

for _, t in ipairs({ "SS-Rust", "SSR", "Hysteria2", "Naiveproxy" }) do eq("外部类型 " .. t, chain.is_external({ type = t }), true) end
for _, t in ipairs({ "Xray", "sing-box", "Socks" }) do eq("非外部类型 " .. t, chain.is_external({ type = t }), false) end

eq("转发端口：普通", chain.relay_port({ port = "443" }), 443)
eq("转发端口：端口跳跃", chain.relay_port({ hysteria2_hop = "20000:30000,40000" }), 20000)
eq("转发端口：无端口", chain.relay_port({}), nil)

-- 按组批量添加的负载均衡，后备节点也要参与循环检查
local batch = { protocol = "_balancing", node_add_mode = "batch", fallback_node = "b" }
local batch_opts = { members = function(n) return chain.members(n, function() return { "x" } end) end }
eq("批量组成员含后备节点", table.concat(batch_opts.members(batch), ","), "x,b")
eq("批量组后备节点成环", check("b", nodes({ g = batch, x = N(), b = N("g") }), batch_opts), "loop:b,g,b")

print(("chain_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
