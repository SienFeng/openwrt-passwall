-- 用法：在仓库根目录执行 lua5.1 tests/ui_test.lua
-- 用最小的 CBI 替身执行真实的节点页代码，检查前置节点选项、校验与路径显示
package.path = "tests/?.lua;" .. package.path
local H = require "harness"
local api = require "luci.passwall.api"
api.is_finded = function() return true end
api.finded_com = api.is_finded
api.set_type_cbi = function() end
api.type_cbi_section = function() end
api.util.pcdata = function(s) return (s:gsub("&", "&amp;"):gsub("<", "&lt;")) end
api.util.trim = function(s) return (s:gsub("^%s*(.-)%s*$", "%1")) end
getmetatable("").__mod = function(a, b) return a:format(unpack(type(b) == "table" and b or { b })) end
local CLIENT = "luci-app-passwall/luasrc/model/cbi/passwall/client/"
local real_loadfile = loadfile
local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then failed = failed + 1; print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want))) end
end

local function page(file, type_name, id)
	local fields = {}
	local s = { option = function(_, _, name, title, desc)
		local o = { title = title, description = desc, keys = {}, deps = {} }
		function o:value(k) self.keys[k] = true end
		function o:depends(d) self.deps[#self.deps + 1] = d end
		function o.validate(self, v) return self.keys[v] and v or nil end
		fields[name] = o
		return o
	end }
	local m = { api = api, get = function(_, sid) return api.uci_get_c(sid) end, template_path = function(_, p) return p end }
	local type_field = { value = function() end }
	local env = setmetatable({ arg = { id }, api = api, translate = function(x) return x end, NamedSection = function() return s end,
		loadfile = function(p) return assert(real_loadfile((p:gsub("^/usr/lib/lua/luci/model/cbi/passwall/client/", CLIENT)))) end }, { __index = _G })
	setfenv(assert(real_loadfile(CLIENT .. "type/" .. file .. ".lua")), env)(m, { fields = { type = type_field }, val = { type = type_name }, sectiontype = "nodes" })
	return fields
end

local function node(t, extra) local n = { type = t, address = "x.example.com", port = "443" }; for k, v in pairs(extra or {}) do n[k] = v end return n end
H.load({
	a = node("Xray", { protocol = "vmess", remarks = "A<b>" }),
	b = node("Xray", { protocol = "vmess", remarks = "B", chain_proxy = "1", preproxy_node = "a" }),
	w = node("Socks", { remarks = "W", chain_proxy = "1", preproxy_node = "b" }),
	z = node("Xray", { protocol = "vmess", remarks = "Z", chain_proxy = "1", preproxy_node = "w" }),
	n = node("Socks", { remarks = "N" }),
	bad = node("Socks", { remarks = "Bad", chain_proxy = "1", preproxy_node = "gone" }),
	s = { type = "Xray", protocol = "_shunt", remarks = "S" },
})
for file, t in pairs({ ["0_socks"] = "Socks", ["3_ss-rust"] = "SS-Rust", ["4_ssr"] = "SSR", ["5_hysteria2"] = "Hysteria2", ["6_naive"] = "Naiveproxy" }) do
	local f = page(file, t, "n")
	eq(t .. " 有前置选项", f.preproxy_node ~= nil and f.chain_proxy ~= nil and f.chain_proxy.keys["1"], true)
	eq(t .. " 可选已有前置的节点", f.preproxy_node.keys.b, true)
	eq(t .. " 不含自己", f.preproxy_node.keys.n, nil)
	eq(t .. " 不含分流节点", f.preproxy_node.keys.s, nil)
	eq(t .. " Realms 条件", tostring(f.preproxy_node.deps[1].realms), t == "Hysteria2" and "false" or "nil")
end

local f = page("0_socks", "Socks", "w")
eq("显示完整路径且转义", f.preproxy_node.description:match("<b>(.*)</b>"), "A&lt;b> -> B -> W")
eq("允许正常前置", f.preproxy_node:validate("b", "w"), "b")
local ok, message = f.preproxy_node:validate("z", "w")
eq("循环禁止保存", ok, nil)
eq("提示循环路径", message, "Preproxy Node: Loop, blocked (W -> Z -> W)")
eq("无前置时不显示路径", page("0_socks", "Socks", "n").preproxy_node.description:find("Saved path", 1, true), nil)
eq("前置缺失时提示", page("0_socks", "Socks", "bad").preproxy_node.description:find("Missing node, blocked", 1, true) ~= nil, true)

-- 还没保存的前置也要查出经 Socks 服务绕回本节点的循环
local function socks(port, extra) local s = { [".type"] = "socks", port = port, enabled = "1", node = "x" }; for k, v in pairs(extra or {}) do s[k] = v end return s end
H.load({
	n = node("Socks", { remarks = "N" }),
	x = node("Xray", { protocol = "vmess", remarks = "X" }),
	r = node("Hysteria2", { remarks = "R", hysteria2_realms = "1", chain_proxy = "1", preproxy_node = "x" }),
	y = node("Socks", { remarks = "Y", chain_proxy = "1", preproxy_node = "r" }),
	g = { type = "Xray", protocol = "_shunt", remarks = "G", default_node = "n" },
	S1 = socks("1081", { node = "g" }),
	S2 = socks("1082", { enable_autoswitch = "1", autoswitch_backup_node = { "n" } }),
	S3 = socks("1083", { enable_autoswitch = "0", autoswitch_backup_node = { "n" } }),
})
f = page("0_socks", "Socks", "n")
ok, message = f.preproxy_node:validate("S1", "n")
eq("服务的分流用到本节点时禁止保存", ok, nil)
eq("  提示路径", message, "Preproxy Node: Loop, blocked (N -> G -> Socks:1081 -> N)")
ok, message = f.preproxy_node:validate("S2", "n")
eq("服务的后备节点是本节点时禁止保存", ok, nil)
eq("  提示路径", message, "Preproxy Node: Loop, blocked (N -> Socks:1082 -> N)")
eq("关闭自动切换后残留的后备节点不影响保存", f.preproxy_node:validate("S3", "n"), "S3")
-- 从 Realms 改为普通节点并选择前置：已保存的 Realms 标记不能让校验失效
ok, message = page("5_hysteria2", "Hysteria2", "r").preproxy_node:validate("y", "r")
eq("改为使用前置时按保存后的样子校验", message, "Preproxy Node: Loop, blocked (R -> Y -> R)")

print(("ui_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
