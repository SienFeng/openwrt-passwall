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

-- 批量分组和前置：节点以自己匹配的批量分组为前置时允许保存，保存后它不再是分组的成员
H.load({
	n = node("Socks", { remarks = "N", group = "sub" }),
	x = node("Xray", { protocol = "vmess", remarks = "X", group = "sub", uuid = "u" }),
	b = node("Xray", { protocol = "vmess", remarks = "B", chain_proxy = "1", preproxy_node = "g" }),
	g = { type = "Xray", protocol = "_balancing", remarks = "G", node_add_mode = "batch", node_group = "sub" },
	S1 = socks("1081", { enable_autoswitch = "1", backup_node_add_mode = "batch", backup_node_group = "sub" }),
})
f = page("0_socks", "Socks", "n")
for _, id in ipairs({ "g", "b", "S1" }) do eq("以匹配自己的批量分组为前置时允许保存：" .. id, f.preproxy_node:validate(id, "n"), id) end
eq("保存前是分组的成员", table.concat(api.get_batch_nodes(api.uci_get_c("g")), ","), "n,x")
api.uci_set_c("n", "chain_proxy", "1")
api.uci_set_c("n", "preproxy_node", "b")
H.load({ n = api.uci_get_c("n"), x = api.uci_get_c("x"), b = api.uci_get_c("b"), g = api.uci_get_c("g") })
eq("保存后不再是分组的成员", table.concat(api.get_batch_nodes(api.uci_get_c("g")), ","), "x")
eq("保存后没有循环提示", page("0_socks", "Socks", "n").preproxy_node.description:match("<b>(.*)</b>(.*)$"), "G -> B -> N")

-- 分流页：设了前置的规则，目标或前置节点已删除时要如实显示，保存其他设置时不能清掉
local function shunt_page(id)
	local fields, template = {}, nil
	local function section() return { section = id, option = function(_, _, name)
		local o = { keys = {}, group = {}, deps = {}, count = 0 }
		function o:value(k, v) self.count = self.count + 1; self.keys[k] = v or k end
		function o:depends() end
		function o.validate(self, v) return self.keys[v] and v or nil end
		fields[name] = o
		return o
	end } end
	local m = { api = api, get = function(_, sid, option) if option then return api.uci_get_c(sid, option) end return api.uci_get_c(sid) end, template_path = function(_, p) return p end,
		foreach = function(_, t, fn) api.uci_foreach_c(t, fn) end, section = section, appendTemplate = function(_, _, data) template = data end }
	local env = setmetatable({ translate = function(x) return x end, luci = { http = { formvalue = function() end } } }, { __index = _G })
	setfenv(assert(real_loadfile(CLIENT .. "include/shunt_options.lua")), env)(m, section(), { node = api.uci_get_c(id) })
	return fields._node, fields._proxy_tag, template.normal_list
end
package.loaded["luci.jsonc"].parse = function(text) return { [".name"] = text:match('"%.name":"([^"]*)"'), remarks = text:match('"remarks":"([^"]*)"') } end
local rules = { a = node("Xray", { protocol = "vmess", remarks = "A" }), t = node("Xray", { protocol = "vmess", remarks = "T", add_mode = "2" }),
	s = { type = "Xray", protocol = "_shunt", remarks = "S", default_node = "gone1", default_proxy_tag = "a", R1 = "t", R1_proxy_tag = "a", R2 = "a", R2_proxy_tag = "t", R3 = "gone3", R4 = "_direct", R4_proxy_tag = "gone4" } }
for i = 1, 4 do rules["R" .. i] = { [".type"] = "shunt_rules", remarks = "r" .. i } end
H.load(rules)
api.save_lost_node("s", "R1", api.uci_get_c("t"))
api.save_lost_node("s", "R2_proxy_tag", api.uci_get_c("t"))
api.uci_del_c("t")
local target, proxy_tag, normal_list = shunt_page("s")
eq("显示已删除的目标节点名称", target.keys.t, "Deleted node: T")
eq("没有记录时显示编号", target.keys.gone1, "Deleted node: gone1")
eq("没设前置的规则保持原样", target.keys.gone3, nil)
eq("目标节点的分组与选项一一对应", #target.group, target.count)
eq("页面脚本认得已删除的目标，不清掉前置", normal_list:find('"t"', 1, true) ~= nil and normal_list:find('"gone1"', 1, true) ~= nil, true)
eq("前置已删除时整页仍可保存", proxy_tag:validate("t"), "t")
eq("显示已删除的前置节点名称", proxy_tag.keys.t, "Deleted node: T")
eq("目标是直连时，残留的前置不算已删除的节点", proxy_tag.keys.gone4, nil)
eq("前置节点的分组与选项一一对应", #proxy_tag.group, proxy_tag.count)
eq("节点列表本身不受影响", #api.get_node_list().normal_list, 1)

-- 更新面板和节点列表要兼容 Safari 15、Chrome 80：没有的接口只能可选调用，否则更新会一直停在“安装中”
for _, name in ipairs({ "global/version", "app_update/app_version", "node_list/node_list" }) do
	local file = assert(io.open("luci-app-passwall/luasrc/view/passwall/" .. name .. ".htm"))
	local text = file:read("*a")
	file:close()
	eq(name .. " 不直接使用旧浏览器没有的接口", text:match("AbortSignal%.%a+%(") or text:match("replaceChildren"), nil)
end

print(("ui_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
