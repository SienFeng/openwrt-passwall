-- 用法：在仓库根目录执行 lua5.1 tests/ui_test.lua
-- 用最小的 CBI 替身执行真实的节点页代码，检查前置节点选项、校验与路径显示
package.path = "tests/?.lua;" .. package.path
local H = require "harness"
local api = require "luci.passwall.api"
api.is_finded = function() return true end
api.finded_com = api.is_finded
local set_type_cbi, type_cbi_section = api.set_type_cbi, api.type_cbi_section
api.set_type_cbi = function() end
api.type_cbi_section = function() end
package.preload["luci.template.parser"] = function() return { pcdata = function(s) return (s:gsub("&", "&amp;"):gsub("<", "&lt;")) end } end
api.util.trim = function(s) return (s:gsub("^%s*(.-)%s*$", "%1")) end
getmetatable("").__mod = function(a, b) return a:format(unpack(type(b) == "table" and b or { b })) end
package.loaded["luci.jsonc"].parse = function(text) local t = {}; for k, v in text:gmatch('"([^"]+)":"([^"]*)"') do t[k] = v end return t end
local CLIENT = "luci-app-passwall/luasrc/model/cbi/passwall/client/"
local real_loadfile, set_default_cbi = loadfile, api.set_default_cbi
local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then failed = failed + 1; print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want))) end
end
-- 与 LuCI 的 cbi.lua 相同的判断，再加上 api.set_default_cbi 的改动
local function contains(list, value) for _, v in ipairs(list) do if v == value then return true end end return false end
local function new_cbi()
	local cbi = { Map = {}, AbstractSection = {}, Table = {}, TextValue = {}, DynamicList = {}, DummyValue = {}, AbstractValue = {} }
	local function class(t) return setmetatable(t, { __index = cbi.AbstractValue, __call = function(self, map, section, option) return setmetatable({ map = map, section = section, option = option, keylist = {}, vallist = {}, deplist = {}, deps = {} }, { __index = self }) end }) end
	cbi.ListValue, cbi.MultiValue = class({ template = "cbi/lvalue" }), class({ template = "cbi/mvalue", delimiter = " " })
	function cbi.AbstractValue:render(section)
		self.rendered = {}
		for i, key in ipairs(self.keylist) do
			self:cfgvalue(section) -- LuCI 18.06 的模板为每个候选各读一次
			self.rendered[i] = key .. "=" .. self.vallist[i] .. (self.deplist[i] and #self.deplist[i] == 0 and "" or "!")
		end
	end
	function cbi.AbstractValue:cfgvalue(section) return self.map:get(section, self.option) end
	function cbi.ListValue:value(key, label) self.keylist[#self.keylist + 1], self.vallist[#self.vallist + 1], self.deplist[#self.deplist + 1] = key, label or key, {} end
	function cbi.ListValue:validate(value) return contains(self.keylist, value) and value or nil end
	function cbi.MultiValue:value(key, label) self.keylist[#self.keylist + 1], self.vallist[#self.vallist + 1] = key, label or key end
	function cbi.MultiValue:valuelist(section) local list = {}; for v in (self:cfgvalue(section) or ""):gmatch("%S+") do list[#list + 1] = v end return list end
	function cbi.MultiValue:validate(value)
		local result
		for _, v in ipairs(type(value) == "table" and value or { value }) do if contains(self.keylist, v) then result = result and (result .. self.delimiter .. v) or v end end
		return result
	end
	return cbi
end
local cbi = new_cbi()
package.preload["luci.cbi"] = function() return cbi end
api.util.class = function(base) return setmetatable({}, { __index = base }) end
api.util.instanceof = function(o, class) return getmetatable(o).__index == class end

api.get_network_devices, api.get_singbox_tags, api.get_app_version = function() return {} end, function() return "with_quic" end, function() return "1.13.0" end
-- 切换类型、协议和节点时，页面用 GET 参数预览，不写入配置
local query = {}
local http = { getenv = function(name) return name == "REQUEST_METHOD" and (query["cbi.submit"] and "POST" or "GET") or nil end, formvalue = function(name) return query[name] end }
package.preload["luci.http"] = function() return http end
set_default_cbi()
local function load_page(path) return assert(real_loadfile((path:gsub("^/usr/lib/lua/luci/model/cbi/passwall/client/", CLIENT)))) end
-- form：页面上正在提交的值；preview：预览的参数
local function page(file, type_name, id, form, preview)
	local fields = {}
	query = form and { ["cbi.submit"] = "1" } or preview or {}
	local m, s
	s = { section = id, type_name = type_name, fields = fields, option = function(_, _, name, title, desc)
		local o = { title = title, description = desc, keys = {}, labels = {}, keylist = {}, deps = {}, section = s, option = name, map = m }
		function o:value(k, v) self.keylist[#self.keylist + 1] = k; self.keys[k], self.labels[k] = true, v end
		function o:depends(d) self.deps[#self.deps + 1] = d end
		o.validate = cbi.ListValue.validate
		function o.formvalue() return form and form[name] end
		function o.cfgvalue(_, sid) return api.uci_get_c(sid, name) end
		function o.is_current(_, sid) return api.uci_get_c(sid, "type") == type_name end
		function o.render() end
		fields[name] = o
		return o
	end }
	-- 预览分流协议时，规则表的选项也记在 fields 里
	m = setmetatable({ api = api, get = function(_, sid, option) return api.uci_get_c(sid, option) end, template_path = function(_, p) return p end,
		foreach = function(_, t, fn) api.uci_foreach_c(t, fn) end, section = function() return s end, appendTemplate = function(_, _, data) return data or {} end }, { __index = cbi.Map })
	local type_field = { value = function() end }
	local env = setmetatable({ arg = { id }, api = api, user_list = {}, groups = {}, translate = function(x) return x end, NamedSection = function() return s end, luci = { http = http }, loadfile = load_page }, { __index = _G })
	setfenv(assert(real_loadfile(CLIENT .. "type/" .. file .. ".lua")), env)(m, { section = id, option = function(_, ...) return s:option(...) end, fields = { type = type_field }, val = { type = type_name }, sectiontype = "nodes" })
	if fields.preproxy_node then fields.preproxy_node:render(id) end -- 路径到显示时才计算
	return fields
end

-- 选择框里显示的名称。当前值不在候选里时，由模板只给这一行补上一项
local function shown(o, id)
	local value, names = o:cfgvalue(id), {}
	for _, key in ipairs(o.keylist) do names[key] = (o.labels or o.keys)[key] end
	local extra = api.get_extra_choice(o, id, value, names)
	return extra and extra.label or names[value]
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
	eq(t .. " 选择前置节点后显示选项", H.encode(f.preproxy_node.deps), '[{"chain_proxy":"1"}]')
end

eq("SS-Rust 的加密方式存到生成配置时读取的选项", page("3_ss-rust", "SS-Rust", "n").ss_method.rewrite_option, "method")

local f = page("0_socks", "Socks", "w")
eq("显示完整路径且转义", f.preproxy_node.description:match("<b>(.*)</b>"), "A&lt;b> -> B -> W")
eq("允许正常前置", f.preproxy_node:validate("b", "w"), "b")
local ok, message = f.preproxy_node:validate("z", "w")
eq("循环禁止保存", ok, nil)
eq("提示循环路径", message, "Preproxy Node: Loop, blocked (W -> Z -> W)")
eq("无前置时不显示路径", page("0_socks", "Socks", "n").preproxy_node.description:find("Saved path", 1, true), nil)
do
	-- 保存后在同一次请求里重新显示，要显示保存后的路径；路径完整却仍会断开时说明原因
	api.uci_set_c("w", "preproxy_node", "a")
	f.preproxy_node:render("w")
	eq("保存后显示新的路径", f.preproxy_node.description:match("<b>(.*)</b>"), "A&lt;b> -> W")
	eq("  路径完整却仍会断开时说明原因", f.preproxy_node.description:match('</b><br><font color="red">(.-)</font>$'), "Node [A&lt;b>] is blocked: its settings are incomplete or invalid: uuid")
	api.uci_set_c("a", "uuid", "u")
	local fixed = page("0_socks", "Socks", "w").preproxy_node
	eq("  不会断开时只有路径", fixed.description:match("<b>.*$"), "<b>A&lt;b> -> W</b>")
	api.uci_del_c("a", "uuid")
	api.uci_set_c("w", "preproxy_node", "b")
end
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

-- Realms 节点：只有 sing-box 核心内的能经前置连接。选项照常显示，不能用时在保存时说明原因；藏起来会让已保存的设置悄悄丢失
for file, t in pairs({ ["1_sing-box"] = "sing-box", ["2_xray"] = "Xray", ["5_hysteria2"] = "Hysteria2" }) do
	local option = t == "Hysteria2" and "realms" or "hysteria2_realms"
	H.load({ n = node(t, { protocol = "hysteria2", remarks = "N", hysteria2_realms = "1" }), a = node("Xray", { protocol = "vmess", remarks = "A" }) })
	f = page(file, t, "n", { protocol = "hysteria2", [option] = "1" })
	eq(t .. " Realms 节点显示前置选项", H.encode(f.preproxy_node.deps), '[{"chain_proxy":"1"}]')
	eq(t .. " Realms 节点显示落地选项", f.to_node and H.encode(f.to_node.deps), t ~= "Hysteria2" and '[{"chain_proxy":"2"}]' or nil)
	ok, message = f.preproxy_node:validate("a", "n")
	eq(t .. " Realms 节点设前置", tostring(ok or message):match("^%S+ ?%S*"), t == "sing-box" and "a" or "Hysteria2 Realms")
	eq(t .. " 没有启用 Realms 时照常", page(file, t, "n", { protocol = "hysteria2" }).preproxy_node:validate("a", "n"), "a")
end

-- 前置或落地节点已删除：如实显示名称，保存其他设置时不能清掉
for file, t in pairs({ ["1_sing-box"] = "sing-box", ["2_xray"] = "Xray" }) do
	H.load({ n = node(t, { protocol = "vmess", remarks = "N", chain_proxy = "2", to_node = "x", preproxy_node = "y" }), x = node(t, { protocol = "vmess", remarks = "X" }), y = node(t, { protocol = "vmess", remarks = "Y" }) })
	f = page(file, t, "n")
	eq(t .. " 节点存在时没有多余选项", #f.to_node.keylist .. " " .. #f.to_node.group .. " " .. #f.preproxy_node.keylist .. " " .. #f.preproxy_node.group, "2 2 2 2")
	api.save_lost_node("n", "to_node", api.uci_get_c("x")); api.uci_del_c("x"); api.uci_del_c("y")
	f = page(file, t, "n")
	eq(t .. " 显示已删除的落地节点", tostring(shown(f.to_node, "n")) .. " " .. tostring(f.to_node:validate("x", "n")), "Deleted node: X x")
	eq(t .. " 没有记录时显示编号", shown(f.preproxy_node, "n"), "Deleted node: y")
	eq(t .. " 只能保留原来的值，不能新选不存在的节点", f.to_node:validate("z", "n"), nil)
end
-- 服务端的出口节点：不支持再经过其他节点，保存时说明；已删除的如实显示
for file, t in pairs({ ["1_sing-box"] = "sing-box", ["2_xray"] = "Xray" }) do
	H.load({ srv = { [".type"] = "server", type = t, outbound_node = "gone" }, a = node(t, { protocol = "vmess", remarks = "A" }), b = node(t, { protocol = "vmess", remarks = "B", chain_proxy = "1", preproxy_node = "a" }) })
	local o = page("../../server/type/" .. file, t, "srv").outbound_node
	eq(t .. " 服务端可选普通节点", o:validate("a", "srv"), "a")
	ok, message = o:validate("b", "srv")
	eq(t .. " 服务端不能选带前置的节点", tostring(ok) .. " " .. tostring(message), "nil Nodes with a preproxy or landing node cannot be used as the outbound node of the server.")
	eq(t .. " 服务端照常可选自定义出口", o:validate("_socks", "srv"), "_socks")
	eq(t .. " 服务端显示已删除的出口节点", tostring(shown(o, "srv")) .. " " .. tostring(o:validate("gone", "srv")), "Deleted node: gone gone")
	-- 选用之后才给节点设了前置：出口会被阻断，但不能因此拒绝保存其他设置
	api.uci_set_c("srv", "outbound_node", "b")
	eq(t .. " 服务端已选用的节点后来设了前置", page("../../server/type/" .. file, t, "srv").outbound_node:validate("b", "srv"), "b")
end
H.load({ n = node("Socks", { remarks = "N", chain_proxy = "1", preproxy_node = "x" }), x = node("Socks", { remarks = "X" }) })
api.save_lost_node("n", "preproxy_node", api.uci_get_c("x")); api.uci_del_c("x")
f = page("0_socks", "Socks", "n")
eq("其他类型显示已删除的前置节点", shown(f.preproxy_node, "n"), "Deleted node: X")
eq("前置节点缺失时允许保存其他设置", f.preproxy_node:validate("x", "n"), "x")
eq("路径里显示已删除节点的名称", f.preproxy_node.description:match("<b>(.-)</b>"), "?X -> N")
-- 落地节点没有路径可看，在选择框下方说明原因
for file, t in pairs({ ["1_sing-box"] = "sing-box", ["2_xray"] = "Xray" }) do
	local function reasons() return table.concat(page(file, t, "n").to_node:get_blocked("n"), "|") end
	H.load({ n = node(t, { remarks = "N", protocol = "vmess", uuid = "u", chain_proxy = "2", to_node = "x" }), x = node(t, { remarks = "X", protocol = "vmess", uuid = "u" }) })
	eq(t .. " 落地节点能用", reasons(), "")
	api.uci_set_c("x", "port", "70000")
	eq("  落地节点不能用", reasons(), "Node [X] is blocked: its settings are incomplete or invalid: port")
	api.save_lost_node("n", "to_node", api.uci_get_c("x")); api.uci_del_c("x")
	eq("  落地节点已删除", reasons(), "Node [N] is blocked: its landing node [X] no longer exists.")
	api.uci_set_c("n", "chain_proxy", "1")
	eq("  没有使用落地时不显示", reasons(), "")
end

-- 前面几跳有缺失时只提示、不拒绝；成环才拒绝。已保存的 Realms 节点也允许保存其他设置
H.load({
	a = node("Socks", { remarks = "A", chain_proxy = "1", preproxy_node = "gone" }), b = node("Socks", { remarks = "B" }), c = node("Socks", { remarks = "C", chain_proxy = "1", preproxy_node = "a" }),
	l = node("Socks", { remarks = "L", chain_proxy = "1", preproxy_node = "l" }), e = node("Socks", { remarks = "E", chain_proxy = "1" }),
	r = node("Hysteria2", { remarks = "R", hysteria2_realms = "1", chain_proxy = "1", preproxy_node = "b" }),
})
f = page("0_socks", "Socks", "c")
eq("更前面的节点缺失时允许保存", f.preproxy_node:validate("a", "c"), "a")
eq("  路径和提示", f.preproxy_node.description:match("<b>(.*)$"), '?gone -> A -> C</b> <font color="red">Missing node, blocked</font>')
eq("新选的前置自己缺少前置时也允许保存", page("0_socks", "Socks", "b").preproxy_node:validate("a", "b"), "a")
ok, message = page("0_socks", "Socks", "l").preproxy_node:validate("l", "l")
eq("已保存的循环仍然拒绝", tostring(ok) .. " " .. tostring(message), "nil Preproxy Node: Loop, blocked (L -> L)")
f = page("0_socks", "Socks", "e")
eq("设了前置却没有选择节点", shown(f.preproxy_node, "e") .. " " .. f.preproxy_node.description:match("<b>(.-)</b>"), "-- Please choose -- ?Not Set -> E")
eq("还没有设置前置时照官方默认选第一项", shown(page("0_socks", "Socks", "b").preproxy_node, "b"), nil)
f = page("5_hysteria2", "Hysteria2", "r", { realms = "1" })
eq("已保存的 Realms 节点带有前置时允许保存其他设置", f.preproxy_node:validate("b", "r"), "b")
ok, message = f.preproxy_node:validate("c", "r")
eq("  但不能换成别的前置", tostring(ok) .. " " .. tostring(message):match("^%S+ %S+"), "nil Hysteria2 Realms")
for file, t in pairs({ ["1_sing-box"] = "sing-box", ["2_xray"] = "Xray" }) do
	H.load({ n = node(t, { protocol = "vmess", remarks = "N", chain_proxy = "2" }), a = node(t, { protocol = "vmess", remarks = "A" }) })
	f = page(file, t, "n")
	eq(t .. " 设了落地却没有选择节点", shown(f.to_node, "n"), "-- Please choose --")
	eq("  没有用到的前置照官方默认", shown(f.preproxy_node, "n"), nil)
end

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
	query = {}
	local m
	local function section() local s; s = { section = id, option = function(_, _, name)
		local o = { keys = {}, keylist = {}, group = {}, deps = {}, count = 0, section = s, option = name, map = m }
		function o:value(k, v) self.count = self.count + 1; self.keylist[self.count] = k; self.keys[k] = v or k end
		function o:depends() end
		o.validate = cbi.ListValue.validate
		function o.formvalue() end
		fields[name] = o
		return o
	end } return s end
	m = setmetatable({ api = api, get = function(_, sid, option) if option then return api.uci_get_c(sid, option) end return api.uci_get_c(sid) end, template_path = function(_, p) return p end,
		foreach = function(_, t, fn) api.uci_foreach_c(t, fn) end, section = section, appendTemplate = function(_, _, data) template = data; return data end }, { __index = cbi.Map })
	local env = setmetatable({ translate = function(x) return x end, luci = { http = { formvalue = function() end } } }, { __index = _G })
	setfenv(assert(real_loadfile(CLIENT .. "include/shunt_options.lua")), env)(m, section(), { node = api.uci_get_c(id) })
	return fields._node, fields._proxy_tag, template.no_front_ids
end
-- 规则表各行显示的名称，用 | 隔开；最后一行是默认
local function rows(o, count) local t = {}; for i = 1, count do t[i] = tostring(shown(o, i)) end return table.concat(t, "|") end
local rules = { a = node("Xray", { protocol = "vmess", remarks = "A" }), t = node("Xray", { protocol = "vmess", remarks = "T", add_mode = "2" }),
	s = { type = "Xray", protocol = "_shunt", remarks = "S", default_node = "gone1", default_proxy_tag = "a", R1 = "t", R1_proxy_tag = "a", R2 = "a", R2_proxy_tag = "t", R3 = "gone3", R4 = "_direct", R4_proxy_tag = "gone4" } }
rules.v, rules.s.R5 = node("Xray", { protocol = "vmess", remarks = "V", add_mode = "2", chain_proxy = "1", preproxy_node = "a" }), "v"
for i = 1, 5 do rules["R" .. i] = { [".type"] = "shunt_rules", remarks = "r" .. i } end
H.load(rules)
api.save_lost_node("s", "R1", api.uci_get_c("t"))
api.save_lost_node("s", "R2_proxy_tag", api.uci_get_c("t"))
api.save_lost_node("s", "R5", api.uci_get_c("v"))
api.uci_del_c("t"); api.uci_del_c("v")
local target, proxy_tag = shunt_page("s")
eq("各规则的目标节点，已删除的显示名称或编号", rows(target, 6), "Deleted node: T|Xray VMess：[A]|Deleted node: gone3|Direct Connection|Deleted node: V|Deleted node: gone1")
eq("各规则的前置节点", rows(proxy_tag, 6), "Xray VMess：[A]|Deleted node: T|nil|Deleted node: gone4|nil|Xray VMess：[A]")
eq("已删除的节点只出现在自己的规则里", table.concat(target.keylist, ",") .. " " .. table.concat(proxy_tag.keylist, ","), ",_default,_direct,_blackhole,a ,a")
eq("  分组与选项一一对应", #target.group .. " " .. #proxy_tag.group, target.count .. " " .. proxy_tag.count)
eq("前置已删除时整页仍可保存", proxy_tag:validate("t", 2), "t")
eq("  其他规则不能选它", proxy_tag:validate("t", 1), nil)
eq("节点列表本身不受影响", #api.get_node_list().normal_list, 1)

-- 目标是分组、网卡节点或 Socks 服务时不能再接前置：页面脚本据此提示，不清掉已有的前置
do
	local sections = { a = rules.a, s = { type = "Xray", protocol = "_shunt", remarks = "S", R1 = "g", R1_proxy_tag = "a", R2 = "S9" }, R1 = rules.R1, R2 = rules.R2,
		g = { type = "Xray", protocol = "_balancing", remarks = "G", balancing_node = { "a" } }, i = { type = "Xray", protocol = "_iface", remarks = "I" },
		S1 = socks("1081", { node = "a" }), S9 = socks("1089", { node = "a", enabled = "0" }), ["@global[0]"] = { [".type"] = "global", socks_enabled = "1" } }
	H.load(sections)
	local targets, _, ids = shunt_page("s")
	eq("目标是已停用的 Socks 服务", rows(targets, 2), "Xray _balancing：[G]|Socks Config [1089 Port] (not enabled)")
	eq("不能接前置的目标", ids, '{"S1":true,"S9":true,"g":true,"i":true,"s":true}')
end

-- 主页、访问控制、Socks 服务和订阅组设置：保留引用的节点已删除时同样如实显示，保存其他设置时不能清掉
-- form：页面上正在提交的值
local function whole_page(file, id, preview, form)
	local sections = {}
	query = preview or {}
	local function section(m, _, name)
		local fields = {}
		local s = { section = name, fields = fields, tab = function() end, tab_names = {}, map = m, appendTemplate = function() end }
		function s.option(_, _, option, title, description)
			local o = { keylist = {}, labels = {}, deps = {}, option = option, section = s, title = title, description = description, map = s.map }
			function o:value(k, v) self.keylist[#self.keylist + 1] = k; self.labels[k] = v or k end
			function o:depends(...) self.deps[#self.deps + 1] = select("#", ...) > 1 and { [(...)] = select(2, ...) } or (...) end
			o.validate = cbi.ListValue.validate
			function o:formvalue() return form and form[option] end
			function o:cfgvalue(sid) return api.uci_get_c(sid, option) end
			fields[option] = o
			return o
		end
		function s:taboption(_, ...) return self:option(...) end
		sections[name] = fields
		return s
	end
	local env = { arg = { id }, translate = function(x) return x end, translatef = function(x, ...) return x:format(...) end, luci = { http = { redirect = function() end, formvalue = http.formvalue } }, loadfile = load_page }
	for _, name in ipairs({ "NamedSection", "TypedSection", "Flag", "Value", "ListValue", "DynamicList", "MultiValue", "DummyValue", "HideValue", "TextValue", "Table" }) do env[name] = { write = function() end, cfgvalue = function(o, sid) return api.uci_get_c(sid, o.option) end } end
	env.Map = function() return setmetatable({ api = api, get = function(_, sid, option) return api.uci_get_c(sid, option) end, foreach = function(_, t, fn) api.uci_foreach_c(t, fn) end,
		set = function(_, ...) api.uci_set_c(...) end, template_path = function(_, p) return p end, appendTemplate = function(_, _, data) return data or {} end, section = section }, { __index = cbi.Map }) end
	setfenv(assert(real_loadfile(CLIENT .. file .. ".lua")), setmetatable(env, { __index = _G }))()
	local rules
	for _, fields in pairs(sections) do if fields._node then rules = fields end end
	sections.rules = rules
	return sections
end
api.set_default_cbi, api.return_map, api.url = function() end, function() end, function() return "" end
api.sys.net = { mac_hints = function() end }
package.preload["luci.tools.webadmin"] = function() return { cbi_add_networks = function() end } end
local conf = {
	g = { [".type"] = "global", [".anonymous"] = true, node = "x", socks_enabled = "1" }, fw = { [".type"] = "global_forwarding" }, acl1 = { [".type"] = "acl_rule", node = "x", mode = "1" },
	socks_1 = socks("1081", { node = "x" }), socks_2 = socks("1082", { node = "y" }), socks_3 = socks("1083", { node = "a" }),
	sub1 = { [".type"] = "subscribe_list", remark = "sub", chain_proxy = "1", preproxy_node = "x", to_node = "y" },
	x = node("Xray", { protocol = "vmess", remarks = "X", chain_proxy = "1", preproxy_node = "a" }), y = node("Xray", { protocol = "vmess", remarks = "Y" }), a = node("Xray", { protocol = "vmess", remarks = "A" }),
}
-- 转发端口可以在“其他设置”里清空，访问控制页照常打开，并显示实际生效的默认值
conf["@global[0]"], conf["@global_forwarding[0]"] = conf.g, conf.fw
H.load(conf)
-- 各页的节点选择框显示的名称，以及全部候选
local function all_pages()
	local main, sub = whole_page("global"), whole_page("node_subscribe_config", "sub1").sub1
	local fields = { { main["@global[0]"].node, "@global[0]" }, { main.socks.node, "socks_1" }, { main.socks.node, "socks_2" }, { main.socks.node, "socks_3" }, { whole_page("acl_config", "acl1").acl1.node, "acl1" },
		{ whole_page("socks_config", "socks_2").socks_2.node, "socks_2" }, { sub.preproxy_node, "sub1" }, { sub.to_node, "sub1" } }
	local names, keys = {}, {}
	for i, item in ipairs(fields) do
		names[i], keys[i] = tostring(shown(item[1], item[2])):gsub("Xray VMess：", ""), table.concat(item[1].keylist, ",")
		eq("选择框 " .. i .. " 的分组与选项一一对应", #item[1].group, #item[1].keylist)
	end
	return table.concat(names, "|"), table.concat(keys, "|")
end
local names, keys = all_pages()
eq("节点存在时各页显示的名称", names, "[X]|[X]|[Y]|[A]|[X]|[Y]|[X]|[Y]")
for id, option in pairs({ ["@global[0]"] = "node", acl1 = "node", socks_1 = "node", sub1 = "preproxy_node" }) do api.save_lost_node(id, option, api.uci_get_c("x")) end
api.uci_del_c("x"); api.uci_del_c("y")
names, keys = all_pages()
eq("各页显示已删除的节点", names, "Deleted node: X|Deleted node: X|Deleted node: y|[A]|Deleted node: X|Deleted node: y|Deleted node: X|Deleted node: y")
eq("  其他行的候选里没有它们", keys, ",socks_1,socks_2,socks_3,a|a|a|a|socks_1,socks_2,socks_3,a|a|a|a")
do
	local acl = whole_page("acl_config", "acl1").acl1
	local ports = {}
	for _, name in ipairs({ "tcp_no_redir", "udp_no_redir", "tcp_proxy_drop", "udp_proxy_drop", "tcp_redir", "udp_redir" }) do ports[#ports + 1] = tostring(acl[name .. "_ports"].labels[""]):match("%((.-)%)$") end
	eq("转发端口清空后显示实际生效的默认值", table.concat(ports, "|"), "disable|disable|disable|80,443|80,443|1:65535")
end

-- Socks 服务的节点已删除或没有选择时，自动切换的设置照常显示；隐藏后再保存会被删掉
for name, item in pairs({ ["已删除"] = { "gone", "Deleted node: gone" }, ["没有选择"] = { nil, "-- Please choose --" }, ["分流节点"] = { "s", "Xray _shunt：[S]" } }) do
	H.load({ a = conf.a, s = { type = "Xray", protocol = "_shunt", remarks = "S" }, socks_1 = { [".type"] = "socks", port = "1081", enabled = "1", node = item[1], enable_autoswitch = "1", backup_node_add_mode = "manual", autoswitch_backup_node = { "a" } } })
	local fields, nodes = whole_page("socks_config", "socks_1").socks_1, {}
	for _, dep in ipairs(fields.enable_autoswitch.deps) do nodes[#nodes + 1] = dep.node end
	eq("Socks 服务的节点" .. name, shown(fields.node, "socks_1"), item[2])
	eq("  显示自动切换设置的节点", table.concat(nodes, ","), name == "分流节点" and "a" or "a," .. (item[1] or ""))
end

-- 访问控制：没有选择节点时不替用户选，其他设置照常显示；“default”是使用全局配置
do
	local function load(rule) rule[".type"] = "acl_rule"; H.load({ a = conf.a, h = node("Hysteria2", { remarks = "H" }), acl1 = rule, ["@global[0]"] = conf.g }) end
	load({ mode = "1" })
	local acl = whole_page("acl_config", "acl1").acl1
	eq("访问控制没有选择节点", shown(acl.node, "acl1"), "-- Please choose --")
	eq("  其他设置与节点选择框一同显示", H.encode(acl._acl_node_bool.deps), H.encode(acl.node.deps))
	for name, rule in pairs({ ["新建的规则"] = {}, ["不代理的规则"] = { mode = "0" }, ["使用全局配置的规则"] = { mode = "1", use_global_config = "1" } }) do
		load(rule)
		eq("  " .. name .. "还没有用到节点，照官方默认", shown(whole_page("acl_config", "acl1").acl1.node, "acl1"), nil)
	end
	load({ mode = "1", node = "default" })
	acl = whole_page("acl_config", "acl1").acl1
	eq("节点是“default”时显示为使用全局配置", acl.use_global_config:cfgvalue("acl1"), "1")
	eq("  取消使用全局配置后要选择节点", shown(acl.node, "acl1"), "-- Please choose --")
	load({ mode = "1", node = "a", use_global_config = "0" })
	eq("  其他情况照常", whole_page("acl_config", "acl1").acl1.use_global_config:cfgvalue("acl1"), "0")
	-- FakeDNS 只在节点类型不符时拒绝；没有选择或已不存在的节点谈不上类型
	for _, file in ipairs({ "acl_config", "global" }) do
		local id = file == "global" and "@global[0]" or "acl1"
		local function check(value, mode) local o = whole_page(file, id, nil, { node = value, dns_mode = mode or "xray" })[id].remote_fakedns; return tostring((o:validate("1", id))) end
		eq(file .. " 的 FakeDNS", table.concat({ check("a"), check("a", "sing-box"), check("h"), check("gone"), check("") }, ","), "1,nil,nil,1,1")
	end
end

-- 引用的对象还在、但这里不能选：已停用的 Socks 服务，后来自己设了前置的落地节点
do
	local sections = { a = conf.a, f = node("Xray", { protocol = "vmess", remarks = "F", chain_proxy = "1", preproxy_node = "a" }),
		["@global[0]"] = { [".type"] = "global", node = "S9", socks_enabled = "1" }, S9 = socks("1089", { node = "a", enabled = "0" }), S1 = socks("1081", { node = "a" }),
		acl1 = { [".type"] = "acl_rule", mode = "1", node = "S9" }, sub1 = { [".type"] = "subscribe_list", remark = "sub", chain_proxy = "1", preproxy_node = "S9", to_node = "f" }, n = node("Socks", { remarks = "N", chain_proxy = "1", preproxy_node = "S9" }),
		b = { type = "Xray", protocol = "_balancing", remarks = "B", balancing_node = { "a", "S9", "gone" }, fallback_node = "S9" } }
	H.load(sections)
	local sub, off = whole_page("node_subscribe_config", "sub1").sub1, "Socks Config [1089 Port] (not enabled)"
	local fields = { ["主节点"] = { whole_page("global")["@global[0]"].node, "@global[0]" }, ["访问控制"] = { whole_page("acl_config", "acl1").acl1.node, "acl1" }, ["订阅组前置"] = { sub.preproxy_node, "sub1" },
		["节点前置"] = { page("0_socks", "Socks", "n").preproxy_node, "n" }, ["分组后备"] = { page("2_xray", "Xray", "b", nil, { pw_protocol = "_balancing" }).fallback_node, "b" } }
	for name, item in pairs(fields) do
		eq("已停用的 Socks 服务：" .. name, shown(item[1], item[2]), off)
		eq("  允许保存其他设置", item[1]:validate("S9", item[2]), "S9")
	end
	eq("落地节点后来自己设了前置", shown(sub.to_node, "sub1") .. " " .. sub.to_node:validate("f", "sub1"), "Xray VMess：[F] (not available) f")
	local members = page("2_xray", "Xray", "b", nil, { pw_protocol = "_balancing" }).balancing_node
	eq("分组成员里不在候选中的", H.encode(api.get_unlisted(members, "b", members:cfgvalue("b"))), H.encode({ { key = "S9", label = off, group = "Socks" }, { key = "gone", label = "Deleted node: gone" } }))
	-- 总开关关闭时候选照常列出，但要注明
	api.uci_set_c("@global[0]", "socks_enabled", "0")
	eq("Socks 总开关关闭", whole_page("global")["@global[0]"].node.labels.S1 .. "|" .. whole_page("acl_config", "acl1").acl1.node.labels.S1 .. "|" .. api.get_node_list().socks_list[1].remark, ("Socks Config [1081 Port] (not enabled)|"):rep(3):sub(1, -2))
end

-- 流量会被阻断时，用到它的各个页面都要说明原因。原因是否正确由 combination_test.lua 核对，这里看各页有没有显示、显示的是不是这一项
do
	local function vmess(id, extra) local n = node("Xray", { protocol = "vmess", uuid = "u", remarks = id:upper() }); for k, v in pairs(extra or {}) do n[k] = v end return n end
	local sections = { ["@global[0]"] = { [".type"] = "global", node = "s", socks_enabled = "1" }, a = vmess("a"), bad = vmess("bad", { uuid = "", remarks = "<b>" }), c = vmess("c", { chain_proxy = "1", preproxy_node = "gone" }),
		g = { type = "Xray", protocol = "_balancing", remarks = "G", balancing_node = { "bad" } }, e = { type = "Xray", protocol = "_iface", remarks = "E" },
		s = { type = "Xray", protocol = "_shunt", remarks = "S", default_node = "a", R1 = "bad", R2 = "c", R3 = "a", R3_proxy_tag = "e", R4 = "g", R4_proxy_tag = "a", R5 = "bad", R6 = "_blackhole" },
		S1 = socks("1081", { node = "g" }), S2 = socks("1082", { node = "a" }), S3 = socks("1083", { node = "bad", enable_autoswitch = "1" }),
		acl1 = { [".type"] = "acl_rule", mode = "1", node = "e" }, acl2 = { [".type"] = "acl_rule", mode = "1", node = "e", use_global_config = "1" }, acl3 = { [".type"] = "acl_rule", mode = "0", node = "e" }, acl4 = { [".type"] = "acl_rule", mode = "1", node = "a" } }
	for i = 1, 6 do sections["R" .. i] = { [".type"] = "shunt_rules", remarks = "r" .. i } end
	H.load(sections)
	local function reasons(o, id) return table.concat(o:get_blocked(id), "|") end
	local BAD, NO_FRONT, NO_IFACE = "Node [<b>] is blocked: its settings are incomplete or invalid: uuid", "Node [C] is blocked: its proxy chain lacks a preproxy node: ?gone -> C", "Node [E] is blocked: no network interface is set."
	local NO_MEMBER = "Load balancing node [G] is blocked: it has no available child nodes."
	local RULE = "Shunt rule [r4] is blocked: it has a preproxy node, but the target is a group or network interface node, which cannot be used after other nodes"
	local main = whole_page("global")
	eq("主节点是分流节点时列出全部规则的原因，相同的只列一次", reasons(main["@global[0]"].node, "@global[0]"), table.concat({ BAD, NO_FRONT, NO_IFACE, RULE }, "|"))
	eq("Socks 服务的节点", reasons(main.socks.node, "S1") .. "/" .. reasons(main.socks.node, "S2") .. "/" .. reasons(main.socks.node, "S3"), NO_MEMBER .. "//" .. BAD)
	eq("Socks 服务设置页", reasons(whole_page("socks_config", "S1").S1.node, "S1"), NO_MEMBER)
	eq("访问控制设置页", reasons(whole_page("acl_config", "acl1").acl1.node, "acl1") .. "/" .. reasons(whole_page("acl_config", "acl4").acl4.node, "acl4"), NO_IFACE .. "/")
	local target, rows = shunt_page("s"), {}
	for i = 1, 7 do rows[i] = reasons(target, i) end
	eq("分流页各行；目标不能接前置的由页面脚本说明", table.concat(rows, "/"), table.concat({ BAD, NO_FRONT, NO_IFACE, "", BAD, "", "" }, "/"))

	-- 访问控制列表直接写成 HTML
	local acl = whole_page("acl").acl_rule.mode
	eq("访问控制列表，原因里的长名称可以换行", acl:cfgvalue("acl1"), 'Proxy<br /><font color="red" style="overflow-wrap: anywhere">' .. NO_IFACE .. "</font>")
	eq("  使用全局配置、不代理、没有阻断的不显示", acl:cfgvalue("acl2") .. "|" .. acl:cfgvalue("acl3") .. "|" .. acl:cfgvalue("acl4"), "Proxy|No Proxy|Proxy")
	api.uci_set_c("acl1", "node", "bad")
	eq("  名称已转义", whole_page("acl").acl_rule.mode:cfgvalue("acl1"):find("Node [&lt;b>]", 1, true) ~= nil, true)

	-- 切换节点预览时说明的是预览的节点，不是已保存的
	api.uci_set_c("@global[0]", "node", "a")
	eq("预览分流节点", reasons(whole_page("global", nil, { pw_node = "s" })["@global[0]"].node, "@global[0]"), table.concat({ BAD, NO_FRONT, NO_IFACE, RULE }, "|"))
	eq("  没有预览时", reasons(whole_page("global")["@global[0]"].node, "@global[0]"), "")

	-- 主节点是 Socks 服务：没有启用时说明这一点；启用时看它使用的节点；会自动切换的有一个后备节点能用就不算阻断
	local function main_of(id) api.uci_set_c("@global[0]", "node", id); return reasons(whole_page("global")["@global[0]"].node, "@global[0]") end
	eq("主节点是 Socks 服务", main_of("S1") .. "/" .. main_of("S2") .. "/" .. main_of("S3"), NO_MEMBER .. "//" .. BAD)
	api.uci_set_c("S3", "autoswitch_backup_node", { "gone", "c", "a" })
	eq("  有能用的后备节点", main_of("S3"), "")
	api.uci_set_c("S3", "autoswitch_backup_node", { "gone", "c" })
	eq("  后备节点都不能用", main_of("S3"), BAD)
	api.uci_set_c("S1", "enabled", "0")
	eq("  已停用", main_of("S1"), "Socks service [1081] is not enabled, so the traffic that uses it is blocked.")

	-- 带有链式设置的节点删除后，引用会保留并阻断；没有记录的照官方行为处理，只显示已删除
	api.save_lost_node("@global[0]", "node", { [".name"] = "old", remarks = "Old" })
	eq("主节点已删除", main_of("old") .. "/" .. main_of("other"), "Node [Old] is blocked: it no longer exists./")
	api.uci_set_c("s", "default_node", "old")
	eq("分流节点用到链式节点，默认节点已删除", reasons(shunt_page("s"), 7), "Shunt rule [Default] is blocked: the target node no longer exists, while other rules use proxy chains")
	-- 规则级前置、Socks 服务等引用的节点被删除后，用记录里的名称，编号看不出是哪个节点
	for _, item in ipairs({ { "s", "R3_proxy_tag", "front", "<Front>" }, { "S2", "node", "used", "Used" } }) do
		api.uci_set_c(item[1], item[2], item[3])
		api.save_lost_node(item[1], item[2], { [".name"] = item[3], remarks = item[4] })
	end
	eq("规则级前置已删除", reasons(shunt_page("s"), 3), "Node [A] is blocked: its proxy chain lacks a preproxy node: ?<Front> -> A")
	eq("  Socks 服务的节点已删除", main_of("S2"), "Node [Used] is blocked: it no longer exists.")
	eq("  没有记录时用编号", api.get_chain_text({ "none", "a" }), "?none -> A")
	for _, option in ipairs({ "R2", "R3_proxy_tag", "R4_proxy_tag" }) do api.uci_del_c("s", option) end
	eq("  没有用到链式节点时照官方行为处理", reasons(shunt_page("s"), 7), "")

	-- 节点多时不能逐个读取：每读取一次就是一次 ubus 调用
	local check, count, get, foreach = api.get_blocked_checker(), 0, api.uci_get_c, api.uci_foreach_c
	api.uci_get_c, api.uci_foreach_c = function(...) count = count + 1; return get(...) end, function(...) count = count + 1; return foreach(...) end
	for _, id in ipairs({ "a", "bad", "c", "g", "e" }) do check({ [".name"] = id, [".type"] = "nodes" }) end
	api.uci_get_c, api.uci_foreach_c = get, foreach
	eq("检查多个节点时只读取一次设置", count, 2)

	-- 只是提示，出错时显示错误，不能让页面打不开
	local chain_front = api.chain.front_id
	api.chain.front_id = function() error("oops", 0) end
	eq("检查出错时显示错误", table.concat(api.get_blocked_checker()(api.uci_get_c("a")), "|"), "oops")
	api.chain.front_id = chain_front
	eq("  之后照常读取设置", api.get_blocked_checker()(api.uci_get_c("a"))[1], nil)
end

-- 负载均衡条目指向不存在的节点时允许保存其他设置；可以直接填写的地址照原样显示
H.load({ a = conf.a, h1 = { [".type"] = "haproxy_config", lbss = "gone" }, h2 = { [".type"] = "haproxy_config", lbss = "198.51.100.1:1080" } })
do
	local lbss = whole_page("haproxy").haproxy_config.lbss
	eq("负载均衡显示已删除的节点", shown(lbss, "h1") .. "|" .. shown(lbss, "h2"), "Deleted node: gone|198.51.100.1:1080")
	eq("  允许保存其他设置", lbss:validate("gone", "h1"), "gone")
	eq("  不能新填不存在的节点", lbss:validate("gone", "h2"), nil)
end

for _, name in ipairs({ "acl_config", "socks_config", "node_subscribe_config", "shunt_rules", "../server/user_config" }) do eq(name .. " 要编辑的部分已不存在时跳转，不再往下执行", next(whole_page(name, "gone")), nil) end

-- 直接当作 HTML 显示的内容：节点名来自订阅，流量信息来自机场，设备名由局域网设备上报，都可能带有标签和引号
do
	local evil = [[x"><img src=x onerror='a()'>]]
	local function decode(s) return (s:gsub("&#(%d+);", function(n) return string.char(n) end)) end
	local pcdata, get_cache_var, mac_hints = api.pcdata, api.get_cache_var, api.sys.net.mac_hints
	api.pcdata = function(s) return (tostring(s):gsub("[&<>\"']", function(c) return "&#" .. c:byte() .. ";" end)) end
	api.get_cache_var = function() return "n" end
	api.sys.net.mac_hints = function(f) f("00:00:5E:00:53:01", evil) end
	H.load({
		["@global[0]"] = { [".type"] = "global", node = "s" }, ["@global_forwarding[0]"] = conf.fw,
		n = node("Xray", { protocol = "vmess", remarks = evil, group = evil }), s = { type = "Xray", protocol = "_shunt", remarks = evil, R1 = "n" },
		R1 = { [".type"] = "shunt_rules", remarks = evil }, K1 = socks(evil, { node = "n", http_port = evil, enable_autoswitch = "1" }),
		A1 = { [".type"] = "acl_rule", remarks = evil, sources = "00:00:5E:00:53:01 " .. evil, node = "s" },
		sub1 = { [".type"] = "subscribe_list", remark = evil, rem_traffic = evil, expired_date = evil },
		V1 = { [".type"] = "server", enable = "1", type = "Xray", protocol = evil, remarks = evil, outbound_node = "gone" },
	})
	for _, item in ipairs({ { "global", "@global[0]", 7 }, { "acl", nil, 1 }, { "acl_config", "A1", 3 }, { "socks_config", "K1", 1 }, { "node_subscribe", nil, 5 }, { "node_subscribe_config", "sub1", 0 }, { "../server/index", nil, 2 } }) do
		local file, count, sections = item[1], 0, whole_page(item[1], item[2])
		for name, fields in pairs(sections) do
			local ids = { fields == sections.rules and 1 or name }
			api.uci_foreach_c(name, function(t) ids[#ids + 1] = t[".name"] end)
			for option, o in pairs(fields) do
				local html = { o.title or "", o.description or "" }
				for _, id in ipairs(o.rawhtml and ids or {}) do
					html[#html + 1] = tostring(o:cfgvalue(id))
					count = count + 1
				end
				html = table.concat(html)
				local leaked = html:find("<img", 1, true) or html:find('x"', 1, true)
				-- 浏览器先还原实体再执行事件里的代码，名称不能写在这里
				for event in html:gmatch('%son%l+="(.-)"') do leaked = leaked or decode(event):find("<img", 1, true) end
				eq(file .. " 的 " .. option .. " 已转义", leaked and html, nil)
			end
		end
		eq(file .. " 检查到当作 HTML 显示的内容", count >= item[3], true)
	end
	api.pcdata, api.get_cache_var, api.sys.net.mac_hints = pcdata, get_cache_var, mac_hints
end

-- 在主页和访问控制里选中分流节点时先预览：显示它的规则，规则里已删除的节点照样列出；预览不改动配置
do
	conf.s = { type = "Xray", protocol = "_shunt", remarks = "S", default_node = "a", R1 = "t", R1_proxy_tag = "a", R2 = "a", R2_proxy_tag = "t" }
	conf.R1, conf.R2 = { [".type"] = "shunt_rules", remarks = "r1" }, { [".type"] = "shunt_rules", remarks = "r2" }
	H.load(conf)
	for _, option in ipairs({ "R1", "R2_proxy_tag" }) do api.save_lost_node("s", option, { [".name"] = "t", remarks = "T" }) end
	for _, id in ipairs({ "@global[0]", "acl1" }) do api.save_lost_node(id, "node", api.uci_get_c("x")) end
	api.uci_del_c("x")
	for file, id in pairs({ global = "@global[0]", acl_config = "acl1" }) do
		eq(file .. " 选中已删除的节点时没有规则", whole_page(file, id).rules, nil)
		local before = H.encode(api.uci_get_c("s"))
		local sections = whole_page(file, id, { pw_node = "s" })
		eq(file .. " 预览分流节点", sections[id].node:cfgvalue(id) .. " " .. shown(sections[id].node, id), "s Xray _shunt：[S]")
		eq("  规则里已删除的节点", rows(sections.rules._node, 3) .. " " .. rows(sections.rules._proxy_tag, 2), "Deleted node: T|Xray VMess：[A]|Xray VMess：[A] Xray VMess：[A]|Deleted node: T")
		eq("  不改动配置", api.uci_get_c(id, "node") .. " " .. tostring(H.encode(api.uci_get_c("s")) == before), "x true")
		eq("  不能预览普通节点", whole_page(file, id, { pw_node = "a" })[id].node:cfgvalue(id), "x")
	end
end
-- 编辑页切换协议时也是预览：换成分流再换回来，已保存的前置和落地都在；新建的节点还没有类型
for file, t in pairs({ ["1_sing-box"] = "sing-box", ["2_xray"] = "Xray" }) do
	H.load({ n = node(t, { protocol = "vmess", remarks = "N", chain_proxy = "1", preproxy_node = "x", to_node = "y" }), a = node(t, { protocol = "vmess", remarks = "A" }), new = { group = "g" },
		s = { type = t, protocol = "_shunt", remarks = "S", default_node = "x", default_proxy_tag = "a" }, R1 = { [".type"] = "shunt_rules", remarks = "r1" } })
	f = page(file, t, "n", nil, { pw_protocol = "_shunt" })
	eq(t .. " 从普通节点预览分流", tostring(f._node ~= nil) .. " " .. tostring(f.preproxy_node), "true nil")
	eq("  没有已删除的节点", tostring(f._node.keys.x) .. tostring(f._node.keys.a), "niltrue")
	f = page(file, t, "n", nil, { pw_protocol = "vless" })
	eq("  换成其他协议时前置和落地还在", tostring(shown(f.preproxy_node, "n")) .. " " .. tostring(shown(f.to_node, "n")), "Deleted node: x Deleted node: y")
	f = page(file, t, "s")
	eq("  已保存的分流节点", rows(f._node, 2), "Close (Not use)|Deleted node: x")
	f = page(file, t, "s", nil, { pw_protocol = "vmess" })
	eq("  从分流预览普通协议", tostring(f._node) .. " " .. tostring(f.preproxy_node.keys.a) .. " " .. tostring(f.preproxy_node.description:find("Saved path", 1, true)), "nil true nil")
	f = page(file, t, "new")
	eq("  新建的节点", tostring(f.preproxy_node:validate("a", "new")) .. " " .. tostring(f.to_node:validate("a", "new")), "a a")
end
f = page("0_socks", "Socks", "new"); eq("新建的 Socks 节点", f.preproxy_node:validate("a", "new"), "a")

-- 订阅组改名：节点的分组、按组批量添加的设置、已删除节点的记录都要跟着改，否则分组变空、重新订阅后找不回原节点
for file, name in pairs({ node_subscribe_config = "sub1", node_subscribe = "subscribe_list" }) do
	H.load({ sub1 = { [".type"] = "subscribe_list", remark = "Old 组" }, n1 = node("Xray", { protocol = "vmess", remarks = "N", group = "old 组" }), n2 = node("Xray", { protocol = "vmess", remarks = "M", group = "other" }),
		b = { type = "Xray", protocol = "_balancing", node_add_mode = "batch", node_group = "other Old%20%E7%BB%84" }, socks_1 = socks("1081", { backup_node_group = "Old%20%E7%BB%84 other" }), acl1 = { [".type"] = "acl_rule", node = "x" } })
	api.save_lost_node("acl1", "node", { [".name"] = "x", remarks = "X", group = "old 组" })
	whole_page(file, "sub1")[name].remark:write("sub1", "New")
	eq(file .. " 改名", table.concat({ api.uci_get_c("n1", "group"), api.uci_get_c("n2", "group"), api.uci_get_c("b", "node_group"), api.uci_get_c("socks_1", "backup_node_group"), api.uci_get_c("acl1", "node_lost"):match('"group":"([^"]*)"') }, "|"), "New|other|other New|New other|New")
end

-- 删除节点前的提示：执行控制器里真实的函数，列出会被阻断的设置，包括间接用到的
do
	local file = assert(io.open("luci-app-passwall/luasrc/controller/passwall.lua"))
	local code = file:read("*a"); file:close()
	local from = assert(code:find("local function get_selected_nodes()", 1, true))
	code = code:sub(from, assert(code:find("\nfunction delete_select_nodes()", from, true)))
	-- 设置要完整，否则节点原来就被阻断，不会列出
	local function V(name, extra)
		local t = { protocol = "vmess", remarks = name, address = name .. ".example.com", port = "443", uuid = "11111111-1111-4111-8111-111111111111", security = "auto", transport = "raw" }
		for k, v in pairs(extra or {}) do t[k] = v end
		return node("Xray", t)
	end
	local function F(name, id) return V(name, { chain_proxy = "1", preproxy_node = id }) end
	local function L(name, id) return V(name, { chain_proxy = "2", to_node = id }) end
	local function G(members, fallback, extra) local t = { type = "Xray", protocol = "_balancing", remarks = "组", balancing_node = members, fallback_node = fallback }; for k, v in pairs(extra or {}) do t[k] = v end return t end
	local function list(sections, ids, want, name)
		sections.a, sections.p = sections.a or V("a"), sections.p or V("p")
		H.load(sections)
		local got
		local env = setmetatable({ api = api, uci_foreach = api.uci_foreach_c, http = { formvalue = function() return ids end }, http_write_json = function(t) got = t end }, { __index = _G })
		setfenv(assert(loadstring(code)), env)(); env.chain_dependents()
		eq("删除提示：" .. name, table.concat(got, ","), want)
	end
	list({ b = F("b", "a"), c = F("c", "b"), d = F("d", "p") }, "a", "b,c", "间接以它为前置")
	list({ b = F("b", "a"), c = F("c", "b") }, "a,b", "c", "不列出一并删除的节点")
	list({ b = L("b", "a"), c = L("c", "b"), d = F("d", "b") }, "a", "b", "落地节点只影响直接选用它的节点")
	list({ b = F("b", "a"), c = L("c", "b") }, "a", "b", "作落地节点时用不到它自己的前置")
	list({ x = F("x", "y"), y = F("y", "x"), b = F("b", "a") }, "a", "b", "其他节点成环也能结束")
	list({ b = V("b") }, "a", "", "没有受影响的设置")
	-- 分流规则
	local function rules(s, extra)
		local t = { s = { type = "Xray", protocol = "_shunt", remarks = "S" }, b = F("b", "a"), l = L("l", "a"), c = F("c", "p") }
		for i = 1, 6 do t["R" .. i] = { [".type"] = "shunt_rules", remarks = "r" .. i } end
		for k, v in pairs(s) do t.s[k] = v end
		for k, v in pairs(extra or {}) do t[k] = v end
		return t
	end
	list(rules({ R1 = "b", R2 = "a", R3 = "c", R4 = "_direct", R4_proxy_tag = "a", R5 = "l", R6 = "p", default_node = "b" }), "a", "Shunt Rule [S]: r1,Shunt Rule [S]: r5,Shunt Rule [S]: Default,b,l", "规则的目标")
	list(rules({ R1 = "p", R1_proxy_tag = "a", R2 = "a", R2_proxy_tag = "p", R3 = "p", R3_proxy_tag = "b", R4 = "b", R4_proxy_tag = "p", R5 = "l", R5_proxy_tag = "p", R6 = "a", R6_proxy_tag = "a" }), "a",
		"Shunt Rule [S]: r1,Shunt Rule [S]: r2,Shunt Rule [S]: r3,Shunt Rule [S]: r5,b,l", "规则级前置")
	list(rules({ R1 = "c" }), "c", "Shunt Rule [S]: r1", "目标自己带前置，删除后保留引用并阻断")
	list(rules({ R1 = "g", R1_proxy_tag = "a", R2 = "gone", R2_proxy_tag = "p" }, { g = G({ "p" }) }), "a", "b,l", "原来就被阻断的规则不算")
	list(rules({ R1 = "c", default_node = "a" }), "a", "Shunt Rule [S]: Default,b,l", "默认节点没有链式设置，其他规则用到链式代理")
	list(rules({ R1 = "p", default_node = "a" }), "a", "b,l", "默认节点，各条规则都没有用到链式代理")
	-- 分组和 Socks 服务
	list({ b = F("b", "a"), g = G({ "a", "b" }), h = G({ "b", "p" }), c = F("c", "g"), d = F("d", "h") }, "a", "b,c,组", "分组的成员全部不可用")
	-- 成员都不可用时，生成配置会阻断整个分组，不使用后备
	list({ b = F("b", "a"), g = G({ "b" }, "_direct"), c = F("c", "g") }, "a", "b,c,组", "分组的成员全部不可用，后备为直连")
	list({ b = F("b", "a"), g = G({ "b" }, "p"), c = F("c", "g") }, "a", "b,c,组", "分组的成员全部不可用，还有后备节点")
	list({ g = G({ "p" }, "a"), c = F("c", "g") }, "a", "", "分组只失去后备节点")
	list({ g = G({ "p" }, nil, { chain_proxy = "2", to_node = "a" }), c = F("c", "g") }, "a", "组", "分组自己的落地节点")
	list({ g = G(nil), c = F("c", "g") }, "a", "", "原来就没有成员的分组不算")
	list({ x = F("x", "gone"), g = G({ "a", "x" }), c = F("c", "g") }, "a", "c,组", "分组剩下的成员原来就不能用")
	list({ x = F("x", "gone"), g = G({ "p", "x" }, "a"), c = F("c", "g") }, "a", "", "分组里能用的成员没有删除")
	list({ b = F("b", "a"), K1 = socks("1081", { node = "b" }), K2 = socks("1082", { node = "a" }), K3 = socks("1083", { node = "b", enable_autoswitch = "1", autoswitch_backup_node = { "p" } }), K4 = socks("1084", { node = "b", enable_autoswitch = "1", autoswitch_backup_node = { "a" } }),
		K5 = socks("1085", { node = "a" }), c = F("c", "K1"), d = F("d", "K2"), e = F("e", "K3"), f = F("f", "K4") }, "a", "Socks Config [1081],Socks Config [1082],Socks Config [1084],b,c,d,f", "Socks 服务，用作前置的不能换成别的节点")
	list({ b = F("b", "a"), K1 = socks("1081", { node = "p" }) }, "a", "b", "Socks 服务没有用到被删的节点")
	list({ b = F("b", "a"), K1 = socks("1081", { node = "p" }) }, "a,p", "Socks Config [1081],b", "Socks 服务没有可以换的节点")
	list({ b = F("b", "a"), x = V("x"), K1 = socks("1081", { node = "p" }) }, "a,p", "b", "Socks 服务还有可以换的节点")
	-- 其他用到节点的地方
	list({ ["@global[0]"] = { [".type"] = "global", node = "b" }, b = F("b", "a"), A1 = { [".type"] = "acl_rule", enabled = "1", mode = "1", remarks = "电视", node = "b" }, A2 = { [".type"] = "acl_rule", enabled = "1", mode = "1", remarks = "手机", node = "b", use_global_config = "1" },
		A3 = { [".type"] = "acl_rule", enabled = "1", mode = "0", remarks = "平板", node = "b" }, A4 = { [".type"] = "acl_rule", enabled = "1", remarks = "打印机", node = "b" },
		g1 = { [".type"] = "subscribe_list", remark = "机场1", chain_proxy = "1", preproxy_node = "b" }, g2 = { [".type"] = "subscribe_list", remark = "机场2", chain_proxy = "2", to_node = "a" }, g3 = { [".type"] = "subscribe_list", remark = "机场3", preproxy_node = "a" },
		V1 = { [".type"] = "server", enable = "1", remarks = "V", outbound_node = "a" } }, "a", "Proxy Node,ACLs: 电视,Node Subscribe: 机场1,Node Subscribe: 机场2,Server: V,b", "主节点、访问控制、订阅组和服务端")
end

-- 透明代理是否用到链式节点：用到时，重启期间和启动失败时都要阻断，不能直连；没有用到时一切照官方行为
do
	local function V(extra) local t = { protocol = "vmess" }; for k, v in pairs(extra or {}) do t[k] = v end return node("Xray", t) end
	local front, landing = { chain_proxy = "1", preproxy_node = "p" }, { chain_proxy = "2", to_node = "p" }
	local function S(rules) local t = { type = "Xray", protocol = "_shunt", default_node = "_direct" }; for k, v in pairs(rules) do t[k] = v end return t end
	local function G(members, extra) local t = { type = "Xray", protocol = "_balancing", balancing_node = members }; for k, v in pairs(extra or {}) do t[k] = v end return t end
	local lost = api.jsonc.stringify({ [".name"] = "x", remarks = "X" })
	local function used(name, want, n, extra, global)
		local sections = { ["@global[0]"] = { [".type"] = "global", enabled = "1", node = "n" }, n = n, a = V(), p = V(), f = V(front), R1 = { [".type"] = "shunt_rules", remarks = "r1" } }
		for k, v in pairs(global or {}) do sections["@global[0]"][k] = v end
		for k, v in pairs(extra or {}) do sections[k] = v end
		H.load(sections)
		eq("是否用到链式节点：" .. name, tostring(api.is_chain_used()), want)
	end
	used("普通节点", "false", V())
	used("设有前置", "true", V(front))
	used("设有落地", "true", V(landing))
	used("没有启用的主节点", "false", V(front), nil, { enabled = "0" })
	used("分流到普通节点", "false", S({ R1 = "a", default_node = "p" }))
	used("分流的目标设有前置", "true", S({ R1 = "f" }))
	used("分流的默认节点设有前置", "true", S({ default_node = "f" }))
	used("分流规则设有前置", "true", S({ R1 = "a", R1_proxy_tag = "p" }))
	used("分流规则直连时残留的前置", "false", S({ R1 = "_direct", R1_proxy_tag = "p" }))
	used("分流规则的目标已丢失", "true", S({ R1 = "x", R1_lost = lost }))
	used("分流规则的目标不存在，原来没有链式设置", "false", S({ R1 = "x" }))
	used("分组的成员设有前置", "true", G({ "a", "f" }))
	used("分组的后备设有前置", "true", G({ "a" }, { fallback_node = "f" }))
	used("按组批量添加的成员设有前置", "true", G(nil, { node_add_mode = "batch", node_group = "sub" }), { m = V({ remarks = "M", group = "sub", chain_proxy = "1", preproxy_node = "p" }) })
	used("分组都是普通节点", "false", G({ "a", "p" }))
	used("Socks 服务的节点设有前置", "true", socks("1081", { node = "f" }))
	used("Socks 服务的节点已丢失", "true", socks("1081", { node = "x", node_lost = lost }))
	used("Socks 服务的后备节点设有前置", "true", socks("1081", { node = "a", enable_autoswitch = "1", autoswitch_backup_node = { "f" } }))
	used("主节点已丢失", "true", nil, nil, { node = "x", node_lost = lost })
	used("主节点不存在，原来没有链式设置", "false", nil, nil, { node = "x" })
	used("记录已过时", "false", V(), nil, { node_lost = lost })
	local function acl(extra) local t = { [".type"] = "acl_rule", enabled = "1", mode = "1", node = "f" }; for k, v in pairs(extra or {}) do t[k] = v end return { A1 = t } end
	used("访问控制的节点设有前置", "true", V(), acl(), { acl_enable = "1" })
	used("访问控制的节点已丢失", "true", V(), acl({ node = "x", node_lost = lost }), { acl_enable = "1" })
	used("访问控制没有启用", "false", V(), acl(), { acl_enable = "0" })
	used("访问控制的这一项没有启用", "false", V(), acl({ enabled = "0" }), { acl_enable = "1" })
	used("访问控制使用全局配置", "false", V(), acl({ use_global_config = "1" }), { acl_enable = "1" })
	used("访问控制的这一项不代理", "false", V(), acl({ mode = "0" }), { acl_enable = "1" })
	used("分流和分组互相指向也能结束", "false", S({ R1 = "g" }), { g = G({ "n" }, { fallback_node = "g" }) })
end

-- 在主页面删除 Socks 服务：它的节点设有链式代理时，用到它的设置保留并阻断，否则照官方行为换成别的节点
do
	local file = assert(io.open("luci-app-passwall/luasrc/model/cbi/passwall/client/global.lua"))
	local code = file:read("*a"); file:close()
	code = "local s2 = {}\n" .. assert(code:match("\n(function s2%.remove.-\nend)\n")) .. "\nreturn s2.remove"
	local function remove(sections)
		H.load(sections)
		local map = { foreach = function(_, t, f) api.uci_foreach_c(t, f) end, set = function(_, ...) return api.uci_set_c(...) end, del = function(_, ...) return api.uci_del_c(...) end }
		function map:get(id, option) return option and api.uci_get_c(id, option) or not option and api.uci_get_c(id) or nil end
		setfenv(assert(loadstring(code)), setmetatable({ api = api, translate = api.i18n.translate, TypedSection = { remove = function(_, id) api.uci_del_c(id) end } }, { __index = _G }))()({ map = map }, "K1")
	end
	local function config(n)
		return { ["@global[0]"] = { [".type"] = "global", node = "K1" }, a = node("Xray", { protocol = "vmess" }), p = node("Xray", { protocol = "vmess" }), n = node("Xray", n),
			K1 = socks("1081", { node = "n" }), A1 = { [".type"] = "acl_rule", node = "K1" }, R1 = { [".type"] = "shunt_rules", remarks = "r1" }, R2 = { [".type"] = "shunt_rules", remarks = "r2" },
			s = node("Xray", { protocol = "_shunt", R1 = "K1", R2 = "a", default_node = "K1" }) }
	end
	local function blocked(id, option) return tostring(api.get_lost_node(api.uci_get_c(id), option) ~= nil) end
	remove(config({ protocol = "vmess", chain_proxy = "1", preproxy_node = "p" }))
	eq("删除带链式节点的 Socks 服务：主节点、访问控制、规则和默认", blocked("@global[0]", "node") .. "," .. blocked("A1", "node") .. "," .. tostring(api.get_rule_blocked(api.uci_get_c("s"), "R1") ~= nil) .. "," .. tostring(api.get_rule_blocked(api.uci_get_c("s"), "default_node") ~= nil), "true,true,true,true")
	eq("删除带链式节点的 Socks 服务：其他规则", api.get_rule_blocked(api.uci_get_c("s"), "R2"), nil)
	remove(config({ protocol = "vmess" }))
	eq("删除普通 Socks 服务", tostring(api.uci_get_c("@global[0]", "node") ~= "K1") .. "," .. api.uci_get_c("A1", "node") .. "," .. blocked("s", "R1"), "true,default,false")
	local lost = config({ protocol = "vmess" })
	lost.n, lost.K1.node_lost = nil, api.jsonc.stringify({ [".name"] = "n", remarks = "旧节点" })
	remove(lost)
	eq("Socks 服务的节点原来就已丢失", blocked("@global[0]", "node") .. "," .. blocked("A1", "node") .. "," .. blocked("s", "R1"), "true,true,true")
	-- 链式节点经分流、分组、后备和自动切换间接用到时，同样不能换成别的出口
	for name, change in pairs({
		["分流规则"] = function(c) c.K1.node = "s2"; c.s2 = node("Xray", { protocol = "_shunt", R1 = "b", default_node = "a" }) end,
		["分流规则的前置"] = function(c) c.K1.node = "s2"; c.s2 = node("Xray", { protocol = "_shunt", R1 = "a", R1_proxy_tag = "p", default_node = "a" }) end,
		["分组"] = function(c) c.K1.node = "g"; c.g = node("Xray", { protocol = "_balancing", balancing_node = { "a", "b" } }) end,
		["分组的后备"] = function(c) c.K1.node = "g"; c.g = node("Xray", { protocol = "_balancing", balancing_node = { "a" }, fallback_node = "b" }) end,
		["自动切换的备用节点"] = function(c) c.K1.enable_autoswitch, c.K1.autoswitch_backup_node = "1", { "b" } end,
		["另一个 Socks 服务"] = function(c) c.K1.node = "s2"; c.K2 = socks("1082", { node = "b" }); c.s2 = node("Xray", { protocol = "_shunt", default_node = "K2" }) end,
	}) do
		local c = config({ protocol = "vmess" })
		c.b = node("Xray", { protocol = "vmess", chain_proxy = "1", preproxy_node = "p" })
		change(c)
		remove(c)
		eq("Socks 服务间接用到链式节点：" .. name, blocked("@global[0]", "node") .. "," .. blocked("A1", "node") .. "," .. blocked("s", "R1") .. "," .. blocked("s", "default_node"), "true,true,true,true")
	end
	-- 分流节点经另一个 Socks 服务用作前置：它是链路中的一跳，规则的目标不能换成默认出口
	local hop = config({ protocol = "vmess" })
	hop.K2, hop.x = socks("1082", { node = "s" }), node("Xray", { protocol = "vmess", chain_proxy = "1", preproxy_node = "K2" })
	remove(hop)
	eq("Socks 服务是链路中的分流节点的目标", blocked("s", "R1") .. "," .. blocked("s", "default_node") .. "," .. tostring(api.get_rule_blocked(api.uci_get_c("s"), "R2")), "true,true,nil")
	-- 用作前置的服务总会因此阻断，保留名称才能在页面上看出是哪一个
	local front = config({ protocol = "vmess" })
	front.a.chain_proxy, front.a.preproxy_node, front.s.R2_proxy_tag = "1", "K1", "K1"
	front.p.preproxy_node = "K1"
	remove(front)
	local names = {}
	for i, item in ipairs({ { "a", "preproxy_node" }, { "s", "R2_proxy_tag" }, { "s", "R1" }, { "p", "preproxy_node" } }) do names[i] = (api.get_lost_node(api.uci_get_c(item[1]), item[2]) or {}).remarks or "没有" end
	eq("删除用作前置的 Socks 服务", table.concat(names, "|"), "Socks Config [1081]|Socks Config [1081]|没有|没有")
end

-- 已保存、但不在候选里的值，例如当前核心不支持、组件已卸载：如实显示，保存其他设置时保留；没有保存过的照样不能选
do
	local reads = 0
	local m = { get = function(_, id, option) reads = reads + 1; return api.uci_get_c(id, option) end, api = api }
	local function render(o, id) reads = 0; o:render(id); return table.concat(o.rendered, ",") end
	H.load({ n = node("Xray", { protocol = "vmess", security = "zero" }), b = { type = "Xray", protocol = "_balancing", node_group = "g1 %E6%97%A7+" }, new = {} })
	local o = cbi.ListValue(m, nil, "security")
	o:value("auto", "Auto"); o:value("none")
	eq("单选框补上已保存的值", render(o, "n"), "auto=Auto,none=none,zero=zero (not available)")
	eq("  只在显示这一行时补上", render(o, "new") .. " " .. #o.keylist .. #o.vallist .. #o.deplist, "auto=Auto,none=none 222")
	-- 每读取一次设置就是一次 ubus 调用，节点多时很慢
	eq("  显示时只读取一次设置", reads, 1)
	eq("  显示后照常读取", o:cfgvalue("n") .. tostring(o:cfgvalue("new")), "zeronil")
	eq("  保存时保留", o:validate("zero", "n"), "zero")
	eq("  不能新选", tostring(o:validate("zero", "new")) .. tostring(o:validate("other", "n")), "nilnil")
	o.is_used = function(_, id) return id == "new" end
	eq("  正在使用却没有值时不默认选第一项", render(o, "new") .. " " .. render(o, "b"), "=-- Please choose --,auto=Auto,none=none auto=Auto,none=none")
	o = cbi.MultiValue(m, nil, "node_group")
	o.encoded = true
	o:value("g1"); o:value("g2")
	eq("多选框补上已保存的值", render(o, "b"):gsub("!", ""), "g1=g1,g2=g2,%E6%97%A7+=旧  (not available)")
	eq("  显示时只读取一次设置", reads, 1)
	eq("  保存时保留", o:validate({ "g2", "%E6%97%A7+" }, "b"), "g2 %E6%97%A7+")
	eq("  不能新选", tostring(o:validate({ "g1", "g3" }, "b")) .. " " .. tostring(o:validate("g3", "b")) .. " " .. #o.keylist, "g1 nil 2")

	-- 节点页的各类型选项：换了类型或协议后，原来的值与新的选项无关，不能带过去
	local function typed(type_name, protocols, form)
		query = form or {}
		local parent = { section = "n", fields = { type = { formvalue = function() return type_name end, write = function() end } }, val = {}, children = {}, append = function(self, item) self.children[#self.children + 1] = item end }
		local s = { parent = parent, section = "n", type_name = type_name, option_prefix = "x_", map = m, fields = {}, children = {}, append = parent.append }
		set_type_cbi(s)
		local protocol, security = s:option(cbi.ListValue, "protocol"), s:option(cbi.ListValue, "security")
		function protocol:formvalue() return form and form.x_protocol end
		function security:formvalue() return form and form.x_security end
		for _, key in ipairs(protocols) do protocol:value(key) end
		security:value("auto")
		s:option(cbi.ListValue, "address")
		local current = api.cbi_preview_protocol(s, parent)
		type_cbi_section(parent, s)
		local names = {}
		for i, item in ipairs(parent.children) do names[i] = item.config_option end
		return current .. " " .. table.concat(names, ",") .. " " .. render(protocol, "n") .. " " .. render(security, "n"), protocol, security, parent
	end
	eq("类型和协议都没变", (typed("Xray", { "vmess", "vless" })), "vmess protocol,security,address vmess=vmess,vless=vless auto=auto,zero=zero (not available)")
	eq("换了协议", (typed("Xray", { "vmess", "_shunt" }, { pw_protocol = "_shunt" })), "_shunt protocol,security,address vmess=vmess,_shunt=_shunt auto=auto")
	eq("换了类型", (typed("sing-box", { "vmess", "vless" })), "vmess protocol,security,address vmess=vmess,vless=vless auto=auto")
	render(select(2, typed("Xray", { "vmess", "vless" })), "n")
	eq("  值在候选里时不必读取类型和协议", reads, 1)
	-- 核心不支持已保存的协议：换成别的协议会丢掉整个节点的设置，所以只显示协议，其他设置不显示也不改动
	local text, protocol, _, parent = typed("Xray", { "vless", "socks" })
	eq("核心不支持已保存的协议", text, "vless protocol vless=vless,socks=socks,vmess=vmess (not available) auto=auto")
	eq("  页面脚本在换协议时要重新载入", parent.only_protocol, true)
	eq("  保存时保留", protocol:validate("vmess", "n"), "vmess")
	text, _, _, parent = typed("Xray", { "vless", "socks" }, { ["cbi.submit"] = "1", x_protocol = "vmess" })
	eq("  提交时同样只处理协议", text:match("^%S+ %S+") .. tostring(parent.only_protocol), "vless protocoltrue")
	text, _, _, parent = typed("Xray", { "vless", "socks" }, { pw_protocol = "socks" })
	eq("  换成支持的协议后照常显示", text:match("^%S+ %S+") .. tostring(parent.only_protocol), "socks protocol,security,addressnil")
	eq("  换了类型时照常显示", (typed("sing-box", { "vless", "socks" })), "vless protocol,security,address vless=vless,socks=socks auto=auto")
	query = {}
end
-- 服务端的用户：正在使用却没有选择时不替用户选第一个；新建或刚打开认证时照官方默认
for file, item in pairs({ ["0_socks"] = { "Socks", "auth" }, ["3_ss-rust"] = { "SS-Rust" }, ["4_ssr"] = { "SSR" } }) do
	H.load({ v1 = { [".type"] = "server", type = item[1], auth = "1" }, v2 = { [".type"] = "server", type = item[1], custom = "1" }, v3 = { [".type"] = "server", type = "Xray", auth = "1" } })
	local names = {}
	for i, id in ipairs({ "v1", "v2", "v3" }) do
		local o = page("../../server/type/" .. file, item[1], id).user
		names[i] = o.is_used and o:is_used(id) and "请选择" or "默认"
	end
	eq(item[1] .. " 服务端没有选择用户", table.concat(names, ","), "请选择,默认,默认")
end
-- 没有填写网卡的节点和服务端运行时会阻断，所以显示时必填（隐藏时的处理见下面“必填项”）；
-- 节点的“出站接口”留空是官方提供的“全部”，即不绑定网卡，照样可以不填
for _, item in ipairs({ { "1_sing-box", "sing-box" }, { "2_xray", "Xray" } }) do
	H.load({ n = node(item[2], { protocol = "_iface" }), a = node(item[2], { protocol = "vmess", chain_proxy = "3" }), v = { [".type"] = "server", type = item[2], outbound_node = "_iface" } })
	eq(item[2] .. " 网卡节点必须填写网卡", page(item[1], item[2], "n").iface.rmempty, false)
	eq(item[2] .. " 服务端自定义网卡必须填写网卡", page("../../server/type/" .. item[1], item[2], "v").outbound_node_iface.rmempty, false)
	local o = page(item[1], item[2], "a").outbound_iface
	eq(item[2] .. " 节点的出站接口可以是全部", tostring(o.rmempty) .. " " .. o.keylist[1] .. "=" .. tostring(o.vallist and o.vallist[1] or o.labels and o.labels[""]), "nil =All")
end
-- sing-box 的 Shadowsocks 没有 TLS 和传输方式，设置了也不起作用，所以页面不提供；ShadowTLS 和插件照常
do
	local tags = api.get_singbox_tags
	api.get_singbox_tags = function() return "with_quic with_utls with_grpc" end
	H.load({ n = node("sing-box", { protocol = "shadowsocks" }), x = node("Xray", { protocol = "shadowsocks" }), v = { [".type"] = "server", type = "sing-box", protocol = "shadowsocks" }, w = { [".type"] = "server", type = "Xray", protocol = "shadowsocks" } })
	local function offered(file, t, id)
		local fields, list = page(file, t, id), {}
		for _, name in ipairs({ "tls", "reality", "transport", "shadowtls", "plugin_enabled", "mux" }) do
			for _, d in ipairs(fields[name] and fields[name].deps or {}) do
				if d.protocol == "shadowsocks" then list[#list + 1] = name .. (d.tls == nil and "" or " tls=" .. tostring(d.tls)) end
			end
		end
		return table.concat(list, ",")
	end
	eq("sing-box 的 Shadowsocks 节点提供的选项", offered("1_sing-box", "sing-box", "n"), "shadowtls,plugin_enabled,mux")
	eq("sing-box 的 Shadowsocks 服务端提供的选项", offered("../../server/type/1_sing-box", "sing-box", "v"), "mux")
	eq("Xray 的 Shadowsocks 节点照常提供", offered("2_xray", "Xray", "x"), "tls,transport")
	eq("Xray 的 Shadowsocks 服务端照常提供", offered("../../server/type/2_xray", "Xray", "w"), "tls,transport")
	-- sing-box 不支持 VLESS 的加密方式，填写了也不会加密；TUIC 两端的 ALPN 要相同，客户端默认使用 h3
	local server = page("../../server/type/1_sing-box", "sing-box", "v")
	eq("sing-box 服务端不提供 VLESS 的加密方式", server.decryption, nil)
	eq("  TUIC 默认的 ALPN", server.tuic_alpn.default .. " " .. table.concat(server.tuic_alpn.keylist, " "), "h3 default h3 h2 h3,h2 http/1.1 h2,http/1.1 h3,h2,http/1.1 spdy/3.1 h3,spdy/3.1")
	-- 只对 TCP 有效的选项，不提供给只使用 UDP 的协议
	local client = page("2_xray", "Xray", "x")
	local function tcp_options(protocol)
		local list = {}
		for _, name in ipairs({ "domain_strategy", "happy_eyeballs", "tcp_fast_open", "tcpMptcp" }) do
			for _, d in ipairs(client[name].deps) do
				if d.protocol == protocol then list[#list + 1] = name .. (d.happy_eyeballs == false and "(happy_eyeballs=false)" or "") end
			end
		end
		return table.concat(list, ",")
	end
	eq("Xray 的 VLESS 节点提供的选项", tcp_options("vless"), "domain_strategy(happy_eyeballs=false),happy_eyeballs,tcp_fast_open,tcpMptcp")
	eq("  WireGuard", tcp_options("wireguard"), "domain_strategy")
	eq("  Hysteria2", tcp_options("hysteria2"), "domain_strategy")
	api.get_singbox_tags = tags
end
-- 服务端不能启动或被阻断时，列表和编辑页写明原因，与日志相同
do
	local function server(extra) local t = { [".type"] = "server", enable = "1", remarks = "A", type = "Xray", protocol = "socks" }; for k, v in pairs(extra) do t[k] = v end return t end
	H.load({
		u1 = { [".type"] = "user", username = "me", password = "p" }, u2 = { [".type"] = "user" }, a = node("Xray", { protocol = "vmess" }), b = node("Xray", { protocol = "vmess", chain_proxy = "1", preproxy_node = "a" }),
		v1 = server({ users = { "gone" } }), v2 = server({ users = { "u1" } }), v3 = server({ users = { "u1", "gone" } }), v4 = server({ type = "Socks", auth = "1", user = "gone" }), v5 = server({ type = "SS-Rust", method = "aes-256-gcm", user = "" }),
		v6 = server({ users = { "gone" }, enable = "0" }), v7 = server({ outbound_node = "gone" }), v8 = server({ outbound_node = "b" }), v9 = server({ outbound_node = "_iface" }), v10 = server({ outbound_node = "a" }), v11 = server({ users = { "gone" }, outbound_node = "gone" }),
	})
	local remarks = whole_page("../server/index").server.remarks
	-- 原因里的长名称可以换行，不会把表格撑得比屏幕宽
	local function message(id) return remarks:cfgvalue(id):gsub("^A", ""):gsub("^<br><font color=\"red\" style=\"overflow%-wrap: anywhere\">(.*)</font>$", "%1") .. "" end
	local missing = "Server [A] is not started: no user is selected, or the selected user no longer exists or has no username or password"
	eq("服务端列表：用户已删除", message("v1"), missing)
	eq("  Socks 类型", message("v4"), missing)
	eq("  旧版本已清空用户的 SS-Rust", message("v5"), missing)
	eq("  同时还有其他问题时先说明不能启动", message("v11"), missing)
	eq("  用户正常、只有一部分已删除、没有启用时不提示", message("v2") .. message("v3") .. message("v6"), "")
	eq("  出口节点已删除", message("v7"), "Server [A] is blocked: the outbound node no longer exists")
	eq("  出口节点设有前置", message("v8"), "Server [A] is blocked: the outbound node has a preproxy or landing node, which the server does not support")
	eq("  没有填写网卡", message("v9"), "Server [A] is blocked: no network interface is set")
	eq("  出口节点正常", message("v10"), "")
	eq("  没有填写完整的用户不能使用", table.concat(api.get_server_users(server({ users = { "u1", "u2", "gone" } })), ","), "u1")
end

-- 必填项按显示条件隐藏后不会提交：要能保存，并删掉原来的值；显示着却没有填的仍然不让保存
do
	local form, saved, missing
	local cbi = new_cbi()
	-- 与 LuCI 的 cbi.lua 相同的判断
	function cbi.AbstractValue:parse(section)
		local value = self:formvalue(section)
		if value and #value > 0 then saved = value elseif self.rmempty or self.optional then saved = "删除" elseif saved ~= value then missing = true end
	end
	function cbi.AbstractValue:add_error(_, kind) missing = kind == "missing" end
	local parse = api.jsonc.parse
	package.loaded["luci.cbi"], package.loaded["luci.http"] = cbi, { formvalue = function(name) return form[name] end, getenv = function() end }
	api.util.class = function(base) return setmetatable({}, { __index = base }) end
	set_default_cbi()
	local function save(name, deps, values, want, option)
		option = option or {}
		form, saved, missing = values, not option.new and "旧值" or nil, nil
		api.jsonc.parse = function() return deps end
		local o = setmetatable({ rmempty = false, optional = option.optional, formvalue = function() return form.x end, cfgvalue = function() return saved end, deplist2json = function() end }, { __index = cbi.AbstractValue })
		o:parse("s", option.novld)
		eq("必填项：" .. name, (missing and "拒绝" or saved or "没有值") .. "," .. tostring(o.rmempty), want .. ",false")
	end
	save("条件不满足", { { a = "1" } }, {}, "删除")
	save("开关关闭", { { a = true } }, {}, "删除")
	save("反向条件不满足", { { a = "", ["!reverse"] = true } }, {}, "删除")
	save("所有条件都不满足", { { a = "1", b = "2" }, { c = false } }, { a = "1", c = "1" }, "删除")
	save("条件满足但没有提交", { { a = "1" } }, { a = "1" }, "拒绝")
	save("开关打开但没有提交", { { a = true, b = false } }, { a = "1", b = "0" }, "拒绝")
	save("反向条件满足但没有提交", { { a = "", ["!reverse"] = true } }, { a = "n" }, "拒绝")
	save("第二组条件满足但没有提交", { { a = "1" }, { c = false } }, {}, "拒绝")
	save("显示着填了空值", { { a = "1" } }, { a = "1", x = "" }, "拒绝")
	save("没有显示条件", {}, {}, "拒绝")
	save("正常填写", { { a = "1" } }, { a = "1", x = "新值" }, "新值")
	-- 新版 LuCI 的下拉输入框没有值时不提交，从来没有填过的也要拒绝
	save("从来没有填过，也没有提交", { { a = "1" } }, { a = "1" }, "拒绝", { new = true })
	save("从来没有填过，提交了空值", { { a = "1" } }, { a = "1", x = "" }, "拒绝", { new = true })
	save("从来没有填过，但没有显示", { { a = "1" } }, { a = "2" }, "删除", { new = true })
	save("从来没有填过，但标为可选", { { a = "1" } }, { a = "1" }, "删除", { new = true, optional = true })
	save("保存后重新读取时不再检查", { { a = "1" } }, { a = "1" }, "没有值", { new = true, novld = true })
	api.jsonc.parse, api.util.class = parse, nil
end

-- 更新面板和节点列表要兼容 Safari 15、Chrome 80：没有的接口只能可选调用，否则更新会一直停在“安装中”
for _, name in ipairs({ "global/version", "app_update/app_version", "node_list/node_list" }) do
	local file = assert(io.open("luci-app-passwall/luasrc/view/passwall/" .. name .. ".htm"))
	local text = file:read("*a")
	file:close()
	eq(name .. " 不直接使用旧浏览器没有的接口", text:match("AbortSignal%.%a+%(") or text:match("replaceChildren"), nil)
end

-- 译文：两种中文的条目相同，没有重复和空白；占位符与原文一致，否则写日志时会出错
local translated = {}
for _, language in ipairs({ "zh-cn", "zh-tw" }) do
	local seen, bad = {}, {}
	for _, entry in ipairs(H.load_po(language)) do
		local id, text = entry.msgid, entry.msgstr
		local function specs(value) local t = {}; for spec in value:gmatch("%%[%d.]*[%a%%]") do t[#t + 1] = spec end return table.concat(t, " ") end
		if seen[id] then bad[#bad + 1] = "重复：" .. id end
		if text == "" then bad[#bad + 1] = "空白：" .. id end
		if specs(id) ~= specs(text) then bad[#bad + 1] = "占位符：" .. id end
		seen[id] = true
	end
	eq(language .. " 译文", table.concat(bad, "\n"), "")
	translated[language] = seen
end
for _, pair in ipairs({ { "zh-cn", "zh-tw" }, { "zh-tw", "zh-cn" } }) do
	local missing = {}
	for id in pairs(translated[pair[1]]) do if not translated[pair[2]][id] then missing[#missing + 1] = id end end
	eq(pair[2] .. " 没有缺少条目", table.concat(missing, "\n"), "")
end
-- 日志：第一个参数是级别，漏写会让生成配置中途出错；文字都有译文
do
	local bad, count = {}, 0
	local function check_text(file, text) if not translated["zh-cn"][text] then bad[#bad + 1] = file .. " 没有译文：" .. text end end
	local list = io.popen("find luci-app-passwall/luasrc luci-app-passwall/root -type f")
	for path in list:lines() do
		local is_lua, is_shell = path:find("%.lua$"), path:find("%.sh$") or path:find("/init%.d/")
		if is_lua or is_shell then
			local name = path:match("[^/]+$")
			for line in io.lines(path) do
				if is_lua and not line:find("^%s*%-%-") then
					local level = line:match("^%s*log(%b())") or line:match("[^%w_]api%.log(%b())") or line:match(" log(%b())")
					if level and not line:find("function", 1, true) and level ~= "(...)" then
						count = count + 1
						if not level:find("^%(%d,") and not level:find("^%(log_level,") then bad[#bad + 1] = name .. " 缺少级别：" .. line end
						for text in level:gmatch('translatef?%("(.-)"[,)]') do check_text(name, text) end
						for text in level:gmatch('translatef%([%w_%s="]+ and "(.-)" or') do check_text(name, text) end
						for text in level:gmatch(' and ".-" or "(.-)",') do check_text(name, text) end
					end
				elseif is_shell and not line:find("^%s*#") then
					local level = line:match("[%s;&|{(]log_i18n%s+(%S+)") or line:match("^%s*log%s+(%S+)") or line:match("&& log%s+(%S+)")
					if level and level ~= '"$num"' then
						count = count + 1
						if not level:find("^%d$") then bad[#bad + 1] = name .. " 缺少级别：" .. line end
					end
					for text in line:gmatch('i18n%s+%d?%s*"(.-)"') do if text ~= "$@" then check_text(name, text) end end
				end
			end
		end
	end
	list:close()
	eq("日志的级别和译文", table.concat(bad, "\n"), "")
	eq("  检查到的日志数量", count > 300, true)
	-- 阻断原因由几个函数返回，由调用它们的地方写进日志
	local file = assert(io.open("luci-app-passwall/luasrc/passwall/api.lua"))
	local source = file:read("*a"); file:close()
	bad, count = {}, 0
	for _, name in ipairs({ "get_rule_blocked", "get_server_blocked", "get_server_user_error", "get_hop_blocked", "get_socks_blocked" }) do
		local body = source:match("\nfunction " .. name .. "%b()(.-)\nend\n") or source:match("\nlocal function " .. name .. "%b()(.-)\nend\n")
		for text in body:gmatch('translatef?%("(.-)"[,)]') do count = count + 1; check_text(name, text) end
	end
	eq("阻断原因的译文", table.concat(bad, "\n"), "")
	eq("  检查到的原因数量", count, 16)
end

-- 界面文字都有译文
do
	-- LuCI 自带词库已翻译的文字，以及各语言写法相同的名称
	local known = {}
	for text in ([[
		-- Please choose --|-- custom --|Collecting data...|DNS|Delete|Disable|Edit|Enable|MTU|Network|OK|Port|Save|Save & Apply|Source|Status|Username|none
		ALPN|BASE64|BBR|BBRv2|CUBIC|Clang.CN|Clang.CN.IPv6|ECH|GeoIP|HTTP|HTTPS|Hysteria2|ID|IP|IP CIDR|IPSet|MAC|ML-DSA-65|New Reno|QUIC|QUIC TLS ALPN|REALITY
		Shadowsocks|Shadowsocks Rust|ShadowsocksR|Socks|TCP Brutal|TLS|Trojan|UDP|URLTest|VLESS|Vmess|WireGuard|uTLS
	]]):gmatch("[^|\n\t]+") do known[text] = true end
	local bad, count = {}, 0
	local function check_text(path, text)
		text = text:gsub("\1", '"'):gsub("\\n", "\n"):gsub("\\(.)", "%1"):gsub("%s+", " "):match("^ ?(.-) ?$")
		count = count + 1
		-- 规则来源写成“作者/仓库”，不用翻译
		if text:find("%a") and not known[text] and not translated["zh-cn"][text] and not text:find("^[%w_.-]+/[%w_./-]+$") then bad[#bad + 1] = path .. "：" .. text end
	end
	local function check_lua(path, code)
		code = ("\n" .. code):gsub("%-%-%[%[.-%]%]", ""):gsub("\n%s*%-%-[^\n]*", "\n"):gsub('\\"', "\1")
		for pos in code:gmatch("%f[%w_]translatef?%s*()%(") do
			-- 只看第一个参数，跳过条件里的键名和比较的值；用 .. 拼出来的文字在下面单独检查
			local argument, from = code:match("^%b()", pos), 1
			for first, _, text, last in argument:gmatch("()([\"'])(.-)%2()") do
				local before = argument:sub(from, first - 1)
				if before:find(",", 1, true) then break end
				if not before:find("%.%.%s*$") and not before:find("==%s*$") and not before:find("%[$") and not argument:find("^%s*%.%.", last) then check_text(path, text) end
				from = last
			end
		end
	end
	local list = io.popen("find luci-app-passwall/luasrc luci-app-passwall/root -type f '(' -name '*.lua' -o -name '*.htm' ')'")
	for path in list:lines() do
		local file = assert(io.open(path))
		local text = file:read("*a")
		file:close()
		if path:find("%.lua$") then
			check_lua(path, text)
		else
			for code in text:gmatch("<%%%-?(.-)%-?%%>") do
				if code:sub(1, 1) == ":" then check_text(path, code:sub(2)) elseif code:sub(1, 1) ~= "#" then check_lua(path, code) end
			end
		end
	end
	list:close()
	for _, action in ipairs({ "stop", "start", "restart" }) do
		for _, text in ipairs({ " automatically mode", " Time", " Interval(Hour)" }) do check_text("other.lua", action .. text) end
	end
	eq("界面文字的译文", table.concat(bad, "\n"), "")
	eq("  检查到的文字数量", count > 1500, true)
end

print(("ui_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
