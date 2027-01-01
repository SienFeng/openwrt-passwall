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
package.loaded["luci.jsonc"].parse = function(text) local t = {}; for k, v in text:gmatch('"([^"]+)":"([^"]*)"') do t[k] = v end return t end
local CLIENT = "luci-app-passwall/luasrc/model/cbi/passwall/client/"
local real_loadfile, set_default_cbi = loadfile, api.set_default_cbi
local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then failed = failed + 1; print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want))) end
end

api.get_network_devices, api.get_singbox_tags, api.get_app_version = function() return {} end, function() return "with_quic" end, function() return "1.13.0" end
-- 切换类型、协议和节点时，页面用 GET 参数预览，不写入配置
local query = {}
local http = { getenv = function(name) return name == "REQUEST_METHOD" and (query["cbi.submit"] and "POST" or "GET") or nil end, formvalue = function(name) return query[name] end }
package.preload["luci.http"] = function() return http end
local function load_page(path) return assert(real_loadfile((path:gsub("^/usr/lib/lua/luci/model/cbi/passwall/client/", CLIENT)))) end
-- form：页面上正在提交的值；preview：预览的参数
local function page(file, type_name, id, form, preview)
	local fields = {}
	query = form and { ["cbi.submit"] = "1" } or preview or {}
	local s
	s = { section = id, type_name = type_name, fields = fields, option = function(_, _, name, title, desc)
		local o = { title = title, description = desc, keys = {}, labels = {}, keylist = {}, deps = {}, section = s, option = name }
		function o:value(k, v) self.keylist[#self.keylist + 1] = k; self.keys[k], self.labels[k] = true, v end
		function o:depends(d) self.deps[#self.deps + 1] = d end
		function o.validate(self, v) return self.keys[v] and v or nil end
		function o.formvalue() return form and form[name] end
		function o.cfgvalue(_, sid) return api.uci_get_c(sid, name) end
		fields[name] = o
		return o
	end }
	-- 预览分流协议时，规则表的选项也记在 fields 里
	local m = { api = api, get = function(_, sid, option) return api.uci_get_c(sid, option) end, template_path = function(_, p) return p end,
		foreach = function(_, t, fn) api.uci_foreach_c(t, fn) end, section = function() return s end, appendTemplate = function(_, _, data) return data or {} end }
	local type_field = { value = function() end }
	local env = setmetatable({ arg = { id }, api = api, user_list = {}, translate = function(x) return x end, NamedSection = function() return s end, luci = { http = http }, loadfile = load_page }, { __index = _G })
	setfenv(assert(real_loadfile(CLIENT .. "type/" .. file .. ".lua")), env)(m, { section = id, option = function(_, ...) return s:option(...) end, fields = { type = type_field }, val = { type = type_name }, sectiontype = "nodes" })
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
	eq(t .. " 显示已删除的落地节点", tostring(f.to_node.labels.x) .. " " .. tostring(f.to_node:validate("x")), "Deleted node: X x")
	eq(t .. " 没有记录时显示编号", f.preproxy_node.labels.y, "Deleted node: y")
	eq(t .. " 分组与选项一一对应", #f.to_node.keylist .. " " .. #f.preproxy_node.keylist, #f.to_node.group .. " " .. #f.preproxy_node.group)
end
-- 服务端的出口节点：不支持再经过其他节点，保存时说明；已删除的如实显示
for file, t in pairs({ ["1_sing-box"] = "sing-box", ["2_xray"] = "Xray" }) do
	H.load({ srv = { [".type"] = "server", type = t, outbound_node = "gone" }, a = node(t, { protocol = "vmess", remarks = "A" }), b = node(t, { protocol = "vmess", remarks = "B", chain_proxy = "1", preproxy_node = "a" }) })
	local o = page("../../server/type/" .. file, t, "srv").outbound_node
	eq(t .. " 服务端可选普通节点", o:validate("a", "srv"), "a")
	ok, message = o:validate("b", "srv")
	eq(t .. " 服务端不能选带前置的节点", tostring(ok) .. " " .. tostring(message), "nil Nodes with a preproxy or landing node cannot be used as the outbound node of the server.")
	eq(t .. " 服务端照常可选自定义出口", o:validate("_socks", "srv"), "_socks")
	eq(t .. " 服务端显示已删除的出口节点", tostring(o.labels.gone) .. " " .. (#o.group == #o.keylist and "" or "分组数量不符"), "Deleted node: gone ")
end
H.load({ n = node("Socks", { remarks = "N", chain_proxy = "1", preproxy_node = "x" }), x = node("Socks", { remarks = "X" }) })
api.save_lost_node("n", "preproxy_node", api.uci_get_c("x")); api.uci_del_c("x")
eq("其他类型显示已删除的前置节点", page("0_socks", "Socks", "n").preproxy_node.labels.x, "Deleted node: X")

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
	local function section() local s; s = { section = id, option = function(_, _, name)
		local o = { keys = {}, keylist = {}, group = {}, deps = {}, count = 0, section = s, option = name }
		function o:value(k, v) self.count = self.count + 1; self.keylist[self.count] = k; self.keys[k] = v or k end
		function o:depends() end
		function o.validate(self, v) return self.keys[v] and v or nil end
		function o.formvalue() end
		fields[name] = o
		return o
	end } return s end
	local m = { api = api, get = function(_, sid, option) if option then return api.uci_get_c(sid, option) end return api.uci_get_c(sid) end, template_path = function(_, p) return p end,
		foreach = function(_, t, fn) api.uci_foreach_c(t, fn) end, section = section, appendTemplate = function(_, _, data) template = data; return data end }
	local env = setmetatable({ translate = function(x) return x end, luci = { http = { formvalue = function() end } } }, { __index = _G })
	setfenv(assert(real_loadfile(CLIENT .. "include/shunt_options.lua")), env)(m, section(), { node = api.uci_get_c(id) })
	return fields._node, fields._proxy_tag, template.normal_ids
end
local rules = { a = node("Xray", { protocol = "vmess", remarks = "A" }), t = node("Xray", { protocol = "vmess", remarks = "T", add_mode = "2" }),
	s = { type = "Xray", protocol = "_shunt", remarks = "S", default_node = "gone1", default_proxy_tag = "a", R1 = "t", R1_proxy_tag = "a", R2 = "a", R2_proxy_tag = "t", R3 = "gone3", R4 = "_direct", R4_proxy_tag = "gone4" } }
rules.v, rules.s.R5 = node("Xray", { protocol = "vmess", remarks = "V", add_mode = "2", chain_proxy = "1", preproxy_node = "a" }), "v"
for i = 1, 5 do rules["R" .. i] = { [".type"] = "shunt_rules", remarks = "r" .. i } end
H.load(rules)
api.save_lost_node("s", "R1", api.uci_get_c("t"))
api.save_lost_node("s", "R2_proxy_tag", api.uci_get_c("t"))
api.save_lost_node("s", "R5", api.uci_get_c("v"))
api.uci_del_c("t"); api.uci_del_c("v")
local target, proxy_tag, normal_list = shunt_page("s")
eq("显示已删除的目标节点名称", target.keys.t, "Deleted node: T")
eq("没有记录时显示编号", target.keys.gone1, "Deleted node: gone1")
eq("没设前置的规则保持原样", target.keys.gone3, nil)
eq("目标自己带有前置时同样显示", tostring(target.keys.v) .. " " .. tostring(normal_list:find('"v"', 1, true) ~= nil), "Deleted node: V true")
eq("目标节点的分组与选项一一对应", #target.group, target.count)
eq("页面脚本认得已删除的目标，不清掉前置", normal_list:find('"t"', 1, true) ~= nil and normal_list:find('"gone1"', 1, true) ~= nil, true)
eq("前置已删除时整页仍可保存", proxy_tag:validate("t"), "t")
eq("显示已删除的前置节点名称", proxy_tag.keys.t, "Deleted node: T")
eq("目标是直连时，残留的前置不算已删除的节点", proxy_tag.keys.gone4, nil)
eq("前置节点的分组与选项一一对应", #proxy_tag.group, proxy_tag.count)
eq("节点列表本身不受影响", #api.get_node_list().normal_list, 1)

-- 主页、访问控制、Socks 服务和订阅组设置：保留引用的节点已删除时同样如实显示，保存其他设置时不能清掉
local function whole_page(file, id, preview)
	local sections = {}
	query = preview or {}
	local function section(_, _, name)
		local fields = {}
		local s = { section = name, fields = fields, tab = function() end, tab_names = {} }
		function s.option(_, _, option, title, description)
			local o = { keylist = {}, labels = {}, deps = {}, option = option, section = s, title = title, description = description }
			function o:value(k, v) self.keylist[#self.keylist + 1] = k; self.labels[k] = v or k end
			function o:depends(d) self.deps[#self.deps + 1] = d end
			function o:formvalue() end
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
	env.Map = function() return { api = api, get = function(_, sid, option) return api.uci_get_c(sid, option) end, foreach = function(_, t, fn) api.uci_foreach_c(t, fn) end,
		set = function(_, ...) api.uci_set_c(...) end, template_path = function(_, p) return p end, appendTemplate = function(_, _, data) return data or {} end, section = section } end
	setfenv(assert(real_loadfile(CLIENT .. file .. ".lua")), setmetatable(env, { __index = _G }))()
	local rules
	for _, fields in pairs(sections) do if fields._node then rules = fields end end
	sections.rules = rules
	return sections
end
api.set_default_cbi, api.return_map, api.url = function() end, function() end, function() return "" end
api.sys.net = { mac_hints = function() end }
local function labels(o) local list = {}; for _, k in ipairs(o.keylist) do if tostring(o.labels[k]):find("Deleted", 1, true) then list[#list + 1] = k .. "=" .. o.labels[k] end end return table.concat(list, ",") .. (#o.group == #o.keylist and "" or " 分组数量不符") end
local conf = {
	g = { [".type"] = "global", [".anonymous"] = true, node = "x" }, fw = { [".type"] = "global_forwarding" }, acl1 = { [".type"] = "acl_rule", node = "x" },
	socks_1 = socks("1081", { node = "x" }), socks_2 = socks("1082", { node = "y" }), socks_3 = socks("1083", { node = "a" }),
	sub1 = { [".type"] = "subscribe_list", remark = "sub", chain_proxy = "1", preproxy_node = "x", to_node = "y" },
	x = node("Xray", { protocol = "vmess", remarks = "X", chain_proxy = "1", preproxy_node = "a" }), y = node("Xray", { protocol = "vmess", remarks = "Y" }), a = node("Xray", { protocol = "vmess", remarks = "A" }),
}
for _, name in ipairs({ "no_redir", "proxy_drop", "redir" }) do conf.fw["tcp_" .. name .. "_ports"], conf.fw["udp_" .. name .. "_ports"] = "", "" end
conf["@global[0]"], conf["@global_forwarding[0]"] = conf.g, conf.fw
H.load(conf)
local function all_pages()
	local main, sub = whole_page("global"), whole_page("node_subscribe_config", "sub1").sub1
	return { labels(main["@global[0]"].node), labels(main.socks.node), labels(whole_page("acl_config", "acl1").acl1.node), labels(whole_page("socks_config", "socks_2").socks_2.node), labels(sub.preproxy_node), labels(sub.to_node) }
end
eq("节点存在时各页都没有多余选项", table.concat(all_pages(), "|"), "|||||")
for id, option in pairs({ ["@global[0]"] = "node", acl1 = "node", socks_1 = "node", sub1 = "preproxy_node" }) do api.save_lost_node(id, option, api.uci_get_c("x")) end
api.uci_del_c("x"); api.uci_del_c("y")
eq("各页显示已删除的节点", table.concat(all_pages(), "|"), "x=Deleted node: X|x=Deleted node: X,y=Deleted node: y|x=Deleted node: X|y=Deleted node: y|x=Deleted node: X|y=Deleted node: y")
-- 没有“关闭”这类选项的列表默认选第一项，不能让已删除的节点成为默认值
local field = whole_page("global").socks.node
eq("已删除的节点不会成为默认值", field.keylist[1] .. " " .. tostring((table.concat(field.group, ",") .. ","):find("^,") or table.concat(field.group, ","):find(",,", 1, true)), "a nil")

for _, name in ipairs({ "acl_config", "socks_config", "node_subscribe_config" }) do eq(name .. " 要编辑的部分已不存在时不报错", pcall(whole_page, name, "gone"), true) end

-- 直接当作 HTML 显示的内容：节点名来自订阅，流量信息来自机场，设备名由局域网设备上报，都可能带有标签和引号
do
	local evil = [[x"><img src=x onerror='a()'>]]
	local function decode(s) return (s:gsub("&#(%d+);", function(n) return string.char(n) end)) end
	local pcdata, get_cache_var, mac_hints = api.util.pcdata, api.get_cache_var, api.sys.net.mac_hints
	api.util.pcdata = function(s) return (tostring(s):gsub("[&<>\"']", function(c) return "&#" .. c:byte() .. ";" end)) end
	api.get_cache_var = function() return "n" end
	api.sys.net.mac_hints = function(f) f("00:00:5E:00:53:01", evil) end
	H.load({
		["@global[0]"] = { [".type"] = "global", node = "s" }, ["@global_forwarding[0]"] = conf.fw,
		n = node("Xray", { protocol = "vmess", remarks = evil, group = evil }), s = { type = "Xray", protocol = "_shunt", remarks = evil, R1 = "n" },
		R1 = { [".type"] = "shunt_rules", remarks = evil }, K1 = socks(evil, { node = "n", http_port = evil, enable_autoswitch = "1" }),
		A1 = { [".type"] = "acl_rule", remarks = evil, sources = "00:00:5E:00:53:01 " .. evil, node = "s" },
		sub1 = { [".type"] = "subscribe_list", remark = evil, rem_traffic = evil, expired_date = evil },
		V1 = { [".type"] = "server", type = "Xray", protocol = evil, remarks = evil },
	})
	for _, item in ipairs({ { "global", "@global[0]", 7 }, { "acl", nil, 1 }, { "acl_config", "A1", 3 }, { "socks_config", "K1", 1 }, { "node_subscribe", nil, 5 }, { "node_subscribe_config", "sub1", 0 }, { "../server/index", nil, 1 } }) do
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
	api.util.pcdata, api.get_cache_var, api.sys.net.mac_hints = pcdata, get_cache_var, mac_hints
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
		eq(file .. " 预览分流节点", sections[id].node:cfgvalue(id) .. " " .. labels(sections[id].node), "s x=Deleted node: X")
		eq("  规则里已删除的节点", labels(sections.rules._node) .. " " .. labels(sections.rules._proxy_tag), "t=Deleted node: T t=Deleted node: T")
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
	eq("  换成其他协议时前置和落地还在", tostring(f.preproxy_node.labels.x) .. " " .. tostring(f.to_node.labels.y), "Deleted node: x Deleted node: y")
	f = page(file, t, "s")
	eq("  已保存的分流节点", tostring(f._node.labels.x), "Deleted node: x")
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
	local from = assert(code:find("function chain_dependents()", 1, true))
	code = code:sub(from, assert(code:find("\nfunction delete_select_nodes()", from, true)))
	local function V(name, extra) return node("Xray", (function() local t = { protocol = "vmess", remarks = name }; for k, v in pairs(extra or {}) do t[k] = v end return t end)()) end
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
	-- 分组和 Socks 服务
	list({ b = F("b", "a"), g = G({ "a", "b" }), h = G({ "b", "p" }), c = F("c", "g"), d = F("d", "h") }, "a", "b,c,组", "分组的成员全部不可用")
	list({ b = F("b", "a"), g = G({ "b" }, "_direct"), c = F("c", "g") }, "a", "b,c", "分组的直连后备只在单独使用时有效")
	list({ b = F("b", "a"), g = G({ "b" }, "p"), c = F("c", "g") }, "a", "b", "分组还有后备节点")
	list({ g = G({ "p" }, nil, { chain_proxy = "2", to_node = "a" }), c = F("c", "g") }, "a", "组", "分组自己的落地节点")
	list({ g = G(nil), c = F("c", "g") }, "a", "", "原来就没有成员的分组不算")
	list({ b = F("b", "a"), K1 = socks("1081", { node = "b" }), K2 = socks("1082", { node = "a" }), K3 = socks("1083", { node = "b", enable_autoswitch = "1", autoswitch_backup_node = { "p" } }), K4 = socks("1084", { node = "b", enable_autoswitch = "1", autoswitch_backup_node = { "a" } }),
		c = F("c", "K1"), d = F("d", "K2"), e = F("e", "K3"), f = F("f", "K4") }, "a", "Socks Config [1081],Socks Config [1084],b,c,f", "Socks 服务")
	-- 其他用到节点的地方
	list({ ["@global[0]"] = { [".type"] = "global", node = "b" }, b = F("b", "a"), A1 = { [".type"] = "acl_rule", enabled = "1", remarks = "电视", node = "b" }, A2 = { [".type"] = "acl_rule", enabled = "1", remarks = "手机", node = "b", use_global_config = "1" },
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
	local function acl(extra) local t = { [".type"] = "acl_rule", enabled = "1", node = "f" }; for k, v in pairs(extra or {}) do t[k] = v end return { A1 = t } end
	used("访问控制的节点设有前置", "true", V(), acl(), { acl_enable = "1" })
	used("访问控制的节点已丢失", "true", V(), acl({ node = "x", node_lost = lost }), { acl_enable = "1" })
	used("访问控制没有启用", "false", V(), acl(), { acl_enable = "0" })
	used("访问控制的这一项没有启用", "false", V(), acl({ enabled = "0" }), { acl_enable = "1" })
	used("访问控制使用全局配置", "false", V(), acl({ use_global_config = "1" }), { acl_enable = "1" })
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
end

-- 必填项按显示条件隐藏后不会提交：要能保存，并删掉原来的值；显示着却没有填的仍然不让保存
do
	local form, saved, missing
	local cbi = { Map = {}, AbstractSection = {}, Table = {}, TextValue = {}, DynamicList = {}, DummyValue = {}, AbstractValue = {} }
	-- 与 LuCI 的 cbi.lua 相同的判断
	function cbi.AbstractValue:parse(section)
		local value = self:formvalue(section)
		if value and #value > 0 then saved = value elseif self.rmempty or self.optional then saved = "删除" elseif saved ~= value then missing = true end
	end
	local parse = api.jsonc.parse
	package.loaded["luci.cbi"], package.loaded["luci.http"] = cbi, { formvalue = function(name) return form[name] end, getenv = function() end }
	api.util.class = function(base) return setmetatable({}, { __index = base }) end
	set_default_cbi()
	local function save(name, deps, values, want)
		form, saved, missing = values, "旧值", nil
		api.jsonc.parse = function() return deps end
		local o = setmetatable({ rmempty = false, formvalue = function() return form.x end, deplist2json = function() end }, { __index = cbi.AbstractValue })
		o:parse("s")
		eq("必填项：" .. name, (missing and "拒绝" or saved) .. "," .. tostring(o.rmempty), want .. ",false")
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
	for _, name in ipairs({ "get_rule_blocked", "get_server_blocked", "is_hop_blocked" }) do
		for text in source:match("\nfunction " .. name .. "%b()(.-)\nend\n"):gmatch('translatef?%("(.-)"[,)]') do count = count + 1; check_text(name, text) end
	end
	eq("阻断原因的译文", table.concat(bad, "\n"), "")
	eq("  检查到的原因数量", count, 11)
end

print(("ui_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
