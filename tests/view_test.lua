-- 用法：在仓库根目录执行 lua5.1 tests/view_test.lua
-- 节点名、分组名和备注来自订阅，可能带有引号、标签等字符。检查它们写进网页时都已转义，已选中的值也不会因此丢失
package.path = "tests/?.lua;" .. package.path
package.preload["luci.dispatcher"] = function() return { build_url = function(...) return "/" .. table.concat({ ... }, "/") end } end
local H = require "harness"
local api = require "luci.passwall.api"
local VIEW = (os.getenv("PASSWALL_SRC") or "luci-app-passwall/luasrc") .. "/view/passwall/"
local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then failed = failed + 1; print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want))) end
end
local function read(path)
	local f = assert(io.open(path, "rb"))
	local text = f:read("*a")
	f:close()
	return text
end

-- 与 LuCI 相同的转义
local function pcdata(s) return (tostring(s):gsub("[&<>\"']", function(c) return "&#" .. c:byte() .. ";" end)) end
local function decode(s) return (s:gsub("&#(%d+);", function(n) return string.char(n) end)) end
package.preload["luci.template.parser"] = function() return { pcdata = pcdata } end
api.sys.exec = function() return "/usr/bin/core" end

-- 把模板拆成文字和 <% %> 代码块，再按 LuCI 的规则转换成 Lua 代码执行，返回生成的网页
-- 与 LuCI 相同，代码块之间不换行，所以代码块末尾不能有 -- 注释
local function compile(text)
	local out, pos, strip = {}, 1, false
	while true do
		local from, to, body = text:find("<%%(.-)%%>", pos)
		local s = text:sub(pos, (from or 0) - 1)
		if strip then s = s:gsub("^%s+", "") end
		if body and body:sub(1, 1) == "-" then s, body = s:gsub("%s+$", ""), body:sub(2) end
		out[#out + 1] = ("write(%q)"):format(s)
		if not from then return table.concat(out, " ") end
		strip = body:sub(-1) == "-"
		if strip then body = body:sub(1, -2) end
		local kind, rest = body:sub(1, 1), body:sub(2)
		if kind == "=" then
			out[#out + 1] = "write(tostring(" .. rest .. ' or ""))'
		elseif kind == ":" then
			out[#out + 1] = ("write(pcdata(translate(%q)))"):format(rest)
		elseif kind ~= "+" and kind ~= "#" then
			out[#out + 1] = body
		end
		pos = to + 1
	end
end
local function render(file, env)
	local out = {}
	env.write = function(s) out[#out + 1] = s end
	env.pcdata, env.resource, env.token = pcdata, "/luci-static/resources", "TOKEN"
	env.translate = function(text) return text end
	env.translatef = function(text, ...) return text:format(...) end
	setfenv(assert(loadstring(compile(read(VIEW .. file)), "=" .. file)), setmetatable(env, { __index = _G }))()
	return table.concat(out)
end

-- 依次是引号、脚本结束标记、标签、注释开头、页面模板的占位符和反斜杠
local EVIL = [[O'Neil "x" </script><img src=x onerror=a()><!--<script>{{id}}\u12 &amp; ${b}]]
local function escaped(name, html) eq(name .. "：名称没有原样写进网页", html:match(".?.?.?.?.?.?.?.?.?.?<img.?.?.?.?.?"), nil) end

-- [[ 节点选择器 ]]
local items = { { "n1", EVIL, "A B" }, { "n2", "second", "A-B" }, { "n3", "third", EVIL }, { "n4", "fourth", "" } }
local function field(value, extra)
	local self = { config = "passwall", option = "node", keylist = {}, vallist = {}, group = {}, map = { api = api, config = "passwall", get = function() end }, cfgvalue = function() return value end }
	for i, item in ipairs(items) do self.keylist[i], self.vallist[i], self.group[i] = item[1], item[2], item[3] end
	for k, v in pairs(extra or {}) do self[k] = v end
	return { self = self, section = "s1", cbid = "cbid.passwall.s1.node" }
end
local function attribute_values(html, attribute)
	local values = {}
	for _, value in html:gmatch("%s" .. attribute:gsub("%-", "%%-") .. "=([\"'])(.-)%1") do values[#values + 1] = decode(value) end
	return values
end

-- 候选和已选中的节点放在标签属性里，由页面脚本读出来；读不出来的分组会丢掉已选中的成员
local html = render("cbi/nodes_multivalue.htm", field({ "n1", "n3", "n4" }))
local lists, selected, groups = attribute_values(html, "data-items"), attribute_values(html, "data-selected"), attribute_values(html, "data-group")
for i, item in ipairs(items) do
	eq("多选框第 " .. i .. " 组的候选完整", lists[i], H.encode({ { key = item[1], label = item[2], group = item[3] } }))
	eq("多选框第 " .. i .. " 组的已选节点完整", selected[i], H.encode({ n1 = true, n3 = true, n4 = true }))
	eq("多选框第 " .. i .. " 组的标识不含组名", groups[i], tostring(i))
end
eq("多选框的分组数量", #groups, #items)
escaped("多选框", html)

for file, variable in pairs({ nodes_listvalue = "lv", nodes_value = "v", nodes_dynamiclist = "dl" }) do
	html = render("cbi/" .. file .. ".htm", field(file == "nodes_dynamiclist" and { "n1" } or "n1"))
	escaped(file, html)
	local script = html:match("<script>(.-)</script>")
	local data = script:match(variable .. "_dropdown_data%[.-%] = (.-);\n") or ""
	eq(file .. " 脚本里的数据完整", data:sub(-1), "}")
	eq(file .. " 脚本里的名称还原后不变", (script:gsub("\\u003c", "<")):find(H.encode(EVIL), 1, true) ~= nil, true)
	-- 保存的值也可能是手动输入的地址
	escaped(file .. " 保存的值", render("cbi/" .. file .. ".htm", field((EVIL:gsub("%s", "")))))
end

-- 没有选择节点，或选择的节点不在候选里（已删除等）时，页面默认选中第一项，保存其他设置时会一起写入。要如实显示，并且只影响这一行
local function shown(file, value, extra)
	local env = field(value, extra)
	local page = render("cbi/" .. file .. ".htm", env)
	local key = page:match('<option value="([^"]*)" selected') or page:match('<input type="text" id="[^"]*" name="[^"]*" value="([^"]*)"')
	return decode(key) .. "=" .. decode(page:match('%-label" title="(.-)"')), page, env.self
end
eq("没有选择节点", (shown("nodes_listvalue")), "=-- Please choose --")
eq("选择的节点已删除", (shown("nodes_listvalue", "gone")), "gone=Deleted node: gone")
eq("还没有用到的设置照官方默认", (shown("nodes_listvalue", nil, { is_used = function() return false end })), "n4=fourth")
local _, page, closable = shown("nodes_listvalue", nil, { keylist = { "", "n2" }, vallist = { "Close", "second" }, group = { "", "B" } })
eq("有“关闭”选项的照常默认关闭", page:match('title="(.-)"') .. select(2, page:gsub('"key":""', "")), "Close1")
-- 所选节点的流量会被阻断时，在选择框下面逐条说明原因
do
	local _, page = shown("nodes_listvalue", "n1", { get_blocked = function(_, section) return { section, EVIL } end })
	local reasons = {}
	for text in (page:match('<div id="cbid%.passwall%.s1%.node%.blocked" class="lv%-blocked">(.-)\n\t</div>') or ""):gmatch("<div>(.-)</div>") do reasons[#reasons + 1] = decode(text) end
	eq("选择框说明阻断的原因", table.concat(reasons, "|"), "s1|" .. EVIL)
	escaped("阻断的原因", page)
	eq("  没有阻断时不显示", select(2, shown("nodes_listvalue", "n1", { get_blocked = function() return {} end })):find('class="lv-blocked"', 1, true), nil)
end
for file, variable in pairs({ nodes_listvalue = "lv", nodes_value = "v" }) do
	local row = { [variable .. "_static_choices"] = true }
	local first, first_page, cached = shown(file, "gone", row)
	row["_" .. variable .. "_choices"] = cached["_" .. variable .. "_choices"]
	local second, second_page = shown(file, "n4", row)
	eq(file .. " 各行共用候选时只给自己补上", first .. "|" .. second .. "|" .. tostring(first_page:find("Deleted node", 1, true) ~= nil) .. tostring(second_page:find("Deleted node", 1, true)), "gone=Deleted node: gone|n4=fourth|truenil")
end
eq("负载均衡可以直接填写地址", (shown("nodes_value", "198.51.100.1:1080")), "198.51.100.1:1080=198.51.100.1:1080")
html = render("cbi/nodes_dynamiclist.htm", field({ "n1", "gone" }))
eq("后备节点列表保留已删除的节点", html:find('{"key":"gone","label":"Deleted node: gone"}', 1, true) ~= nil, true)
html = render("cbi/nodes_multivalue.htm", field("n1 gone", { delimiter = " " }))
eq("多选框保留已删除的节点", table.concat(attribute_values(html, "data-items"), " "):find('"key":"gone","label":"Deleted node: gone"', 1, true) ~= nil, true)
eq("  计入已选数量", html:match("<span style='color:red;'>(.-)</span>"), "2/5")
-- 分流规则：目标不能接前置时只提示，不清掉已有的前置；不同版本的 LuCI 表格元素不同，不能按标签找
local script = read(VIEW .. "include/shunt_options.htm")
eq("分流规则的脚本不清掉前置", script:find("lv_change(", 1, true), nil)
eq("分流规则的脚本不依赖表格标签", script:find('getElementsByTagName("tr")', 1, true), nil)
-- 新版 LuCI 的复选框在页面载入后才画出来，编号在外面一层元素上，按编号找不到，也取消不了勾选
eq("分流规则的脚本按提交的名称找 FakeDNS 选项", script:find('"_fakedns")', 1, true), nil)
-- 核心不支持已保存的协议时页面只有协议一项，换成别的协议要重新载入
for _, file in ipairs({ "node_config/footer", "server/config_footer" }) do
	for _, only_protocol in ipairs({ true, false }) do
		html = render(file .. ".htm", { self = { map = { api = api, config = "passwall" }, section = "n1", only_protocol = only_protocol } })
		eq(file .. " 换协议时是否重新载入", html:match("const onlyProtocol = (%a+);"), tostring(only_protocol))
	end
end

-- [[ 其他由服务端写进网页的名称和设置 ]]
H.load({
	["@global[0]"] = { [".type"] = "global", node = "s" },
	["@global_haproxy[0]"] = { [".type"] = "global_haproxy", balancing_enable = "1", console_port = EVIL },
	["@global_other[0]"] = { [".type"] = "global_other", auto_detection_time = EVIL, show_node_info = EVIL },
	s = { type = "Xray", protocol = "_shunt", remarks = "S" },
	R1 = { [".type"] = "shunt_rules", remarks = EVIL },
})
local map = { api = api, config = "passwall",
	get = function(_, id, option) return api.uci_get_c(id, option) end,
	foreach = function(_, t, fn) api.uci_foreach_c(t, fn) end }
for _, js_luci in ipairs({ false, true }) do
	api.is_js_luci = function() return js_luci end
	html = render("node_list/node_list.htm", { self = { map = map } })
	escaped("节点列表", html)
	eq("节点列表有设为规则节点的按钮", html:find('value="' .. pcdata(EVIL) .. '"', 1, true) ~= nil, true)
	eq("节点列表切换是否显示地址时，保存的是这个选项", html:match('show_node_info = el%.checked.-onChange%("([%w_]+)"'), "show_node_info")
	escaped("分流规则列表", render("rule/shunt_rule_list.htm", { self = { map = map } }))
end
escaped("负载均衡状态", render("haproxy/status.htm", { self = { map = map } }))
eq("页面脚本的数据里没有标签", api.to_js({ EVIL }):find("<", 1, true), nil)
-- 换选分流节点的脚本只拿到节点编号：备注和删除记录里的引号、反斜杠会让整段脚本出错
html = render("include/node_change.htm", { self = { map = map,
	verify_option = { section = { section = "g" }, cbid = function() return "cbid.passwall.g.node" end },
	shunt_list = { { id = "s", remark = EVIL, o = { remarks = EVIL, R1_lost = '{"remarks":"a \\"b\\" \\u12"}' } } } } })
eq("换选分流节点的脚本只有节点编号", html:match("const shuntIds = (.-);"), '{"s":true}')
eq("换选分流节点的脚本没有删除记录", html:find("_lost", 1, true), nil)

-- [[ 逐个检查全部模板 ]]
-- 可以原样写进网页的内容：由程序生成的编号、组件名和数量。其余的都要用 pcdata 或 api.to_js 转义
local safe = {}
for expression in ([[cbid|section|sid|config|appname|resource|token|section_id|section_type|sectiontype|tab_name|node_id|section_tag|title_tag|node|i|k|prefix
	|g_selected|#items|selected_count|total_count|self.option|self.config|self.index|self.size|self.value|self.no_front_ids|api.appname|map.redirect|v.name|v[".name"]
	|self.cfgid or section|self.config.."-"..section.."-"..self.option|verify_option:cbid(verify_option.section.section)
	|ss_type|trojan_type|vmess_type|vless_type|hysteria2_type|other_type]]):gmatch("[^|]+") do
	safe[expression:match("^%s*(.-)%s*$")] = true
end
local escapes = { "pcdata", "api%.to_js", "map%.api%.to_js", "self%.map%.api%.to_js", "api%.url", "map%.api%.url", "translatef?", "attr", "ifattr" }
local function is_safe(expression)
	if safe[expression] then return true end
	for _, name in ipairs(escapes) do
		if expression:match("^" .. name .. "%b()$") then return true end
	end
	-- 由转义过的部分拼成
	local left, right = expression:match("^(.-)%s*%.%.%s*(.*)$")
	return left ~= nil and is_safe(left) and is_safe(right)
end
local files = io.popen("find " .. VIEW .. " -name '*.htm' | LC_ALL=C sort")
local count = 0
for path in files:lines() do
	local file, text = path:sub(#VIEW + 1):gsub("^/+", ""), read(path)
	count = count + 1
	local unsafe = {}
	for expression in text:gmatch("<%%%-?=(.-)%-?%%>") do
		expression = expression:match("^%s*(.-)%s*$")
		if not is_safe(expression) then unsafe[#unsafe + 1] = expression end
	end
	eq(file .. " 可以编译", select(2, loadstring(compile(text))), nil)
	eq(file .. " 写进网页的内容都已转义", table.concat(unsafe, "  "), "")
	eq(file .. " 不使用浏览器传来的网址", text:find("REQUEST_URI", 1, true), nil)
	eq(file .. " 不执行返回的内容", text:find("eval(", 1, true), nil)
	-- 页面模板在事件属性里只能用编号：浏览器先还原实体再执行，转义过的名称仍会变成代码
	for event in text:gmatch('%son%l+="([^"]*{{[^"]*)"') do
		eq(file .. " 事件属性里只有编号：" .. event, (event:gsub("{{id}}", "")):find("{{", 1, true), nil)
	end
end
files:close()
eq("检查到全部模板", count >= 40, true)

-- luci.util 里的转义函数在新版 LuCI 中每次调用都会写一条警告，要用 api.pcdata 或模板自带的 pcdata
files = io.popen("find " .. VIEW .. "../.. " .. VIEW .. "../../../root -type f '(' -name '*.lua' -o -name '*.htm' ')'")
for path in files:lines() do
	eq(path:match("[^/]+$") .. " 不使用已弃用的转义函数", read(path):match("util%.pcdata") or read(path):match("util%.striptags"), nil)
end
files:close()

-- LuCI 18.06 的表格由 div 组成，按 tr 查找行时，排序和新增行会失效
for _, file in ipairs({ "cbi/sortable.htm", "haproxy/js.htm" }) do
	local text = read(VIEW .. file):gsub("function hideSortColumn.-\n\t\t}\n", "")
	eq(file .. " 不按 tr 查找表格的行", text:match('["\' ]tr%.cbi%-section%-table%-row'), nil)
	eq(file .. " 跳过空列表的提示行", text:find(".cbi-section-table-row:not(.placeholder)", 1, true) ~= nil, true)
end
-- 窗口较窄时每行显示为一张卡片。18.06 的表格由 div 组成，新版由 table 组成，浏览器还会自动加上 tbody，都要适用
do
	local function page(is_js_luci) return render("cbi/sortable.htm", { self = { map = { api = api, config = "passwall", is_js_luci = is_js_luci }, sectiontype = "acl_rule" } }) end
	local function media(is_js_luci) return page(is_js_luci):match("@media screen and %(max%-width: 767px%)([^{]*) {") end
	eq("18.06 的手机和窄窗口都显示为卡片", media(nil), "")
	eq("新版主题在手机上已有自己的卡片布局，只处理电脑上的窄窗口", media(true), " and (min-device-width: 601px)")
	local css = page():match("%(max%-width: 767px%) (%b{})")
	eq("窄屏的卡片布局适用于两种表格", css:match("%a+%.cbi%-section%-table") or css:match("%.cbi%-section%-table > %."), nil)
	eq("  包括 tbody", css:match("%.cbi%-section%-table,%s+#[^\n]+ %.cbi%-section%-table > tbody {%s+display: (%a+);"), "block")
	eq("  各行可以换行", css:match("%.cbi%-section%-table%-row {%s+display: flex;%s+flex%-wrap: (%a+);"), "wrap")
	-- 18.06 的主题给选项留了左边距，窄屏时各格会各占一行并偏到右侧。新版主题没有这个问题，保持原样
	for _, file in ipairs({ "node_list/node_list.htm", "rule/shunt_rule_list.htm" }) do
		local narrow = read(VIEW .. file):match("@media screen and %(max%-width: 1152px%) (%b{})")
		eq(file .. " 窄屏时各格没有旧主题的左边距", narrow:match("<%% if not is_js_luci then %-%%>%s+/%*[^\n]+%s+%.cbi%-section%-table%-row > %.td {%s+margin%-left: (%w+);%s+}%s+<%% end %-%%>"), "0")
	end
	eq("节点列表在手机上把三项测试放在同一行", read(VIEW .. "node_list/node_list.htm"):match("@media screen and %(max%-width: 500px%) (%b{})"):match("%.cbi%-section%-table%-row > %.td {%s+box%-sizing: ([%w-]+);"), "border-box")
	eq("节点列表的阻断原因没有空格也能换行", read(VIEW .. "node_list/node_list.htm"):match('<span style="([^"]+)">\' %+ pwEscape%(reason%)'), "color: red; overflow-wrap: anywhere")
end
-- 三种节点选择器共用一个摆放面板的函数，位置由 page_test.js 检查
for _, file in ipairs({ "nodes_listvalue_com", "nodes_value_com", "nodes_dynamiclist_com" }) do
	eq(file .. " 用公共函数摆放面板", select(2, read(VIEW .. "cbi/" .. file .. ".htm"):gsub("pwPlacePanel%(", "")), 1)
end

-- 页面脚本拼接 HTML 时，名称、地址等都要经过转义函数
local parts = { escaped = true, id = true, table_html = true, ["group_nodes[group].length"] = true, ["group_shunt_rules[group].length"] = true }
for _, file in ipairs({ "node_list/node_list.htm", "rule/shunt_rule_list.htm" }) do
	local checked, text = 0, read(VIEW .. file)
	for line in (text:match("function get_remarks_name.*") or text:match("function loadNodeList.*")):gmatch("[^\n]+") do
		line = line:gsub("pwEscape%b()", "escaped")
		for expression in line:gmatch("[\"']%s*%+%s*([^\"'+]-)%s*%+%s*%f[\"']") do
			if line:find("<", 1, true) or line:find('="', 1, true) then
				checked = checked + 1
				eq(file .. " 拼接的内容已转义：" .. expression, parts[expression], true)
			end
		end
	end
	eq(file .. " 检查到拼接网页的代码", checked > 2, true)
end
for _, file in ipairs({ "nodes_listvalue_com", "nodes_value_com", "nodes_dynamiclist_com" }) do
	local text = read(VIEW .. "cbi/" .. file .. ".htm")
	-- 生成候选列表和已选项的模板字符串
	for markup in text:gmatch("`([^`]*<%a[^`]*)`") do
		for expression in markup:gmatch("%${(.-)}") do
			eq(file .. " 拼接的内容已转义：" .. expression, expression:match("^%l+_escape_html%b()$") ~= nil or ({ cbid = 1, index = 1, ["items.length"] = 1, liStyle = 1, spanStyle = 1 })[expression] == 1, true)
		end
	end
end

print(("view_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
