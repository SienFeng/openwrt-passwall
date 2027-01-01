-- 用法：在仓库根目录执行 lua5.1 tests/controller_test.lua
-- 执行真实的控制器和 api.lua，只替换系统接口：检查每个接口的请求方式，以及参数不会被当成命令或路径
package.path = "tests/?.lua;" .. package.path
local H = require "harness"
local api = require "luci.passwall.api"
local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then failed = failed + 1; print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want))) end
end

-- LuCI 的 util.lua 给字符串加上的 % 运算
getmetatable("").__mod = function(a, b) if type(b) == "table" then return a:format(unpack(b)) end return b and a:format(b) or a end

local SOURCE = (os.getenv("PASSWALL_SRC") or "luci-app-passwall/luasrc") .. "/controller/passwall.lua"
local file = assert(io.open(SOURCE)); local source = file:read("*a"); file:close()
local popen = io.popen

-- 命令、路径和改动都只记录，不执行
local commands, texts, paths, edits = {}, {}, {}, 0
local function run(cmd) commands[#commands + 1] = tostring(cmd); return "" end
local function visit(path) paths[#paths + 1] = tostring(path) end
api.sys.call = function(cmd) run(cmd); return 0 end
api.sys.exec, api.util.exec = run, run
api.exec_call_as_gid = function(cmd) run(cmd); return 0, "" end
io.popen = function(cmd) run(cmd); return { read = function() return "" end, close = function() end } end
io.open = function(path) visit(path); return { read = function() return "" end, write = function() run("write " .. path); return true end, close = function() return true end } end
os.execute, os.remove = run, run
-- 加引号的参数换成编号，原文记在 texts 里。命令里还能看到参数的原文，就说明它没有加引号
api.util.shellquote = function(s) texts[#texts + 1] = tostring(s); return "<" .. #texts .. ">" end
local fs = api.fs
local exists = true
fs.access = function(path) visit(path); return exists end
fs.readfile = function(path) visit(path); return "" end
fs.stat = function(path, field) visit(path); if field == "type" then return "reg" end if not path:find("%.2$") then return 1 end end
fs.dirname = function(path) return path:match("^(.+)/[^/]*$") or "/" end
fs.dir = function(path) visit(path); return function() end end
-- 命令的输出：磁盘空间给数字，临时目录给路径，其余为空
local function output(cmd)
	run(cmd)
	return cmd:find("df -k", 1, true) and "9" or cmd:find("du -k", 1, true) and "1" or cmd:find("mktemp", 1, true) and "/tmp/passwall_tmp.a1" or ""
end
api.sys.exec, api.util.exec = output, output
for _, name in ipairs({ "writefile", "move", "rmdir", "unlink", "rename", "chmod", "mkdirr" }) do fs[name] = function(path) visit(path); run(name); return true end end
local cursor = api.uci
for _, name in ipairs({ "set", "set_list", "delete", "section" }) do
	local old = cursor[name]
	cursor[name] = function(self, config, section, option, value) edits = edits + 1; return old(self, config, section, option, name == "section" and value or name ~= "section" and value or {}) end
end

local form, method, status, reply, content_type, location, rendered
local json = {}
local http = {
	formvalue = function(key) return form[key] end, getenv = function(name) return name == "REQUEST_METHOD" and method or nil end,
	prepare_content = function(t) content_type = t end, header = function() end, status = function(code) status = code end,
	write = function(s) reply = s end, redirect = function(url) location = url end,
}
luci = {
	sys = api.sys, util = api.util, http = http,
	jsonc = { stringify = function(t) return t end, parse = function(text) return json[text] end },
	template = { render = function(name) rendered = name end },
	dispatcher = {
		build_url = function(...) return "/" .. table.concat({ ... }, "/") end,
		-- 与 LuCI 的 dispatcher.lua 相同的判断
		test_post_security = function()
			if method ~= "POST" then status = 405; return false end
			if form.token ~= "TOKEN" then status = 403; return false end
			return true
		end,
	},
}
package.loaded["luci.http"], package.loaded["luci.dispatcher"] = http, luci.dispatcher
api.jsonc.parse = luci.jsonc.parse
nixio = {
	fs = fs, bin = { b64decode = function(s) return s end }, uname = function() return { machine = "aarch64" } end,
	-- 不经过 shell 的子进程
	pipe = function() local f = { read = function() return "" end, close = function() end }; return f, f end,
	fork = function() commands[#commands + 1] = "fork"; return 1 end, waitpid = function() return 1, "exited", 0 end,
}
package.loaded.nixio, api.nixio = nixio, nixio
local com = require "luci.passwall.com"
com.order, com.xray = { "xray" }, { name = "Xray", zipped = true, default_path = "/usr/bin/xray", cmd_version = "version" }
com.geoview = { name = "Geoview", default_path = "/usr/bin/geoview" }
com.passwall = { name = "NetPilot", get_url = function() return "https://example.com/releases/latest" end }
com.xray.get_url, com.xray.match_fmt_str, com.xray.file_tree = com.passwall.get_url, "x%s", {}
api.get_version = function() return "26.12.26-101" end
assert(loadfile(SOURCE))()
local controller = package.loaded["luci.controller.passwall"]

-- poison：配置里会进入命令的值（节点地址、程序路径等）也换成它
local function load(poison)
	H.load({
		["@global[0]"] = { [".type"] = "global", node = "n1", enabled = "1" }, ["@global_other[0]"] = { [".type"] = "global_other" },
		["@global_rules[0]"] = { [".type"] = "global_rules", geo2rule = "1", v2ray_location_asset = poison and "/usr/share/" .. poison .. "/" },
		["@global_app[0]"] = { [".type"] = "global_app", xray_file = poison and "/usr/bin/" .. poison, geoview_file = poison and "/usr/bin/" .. poison },
		["@global_haproxy[0]"] = { [".type"] = "global_haproxy" },
		n1 = { type = "Xray", protocol = "vmess", remarks = "A", address = poison or "192.0.2.1", port = "443", tls_serverName = poison, group = "old" },
		s1 = { type = "Xray", protocol = "_shunt", remarks = "S", R1 = "n1", R1_lost = "x", R1_proxy_tag = "n1", R1_proxy_tag_lost = "x", R1_fakedns = "1", R2 = "n1", R2_proxy_tag = "n1", default_proxy_tag = "n1", Old_proxy_tag = "n1" },
		R1 = { [".type"] = "shunt_rules", remarks = "r1" }, R2 = { [".type"] = "shunt_rules", remarks = "r2" },
		socks_1 = { [".type"] = "socks", enabled = "1", node = "n1", port = "1080", http_port = "1081", autoswitch_backup_node = { "n1" } },
		acl1 = { [".type"] = "acl_rule", node = "n1" }, srv = { [".type"] = "user", remarks = "V" },
		sub1 = { [".type"] = "subscribe_list", remark = "one", url = "https://example.com/old" }, sub2 = { [".type"] = "subscribe_list", remark = "two", url = "https://example.com/two" },
	})
end
-- 返回产生的命令和配置改动的数量；出错时返回错误信息
local function call(name, args, with, token)
	commands, texts, paths, edits = {}, {}, {}, 0
	status, reply, content_type, location, rendered = 200, nil, nil, nil, nil
	method, form = with, {}
	for k, v in pairs(args) do form[k] = v end
	form.token = token
	local ok, err = pcall(controller[name], name:find("^com_") and "xray" or nil)
	return ok and #commands + edits or err
end
local function found(list, text) for _, s in ipairs(list) do if s:find(text, 1, true) then return s end end return nil end
-- 接口正常结束，命令和路径里没有出现参数的原文，也没有把它当成命令的选项时，返回 nil
local function leaked(n, payload, with_path)
	if type(n) ~= "number" then return n end
	if payload ~= "-touch" then return found(commands, "touch") or with_path and found(paths, "touch") or nil end
	for i, text in ipairs(texts) do
		local cmd = text:find("^%-") and found(commands, "<" .. i .. ">")
		if cmd and not cmd:find("^lua ") and not cmd:find("%-%a+ <" .. i .. ">") then return cmd end
	end
	return found(commands, " -touch")
end

-- 全部接口和一组正常的参数。会改动设置、删除文件或执行动作的归入 post，其余只读的归入 get
json.DATA, json.URLS, json.PACKAGES = { remarks = "B", list = { "1", "2" } }, { "https://example.com/a", "https://example.com/two" }, { { package_name = "luci-app-passwall" } }
json[""] = { ["https://example.com/a"] = "0" } -- 检查更新时登记的校验值（读文件的替身返回空串）
local post = {
	show_menu = {}, hide_menu = {}, clear_log = {}, server_clear_log = {},
	link_add_node = { chunk = "x", chunk_index = "0", total_chunks = "1", group = "g" },
	socks_autoswitch_add_node = { id = "socks_1", key = "A" }, socks_autoswitch_remove_node = { id = "socks_1", key = "A" },
	update_config = { id = "n1", data = "DATA" }, server_update_config = { id = "srv", data = "DATA" },
	add_node = { group = "g", redirect = "1" }, copy_node = { section = "n1" },
	set_node = { type = "s1", config = "R1", section = "n1" }, reassign_group = { ids = "n1", group = "g" },
	save_node_list_opt = { option = "url_test_url", value = "https://example.com/" },
	update_rules = { update = "gfwlist,geoip" }, rollback_rules = { type = "geoip", rules = "chnroute,chnroute6" },
	subscribe_del_node = { remark = "one" }, subscribe_del_all = {}, subscribe_manual = { section = "sub1", url = "https://example.com/a" },
	subscribe_manual_all = { sections = "sub1,sub2", urls = "URLS" }, flush_set = { redirect = "1", reload = "1" },
	add_shunt_rule = { add_name = "New", group = "g", redirect = "1" }, delete_select_shunt_rules = { ids = "R1", redirect = "1" },
	create_backup = {}, restore_backup = { type = "all", id = "a1", offset = "0", size = "1", chunk = "x" }, reset_config = { type = "client" },
	app_update = { id = "a1", part = "1", url = "https://example.com/a", size = "1" }, com_update = { url = "https://example.com/a", size = "1", id = "a1" },
	clear_all_nodes = {}, delete_select_nodes = { ids = "n1", redirect = "1" },
}
local get = {
	server_status = { index = "0", id = "srv" }, server_log = { id = "srv" }, server_get_log = {}, gen_client_config = { id = "n1" }, get_now_use_node = {},
	get_redir_log = { id = "acl1", proto = "tcp" }, get_socks_log = { name = "socks_1" }, get_chinadns_log = { flag = "acl1" }, get_smartdns_log = {}, get_log = {},
	index_status = {}, haproxy_status = {}, socks_status = { index = "0", id = "socks_1" }, connect_status = { url = "https://example.com/" },
	ping_node = { index = "0", address = "192.0.2.1", port = "443", type = "tcping" }, urltest_node = { index = "0", id = "n1" },
	chain_dependents = { ids = "n1" }, get_node = { id = "n1" }, get_shunt_rules = { id = "R1" }, read_rulelist = { type = "gfw" },
	app_check = {}, app_version = {}, com_check = {}, com_version = {}, geo_view = { action = "extract", value = "geosite:cn" },
	fetch_certsha256 = { id = "n1" }, gen_wireguard_key = {},
}
do
	local missing, unknown = {}, {}
	for name in source:match("\nfunction index%(%)(.-)\nend\n"):gmatch('[^%w_]call%("([%w_]+)"') do
		unknown[name] = nil
		if not post[name] and not get[name] then missing[#missing + 1] = name end
	end
	eq("新增的接口要写进上面的清单", table.concat(missing, ","), "")
	for _, list in ipairs({ post, get }) do for name in pairs(list) do if not source:find('call("' .. name .. '"', 1, true) then unknown[#unknown + 1] = name end end end
	eq("清单里没有多余的接口", table.concat(unknown, ","), "")
end

-- 这两个接口由订阅部分修改，合并后自动开始检查
for _, name in ipairs({ "clear_all_nodes", "delete_select_nodes" }) do
	if not source:find("function " .. name .. "%(%)%s+if not luci%.dispatcher%.test_post_security%(%)") then
		post[name] = nil
		print("跳过 " .. name .. "：还没有要求 POST 和 token")
	end
end

-- 请求方式和 token
for name, args in pairs(post) do
	if name ~= "show_menu" then
		load(); eq(name .. " 拒绝 GET", call(name, args, "GET", "TOKEN") .. " " .. status, "0 405")
	end
	load(); eq(name .. " 没有 token 时拒绝", call(name, args, "POST") .. " " .. status, "0 403")
	load(); eq(name .. " token 不对时拒绝", call(name, args, "POST", "other") .. " " .. status, "0 403")
	load(); local n = call(name, args, "POST", "TOKEN")
	eq(name .. " 正常执行", tostring(type(n) == "number" and n > 0 or n) .. " " .. status, "true 200")
end
load(); eq("直接打开恢复菜单的地址时只显示确认页", call("show_menu", {}, "GET") .. " " .. tostring(rendered), "0 passwall/global/show_menu")
for name, args in pairs(get) do
	load(); local n = call(name, args, "GET")
	eq(name .. " 只读", tostring(type(n) == "number" and edits or n) .. " " .. status, "0 200")
end
for name, tasks in pairs({ app_update = { "install" }, com_update = { "extract", "move" } }) do
	load(); call(name, { task = "progress", id = "a1", total_size = "1" }, "GET"); eq(name .. " 查询进度用 GET", status .. " " .. tostring(reply.code), "200 0")
	for _, task in ipairs(tasks) do load(); eq(name .. " " .. task .. " 拒绝 GET", call(name, { task = task, id = "a1", file = "/tmp/xray_download.a1", packages = "PACKAGES" }, "GET", "TOKEN") .. " " .. status, "0 405") end
end

-- 每个接口的每个参数都换成会被 shell 执行、或会离开插件目录的内容
local payloads = { "$(touch x)", "`touch x`", "x;touch x;", "x'touch x'", 'x"touch x"', "x\ntouch x", "../touch", "-touch" }
for _, list in ipairs({ post, get }) do
	for name, args in pairs(list) do
		args.token = nil
		local tasks = name == "com_update" and { false, "progress", "extract", "move" } or name == "app_update" and { false, "progress", "install" } or name == "geo_view" and { "extract", "lookup" } or { false }
		for _, task in ipairs(tasks) do
			local sample = {}
			for k, v in pairs(args) do sample[k] = v end
			if name == "geo_view" then sample.action = task elseif task then sample.task, sample.file, sample.subfix, sample.packages, sample.version = task, "/tmp/xray_download.a1", "x", "PACKAGES", "1" end
			for key, value in pairs(sample) do
				if key ~= "task" and key ~= "action" then
					for _, payload in ipairs(payloads) do
						load(); sample[key] = name == "geo_view" and task == "extract" and "geosite:" .. payload or payload
						local n = call(name, sample, list == post and "POST" or "GET", "TOKEN")
						local label = name .. (task and " " .. task or "") .. " 的 " .. key .. " = " .. payload:gsub("\n", "\\n")
						eq(label, leaked(n, payload, true), nil)
					end
					sample[key] = value
				end
			end
		end
	end
end
-- 订阅给的节点地址、域名，以及设置里的程序路径
for _, payload in ipairs(payloads) do
	for _, list in ipairs({ post, get }) do
		for name, args in pairs(list) do
			load(payload)
			local n = call(name, args, list == post and "POST" or "GET", "TOKEN")
			eq(name .. "：配置里的 " .. payload:gsub("\n", "\\n"), leaked(n, payload), nil)
		end
	end
end
load("$(touch x)"); call("fetch_certsha256", { id = "n1" }, "GET")
eq("证书指纹用到的地址和域名已加引号", tostring(found(texts, "$(touch x):443")) .. " " .. tostring(texts[2]), "$(touch x):443 $(touch x)")
api.fetch_cert_sha256("2001:db8::1", 443, "example.com"); eq("IPv6 地址补上方括号", texts[#texts - 1], "[2001:db8::1]:443")

-- 只能处理本插件自己下载或解压的文件
for _, path in ipairs({ "/etc/passwd", "", "/tmp/xray_download.", "/tmp/xray_download.a/../../etc/passwd", "/tmp/xray_download.a b", "/tmp/hysteria_download.a1", "/tmp/xray_downloadXa1" }) do
	for _, task in ipairs({ "extract", "move" }) do
		load(); call("com_update", { task = task, file = path }, "POST", "TOKEN")
		eq(task .. " 拒绝 " .. path, tostring(reply.code) .. " " .. tostring(found(paths, path == "" and "/" or path)), "1 nil")
	end
end
load(); call("com_update", { task = "move", file = "/tmp/xray_download.a1" }, "POST", "TOKEN"); eq("安装刚下载的文件", tostring(found(paths, "/tmp/xray_download.a1")), "/tmp/xray_download.a1")
load(); call("com_update", { task = "move", file = "/tmp/xray_extract.Ab1" }, "POST", "TOKEN"); eq("安装刚解压的文件", tostring(found(paths, "/tmp/xray_extract.Ab1/xray")), "/tmp/xray_extract.Ab1/xray")

-- 日志里有节点名称和来访者给的域名，不能当作网页显示
for name, args in pairs({ get_log = {}, server_get_log = {}, server_log = { id = "srv" }, get_socks_log = { name = "socks_1" }, get_redir_log = { id = "acl1" } }) do
	load(); call(name, args, "GET"); eq(name .. " 以纯文本显示", content_type, "text/plain; charset=utf-8")
end
for name, args in pairs({ get_redir_log = {}, get_socks_log = {}, get_chinadns_log = {}, server_log = {} }) do
	load(); call(name, args, "GET"); eq(name .. " 缺少参数时提示没有日志", tostring(reply):find("Not enabled log", 1, true) ~= nil, true)
end

-- 手动订阅：地址原样保存，含逗号时不会被切开
local url = "https://example.com/sub?a=1,2&token=ab$cd&x=`1`&q=\"'\\"
local function saved(section) return found(texts, "passwall." .. section .. ".url=") end
api.sh_uci_get = function() return "https://example.com/old" end
load(); call("subscribe_manual", { section = "sub1", url = url }, "POST", "TOKEN"); eq("手动订阅的地址原样保存", saved("sub1"), "passwall.sub1.url=" .. url)
json.URLS2 = { url, "https://example.com/b" }
load(); call("subscribe_manual_all", { sections = "sub1,sub2", urls = "URLS2" }, "POST", "TOKEN")
eq("全部订阅的地址原样保存", saved("sub1") .. " " .. tostring(saved("sub2")), "passwall.sub1.url=" .. url .. " passwall.sub2.url=https://example.com/b")
json.URLS3 = { url }
call("subscribe_manual_all", { sections = "sub1,sub2", urls = "URLS3" }, "POST", "TOKEN"); eq("数量不符时不保存", tostring(reply.success) .. " " .. #commands, "false 0")

-- 分组名含空格、$、引号时完整保留
for _, group in ipairs({ "我的 节点", "US$HOME \"A\" 组", "A&B", "a`b" }) do
	load(); call("reassign_group", { ids = "n1,gone,s1", group = group }, "POST", "TOKEN")
	eq("改分组：" .. group, tostring(texts[1]) .. " " .. tostring(texts[2]) .. " " .. #texts, "passwall.n1.group=" .. group .. " passwall.s1.group=" .. group .. " 2")
	call("link_add_node", { chunk = "x", chunk_index = "0", total_chunks = "1", group = group }, "POST", "TOKEN")
	eq("  通过链接添加到该分组", texts[1] .. " " .. commands[#commands], group .. " lua /usr/share/passwall/subscribe.lua add <1>")
end

-- 只能改动对应类型的节
local function get_option(id, option) return tostring(api.uci_get_c(id, option)) end
load(); call("delete_select_shunt_rules", { ids = "n1,acl1,R1,gone", redirect = "1" }, "POST", "TOKEN")
eq("只删除分流规则", get_option("n1", "remarks") .. " " .. get_option("acl1", "node") .. " " .. tostring(api.uci_get_c("R1")), "A n1 nil")
do
	local left = {}
	for k in pairs(api.uci_get_c("s1")) do if k:find("^R1") then left[#left + 1] = k end end
	eq("  连同它在分流节点里的设置", table.concat(left, ","), "")
	eq("  其他规则的设置不变", get_option("s1", "R2") .. " " .. get_option("s1", "R2_proxy_tag") .. " " .. get_option("s1", "default_proxy_tag"), "n1 n1 n1")
end
for _, args in ipairs({ { type = "n1", config = "remarks" }, { type = "s1", config = "remarks" }, { type = "@global[0]", config = "enabled" }, { type = "acl1", config = "node" }, { type = "s1", config = "gone" } }) do
	args.section = "s1"
	load(); eq("不能用“使用此节点”改 " .. args.type .. "." .. args.config, call("set_node", args, "POST", "TOKEN") .. " " .. location, "0 /admin/services/passwall/node_list")
end
load(); call("set_node", { type = "@global[0]", config = "node", section = "s1" }, "POST", "TOKEN"); eq("设为主节点", get_option("@global[0]", "node"), "s1")
load(); call("set_node", { type = "s1", config = "default_node", section = "n1" }, "POST", "TOKEN"); eq("设为默认规则的目标", get_option("s1", "default_node"), "n1")
load(); eq("不能设为不存在的节点", call("set_node", { type = "@global[0]", config = "node", section = "gone" }, "POST", "TOKEN"), 0)
for _, id in ipairs({ "gone", "acl1", "a b", "" }) do load(); eq("复制不存在的节点 " .. id, call("copy_node", { section = id }, "POST", "TOKEN") .. " " .. location, "0 /admin/services/passwall/node_list") end
load(); eq("只能保存节点列表自己的选项", call("save_node_list_opt", { option = "nodes_ping", value = "1" }, "POST", "TOKEN"), 0)
for name, data in pairs({ ["选项名不合法"] = { ["a b"] = "1" }, ["值是布尔"] = { a = true }, ["值是对象的列表"] = { a = { { b = "1" } } } }) do
	json.BAD = data
	load(); eq("不保存：" .. name, call("update_config", { id = "n1", data = "BAD" }, "POST", "TOKEN") .. " " .. reply.code, "0 0")
end

-- 节点列表说明流量会被阻断的原因，没有问题的节点不带这一项
load(); api.uci_set_c("s1", "default_node", "_direct"); call("get_node", {}, "GET")
do
	local blocked = {}
	for _, node in ipairs(reply) do blocked[node[".name"]] = node.blocked and table.concat(node.blocked, "|") or "nil" end
	eq("节点列表的阻断原因", blocked.n1, "Node [A] is blocked: its settings are incomplete or invalid: uuid")
	eq("  分流节点列出规则用到的节点的原因", blocked.s1, blocked.n1)
	api.uci_set_c("n1", "uuid", "u"); call("get_node", {}, "GET")
	for _, node in ipairs(reply) do blocked[node[".name"]] = node.blocked end
	eq("  补全设置后不再有", tostring(blocked.n1), "nil")
end

-- 新建分流规则
local function add(name) load(); api.gen_random_char = function() return "Rand1" end; call("add_shunt_rule", { add_name = name, group = "g" }, "POST", "TOKEN"); return reply.data.uid or reply.data.message end
eq("用输入的名称作编号", add("Netflix") .. " " .. get_option("Netflix", "remarks") .. " " .. get_option("Netflix", "group"), "Netflix nil g")
eq("只有一个字符", add("a"), "a")
for _, name in ipairs({ "我的 规则", "a-b", "default", "remarks" }) do eq("不能作编号时写进备注：" .. name, add(name) .. " " .. get_option("Rand1", "remarks"), "Rand1 " .. name) end
eq("编号已存在", add("R1"), "This ID already exists.")
add("Old"); eq("不会带上以前同名规则留下的前置", get_option("s1", "Old_proxy_tag"), "nil")

-- api.lua 里组成命令的函数：用真实的 shell 检查收到的参数与原文一致
do
	local function sh(names, fn)
		local define = ""
		for _, name in ipairs(names) do define = define .. name .. "() { for a in \"$@\"; do printf '[%s]' \"$a\"; done; }; " end
		local out
		local function execute(cmd) local f = popen(define .. cmd); out = f:read("*a"); f:close(); return out end
		api.util.shellquote = function(s) return "'" .. s:gsub("'", "'\\''") .. "'" end
		api.sys.call, api.sys.exec = function(cmd) execute(cmd); return 0 end, execute
		io.popen = function(cmd) execute(cmd); return { read = function() return out end, close = function() end } end
		fn()
		return out:match("^(.*%])")
	end
	local nasty = "a b$HOME`id`\"'\\;*"
	eq("uci set", sh({ "uci" }, function() api.sh_uci_set("passwall", "@global[0]", "x", nasty) end), "[-q][set][passwall.@global[0].x=" .. nasty .. "]")
	eq("uci delete", sh({ "uci" }, function() api.sh_uci_del("passwall", "n1", "x") end), "[-q][delete][passwall.n1.x]")
	eq("curl", sh({ "curl" }, function() api.curl_base("https://example.com/?a=" .. nasty, "/tmp/" .. nasty, { "-s", "--max-time 5" }) end), "[-s][--max-time][5][-o][/tmp/" .. nasty .. "][https://example.com/?a=" .. nasty .. "]")
	eq("删除：只有 * 是通配符", sh({ "rm" }, function() api.remove("/nonexist ent$HOME/a*") end), "[-rf][--][/nonexist ent$HOME/a*]")
	eq("删除：不处理根目录和空值", sh({ "rm" }, function() api.sys.exec("true"); api.remove("/", "", nil) end), nil)
	local key = "a;touch x"
	eq("缓存变量名不合法时不执行", tostring(sh({ "get_cache_var" }, function() api.sys.exec("true"); api.get_cache_var(key); api.set_cache_var(key, "1"); api.del_cache_var(key) end)), "nil")
end

print(("controller_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
