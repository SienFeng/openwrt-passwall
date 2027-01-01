-- 用法：在仓库根目录执行 lua5.1 tests/update_test.lua
package.path = "tests/?.lua;" .. package.path
local H = require "harness"
local api = require "luci.passwall.api"
local sys, fs, jsonc = require "luci.sys", require "nixio.fs", require "luci.jsonc"
local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then failed = failed + 1; print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want))) end
end

-- 测试替身里的版本比较是简化版，这里换回源码中的真实实现
local f = assert(io.open("luci-app-passwall/luasrc/passwall/api.lua")); local source = f:read("*a"); f:close()
local env = setmetatable({ util = { split = function(s)
	local parts = {}
	for part in (s .. "."):gmatch("(.-)[%.%-]") do parts[#parts + 1] = part end
	return parts
end } }, { __index = _G })
setfenv(assert(loadstring(source:match("\n(function compare_versions.-\nend)\n"))), env)()
api.compare_versions = env.compare_versions

local list, digests, apk, kernel, requests, installed, language = {}, nil, false, "6.1.100", {}, { ["zh-cn"] = true }
local RELEASES = "https://github.com/SienFeng/openwrt-passwall/releases/"
package.loaded["luci.passwall.com"].passwall = { get_url = function() return RELEASES .. "latest/download/versions.json" end }
sys.call = function(cmd) return cmd:find("command -v apk", 1, true) and (apk and 0 or 1) or 0 end
api.is_install = function(name) return installed[name:match("^luci%-i18n%-passwall%-(.+)$")] or false end
local auto_lang
api.uci.get = function(_, config, section, option)
	if config == "luci" and section == "main" and option == "lang" then return language end
	if config == "passwall" and section == "@global[0]" and option == "auto_lang" then return auto_lang end
end
sys.exec = function() return kernel end
api.trim = function(s) return s end
api.finded_com = function() return true end
api.get_version = function() return "26.12.26-101" end
api.get_app_version = function() return "26.9.9" end
local unreachable = {}
local function curl(url, _, args)
	requests[#requests + 1] = table.concat(args, " ") .. " " .. url
	return unreachable[url:match("^https://[^/]+/")] and 28 or 0, "json"
end
api.curl_auto, api.curl_direct = curl, curl
jsonc.parse = function() return list end
jsonc.stringify = function(t) digests = t; return "" end
fs.writefile = function() end

local function release(version, min_xray, ...)
	local r = { tag_name = version, min_xray = min_xray, body = "- x", assets = {} }
	for _, p in ipairs({ { "22.03-_", ".ipk" }, { "23.05-24.10_", ".ipk" }, { "25.12+_", ".apk" } }) do
		for _, n in ipairs({ "luci-app-passwall", "luci-i18n-passwall-zh-cn", ... }) do
			local name = p[1] .. n .. "_26.12.26" .. p[2]
			r.assets[#r.assets + 1] = { name = name, size = 1, digest = "sha256:x", browser_download_url = RELEASES .. "download/" .. version .. "/" .. name:gsub("%+", "%%2B") }
		end
	end
	return r
end
local function names(packages)
	local t = {}
	for i, asset in ipairs(packages) do t[i] = asset.package_name .. "=" .. asset.name end
	return table.concat(t, " ")
end
local function count(t) local n = 0; for _ in pairs(t) do n = n + 1 end return n end

list = { release("26.12.26-102", "26.9.9"), release("26.12.26-101", "26.9.9") }
local r = api.to_check_self()
eq("发现新版本", r.has_update, true)
eq("最新版本", r.remote_version, "26.12.26-102")
local BOTH = "luci-app-passwall=23.05-24.10_luci-app-passwall_26.12.26.ipk luci-i18n-passwall-zh-cn=23.05-24.10_luci-i18n-passwall-zh-cn_26.12.26.ipk"
eq("按内核选安装包和语言包，主程序在前", names(r.packages), BOTH)
eq("各版本带有自己的安装包", names(r.releases[2].packages) .. " " .. r.releases[2].packages[1].browser_download_url:match("/download/([^/]+)/"), BOTH .. " 26.12.26-101")
eq("两个版本都可安装", count(digests), 4)
do
	local text = H.encode(r)
	eq("写成 JSON 后最新版本和各版本都带有安装包", select(2, text:gsub('"packages":%[{', "")) .. " " .. tostring(text:match("null")), "3 nil")
end
eq("清单请求验证证书", (" " .. requests[1]):match("%s%-%a*k") or requests[1]:match("%-%-insecure"), nil)
eq("清单请求只允许 HTTPS", requests[1]:find("--proto =https", 1, true) ~= nil, true)
eq("新旧版本的标记", tostring(r.releases[1].newer) .. "," .. tostring(r.releases[2].newer), "true,false")

apk = true
eq("apk 系统", names(api.to_check_self().packages), (BOTH:gsub("23%.05%-24%.10_", "25.12+_"):gsub("%.ipk", ".apk")))
apk, kernel = false, "5.4.1"
eq("旧内核", names(api.to_check_self().packages), (BOTH:gsub("23%.05%-24%.10_", "22.03-_")))
kernel = "6.1.100"

-- 语言包：装了哪种就更新哪种，一个都没有装时才看界面的语言；旧发布没有某种语言包时照样能安装
local function languages(packages)
	local t = {}
	for i, asset in ipairs(packages) do t[i] = asset.package_name:match("^luci%-i18n%-passwall%-(.+)$") or "主程序" end
	return table.concat(t, " ")
end
list = { release("26.12.26-102", nil, "luci-i18n-passwall-zh-tw", "luci-i18n-passwall-extra"), release("26.12.26-101") }
for _, case in ipairs({
	{ "只装了简体", "zh_cn", { "zh-cn" }, "主程序 zh-cn", "主程序 zh-cn" },
	{ "只装了简体，界面用繁体", "zh_Hant", { "zh-cn" }, "主程序 zh-cn", "主程序 zh-cn" },
	{ "只装了繁体，界面用简体", "zh_cn", { "zh-tw" }, "主程序 zh-tw", "主程序" },
	{ "两种都装了", "auto", { "zh-cn", "zh-tw" }, "主程序 zh-cn zh-tw", "主程序 zh-cn" },
	{ "没有装，界面用繁体", "zh_Hant", {}, "主程序 zh-tw", "主程序" },
	{ "没有装，界面用简体", "zh_Hans", {}, "主程序 zh-cn", "主程序 zh-cn" },
	{ "没有装，界面用英文", "en", {}, "主程序", "主程序" },
	{ "没有装，自动选择且不知道浏览器的语言", "auto", {}, "主程序", "主程序" },
	{ "没有装，自动选择到繁体", "auto", {}, "主程序 zh-tw", "主程序", "zh_tw" },
}) do
	language, installed, auto_lang = case[2], {}, case[6]
	for _, code in ipairs(case[3]) do installed[code] = true end
	r = api.to_check_self()
	eq("语言包：" .. case[1], languages(r.packages), case[4])
	eq("  回退到没有繁体的旧发布", languages(r.releases[2].packages), case[5])
	eq("  全部安装包都登记校验值", count(digests), #r.packages + #r.releases[2].packages)
end
language, installed, auto_lang = nil, { ["zh-cn"] = true }, nil

list = { release("26.12.26-103", "26.12.22"), release("26.12.26-101", "26.9.9") }
r = api.to_check_self()
eq("Xray 过旧时标记", r.need_xray, "26.12.22")
eq("Xray 过旧的版本不登记校验值", digests[RELEASES .. "download/26.12.26-103/23.05-24.10_luci-app-passwall_26.12.26.ipk"], nil)
eq("其他版本仍可安装", count(digests), 2)

list = { release("26.12.26-101") }
eq("已是最新", api.to_check_self().has_update, false)
list = { release("27.1.5-110") }
eq("上游大版本更新", api.to_check_self().has_update, true)
eq("上游修订号低于本仓库版本", api.compare_versions("26.12.26-2", "<", "26.12.26-101"), true)
list = {}
eq("取不到清单时报错", api.to_check_self().code, 1)
list = { { tag_name = "26.12.26-109", assets = {} } }
eq("缺安装包的版本不显示", api.to_check_self().code, 1)

-- 官方在旧系统上的版本号不带修订号，自行编译的是 100，都要识别到本仓库的发布
for _, version in ipairs({ "26.12.26", "26.12.26-1", "26.12.26-100" }) do
	api.get_version = function() return version end
	list = { release("26.12.26-101") }
	eq("已装 " .. version .. " 时发现更新", api.to_check_self().has_update, true)
end
-- 日期版本：官方旧版、自行编译、前一天、当天前一个都要识别到更新，同一版本和更早的版本不算
for _, case in ipairs({ { "26.1.1-r1", true }, { "26.12.26-r100", true }, { "27.01.01-r001", true }, { "27.01.09-r012", true }, { "27.01.10-r001", false }, { "27.01.10-r002", false }, { "27.02.01-r001", false } }) do
	api.get_version = function() return case[1] end
	list = { release("27.01.10-001") }
	eq("已装 " .. case[1] .. " 时检查 27.01.10-001", api.to_check_self().has_update, case[2])
end
api.get_version = function() return "26.12.26-101" end

-- GitHub 代理：清单先直接向 GitHub 取，连不上才用代理
local uci_get = api.uci_get_c
api.uci_get_c = function(section, option, ...) if option == "gh_proxy_url" then return "https://proxy.example.com" end return uci_get(section, option, ...) end
list, requests = { release("26.12.26-102") }, {}
eq("设了代理时仍取到清单", api.to_check_self().remote_version, "26.12.26-102")
eq("  直接向 GitHub 取", #requests .. " " .. (requests[1]:match("https://%S+")), "1 " .. RELEASES .. "latest/download/versions.json")
unreachable, requests = { ["https://github.com/"] = true }, {}
eq("  连不上 GitHub 时用代理的清单", api.to_check_self().remote_version, "26.12.26-102")
eq("  代理的地址", requests[2] and requests[2]:match("https://%S+"), "https://proxy.example.com/" .. RELEASES .. "latest/download/versions.json")
eq("  两次都验证证书", ((" " .. table.concat(requests, " ")):match("%s%-%a*k") or table.concat(requests):match("%-%-insecure")), nil)
unreachable = {}

-- 清单里只接受本仓库发布页的下载地址
for name, url in pairs({ ["其他仓库"] = "https://github.com/other/repo/releases/download/26.12.26-103/", ["其他网站"] = "https://example.com/SienFeng/openwrt-passwall/releases/download/26.12.26-103/", ["含命令"] = RELEASES .. "download/$(reboot)/", ["含上级目录"] = RELEASES .. "download/../../../../other/repo/releases/download/1/" }) do
	list = { release("26.12.26-103"), release("26.12.26-102") }
	for _, asset in ipairs(list[1].assets) do asset.browser_download_url = url .. asset.name end
	r = api.to_check_self()
	eq("不接受的下载地址：" .. name, r.remote_version .. "," .. count(digests), "26.12.26-102,2")
end
list = { release("$(reboot)"), release("26.12.26-102") }
eq("不接受的版本号", api.to_check_self().remote_version, "26.12.26-102")
api.uci_get_c = uci_get

-- 没有校验值时说明原因，而不是说校验失败
do
	local parse = jsonc.parse
	jsonc.parse, fs.readfile = function() return {} end, function() end
	local result = api.to_download("passwall", RELEASES .. "download/26.12.26-103/x.ipk", 1, "t1")
	eq("没有校验值时不下载", result.code, 1)
	eq("  说明原因", result.error, "This file has no verification data. Please check for updates again.")
	jsonc.parse = parse
end

-- 其他组件的下载地址同样不能含有命令
do
	local com = package.loaded["luci.passwall.com"]
	com.demo = { match_fmt_str = "linux", get_url = function() return "https://example.com/demo.json" end }
	api.default_file_tree, api.get_app_path = nil, function() return "/usr/bin/demo" end
	for url, want in pairs({ ["https://github.com/a/b/releases/download/v1.0/x_linux-1%2B2.zip"] = 1, ["https://github.com/$(reboot)/x"] = 0, ['https://github.com/a";reboot;"'] = 0 }) do
		list, digests = { { tag_name = "v99", assets = { { name = "linux", digest = "sha256:x", browser_download_url = url } } } }, nil
		com.demo.file_tree = { arm = "arm" }
		api.to_check("arm", "demo")
		eq("组件的下载地址：" .. url, digests and count(digests), want)
	end
	com.demo = nil
end

-- 安装时把所选版本交给安装脚本，供安装后核对
do
	local cmd
	local nixio, fd = require "nixio", { close = function() end }
	local moved = {}
	fs.rename = function(from, to) moved[#moved + 1] = from .. ">" .. to; return true end
	fs.mkdir, nixio.pipe, nixio.fork = function() return true end, function() return fd, fd end, function() return 1 end
	nixio.waitpid, fs.chmod = function() return 1, "exited", 0 end, function() end
	sys.call = function(c) if c:find("^nohup ") then cmd = c end return c:find("command -v apk", 1, true) and 1 or 0 end
	local packages = { { package_name = "luci-app-passwall" }, { package_name = "luci-i18n-passwall-zh-cn" } }
	eq("开始安装", api.to_install_self("t1", "1", packages, "26.12.26-102").code, 0)
	eq("安装包按包名放好", table.concat(moved, " "), "/tmp/passwall_download.t1.1>/tmp/passwall_luci_update.t1/luci-app-passwall.ipk " ..
		"/tmp/passwall_download.t1.2>/tmp/passwall_luci_update.t1/luci-i18n-passwall-zh-cn.ipk")
	eq("安装脚本的参数", cmd:match("luci_update%.sh (.-) >"), "/tmp/passwall_luci_update.t1 /www/luci-static/resources/passwall-update/t1.json opkg 1 26.12.26-102")
	cmd = nil
	for _, version in ipairs({ "", "26.12.26-102;reboot", "$(reboot)", "a b" }) do
		eq("版本格式不对时不安装：" .. version, api.to_install_self("t1", "0", packages, version).code, 1)
	end
	eq("没有版本时不安装", api.to_install_self("t1", "0", packages).code, 1)
	for name, list in pairs({ ["没有安装包"] = {}, ["不是列表"] = "x", ["没有包名"] = { {} }, ["包名带路径"] = { { package_name = "luci-app/../../x" } }, ["包名带命令"] = { { package_name = "luci-app;reboot" } } }) do
		eq(name .. "时不安装", api.to_install_self("t1", "0", list, "26.12.26-102").code, 1)
	end
	for _, id in ipairs({ "", "a b", "../x", "t1;reboot" }) do eq("任务编号不对时不安装：" .. id, api.to_install_self(id, "0", packages, "26.12.26-102").code, 1) end
	fs.rename = function() end
	eq("安装包没有下载好时不安装", api.to_install_self("t1", "0", packages, "26.12.26-102").code, 1)
	eq("没有执行安装脚本", cmd, nil)
end

-- 下载任务的编号会写进临时文件名和清理命令，格式不对时改用随机名称。NetPilot 自己的安装包按“编号.序号”分开存放
do
	local url, saved, removed = "https://example.com/x"
	list, api.uci.get = { [url] = "sha256:x" }, function() end
	api.get_app_path = function() return "/usr/bin/xray" end
	api.util.exec = function() return "随机名称" end
	api.curl_auto = function(_, file) saved = file; return 1 end
	sys.call = function(cmd) removed[#removed + 1] = cmd; return 0 end
	for _, case in ipairs({
		{ "xray", "a1_-", "/tmp/xray_download.a1_-" }, { "xray", "a1.1", "随机名称" }, { "xray", "../x", "随机名称" }, { "xray", "a;reboot", "随机名称" },
		{ "passwall", "a1.2", "/tmp/passwall_download.a1.2" }, { "passwall", "a1", "随机名称" }, { "passwall", "a1.0", "随机名称" }, { "passwall", "a;reboot.1", "随机名称" },
	}) do
		removed = {}
		eq("下载 " .. case[1] .. " 的编号 " .. case[2], api.to_download(case[1], url, nil, case[2]).code, 1)
		eq("  临时文件", saved, case[3])
		eq("  编号没有带进命令", table.concat(removed, "\n"):find("reboot", 1, true) or table.concat(removed, "\n"):find("..", 1, true), nil)
	end
	eq("没有登记校验值的地址不下载", api.to_download("passwall", "https://example.com/y", nil, "a1.1").error, "This file has no verification data. Please check for updates again.")
end

print(("update_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
