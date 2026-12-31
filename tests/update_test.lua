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

local list, digests, apk, kernel, requests = {}, nil, false, "6.1.100", {}
local RELEASES = "https://github.com/SienFeng/openwrt-passwall/releases/"
package.loaded["luci.passwall.com"].passwall = { get_url = function() return RELEASES .. "latest/download/versions.json" end }
sys.call = function(cmd) return cmd:find("command -v apk", 1, true) and (apk and 0 or 1) or 0 end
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

local function release(version, min_xray)
	local r = { tag_name = version, min_xray = min_xray, body = "- x", assets = {} }
	for _, p in ipairs({ { "22.03-_", ".ipk" }, { "23.05-24.10_", ".ipk" }, { "25.12+_", ".apk" } }) do
		for _, n in ipairs({ "luci-app-passwall_26.12.26", "luci-i18n-passwall-zh-cn_26.12.26" }) do
			local name = p[1] .. n .. p[2]
			r.assets[#r.assets + 1] = { name = name, size = 1, digest = "sha256:x", browser_download_url = RELEASES .. "download/" .. version .. "/" .. name:gsub("%+", "%%2B") }
		end
	end
	return r
end
local function count(t) local n = 0; for _ in pairs(t) do n = n + 1 end return n end

list = { release("26.12.26-102", "26.9.9"), release("26.12.26-101", "26.9.9") }
local r = api.to_check_self()
eq("发现新版本", r.has_update, true)
eq("最新版本", r.remote_version, "26.12.26-102")
eq("按内核选安装包", r.data.name, "23.05-24.10_luci-app-passwall_26.12.26.ipk")
eq("语言包", r.i18n.name, "23.05-24.10_luci-i18n-passwall-zh-cn_26.12.26.ipk")
eq("两个版本都可安装", count(digests), 4)
eq("清单请求验证证书", (" " .. requests[1]):match("%s%-%a*k") or requests[1]:match("%-%-insecure"), nil)
eq("清单请求只允许 HTTPS", requests[1]:find("--proto =https", 1, true) ~= nil, true)
eq("新旧版本的标记", tostring(r.releases[1].newer) .. "," .. tostring(r.releases[2].newer), "true,false")

apk = true
eq("apk 系统", api.to_check_self().data.name, "25.12+_luci-app-passwall_26.12.26.apk")
apk, kernel = false, "5.4.1"
eq("旧内核", api.to_check_self().data.name, "22.03-_luci-app-passwall_26.12.26.ipk")
kernel = "6.1.100"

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
	fs.mkdir, nixio.pipe, nixio.fork = function() end, function() return fd, fd end, function() return 1 end
	nixio.waitpid, fs.chmod = function() return 1, "exited", 0 end, function() end
	sys.call = function(c) if c:find("^nohup ") then cmd = c end return c:find("command -v apk", 1, true) and 1 or 0 end
	eq("开始安装", api.to_install_self("t1", "1", "26.12.26-102").code, 0)
	eq("安装脚本的参数", cmd:match("luci_update%.sh (.-) >"), "/tmp/passwall_luci_update.t1 /www/luci-static/resources/passwall-update/t1.json opkg 1 26.12.26-102")
	cmd = nil
	for _, version in ipairs({ "", "26.12.26-102;reboot", "$(reboot)", "a b" }) do
		eq("版本格式不对时不安装：" .. version, api.to_install_self("t1", "0", version).code, 1)
	end
	eq("没有版本时不安装", api.to_install_self("t1", "0").code, 1)
	eq("没有执行安装脚本", cmd, nil)
end

print(("update_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
