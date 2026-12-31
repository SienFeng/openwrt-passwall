-- 用法：在仓库根目录执行 lua5.1 tests/haproxy_test.lua
-- 运行真实的 haproxy.lua，检查直接连接节点的检测模式不会绕过前置
package.path = "tests/?.lua;" .. package.path
local H = require "harness"
H.set_language("zh-cn")
local api = require "luci.passwall.api"
local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then failed = failed + 1; print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want))) end
end
local dir = os.tmpname()
os.remove(dir)
os.execute("mkdir -p " .. dir)
api.get_args = function() return { ["-path"] = dir, ["-conf"] = "c.cfg" } end
api.get_ip_port_from = function(s) return s:match("^(.*):(%d+)$") end
-- LuCI 为字符串提供的 % 格式化
getmetatable("").__mod = function(a, b) return type(b) == "table" and a:format(unpack(b)) or a:format(b) end
-- sys.exec 在路由器上返回处理器核数等文本
require("luci.sys").exec = function() return "2" end
local function run(mode)
	H.load({
		hp = { [".type"] = "global_haproxy", health_check_type = mode },
		a = { type = "Xray", protocol = "vmess", address = "a.example.com", port = "443", remarks = "a" },
		b = { type = "Socks", address = "192.0.2.7", port = "1080", remarks = "b", chain_proxy = "1", preproxy_node = "a" },
		c = { type = "Xray", protocol = "vmess", address = "192.0.2.8", port = "443", remarks = "c", chain_proxy = "2", to_node = "a" },
		d = { type = "Xray", protocol = "vmess", address = "192.0.2.9", port = "443", remarks = "d", chain_proxy = "2" },
		h3 = { [".type"] = "haproxy_config", enabled = "1", lbss = "c", haproxy_port = "1181", lbweight = "5", export = "0", backup = "0" },
		h4 = { [".type"] = "haproxy_config", enabled = "1", lbss = "d", haproxy_port = "1181", lbweight = "5", export = "0", backup = "0" },
		h1 = { [".type"] = "haproxy_config", enabled = "1", lbss = "a", haproxy_port = "1181", lbweight = "5", export = "0", backup = "0" },
		h2 = { [".type"] = "haproxy_config", enabled = "1", lbss = "b", haproxy_port = "1181", lbweight = "5", export = "0", backup = "0" },
	})
	local get = api.uci_get_c
	api.uci_get_c = function(id, option, ...) return get(id == "@global_haproxy[0]" and "hp" or id, option, ...) end
	os.remove(dir .. "/c.cfg")
	local ok, err = pcall(dofile, "luci-app-passwall/root/usr/share/passwall/haproxy.lua")
	api.uci_get_c = get
	if not ok then print(err) end
	local f = io.open(dir .. "/c.cfg")
	local text = f and f:read("*a") or ""
	if f then f:close() end
	return text
end
local text = run("tcp")
eq("TCP 检测：普通节点保留", text:find("a.example.com:443", 1, true) ~= nil, true)
eq("TCP 检测：带前置的节点不直连", text:find("192.0.2.7", 1, true), nil)
eq("TCP 检测：带落地的节点不跳过落地", text:find("192.0.2.8", 1, true), nil)
eq("  写日志", table.concat(H.logs):find("【c】设置了前置或落地节点", 1, true) ~= nil, true)
eq("TCP 检测：没有选择落地节点时照旧", text:find("192.0.2.9:443", 1, true) ~= nil, true)
text = run("script_logic")
eq("URL 测试：带落地的节点经本机代理接入", text:find("server 192.0.2.8:443 192.0.2.8", 1, true), nil)
eq("URL 测试：带前置的节点不直连", text:find("server 192.0.2.7:1080 192.0.2.7", 1, true), nil)
eq("URL 测试：经本机代理接入", select(2, text:gsub("127%.0%.0%.1:4%d%d%d%d", "")) > 0, true)
os.execute("rm -rf " .. dir)
print(("haproxy_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
