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
local function run(mode, extra)
	local sections = {
		hp = { [".type"] = "global_haproxy", health_check_type = mode },
		a = { type = "Xray", protocol = "vmess", address = "a.example.com", port = "443", remarks = "a" },
		b = { type = "Socks", address = "192.0.2.7", port = "1080", remarks = "b", chain_proxy = "1", preproxy_node = "a" },
		c = { type = "Xray", protocol = "vmess", address = "192.0.2.8", port = "443", remarks = "c", chain_proxy = "2", to_node = "a" },
		d = { type = "Xray", protocol = "vmess", address = "192.0.2.9", port = "443", remarks = "d", chain_proxy = "2" },
		h3 = { [".type"] = "haproxy_config", enabled = "1", lbss = "c", haproxy_port = "1181", lbweight = "5", export = "0", backup = "0" },
		h4 = { [".type"] = "haproxy_config", enabled = "1", lbss = "d", haproxy_port = "1181", lbweight = "5", export = "0", backup = "0" },
		h1 = { [".type"] = "haproxy_config", enabled = "1", lbss = "a", haproxy_port = "1181", lbweight = "5", export = "0", backup = "0" },
		h2 = { [".type"] = "haproxy_config", enabled = "1", lbss = "b", haproxy_port = "1181", lbweight = "5", export = "0", backup = "0" },
	}
	for id, section in pairs(extra or {}) do sections[id] = section end
	H.load(sections)
	H.calls, H.logs = {}, {}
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

-- 节点的地址和端口可能来自订阅：不能用来往 HAProxy 的配置里加内容，也不能在传给 shell 时执行
local bad = {
	{ address = 'x.example.com:443\n\texternal-check command "/tmp/x"\n\tserver y 192.0.2.1' },
	{ address = "$(touch /tmp/x)" }, { address = "x.example.com;touch /tmp/x" }, { address = "x.example.com /tmp/x" }, { address = "fe80::1%/tmp/x" },
	{ address = "x.example.com", port = "443 /tmp/x" }, { address = "2001:db8::x/tmp/x" },
}
for _, mode in ipairs({ "tcp", "script_logic" }) do
	local extra = {}
	for i, node in ipairs(bad) do
		extra["bad" .. i] = { type = "Socks", address = node.address, port = node.port or "1080", remarks = "bad" }
		extra["hb" .. i] = { [".type"] = "haproxy_config", enabled = "1", lbss = "bad" .. i, haproxy_port = "1182", lbweight = "5", export = "wan", backup = "0" }
	end
	text = run(mode, extra)
	eq(mode .. "：写错的地址和端口不写进配置", text:find("/tmp/x", 1, true), nil)
	eq("  不传给 shell", table.concat(H.calls, "\n"):find("/tmp/x", 1, true), nil)
	eq("  每个节点写一条日志", select(2, table.concat(H.logs, "\n"):gsub("丢弃 1 个明显无效的节点", "")), #bad)
	eq("  其他节点不受影响", text:find("listen 1181", 1, true) ~= nil and text:find("listen console", 1, true) ~= nil, true)
end
text = run("tcp", {
	v6 = { type = "Socks", address = "[2001:db8::1]", port = "1080", remarks = "v6" },
	h5 = { [".type"] = "haproxy_config", enabled = "1", lbss = "v6", haproxy_port = "1183", lbweight = "5", export = "wan6", backup = "0" },
	h6 = { [".type"] = "haproxy_config", enabled = "1", lbss = "[fe80::1%eth0]:443", haproxy_port = "1184", lbweight = "5", export = "wan6", backup = "0" },
	h7 = { [".type"] = "haproxy_config", enabled = "1", lbss = "[2001:db8::2]:443", haproxy_port = "1185", lbweight = "5", export = "0", backup = "1" },
})
eq("IPv6 节点照常使用", text:find("server M1-2001:db8::1:1080 [2001:db8::1]:1080 weight 5", 1, true) ~= nil, true)
eq("  手动填写的 IPv6 地址", text:find("server B1-2001:db8::2:443 [2001:db8::2]:443 weight 5", 1, true) ~= nil, true)
eq("  HAProxy 不支持带接口名的 IPv6 地址，只丢弃这一个", text:find("listen 1184", 1, true) == nil and text:find("listen console", 1, true) ~= nil, true)
eq("  地址和接口加上引号后传给 shell", table.concat(H.calls, "\n"):find("add_ip2route '[2001:db8::1]' 'wan6'", 1, true) ~= nil, true)
text = run("script_logic", {
	hy = { type = "Hysteria2", address = "hy.example.com", hysteria2_hop = "20000:30000, 40000", remarks = "hy" },
	h8 = { [".type"] = "haproxy_config", enabled = "1", lbss = "hy", haproxy_port = "1186", lbweight = "5", export = "0", backup = "0" },
})
eq("端口跳跃有多段时，名称中只用 HAProxy 允许的字符", text:match("server (M1%-hy%.[^ ]+) 127%.0%.0%.1:"), "M1-hy.example.com:20000-30000_40000")
os.execute("rm -rf " .. dir)
print(("haproxy_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
