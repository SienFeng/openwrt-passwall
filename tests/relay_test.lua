-- 用法：在仓库根目录执行 lua5.1 tests/relay_test.lua
-- 节点经本地转发口连接时，TLS 仍须使用原服务器域名，且不能再套用自己的前置
package.path = "tests/?.lua;" .. package.path
local H = require "harness"
local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then failed = failed + 1; print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want))) end
end
local relay = { server_host = "127.0.0.1", server_port = "40001" }
local function var(node, extra)
	local v = { node = node, local_socks_address = "127.0.0.1", local_socks_port = "39000", run_type = "socks", local_addr = "127.0.0.1", local_port = "39000" }
	for k, x in pairs(extra or {}) do v[k] = x end
	return v
end
local UUID = "11111111-1111-4111-8111-111111111111"
H.load({
	h = { type = "Hysteria2", address = "h.example.com", port = "8443", hysteria2_hop = "20000:30000" },
	hs = { type = "Hysteria2", address = "h.example.com", port = "8443", tls_serverName = "sni.example.com" },
	hi = { type = "Hysteria2", address = "192.0.2.1", port = "8443" },
	n = { type = "Naiveproxy", protocol = "https", address = "n.example.com", port = "443", username = "u", password = "p" },
	x = { type = "Xray", protocol = "vmess", address = "x.example.com", port = "443", uuid = UUID, transport = "raw", tls = "1", chain_proxy = "1", preproxy_node = "y" },
	y = { type = "Xray", protocol = "vmess", address = "y.example.com", port = "443", uuid = UUID, transport = "raw" },
	b = { type = "sing-box", protocol = "vmess", address = "b.example.com", port = "443", uuid = UUID, transport = "tcp", tls = "1", chain_proxy = "1", preproxy_node = "c" },
	c = { type = "sing-box", protocol = "vmess", address = "c.example.com", port = "443", uuid = UUID, transport = "tcp" },
})

local c = H.run("util_hysteria2", var("h", { server_host = "h.example.com", server_port = "8443" }))
eq("Hy2 直连地址不变", c.server, "h.example.com:8443,20000-30000")
eq("Hy2 直连不强加域名", c.tls.sni, nil)
c = H.run("util_hysteria2", var("h", relay))
eq("Hy2 转发不带端口跳跃", c.server, "127.0.0.1:40001")
eq("Hy2 转发不带跳跃间隔", c.transport.udp, nil)
eq("Hy2 转发保留域名", c.tls.sni, "h.example.com")
eq("Hy2 转发优先用已设域名", H.run("util_hysteria2", var("hs", relay)).tls.sni, "sni.example.com")
eq("Hy2 服务器为 IP 时不设域名", H.run("util_hysteria2", var("hi", relay)).tls.sni, nil)

c = H.run("util_naiveproxy", var("n", { server_host = "n.example.com", server_port = "443" }))
eq("Naive 直连不变", c.proxy, "https://u:p@n.example.com:443")
eq("Naive 直连无映射", c["host-resolver-rules"], nil)
c = H.run("util_naiveproxy", var("n", relay))
eq("Naive 转发保留域名", c.proxy, "https://u:p@n.example.com:40001")
eq("Naive 转发映射到本机", c["host-resolver-rules"], "MAP n.example.com 127.0.0.1")

local x = H.gen("xray", "x", relay)
eq("Xray 转发忽略自身前置", #x.outbounds, 3)
eq("Xray 转发地址", x.outbounds[1].settings.address, "127.0.0.1")
eq("Xray 转发保留域名", x.outbounds[1].streamSettings.tlsSettings.serverName, "x.example.com")
local b = H.gen("sing-box", "b", relay)
eq("sing-box 转发忽略自身前置", #b.outbounds, 2)
eq("sing-box 转发保留域名", b.outbounds[1].tls.server_name, "b.example.com")

print(("relay_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
