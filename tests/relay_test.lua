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
	hf = { type = "Hysteria2", address = "h.example.com", port = "8443", fast_open = "1" },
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
-- 选项名必须与程序要求的完全一致，写错时会被忽略
eq("Hy2 开启 Fast Open", tostring(H.run("util_hysteria2", var("hf")).fastOpen) .. tostring(H.run("util_hysteria2", var("h")).fastOpen), "truefalse")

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

-- 没有加密也没填 Host 时，核心默认用所连接的地址作 Host；经转发口时要换回原服务器地址
local function host_of(core, node, extra)
	H.load({ p = node })
	local o = H.gen(core, "p", extra).outbounds[1]
	local s = o.streamSettings or {}
	local t = s.wsSettings or s.httpupgradeSettings or s.xhttpSettings or o.transport
	local host = t.host or (t.headers or {}).Host
	if type(host) == "table" then host = host[1] end
	return host
end
local function plain(core, extra)
	-- Xray 不接受没有 TLS 又连接公网地址的 VLESS，因此用 VMess
	local n = { type = core == "xray" and "Xray" or "sing-box", protocol = "vmess", address = "p.example.com", port = "80", uuid = UUID }
	for k, v in pairs(extra) do n[k] = v end
	return n
end
for core, list in pairs({
	xray = { ws = "ws_host", httpupgrade = "httpupgrade_host", xhttp = "xhttp_host" },
	["sing-box"] = { ws = "ws_host", httpupgrade = "httpupgrade_host", http = "http_host", tcp = "tcp_guise_http_host" },
}) do
	for transport, key in pairs(list) do
		local name = core .. " " .. transport .. "："
		local extra = { transport = transport, tcp_guise = transport == "tcp" and "http" or nil }
		eq(name .. "直连时不改 Host", host_of(core, plain(core, extra)), nil)
		eq(name .. "转发时用原地址作 Host", host_of(core, plain(core, extra), relay), "p.example.com")
		extra[key] = (transport == "http" or transport == "tcp") and { "cdn.example.com" } or "cdn.example.com"
		eq(name .. "转发时保留已填的 Host", host_of(core, plain(core, extra), relay), "cdn.example.com")
		-- 加密时 Host 由核心按 TLS 域名生成，不能用服务器地址代替
		extra[key], extra.tls, extra.tls_serverName = nil, "1", "sni.example.com"
		if transport ~= "tcp" then eq(name .. "加密时不设 Host", host_of(core, plain(core, extra), relay), nil) end
	end
	local n = plain(core, { transport = "ws", address = "2001:db8::1" })
	eq(core .. " IPv6 地址作 Host 时带方括号", host_of(core, n, relay), "[2001:db8::1]")
end

-- Xray 的 gRPC 也按所连接的地址生成 :authority，经转发口时换成直接连接时的值；sing-box 没有对应选项
local function authority(extra, relayed)
	extra.transport = "grpc"
	H.load({ p = plain("xray", extra) })
	return H.gen("xray", "p", relayed and relay or nil).outbounds[1].streamSettings.grpcSettings.authority
end
eq("gRPC 直连时不改 authority", authority({}), nil)
eq("gRPC 明文域名", authority({}, true), "p.example.com")
eq("gRPC 明文 IP 带端口", authority({ address = "192.0.2.9" }, true), "192.0.2.9:80")
eq("gRPC 明文 IPv6 带方括号和端口", authority({ address = "2001:db8::1" }, true), "[2001:db8::1]:80")
eq("gRPC 加密时由核心取 TLS 域名", authority({ tls = "1", port = "443" }, true), nil)
eq("gRPC 加密且填了域名", authority({ tls = "1", port = "443", address = "192.0.2.9", tls_serverName = "sni.example.com" }, true), nil)
eq("gRPC 加密但没有域名可用", authority({ tls = "1", port = "443", address = "192.0.2.9" }, true), "192.0.2.9:443")
eq("gRPC REALITY 不取 TLS 域名", authority({ tls = "1", reality = "1", port = "443", tls_serverName = "sni.example.com", reality_publicKey = ("k"):rep(43) }, true), "p.example.com:443")

print(("relay_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
