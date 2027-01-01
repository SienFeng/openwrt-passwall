-- 用法：在仓库根目录执行 lua5.1 tests/node_check_test.lua
-- 一个节点的设置不合格时只阻断它自己。这里核对哪些设置算不合格，依据是真实核心接受或拒绝的结果
package.path = "tests/?.lua;" .. package.path
local H = require "harness"
local api, node_check = require "luci.passwall.api", require "luci.passwall.node_check"
local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then failed = failed + 1; print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want))) end
end

local UUID = "11111111-1111-4111-8111-111111111111"
local KEY, KEY16, KEY32 = ("A"):rep(43), ("A"):rep(22) .. "==", ("A"):rep(43) .. "="
local PEM = "-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----"
local NONE = {}
local function merge(...)
	local node = {}
	for _, t in ipairs({ ... }) do for k, v in pairs(t) do node[k] = v end end
	for k, v in pairs(node) do if v == NONE then node[k] = nil end end
	return node
end
local function check(core, ...)
	return node_check.get_invalid(merge({ type = core, remarks = "n", address = "n.example.com", port = "443" }, ...), core)
end
-- 先确认基准设置合格，再逐项改动：{ 说明, 改动, 不合格的选项（合格时不写） }
local function each(core, base, cases)
	eq(core .. " " .. base.protocol .. " 基准", check(core, base), nil)
	for _, case in ipairs(cases) do eq(("%s %s %s"):format(core, base.protocol, case[1]), check(core, base, case[2]), case[3]) end
end

eq("由其他进程运行的节点不检查", node_check.get_invalid({ type = "Xray", protocol = "vmess" }, "sing-box"), nil)
for _, core in ipairs({ "Xray", "sing-box" }) do
	-- Socks 类型的节点由两种核心直接连接
	for _, case in ipairs({ { "基准", {} }, { "没有地址", { address = NONE }, "address" }, { "没有端口", { port = NONE }, "port" }, { "端口过大", { port = "70000" }, "port" } }) do
		eq(core .. " Socks 类型的节点 " .. case[1], node_check.get_invalid(merge({ type = "Socks", remarks = "n", address = "n.example.com", port = "1080" }, case[2]), core), case[3])
	end
	local raw = core == "Xray" and "raw" or nil
	local vmess = { protocol = "vmess", uuid = UUID, transport = raw }
	each(core, vmess, {
		{ "没有地址", { address = NONE }, "address" }, { "没有端口", { port = NONE }, "port" }, { "端口过大", { port = "65536" }, "port" }, { "端口为 0", { port = "0" }, "port" },
		{ "协议不支持", { protocol = "foo" }, "protocol" }, { "没有协议", { protocol = NONE }, "protocol" },
		{ "节点 DNS 是 IP", { domain_resolver = "udp", domain_resolver_dns = "192.0.2.53" } },
		{ "节点 DNS 带端口", { domain_resolver = "tcp", domain_resolver_dns = "[2001:db8::53]:5353" } },
		{ "节点 DNS 无效", { domain_resolver = "udp", domain_resolver_dns = "x y" }, "domain_resolver_dns" },
		{ "节点 DNS 没有填写", { domain_resolver = "udp" } }, { "服务器是 IP 时不用节点 DNS", { address = "192.0.2.1", domain_resolver = "udp", domain_resolver_dns = "x y" } },
		{ "DoH", { domain_resolver = "https", domain_resolver_dns_https = "https://dns.example.net/dns-query,192.0.2.53" } },
		{ "DoH 带端口但没有协议", { domain_resolver = "https", domain_resolver_dns_https = "192.0.2.53:443" }, core == "Xray" and "domain_resolver_dns_https" or nil },
		{ "没有启用 uTLS 时不看指纹", { tls = "1", fingerprint = "foo" } }, { "指纹不认识", { tls = "1", utls = "1", fingerprint = "foo" }, "fingerprint" },
		{ "没有启用 TLS 时不看指纹", { utls = "1", fingerprint = "foo" } },
		{ "证书没有填写", { tls = "1", tls_certificate = "1" }, "tls_certificate_pem" }, { "证书", { tls = "1", tls_certificate = "1", tls_certificate_pem = PEM } },
		{ "REALITY", { tls = "1", reality = "1", reality_publicKey = KEY, reality_shortId = "0123" } },
		{ "REALITY 没有公钥", { tls = "1", reality = "1" }, "reality_publicKey" }, { "REALITY 公钥长度不对", { tls = "1", reality = "1", reality_publicKey = KEY .. "A" }, "reality_publicKey" },
		{ "REALITY shortId 位数不对", { tls = "1", reality = "1", reality_publicKey = KEY, reality_shortId = "012" }, "reality_shortId" },
		{ "REALITY 指纹不能是 unsafe", { tls = "1", reality = "1", reality_publicKey = KEY, fingerprint = "unsafe" }, "fingerprint" },
	})
	each(core, { protocol = "vless", uuid = UUID, transport = raw, tls = "1", flow = "xtls-rprx-vision" }, {
		{ "流控不认识", { flow = "xtls-rprx-direct" }, "flow" }, { "没有 TLS 时不写入流控", { tls = NONE, flow = "foo", address = "192.168.1.2" } },
	})
	each(core, { protocol = "shadowsocks", method = "aes-128-gcm", password = "p", transport = raw }, {
		{ "没有密码", { password = NONE }, "password" }, { "加密方式不支持", { method = "rc4" }, "method" }, { "没有加密方式", { method = NONE }, "method" },
		{ "2022 密钥", { method = "2022-blake3-aes-128-gcm", password = KEY16 } }, { "2022 两个密钥", { method = "2022-blake3-aes-256-gcm", password = KEY32 .. ":" .. KEY32 } },
		{ "2022 密钥长度不对", { method = "2022-blake3-aes-256-gcm", password = KEY16 }, "password" }, { "2022 普通密码", { method = "2022-blake3-aes-128-gcm", password = "p" }, "password" },
		{ "2022 ChaCha20 不支持两个密钥", { method = "2022-blake3-chacha20-poly1305", password = KEY32 .. ":" .. KEY32 }, "password" },
	})
	each(core, { protocol = "hysteria2", hysteria2_auth_password = "x" }, {
		{ "混淆没有密码", { hysteria2_obfs_type = "gecko" }, "hysteria2_obfs_password" }, { "混淆", { hysteria2_obfs_type = "gecko", hysteria2_obfs_password = "x" } },
		{ "端口跳跃代替端口", { port = NONE, hysteria2_hop = "20000-30000,443" } }, { "端口跳跃过大", { hysteria2_hop = "20000:70000" }, "hysteria2_hop" },
		{ "Realms 不用地址和端口", { address = NONE, port = NONE, hysteria2_realms = "1", hysteria2_realm_url = "realm://t@r.example.com/a", hysteria2_realm_stun = { "192.0.2.3:3478" } } },
		{ "Realms 网址无效", { hysteria2_realms = "1", hysteria2_realm_url = "https://r.example.com" }, "hysteria2_realm_url" },
	})
	each(core, { protocol = "wireguard", wireguard_secret_key = KEY32, wireguard_public_key = KEY32, wireguard_local_address = { "192.0.2.2/32", "2001:db8::2/128" } }, {
		{ "没有私钥", { wireguard_secret_key = NONE }, "wireguard_secret_key" }, { "公钥长度不对", { wireguard_public_key = KEY16 }, "wireguard_public_key" },
		{ "共享密钥不对", { wireguard_preSharedKey = "x" }, "wireguard_preSharedKey" }, { "没有本机地址", { wireguard_local_address = NONE }, "wireguard_local_address" },
		{ "本机地址无效", { wireguard_local_address = { "x" } }, "wireguard_local_address" }, { "本机地址前有空格", { wireguard_local_address = { " 192.0.2.2/32" } }, "wireguard_local_address" },
		{ "本机地址有方括号", { wireguard_local_address = { "[2001:db8::2]/128" } }, "wireguard_local_address" }, { "本机地址的掩码没写完", { wireguard_local_address = { "192.0.2.2/" } }, "wireguard_local_address" },
		{ "本机地址的掩码有多余的 0", { wireguard_local_address = { "192.0.2.2/032" } }, "wireguard_local_address" }, { "本机地址的掩码过大", { wireguard_local_address = { "192.0.2.2/33" } }, "wireguard_local_address" },
		{ "本机地址是 IPv6", { wireguard_local_address = { "192.0.2.2/0", "2001:db8::2/128" } } }, { "保留字节", { wireguard_reserved = "1,2,3" } }, { "保留字节数量不对", { wireguard_reserved = "1,2" }, "wireguard_reserved" },
		{ "保留字节是 Base64，其中有 0", { wireguard_reserved = H.b64("\1\0\3") } }, { "保留字节是 Base64，数量不对", { wireguard_reserved = H.b64("\1\2") }, "wireguard_reserved" },
		{ "本机地址没有掩码", { wireguard_local_address = { "192.0.2.2" } }, core == "sing-box" and "wireguard_local_address" or nil },
	})
end

local PRIVATE = "VLESS and Trojan without TLS can only connect to private addresses"
each("Xray", { protocol = "trojan", password = "p", transport = "raw", tls = "1" }, {
	{ "没有密码", { password = NONE }, "password" }, { "传输方式不支持", { transport = "h2" }, "transport" },
	{ "REALITY 不支持 WebSocket", { transport = "ws", reality = "1", reality_publicKey = KEY }, "transport" },
	{ "XHTTP 模式不认识", { transport = "xhttp", xhttp_mode = "foo" }, "xhttp_mode" }, { "伪装不认识", { tcp_guise = "srtp" }, "tcp_guise" }, { "伪装", { tcp_guise = "http" } },
	{ "指纹写明版本", { utls = "1", fingerprint = "HelloChrome_120" } }, { "证书指纹", { tls_pinSHA256 = ("AB:"):rep(31) .. "AB," .. ("cd"):rep(32) } },
	{ "证书指纹是 Base64", { tls_pinSHA256 = H.b64(("\171"):rep(32)) } }, { "证书指纹是 Base64，其中有 0", { tls_pinSHA256 = H.b64(("\171"):rep(31) .. "\0") } },
	{ "证书指纹长度不对", { tls_pinSHA256 = "0123" }, "tls_pinSHA256" }, { "证书指纹不是十六进制", { tls_pinSHA256 = ("x"):rep(64) }, "tls_pinSHA256" },
	{ "SpiderX", { reality = "1", reality_publicKey = KEY, reality_spiderX = "a" }, "reality_spiderX" }, { "SpiderX 无法解析", { reality = "1", reality_publicKey = KEY, reality_spiderX = "/%zz" }, "reality_spiderX" },
	{ "没有 TLS 又连接公网", { tls = NONE }, PRIVATE }, { "没有 TLS 连接 IP", { tls = NONE, address = "192.0.2.1" }, PRIVATE }, { "没有 TLS 连接内网", { tls = NONE, address = "172.16.3.4" } },
	{ "没有 TLS 连接内网域名", { tls = NONE, address = "nas.lan" } }, { "没有 TLS 连接内网 IPv6", { tls = NONE, address = "[fd00::1]" } }, { "172.32 不是内网", { tls = NONE, address = "172.32.0.1" }, PRIVATE },
})
each("Xray", { protocol = "vless", uuid = "任意文字", transport = "raw", encryption = "mlkem768x25519plus.native.0rtt." .. KEY }, {
	{ "UUID 过长", { uuid = ("a"):rep(31) }, "uuid" }, { "没有 UUID", { uuid = NONE }, "uuid" }, { "加密不认识", { encryption = "auto" }, "encryption" },
	{ "加密时流控不认识", { flow = "foo" }, "flow" }, { "没有加密又连接公网", { encryption = "none" }, PRIVATE },
})
each("Xray", { protocol = "masque" }, {
	{ "路径", { masque_path = "/{target}/{ipproto}/" } }, { "路径变量不认识", { masque_path = "/{foo}/" }, "masque_path" },
	{ "连接数", { masque_xmux_connections = "16" } }, { "连接数为 0", { masque_xmux_connections = "0" } }, { "连接数是小数", { masque_xmux_connections = "1.5" }, "masque_xmux_connections" },
	{ "连接数过大", { masque_xmux_connections = "2147483648" }, "masque_xmux_connections" },
	{ "请求头", { masque_headers = "X-A: b\\nx_b: 值\\n没有冒号的行" } }, { "请求头不能是 Host", { masque_headers = "X-A: b\\nHost: a.example.com" }, "masque_headers" },
	{ "请求头不能是 Capsule-Protocol", { masque_headers = "Capsule-Protocol: ?1" }, "masque_headers" }, { "请求头名称有空格", { masque_headers = "X A: b" }, "masque_headers" },
	{ "请求头的值有控制字符", { masque_headers = "X-A: a\1b" }, "masque_headers" },
	{ "没有启用 WARP 时不看它的设置", { masque_warp_private_key = "x" } },
})
-- WARP 的密钥是 PEM 或 Base64 写法的 DER。这里的密钥结构和长度与 P-256 相同，内容全为 0
do
	local P256, ZERO = "\6\8\42\134\72\206\61\3\1\7", ("\0"):rep(32)
	local function sequence(body) return "\48" .. (#body > 127 and "\129" or "") .. string.char(#body) .. body end
	local function pem(name, der) return "-----BEGIN " .. name .. "-----\\n" .. H.b64(der):gsub(("."):rep(64), "%0\\n") .. "\\n-----END " .. name .. "-----" end
	local algorithm, point = sequence("\6\7\42\134\72\206\61\2\1" .. P256), "\3\66\0\4" .. ZERO .. ZERO
	local sec1, pkix = sequence("\2\1\1\4\32" .. ZERO .. "\160\10" .. P256 .. "\161\68" .. point), sequence(algorithm .. point)
	local pkcs8 = sequence("\2\1\0" .. algorithm .. "\4\109" .. sequence("\2\1\1\4\32" .. ZERO .. "\161\68" .. point))
	local rsa = "\48\130\4\162\2\1\0" .. ("\0"):rep(0x4a2 - 3)
	local private, public, address = "masque_warp_private_key", "masque_warp_public_key", "masque_warp_address"
	each("Xray", { protocol = "masque", masque_warp = "1", [private] = H.b64(sec1), [public] = H.b64(pkix), [address] = { "192.0.2.2/32", "2001:db8::2/128" } }, {
		{ "私钥是 PKCS #8", { [private] = H.b64(pkcs8) } }, { "密钥是 PEM", { [private] = pem("PRIVATE KEY", pkcs8), [public] = pem("PUBLIC KEY", pkix) } }, { "密钥分成几行", { [private] = (H.b64(sec1):gsub(("."):rep(64), "%0\\n")) } },
		{ "没有私钥", { [private] = NONE }, private }, { "没有公钥", { [public] = NONE }, public }, { "填了 WireGuard 的私钥", { [private] = KEY32 }, private }, { "填了 WireGuard 的公钥", { [public] = KEY32 }, public },
		{ "私钥不是 P-256", { [private] = H.b64(rsa) }, private }, { "私钥和公钥填反", { [private] = H.b64(pkix), [public] = H.b64(sec1) }, private }, { "公钥填成了私钥", { [public] = H.b64(sec1) }, public },
		{ "私钥不完整", { [private] = H.b64(sec1:sub(1, 60)) }, private }, { "私钥只有一个字节", { [private] = "MA==" }, private }, { "公钥只有两个字节", { [public] = "MIE=" }, public }, { "私钥为空", { [private] = "" }, private }, { "公钥后面有多余内容", { [public] = H.b64(pkix .. "\0\0") }, public }, { "私钥没有填充", { [private] = (H.b64(sec1):gsub("=", "")) }, private },
		{ "PEM 丢了换行", { [private] = (pem("PRIVATE KEY", pkcs8):gsub("\\n", " ")) }, private }, { "PEM 首尾不一致", { [private] = (pem("PRIVATE KEY", pkcs8):gsub("END PRIVATE", "END")) }, private },
		{ "没有本机地址", { [address] = NONE }, address }, { "本机地址无效", { [address] = { "x" } }, address }, { "本机地址掩码过大", { [address] = { "192.0.2.2/33" } }, address },
		{ "私钥后面有多余内容", { [private] = H.b64(sec1 .. "\0\0") } }, { "本机地址的掩码没写完", { [address] = { "192.0.2.2/" } }, address }, { "本机地址前有空格", { [address] = { " 192.0.2.2" } }, address },
		{ "本机地址不写掩码", { [address] = { "192.0.2.2" } } }, { "两个 IPv4 地址", { [address] = { "192.0.2.2/32", "192.0.2.3/32" } }, address },
	})
end
each("Xray", { protocol = "http", tls = "1", transport = "foo" }, { { "没有 TLS 时才用到传输方式", { tls = NONE }, "transport" } })
eq("Realms 在 Xray 中需要 STUN", check("Xray", { protocol = "hysteria2", hysteria2_realms = "1", hysteria2_realm_url = "realm://t@r.example.com/a" }), "hysteria2_realm_stun")
eq("Realms 的 STUN 需要端口", check("Xray", { protocol = "hysteria2", hysteria2_realms = "1", hysteria2_realm_url = "realm://t@r.example.com/a?stun=r.example.com" }), "hysteria2_realm_stun")

each("sing-box", { protocol = "vmess", uuid = UUID, security = "auto", tls = "1", transport = "quic" }, {
	{ "QUIC 需要 TLS", { tls = NONE }, "tls" }, { "加密方式不认识", { security = "aes-256-gcm" }, "security" }, { "指纹区分大小写", { utls = "1", fingerprint = "Chrome" }, "fingerprint" },
	{ "套件", { cipherSuites = "TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" } }, { "套件不认识", { cipherSuites = "TLS_RSA_WITH_AES_128_CBC_SHA" }, "cipherSuites" },
	{ "证书不是 PEM", { tls_certificate = "1", tls_certificate_pem = "x y" }, "tls_certificate_pem" },
	{ "ECH 域名加 DNS", { ech = "1", ech_config = "x.example.com+https://192.0.2.53/dns-query" } }, { "ECH Base64", { ech = "1", ech_config = "AAAA" } }, { "ECH 查询域名", { ech = "1", ech_query_server_name = "x.example.com", ech_config = "foo" } },
	{ "ECH PEM", { ech = "1", ech_config = "-----BEGIN ECH CONFIGS-----\\nAAAA\\n-----END ECH CONFIGS-----" } }, { "ECH 无效", { ech = "1", ech_config = "foo!" }, "ech_config" }, { "ECH 没有填写", { ech = "1" } },
	{ "REALITY 不支持 ECH", { reality = "1", reality_publicKey = KEY, ech = "1" }, "ech" }, { "REALITY 不支持隐藏 SNI", { reality = "1", reality_publicKey = KEY, tls_disable_sni = "1" }, "tls_disable_sni" },
})
each("sing-box", { protocol = "hysteria", hysteria_up_mbps = "10", hysteria_down_mbps = "10" }, {
	{ "没有上行速率", { hysteria_up_mbps = NONE }, "hysteria_up_mbps" }, { "没有下行速率", { hysteria_down_mbps = "0" }, "hysteria_down_mbps" },
	{ "端口跳跃过大", { hysteria_hop = "20000:70000" }, "hysteria_hop" }, { "端口跳跃写错时忽略", { hysteria_hop = "x" } },
})
each("sing-box", { protocol = "tuic", uuid = UUID }, { { "UUID 不是标准格式", { uuid = "文字" }, "uuid" }, { "UUID 没有连字符", { uuid = (UUID:gsub("-", "")) } }, { "拥塞控制不认识", { tuic_congestion_control = "reno" }, "tuic_congestion_control" } })
each("sing-box", { protocol = "naive", naive_quic = "1", naive_congestion_control = "bbr" }, { { "拥塞控制不认识", { naive_congestion_control = "foo" }, "naive_congestion_control" }, { "没有用 QUIC 时不看拥塞控制", { naive_quic = NONE, naive_congestion_control = "foo" } } })
each("sing-box", { protocol = "anytls", tls = "1", password = "p" }, { { "需要 TLS", { tls = NONE }, "tls" } })
each("sing-box", { protocol = "snell", snell_psk = "p", snell_version = "4" }, { { "没有密钥", { snell_psk = NONE }, "snell_psk" }, { "版本不支持", { snell_version = "3" }, "snell_version" }, { "混淆不认识", { snell_obfs_mode = "foo" }, "snell_obfs_mode" }, { "模式不认识", { snell_version = "6", snell_mode = "foo" }, "snell_mode" } })
each("sing-box", { protocol = "ssh", username = "u", password = "p" }, { { "主机密钥", { ssh_host_key = { "ssh-ed25519 AAAAC3Nz" } } }, { "主机密钥无效", { ssh_host_key = { "x y" } }, "ssh_host_key" }, { "私钥无效", { ssh_priv_key = "x" }, "ssh_priv_key" } })
each("sing-box", { protocol = "shadowsocks", method = "none" }, {
	{ "插件不支持", { plugin_enabled = "1", plugin = "xray-plugin" }, "plugin" }, { "没有启用插件", { plugin = "xray-plugin" } }, { "插件", { plugin_enabled = "1", plugin = "obfs-local" } },
	{ "ShadowTLS 指纹不认识", { shadowtls = "1", shadowtls_version = "3", shadowtls_utls = "1", shadowtls_fingerprint = "foo" }, "shadowtls_fingerprint" }, { "ShadowTLS 版本不支持", { shadowtls = "1", shadowtls_version = "4" }, "shadowtls_version" },
})
eq("sing-box 1.14 不支持 MASQUE", check("sing-box", { protocol = "masque" }), "protocol")

-- 界面提供的取值都必须算合格，否则在界面上正常选择的节点会被误判
local function page_values(file, option)
	local values, found = {}, false
	for line in io.lines("luci-app-passwall/luasrc/model/cbi/passwall/client/type/" .. file) do
		if line:find(":option(", 1, true) then found = line:find('"' .. option .. '"', 1, true) ~= nil end
		local value = found and line:match('^%s*o:value%("([^"]+)"')
		if value then values[#values + 1] = value end
	end
	return values
end
local PAGES = { ["Xray"] = "2_xray.lua", ["sing-box"] = "1_sing-box.lua" }
for _, item in ipairs({
	{ "Xray", "fingerprint", { protocol = "vmess", uuid = UUID, tls = "1", utls = "1" } }, { "Xray", "xhttp_mode", { protocol = "vmess", uuid = UUID, transport = "xhttp" } },
	{ "sing-box", "fingerprint", { protocol = "vmess", uuid = UUID, tls = "1", utls = "1" } }, { "sing-box", "shadowtls_fingerprint", { protocol = "shadowsocks", method = "none", shadowtls = "1", shadowtls_utls = "1" } },
	{ "sing-box", "tuic_congestion_control", { protocol = "tuic", uuid = UUID } }, { "sing-box", "naive_congestion_control", { protocol = "naive", naive_quic = "1" } },
	{ "sing-box", "snell_version", { protocol = "snell", snell_psk = "p" } }, { "sing-box", "snell_obfs_mode", { protocol = "snell", snell_psk = "p", snell_version = "4" } }, { "sing-box", "snell_mode", { protocol = "snell", snell_psk = "p", snell_version = "6" } },
}) do
	local core, option, node = item[1], item[2], item[3]
	local values = page_values(PAGES[core], option)
	eq(core .. " 界面有 " .. option, #values > 1, true)
	for _, value in ipairs(values) do eq(("%s 界面的 %s %s"):format(core, option, value), check(core, node, { [option] = value }), nil) end
end
-- 加密方式等写在文件开头的列表里，transport 和 flow 也一样逐个核对
local function list_values(file, name)
	local text = assert(io.open("luci-app-passwall/luasrc/model/cbi/passwall/client/type/" .. file)):read("*a")
	local values = {}
	for value in (text:match("local " .. name .. " = (%b{})") or ""):gmatch('"([^"]+)"') do values[#values + 1] = value end
	eq(file .. " 有 " .. name, #values > 0, true)
	return values
end
local PASSWORD = { ["2022-blake3-aes-128-gcm"] = KEY16, ["2022-blake3-aes-256-gcm"] = KEY32, ["2022-blake3-chacha20-poly1305"] = KEY32 }
for _, item in ipairs({ { "Xray", "ss_method_list" }, { "sing-box", "ss_method_new_list" }, { "sing-box", "ss_method_old_list" } }) do
	for _, method in ipairs(list_values(PAGES[item[1]], item[2])) do eq(("%s 界面的 method %s"):format(item[1], method), check(item[1], { protocol = "shadowsocks", method = method, password = PASSWORD[method] or "p" }), nil) end
end
for _, security in ipairs(list_values(PAGES["sing-box"], "security_list")) do eq("sing-box 界面的 security " .. security, check("sing-box", { protocol = "vmess", uuid = UUID, security = security }), nil) end
for core, file in pairs(PAGES) do
	for _, transport in ipairs(page_values(file, "transport")) do eq(("%s 界面的 transport %s"):format(core, transport), check(core, { protocol = "vmess", uuid = UUID, tls = "1", transport = transport }), nil) end
	for _, flow in ipairs(page_values(file, "flow")) do eq(("%s 界面的 flow %s"):format(core, flow), check(core, { protocol = "vless", uuid = UUID, tls = "1", flow = flow }), nil) end
end

print(("node_check_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
