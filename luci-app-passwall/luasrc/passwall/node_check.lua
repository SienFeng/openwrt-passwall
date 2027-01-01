module("luci.passwall.node_check", package.seeall)

-- 核心启动时只要有一个出站的设置不合格，就会拒绝整份配置，所有代理都无法使用。
-- 这里按核心的要求检查由它直接连接的节点，由生成配置的地方只阻断不合格的那一个。
-- 只检查核心会拒绝的内容，以及缺少地址、端口这类无法连接的情况；取值不确定的（例如加密套件、自定义 JSON）不在其中。
-- 核心新增取值时要同步补充下面的列表，tests/node_check_test.lua 会核对界面提供的取值都在其中。

local api = require "luci.passwall.api"

local function set(text)
	local t = {}
	for word in text:gmatch("%S+") do t[word] = true end
	return t
end

-- 生成配置时支持的协议
local PROTOCOL = {
	["Xray"] = set("vmess vless trojan shadowsocks socks http wireguard hysteria2 masque"),
	["sing-box"] = set("vmess vless trojan shadowsocks socks http wireguard hysteria hysteria2 tuic anytls ssh naive masque snell")
}
local METHOD = {
	["Xray"] = set("aes-128-gcm aes-256-gcm chacha20-poly1305 chacha20-ietf-poly1305 xchacha20-poly1305 xchacha20-ietf-poly1305 aead_aes_128_gcm aead_aes_256_gcm aead_chacha20_poly1305 aead_xchacha20_poly1305"),
	["sing-box"] = set("none aes-128-gcm aes-192-gcm aes-256-gcm chacha20-ietf-poly1305 xchacha20-ietf-poly1305 aes-128-ctr aes-192-ctr aes-256-ctr aes-128-cfb aes-192-cfb aes-256-cfb rc4-md5 chacha20-ietf xchacha20")
}
local METHOD_2022 = { ["2022-blake3-aes-128-gcm"] = 16, ["2022-blake3-aes-256-gcm"] = 32, ["2022-blake3-chacha20-poly1305"] = 32 }
local FLOW = { ["Xray"] = set("xtls-rprx-vision xtls-rprx-vision-udp443"), ["sing-box"] = set("xtls-rprx-vision") }
local XRAY_TRANSPORT = set("raw tcp mkcp kcp ws websocket grpc httpupgrade xhttp splithttp")
local XRAY_REALITY_TRANSPORT = set("raw tcp grpc xhttp splithttp")
local FINGERPRINT = {
	["Xray"] = set("chrome firefox safari ios android edge 360 qq random randomized randomizednoalpn unsafe"),
	["sing-box"] = set("chrome firefox safari ios android edge 360 qq random randomized chrome_psk chrome_psk_shuffle chrome_padding_psk_shuffle chrome_pq chrome_pq_psk")
}
-- 一直使用 TLS 的协议，以及不使用 TLS 设置的协议
local ALWAYS_TLS = set("hysteria hysteria2 tuic naive masque")
local NO_TLS = { ["Xray"] = set("wireguard"), ["sing-box"] = set("socks shadowsocks ssh snell wireguard") }
local ECH_DNS = set("http https tcp udp h2c")
local TCP_GUISE = set("none http")
-- 只有 sing-box 会拒绝不认识的名称
local CIPHER_SUITE = set("TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256"
	.. " TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
	.. " TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	.. " TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256")
local XHTTP_MODE = set("auto packet-up stream-up stream-one")
local VMESS_SECURITY = set("auto none zero aes-128-gcm chacha20-poly1305 aes-128-cfb")
local TUIC_CONGESTION = set("cubic new_reno bbr")
local NAIVE_CONGESTION = set("bbr bbr2 cubic reno")
local SNELL_OBFS = set("none http tls")
local SNELL_MODE = set("default unshaped unsafe-raw")
local UUID = "^" .. ("%x"):rep(8) .. "%-?" .. ("%x"):rep(4) .. "%-?" .. ("%x"):rep(4) .. "%-?" .. ("%x"):rep(4) .. "%-?" .. ("%x"):rep(12) .. "$"

local function is_empty(value)
	return value == nil or value == ""
end

local function is_port(value)
	value = tonumber(value)
	return value ~= nil and value >= 1 and value <= 65535 and value % 1 == 0
end

-- 是否为解码后恰好 size 字节的 Base64。others：除字母和数字外可以使用的字符；tail：结尾的填充
local function is_key(text, size, others, tail)
	local body = tostring(text or ""):match("^([%w" .. others .. "]+)" .. tail .. "$")
	return body ~= nil and #body == math.ceil(size * 4 / 3)
end

local function is_wireguard_key(key, core)
	if core == "sing-box" then return is_key(key, 32, "+/", "=") end
	return #key == 64 and not key:find("%X") or is_key(key, 32, "+/", "=?") or is_key(key, 32, "_%-", "=?")
end

-- Shadowsocks 2022 的密码是固定长度的密钥，AES 的两种可以用冒号连接几个
local function is_2022_password(method, password)
	local size, count = METHOD_2022[method], 0
	for key in (password .. ":"):gmatch("([^:]*):") do
		count = count + 1
		if not is_key(key, size, "+/", size == 16 and "==" or "=") then return false end
	end
	return count == 1 or method:find("aes", 1, true) ~= nil
end

-- Xray 认定的内网地址：内网、本机、链路本地的 IP，没有点的主机名，以及只在内网使用的域名后缀
local PRIVATE_DOMAIN = set("lan local localhost localdomain internal home.arpa test example invalid")
local function is_private(address)
	address = (address or ""):lower()
	if api.is_ip(address) then
		local ip = address:gsub("^%[(.*)%]$", "%1"):gsub("^::ffff:(%d+%.)", "%1")
		return ip == "::1" or ip:match("^127%.") or ip:match("^10%.") or ip:match("^192%.168%.") or ip:match("^169%.254%.")
			or ip:match("^172%.1[6-9]%.") or ip:match("^172%.2%d%.") or ip:match("^172%.3[01]%.")
			or ip:match("^f[cd]%x%x:") or ip:match("^fe[89ab]%x:")
	end
	address = address:gsub("%.$", "")
	if not api.datatypes.hostname(address) then return false end
	if not address:find(".", 1, true) then return true end
	return PRIVATE_DOMAIN[address:match("([^.]+)$")] or PRIVATE_DOMAIN[address:match("([^.]+%.[^.]+)$")]
end

-- 端口跳跃的各个端口或范围。sing-box 的生成器只取用写法正确的范围，Xray 原样交给核心
local function is_hop(text, core)
	for range in text:gsub(":", "-"):gmatch("[^,]+") do
		local from, to = range:match("^%s*(%d+)%-?(%d*)%s*$")
		if not from and core == "Xray" or (tonumber(from) or 0) > 65535 or (tonumber(to) or 0) > 65535 then return false end
	end
	return true
end

local function is_realm(node, core)
	local realm = api.parse_realm_uri(node.hysteria2_realm_url)
	if not realm or realm.realm_id == "" then return false, "hysteria2_realm_url" end
	if core == "sing-box" then return true end
	local stun = realm.stun_servers or node.hysteria2_realm_stun
	if type(stun) ~= "table" or #stun == 0 then return false, "hysteria2_realm_stun" end
	for _, server in ipairs(stun) do
		if not server:find(":%d+$") then return false, "hysteria2_realm_stun" end
	end
	return true
end

-- sing-box 的 ECH 设置可以是 PEM 或其中的 Base64，也可以是 Xray 的“域名+DNS”写法，由生成器转换
local function is_ech(node)
	local config = api.trim(node.ech_config)
	if config == "" or api.trim(node.ech_query_server_name) ~= "" then return true end
	local scheme = config:match("^[%w%-%.]+%.%a+%+(%a[%w]*)://")
	if scheme then return ECH_DNS[scheme] end
	local text = (config:match("BEGIN ECH CONFIGS%-+(.-)%-+END") or config):gsub("\\n", ""):gsub("%s+", "")
	return #text % 4 == 0 and text:match("^[%w+/]+=?=?$") ~= nil
end

local function get_invalid_tls(node, core, is_reality)
	local is_xray = core == "Xray"
	if node.tls_certificate == "1" and not (is_xray and is_reality) then
		if is_empty(node.tls_certificate_pem) or not is_xray and not node.tls_certificate_pem:find("BEGIN CERTIFICATE", 1, true) then return "tls_certificate_pem" end
	end
	if not is_xray then
		if is_reality and node.ech == "1" then return "ech" end
		if is_reality and node.tls_disable_sni == "1" then return "tls_disable_sni" end
		if node.ech == "1" and not is_ech(node) then return "ech_config" end
		for name in (node.cipherSuites or ""):gmatch("[^:]+") do
			if not CIPHER_SUITE[name] then return "cipherSuites" end
		end
	end
	if is_xray and not is_reality and not is_empty(node.tls_pinSHA256) then
		for pin in api.sha256_sb_xray(node.tls_pinSHA256):gmatch("[^,]+") do
			pin = api.trim(pin):gsub(":", "")
			if pin ~= "" and (#pin ~= 64 or pin:find("%X")) then return "tls_pinSHA256" end
		end
	end
	if (node.utls == "1" or is_reality) and node.protocol ~= "masque" and not is_empty(node.fingerprint) then
		-- Xray 不区分大小写，还可以用 hello 开头的名称指定具体版本
		local name = is_xray and node.fingerprint:lower() or node.fingerprint
		if not FINGERPRINT[core][name] and not (is_xray and name:match("^hello%w")) or is_reality and (name == "unsafe" or name == "hellogolang") then return "fingerprint" end
	end
	if not is_reality then return nil end
	if not is_key(node.reality_publicKey, 32, "_%-", "") then return "reality_publicKey" end
	local id = node.reality_shortId or ""
	if #id > 16 or #id % 2 ~= 0 or id:find("%X") then return "reality_shortId" end
	if is_xray then
		local path = node.reality_spiderX or ""
		if path ~= "" and path:sub(1, 1) ~= "/" or path:gsub("%%%x%x", ""):find("[%%%c]") then return "reality_spiderX" end
		if node.use_mldsa65Verify == "1" and not is_empty(node.reality_mldsa65Verify) and not is_key(node.reality_mldsa65Verify, 1952, "_%-", "") then return "reality_mldsa65Verify" end
	end
end

-- 本机地址，例如 192.0.2.2/32。返回地址长度（32 或 128）和掩码，核心不接受的写法返回空值
local function parse_local_address(text)
	local ip, mask = text:match("^([%x:.]+)(.*)$")
	local size = ip and api.is_ip(ip) and (api.is_ipv6(ip) and 128 or 32)
	if not size or mask ~= "" and (not mask:match("^/%d+$") or mask:match("^/0%d") or tonumber(mask:sub(2)) > size) then return nil end
	return size, mask
end

local function get_invalid_wireguard(node, core)
	if not is_wireguard_key(node.wireguard_secret_key or "", core) then return "wireguard_secret_key" end
	if not is_wireguard_key(node.wireguard_public_key or "", core) then return "wireguard_public_key" end
	if not is_empty(node.wireguard_preSharedKey) and not is_wireguard_key(node.wireguard_preSharedKey, core) then return "wireguard_preSharedKey" end
	local address = node.wireguard_local_address
	if type(address) ~= "table" or #address == 0 then return "wireguard_local_address" end
	for _, v in ipairs(address) do
		local size, mask = parse_local_address(v)
		if not size or mask == "" and core == "sing-box" then return "wireguard_local_address" end
	end
	local reserved = node.wireguard_reserved
	if not is_empty(reserved) then
		local _, count = reserved:gsub("%d+", "")
		if reserved:find("[^%d,]") then count = #api.base64Decode(reserved, true) end
		if count ~= 0 and count ~= 3 then return "wireguard_reserved" end
	end
end

-- WARP 的密钥是 PEM 或 Base64 写法的 DER：私钥为 P-256 的 PKCS #8 或 SEC 1，以版本号开头；公钥为 PKIX，以算法开头
local P256 = "\6\8\42\134\72\206\61\3\1\7"
local function is_warp_key(text, is_private)
	text = (text or ""):gsub("\\n", "\n")
	local _, body = text:match("%-%-%-%-%-BEGIN ([^\n]-)%-%-%-%-%-\r?\n(.-)%-%-%-%-%-END %1%-%-%-%-%-")
	body = body and body:gsub("%s", "") or api.trim(text):gsub("[\r\n]", "")
	if #body % 4 ~= 0 or not body:match("^[%w+/]+=?=?$") then return false end
	local der = api.base64Decode(body, true)
	if #der < 4 then return false end
	local first, size, high, low = der:byte(1, 4)
	local head = 2
	if size == 0x81 then size, head = high, 3 elseif size == 0x82 then size, head = high * 256 + low, 4 end
	if first ~= 0x30 or #der < head + size then return false end
	if is_private then return der:byte(head + 1) == 2 and der:find(P256, 1, true) ~= nil end
	return #der == head + size and der:byte(head + 1) == 0x30
end

local function get_invalid_masque(node)
	local path = (node.masque_path or ""):gsub("{target}", ""):gsub("{ipproto}", "")
	if path ~= "" and path:sub(1, 1) ~= "/" or path:find("[{}]") then return "masque_path" end
	local connections = tonumber(node.masque_xmux_connections) or 0
	if connections > 0 and (connections % 1 ~= 0 or connections > 2147483647) then return "masque_xmux_connections" end
	for line in (node.masque_headers or ""):gsub("\\n", "\n"):gmatch("[^\r\n]+") do
		-- 生成器忽略没有冒号的行
		local name, value = line:match("^%s*([^:]+):%s*(.-)%s*$")
		name = name and api.trim(name):lower()
		if name and (not name:match("^[!#$%%&'*+%.%^_`|~%w%-]+$") or name == "host" or name == "capsule-protocol" or value:find("[%z\1-\8\10-\31\127]")) then return "masque_headers" end
	end
	if node.masque_warp ~= "1" then return nil end
	if not is_warp_key(node.masque_warp_private_key, true) then return "masque_warp_private_key" end
	if not is_warp_key(node.masque_warp_public_key) then return "masque_warp_public_key" end
	local address, seen = node.masque_warp_address, {}
	if type(address) ~= "table" or #address == 0 then return "masque_warp_address" end
	for _, v in ipairs(address) do
		local size = parse_local_address(v)
		if not size or seen[size] then return "masque_warp_address" end -- IPv4 和 IPv6 地址各不超过一个
		seen[size] = true
	end
end

-- 节点单独使用的 DNS，没有填写时不使用
local function get_invalid_dns(node, core)
	local resolver = node.domain_resolver
	if is_empty(resolver) or not api.datatypes.hostname(node.address) or api.is_ip(node.address) then return nil end
	local option = resolver == "https" and "domain_resolver_dns_https" or "domain_resolver_dns"
	if is_empty(node[option]) then return nil end
	local server = (resolver == "https" and api.parseDoH or api.parseURL)(node[option]) or {}
	if not api.is_ip(server.hostname) and not api.datatypes.hostname(server.hostname) then return option end
	-- Xray 直接使用填写的网址，省略 https:// 时不能带端口
	return core == "Xray" and resolver == "https" and not server.protocol and server.port and option or nil
end

local function get_invalid_xray(node)
	local protocol = node.protocol
	local encrypted = protocol == "vless" and not is_empty(node.encryption) and node.encryption ~= "none"
	if protocol == "vmess" or protocol == "vless" then
		local uuid = node.uuid or "" -- 30 个字符以内的任意文字会换算成 UUID
		if uuid == "" or #uuid > 30 and not uuid:match(UUID) then return "uuid" end
	end
	if protocol == "trojan" and is_empty(node.password) then return "password" end
	if encrypted and not node.encryption:match("^mlkem768x25519plus%.%a+%.[01]rtt%..") then return "encryption" end
	if (protocol == "trojan" or protocol == "vless" and not encrypted) and node.tls ~= "1" and not is_private(node.address) then
		return api.i18n.translate("VLESS and Trojan without TLS can only connect to private addresses")
	end
	if protocol == "masque" then return get_invalid_masque(node) end
	local transport = (node.transport or "raw"):lower()
	if protocol == "hysteria2" or protocol == "http" and node.tls == "1" then transport = "raw" end
	if not XRAY_TRANSPORT[transport] or node.tls == "1" and node.reality == "1" and not XRAY_REALITY_TRANSPORT[transport] then return "transport" end
	if transport == "xhttp" and not is_empty(node.xhttp_mode) and not XHTTP_MODE[node.xhttp_mode] then return "xhttp_mode" end
	if (transport == "raw" or transport == "tcp") and protocol ~= "socks" and not is_empty(node.tcp_guise) and not TCP_GUISE[node.tcp_guise:lower()] then return "tcp_guise" end
end

local function get_invalid_sing_box(node)
	local protocol = node.protocol
	if protocol == "masque" and not api.compare_versions(api.get_app_version("sing-box"), ">=", "1.15.0") then return "protocol" end
	if (protocol == "anytls" or node.transport == "quic" and (protocol == "vmess" or protocol == "vless" or protocol == "trojan")) and node.tls ~= "1" then return "tls" end
	local function is_invalid(option, values)
		return not is_empty(node[option]) and not values[node[option]]
	end
	if protocol == "vmess" then
		if is_invalid("security", VMESS_SECURITY) then return "security" end
	elseif protocol == "hysteria" then
		if (tonumber(node.hysteria_up_mbps) or 0) <= 0 then return "hysteria_up_mbps" end
		if (tonumber(node.hysteria_down_mbps) or 0) <= 0 then return "hysteria_down_mbps" end
	elseif protocol == "tuic" then
		local uuid = (node.uuid or ""):gsub("^urn:uuid:", ""):gsub("^{(.*)}$", "%1")
		if not api.is_uuid(uuid) and not (#uuid == 32 and uuid:match("^%x+$")) then return "uuid" end
		if is_invalid("tuic_congestion_control", TUIC_CONGESTION) then return "tuic_congestion_control" end
	elseif protocol == "naive" then
		if node.naive_quic == "1" and is_invalid("naive_congestion_control", NAIVE_CONGESTION) then return "naive_congestion_control" end
	elseif protocol == "snell" then
		if is_empty(node.snell_psk) then return "snell_psk" end
		if node.snell_version ~= "4" and node.snell_version ~= "6" then return "snell_version" end
		if node.snell_version == "4" and is_invalid("snell_obfs_mode", SNELL_OBFS) then return "snell_obfs_mode" end
		if node.snell_version == "6" and is_invalid("snell_mode", SNELL_MODE) then return "snell_mode" end
	elseif protocol == "ssh" then
		if not is_empty(node.ssh_priv_key) and not node.ssh_priv_key:find("PRIVATE KEY", 1, true) then return "ssh_priv_key" end
		for _, key in ipairs(type(node.ssh_host_key) == "table" and node.ssh_host_key or {}) do
			if #(key:match("AAAA[%w+/]+=*") or "x") % 4 ~= 0 then return "ssh_host_key" end
		end
	elseif protocol == "shadowsocks" then
		if node.plugin_enabled and not is_empty(node.plugin) and node.plugin ~= "obfs-local" and node.plugin ~= "v2ray-plugin" then return "plugin" end
	end
	if node.shadowtls == "1" then
		if (tonumber(node.shadowtls_version) or 1) > 3 then return "shadowtls_version" end
		if node.shadowtls_utls == "1" and is_invalid("shadowtls_fingerprint", FINGERPRINT["sing-box"]) then return "shadowtls_fingerprint" end
	end
end

-- core："Xray" 或 "sing-box"。返回不合格的选项，没有问题时返回空值
function get_invalid(node, core)
	local protocol = node.protocol
	if node.type == "Socks" then return is_empty(node.address) and "address" or not is_port(node.port) and "port" or nil end -- 由两种核心直接连接
	if node.type ~= core then return nil end -- 由其他进程运行，不影响这份配置
	if not PROTOCOL[core][protocol] then return "protocol" end

	if protocol == "hysteria2" and node.hysteria2_realms then
		local ok, option = is_realm(node, core)
		if not ok then return option end
	else
		local hop = protocol == "hysteria2" and node.hysteria2_hop or protocol == "hysteria" and node.hysteria_hop or nil
		if is_empty(node.address) then return "address" end
		if not is_port(node.port) and not (is_empty(node.port) and not is_empty(hop)) then return "port" end
		if not is_empty(hop) and not is_hop(hop, core) then return protocol .. "_hop" end
	end
	local option = get_invalid_dns(node, core)
	if option then return option end

	if protocol == "wireguard" then return get_invalid_wireguard(node, core) end
	if ALWAYS_TLS[protocol] or node.tls == "1" and not NO_TLS[core][protocol] then
		option = get_invalid_tls(node, core, node.tls == "1" and node.reality == "1" and not ALWAYS_TLS[protocol])
		if option then return option end
	end
	if protocol == "hysteria2" and not is_empty(node.hysteria2_obfs_type) then
		-- Xray 的生成器把 gecko 以外的类型都当作 salamander
		if core == "sing-box" and node.hysteria2_obfs_type ~= "salamander" and node.hysteria2_obfs_type ~= "gecko" then return "hysteria2_obfs_type" end
		if is_empty(node.hysteria2_obfs_password) then return "hysteria2_obfs_password" end
	elseif protocol == "shadowsocks" then
		local method = node.method or ""
		if core == "Xray" and not METHOD_2022[method] then method = method:lower() end
		if not METHOD[core][method] and not METHOD_2022[method] then return "method" end
		if method ~= "none" and is_empty(node.password) then return "password" end
		if METHOD_2022[method] and not is_2022_password(method, node.password) then return "password" end
	elseif protocol == "vless" and not is_empty(node.flow) and not FLOW[core][node.flow] then
		-- 没有 TLS 时不写入 flow，Xray 的 VLESS 加密除外
		if node.tls == "1" or core == "Xray" and not is_empty(node.encryption) and node.encryption ~= "none" then return "flow" end
	end
	if core == "Xray" then return get_invalid_xray(node) end
	return get_invalid_sing_box(node)
end
