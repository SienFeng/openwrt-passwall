module("luci.passwall.util_sing-box", package.seeall)
local api = require "luci.passwall.api"
local chain = require "luci.passwall.chain"
local node_check = require "luci.passwall.node_check"
local sys = api.sys
local jsonc = api.jsonc
local fs = api.fs
local CACHE_PATH = api.CACHE_PATH
local ECH_DNS_TAG = "ech-dns"

local local_version = api.get_app_version("sing-box"):match("[^v]+")
local version_ge_1_14_0 = api.compare_versions(local_version, ">=", "1.14.0")
local version_ge_1_15_0 = api.compare_versions(local_version, ">=", "1.15.0")

local GLOBAL = {
	DNS_SERVER = {},
	DNS_HOSTNAME = {},
	VPS_EXCLUDE = {}
}

local GEO_VAR = {
	OK = nil,
	DIR = nil,
	SITE_PATH = nil,
	IP_PATH = nil,
	SITE_TAGS = {},
	IP_TAGS = {},
	TO_SRS_PATH = CACHE_PATH .."/singbox_srss/"
}

function check_geoview()
	if not GEO_VAR.OK then
		-- Only get once
		GEO_VAR.OK = (api.finded_com("geoview") and api.compare_versions(api.get_app_version("geoview"), ">=", "0.1.10")) and 1 or 0
	end
	if GEO_VAR.OK == 0 then
		api.log(0, api.i18n.translate("!!! Note: Geo rules cannot be used if the Geoview component is missing or the version is too low."))
	else
		GEO_VAR.DIR = GEO_VAR.DIR or (api.uci_get_c("@global_rules[0]", "v2ray_location_asset") or "/usr/share/v2ray/"):match("^(.*)/")
		GEO_VAR.SITE_PATH = GEO_VAR.SITE_PATH or (GEO_VAR.DIR .. "/geosite.dat")
		GEO_VAR.IP_PATH = GEO_VAR.IP_PATH or (GEO_VAR.DIR .. "/geoip.dat")
		if not fs.access(GEO_VAR.TO_SRS_PATH) then
			fs.mkdir(GEO_VAR.TO_SRS_PATH)
		end
	end
	return GEO_VAR.OK
end

function geo_convert_srs(var)
	if check_geoview() ~= 1 then
		return
	end
	local geo_path = var["geo_path"]
	local prefix = var["prefix"]
	local rule_name = var["rule_name"]
	local output_srs_file = GEO_VAR.TO_SRS_PATH .. prefix .. "-" .. rule_name .. ".srs"
	local bin = api.finded_com("geoview")
	if not fs.access(output_srs_file) and bin then
		local quote = api.util.shellquote
		local cmd = string.format("%s -type %s -action convert -input %s -list %s -output %s -lowmem=true",
			quote(bin), quote(prefix), quote(geo_path), quote(rule_name), quote(output_srs_file))
		local code, out = api.exec_call(cmd)
		if code ~= 0 or not fs.access(output_srs_file) then
			api.log(0, api.i18n.translatef("%s:%s convert to srs failed! [%s]", prefix, rule_name, out))
		end
	end
end

local function convert_geofile()
	if check_geoview() ~= 1 then
		return
	end
	local function convert(file_path, prefix, tags)
		if next(tags) and fs.access(file_path) then
			for k in pairs(tags) do
				geo_convert_srs({["geo_path"] = file_path, ["prefix"] = prefix, ["rule_name"] = k})
			end
		end
	end
	--api.log("Sing-Box 规则集转换：")
	convert(GEO_VAR.SITE_PATH, "geosite", GEO_VAR.SITE_TAGS)
	convert(GEO_VAR.IP_PATH, "geoip", GEO_VAR.IP_TAGS)
end

local function get_log_level(s)
	if s == "warning" then s = "warn" end
	return s
end

local function add_ech_dns(dns, outbounds)
	local domains, seen = {}, {}
	for _, outbound in ipairs(outbounds) do
		local tls = outbound.tls
		local ech = tls and tls.ech
		if ech and ech.enabled and not ech.config then
			local query_name = ech.query_server_name or tls.server_name
			if not query_name or query_name == "" then
				query_name = outbound.server and api.datatypes.hostname(outbound.server) and outbound.server
			end
			if query_name then
				if not seen[query_name] then
					domains[#domains + 1] = query_name
					seen[query_name] = true
				end
				-- sing-box can query ECH through the outbound resolver, bypassing DNS rules.
				outbound.domain_resolver.server = ECH_DNS_TAG
			end
		end
	end
	if #domains > 0 then
		table.insert(dns.servers, {
			tag = ECH_DNS_TAG,
			type = "https",
			server = "223.5.5.5"
		})
		dns.rules = dns.rules or {}
		table.insert(dns.rules, 1, {
			domain = domains,
			server = ECH_DNS_TAG
		})
	end
end

-- 节点自己指定的 DNS
local function add_node_dns(dns)
	dns.rules = dns.rules or {}
	for i, v in pairs(GLOBAL.DNS_SERVER) do
		table.insert(dns.servers, v.server)
		table.insert(dns.rules, 1, {
			action = "route",
			server = v.server.tag,
			disable_cache = false,
			domain = v.domain,
		})
	end
	if next(GLOBAL.DNS_HOSTNAME) then
		local hostname = {}
		for line, _ in pairs(GLOBAL.DNS_HOSTNAME) do
			table.insert(hostname, line)
		end
		table.insert(dns.rules, 1, {
			query_type = { "A", "AAAA" },
			domain = hostname,
			server = "direct"
		})
	end
end

function gen_outbound(flag, node, tag, proxy_table)
	local result = nil
	if node then
		local node_id = node[".name"]
		if tag == nil then
			tag = node_id
		end
		local remarks = node.remarks

		local proxy_tag, fragment, record_fragment
		if proxy_table ~= nil and type(proxy_table) == "table" then
			proxy_tag = proxy_table.tag or nil
			fragment = (proxy_table.fragment and node.protocol ~= "naive" and node.protocol ~= "masque" and not node.hysteria2_realms) and true or nil
			record_fragment = (proxy_table.record_fragment and node.protocol ~= "naive" and node.protocol ~= "masque" and not node.hysteria2_realms) and true or nil
		end

		if node.type ~= "sing-box" then
			if node.type == "Socks" then
				node.protocol = "socks"
				proxy_tag = "socks <- " .. node_id
			else
				local new_port
				local run_socks_instance = true
				-- 后面还要接其他节点的进程与单独使用时不同，不能共用
				local as_hop = proxy_table and proxy_table.as_hop
				local cache_id = node_id .. (as_hop and "_hop" or "")
				if NO_RUN then
					TMP_PORT = TMP_PORT and TMP_PORT + 1 or 3001
					new_port = TMP_PORT
					run_socks_instance = nil
				else
					local relay_port = (proxy_tag and node.port) and tostring(node.port) or ""
					if relay_port == "" then
						local cache = api.get_socks_port_by_cache(cache_id)
						if cache then
							new_port = cache
							run_socks_instance = nil
						end
					end
					if run_socks_instance then
						new_port = api.get_new_port()
						local test_flag = chain.test_flag(flag)
						local config_file = string.format("nodesocks_%s_%s.json", node_id, new_port)
						if tag and node_id and not tag:find(node_id) then
							config_file = string.format("nodesocks_%s_%s_%s.json", tag, node_id, new_port)
						end
						-- 测试拉起的子进程沿用测试标记，测试结束时才能一并清理
						local owner_flag = test_flag
						-- 经转发口的子进程只属于当前 Socks 服务，带上服务标记，切换节点时才能一并结束
						if relay_port ~= "" and not owner_flag and flag and (api.uci_get_c(flag) or {})[".type"] == "socks" then owner_flag = flag end
						if owner_flag then config_file = owner_flag .. "_" .. config_file end
						sys.call(string.format('/usr/share/passwall/app.sh run_socks "%s"> /dev/null',
							string.format("flag=%s node=%s bind=%s socks_port=%s config_file=%s relay_port=%s",
								test_flag and (test_flag .. "_" .. new_port) or new_port, --flag
								node_id, --node
								"127.0.0.1", --bind
								new_port, --socks port
								config_file, --config file
								relay_port .. (as_hop and " as_hop=1" or "") --relay port
								)
							)
						)
						if relay_port == "" and not test_flag then
							api.set_socks_port_to_cache(cache_id, new_port)
						end
					end
				end
				if new_port then
					node = {
						protocol = "socks",
						address = "127.0.0.1",
						port = new_port
					}
					proxy_tag = "socks <- " .. node_id
				end
			end
		else
			if proxy_tag then
				node.detour = proxy_tag
			end
		end

		if remarks then
			tag = tag .. ":" .. remarks
		end

		node.address = (node.address or ""):lower()

		result = {
			_id = node_id,
			_flag = flag,
			_flag_proxy_tag = proxy_tag,
			_as_hop = proxy_table and proxy_table.as_hop,
			tag = tag,
			type = node.protocol,
			server = node.address,
			server_port = tonumber(node.port),
			domain_resolver = {
				server = "direct",
				strategy = node.domain_strategy
			},
			detour = node.detour,
		}

		if api.datatypes.hostname(node.address) and node.domain_resolver and node[node.domain_resolver == "https" and "domain_resolver_dns_https" or "domain_resolver_dns"] then
			local dns_proto = node.domain_resolver
			local server_address
			local server_port
			local server_path
			if dns_proto == "https" then
				local _a = api.parseDoH(node.domain_resolver_dns_https)
				if _a then
					server_address = _a.hostname
					server_port = _a.port or 443
					server_path = _a.pathname or ""
					if _a.hostname and api.datatypes.hostname(_a.hostname) then
						GLOBAL.DNS_HOSTNAME[_a.hostname] = true
					end
				end
			else
				local server = api.parseURL(node.domain_resolver_dns) -- IP、IP:端口 或 [IPv6]:端口
				server_address = server.hostname
				server_port = server.port or 53
			end
			local dns_key = dns_proto .. "|" .. tostring(server_address) .. "|" .. tostring(server_port) .. "|" .. tostring(server_path or "")
			if not GLOBAL.DNS_SERVER[dns_key] then
				GLOBAL.DNS_SERVER[dns_key] = {
					server = {
						tag = "dns-node-" .. api.gen_random_char(),
						type = dns_proto,
						server = server_address,
						server_port = server_port,
						path = server_path,
						domain_resolver = "direct",
						detour = "direct"
					},
					domain = {}
				}
			end
			local exists
			for _, d in ipairs(GLOBAL.DNS_SERVER[dns_key].domain) do
				if d == node.address then exists = true; break end
			end
			if not exists then table.insert(GLOBAL.DNS_SERVER[dns_key].domain, node.address) end
			result.domain_resolver.server = GLOBAL.DNS_SERVER[dns_key].server.tag
			GLOBAL.VPS_EXCLUDE[node.address] = true
		end

		local tls = nil
		if node.protocol == "masque" then
			node.alpn = nil
			node.utls = nil
			node.reality = nil
			node.transport = nil
			node.mux = nil
		end
		if node.protocol == "naive" then
			-- NaïveProxy 的 TLS 由核心内置的浏览器网络库处理，以下选项核心不接受，写入后整份配置都无法使用
			for _, key in ipairs({"alpn", "utls", "reality", "cipherSuites", "tls_disable_sni", "tls_allowInsecure", "tls_pinSHA256", "shadowtls"}) do node[key] = nil end
		end
		if node.protocol == "hysteria" or node.protocol == "hysteria2" or node.protocol == "tuic" or node.protocol == "naive" or node.protocol == "masque" then
			node.tls = "1"
		end
		if node.tls == "1" then
			local alpn = nil
			if node.alpn and node.alpn ~= "default" then
				alpn = {}
				string.gsub(node.alpn, '[^' .. "," .. ']+', function(w)
					table.insert(alpn, w)
				end)
			end
			tls = {
				enabled = true,
				disable_sni = (node.tls_disable_sni == "1") and true or false, --不要在 ClientHello 中发送服务器名称.
				server_name = node.tls_serverName, --用于验证返回证书上的主机名，除非设置不安全。它还包含在 ClientHello 中以支持虚拟主机，除非它是 IP 地址。
				insecure = node.tls_allowInsecure == "1", --接受任何服务器证书。
				alpn = alpn, --支持的应用层协议协商列表，按优先顺序排列。如果两个对等点都支持 ALPN，则选择的协议将是此列表中的一个，如果没有相互支持的协议则连接将失败。
				--min_version = "1.2",
				--max_version = "1.3",
				fragment = fragment,
				record_fragment = record_fragment,
				certificate = (node.tls_certificate == "1" and node.tls_certificate_pem ~= "") and api.split(node.tls_certificate_pem:gsub("\\n", "\n"), "\n") or nil,
				cipher_suites = (node.cipherSuites and node.cipherSuites ~= "") and api.split(node.cipherSuites, ":") or nil,
				ech = (node.ech == "1") and (function()
					local function get_ech_domain(s) --兼容xray "域名+DNS" 格式ech
						local domain, dns = s:match("^([^+]+)%+(.+)$")
						if not domain or not dns then return nil end
						if not (dns:match("^https?://") or dns:match("^tcp://") or dns:match("^udp://") or dns:match("^h2c://")) then
							return nil
						end
						if not domain:match("^[%w%-%.]+%.[%a]+$") then return nil end
						return domain
					end
					local ech = { enabled = true }
					local config = api.trim(node.ech_config)
					local qname = api.trim(node.ech_query_server_name)
					if config ~= "" and qname == "" then
						qname = get_ech_domain(config) or ""
						if qname == "" and not (config:match("%-+%s*BEGIN") and config:match("%-+%s*END")) then
							config = "-----BEGIN ECH CONFIGS-----\n" .. config:gsub("%s+", "") .. "\n-----END ECH CONFIGS-----"
						end
					end
					if qname ~= "" then
						ech.query_server_name = qname
					elseif config ~= "" then
						ech.config = api.split(config:gsub("\\n", "\n"), "\n")
					end
					return ech
				end)() or nil,
				utls = (node.utls == "1" or node.reality == "1") and {
					enabled = true,
					fingerprint = node.fingerprint or "chrome"
				} or nil,
				reality = (node.reality == "1") and {
					enabled = true,
					public_key = node.reality_publicKey,
					short_id = node.reality_shortId
				} or nil
			}
			if version_ge_1_15_0 then
				if node.tls_pinSHA256 and node.tls_pinSHA256 ~= "" then
					tls.certificate_sha256 = { api.sha256_xray_sb(node.tls_pinSHA256) }
				end
			else
				tls.insecure = node.tls_allowInsecure == "1" or (node.tls_pinSHA256 and node.tls_pinSHA256 ~= "")
			end
		end

		local mux = nil
		if node.mux == "1" then
			mux = {
				enabled = true,
				protocol = node.mux_type or "h2mux",
				max_connections = ( (node.tcpbrutal == "1") and 1 ) or tonumber(node.mux_concurrency) or 4,
				padding = (node.mux_padding == "1") and true or false,
				--min_streams = 4,
				--max_streams = 0,
				brutal = {
					enabled = (node.tcpbrutal == "1") and true or false,
					up_mbps = tonumber(node.tcpbrutal_up_mbps) or 10,
					down_mbps = tonumber(node.tcpbrutal_down_mbps) or 50,
				},
			}
		end

		local v2ray_transport = nil

		if node.transport == "tcp" and node.tcp_guise == "http" then  --模拟xray raw(tcp)传输
			local path = node.tcp_guise_http_path
			if type(path) == "table" then path = path[1] end
			v2ray_transport = {
				type = "http",
				host = (node.tcp_guise_http_host ~= "") and node.tcp_guise_http_host or nil,
				path = (path and path ~= "") and path or "/",
				headers = node.user_agent and {
					["User-Agent"] = node.user_agent
				} or nil,
			}
			--不强制执行 TLS。如果未配置 TLS，将使用纯 HTTP 1.1。
		end

		if node.transport == "http" then
			v2ray_transport = {
				type = "http",
				host = node.http_host or {},
				path = node.http_path or "/",
				headers = node.user_agent and {
					["User-Agent"] = node.user_agent
				} or nil,
				idle_timeout = (node.http_h2_health_check == "1") and api.format_go_time(node.http_h2_read_idle_timeout, "15s") or nil,
				ping_timeout = (node.http_h2_health_check == "1") and api.format_go_time(node.http_h2_health_check_timeout, "15s") or nil,
			}
			--不强制执行 TLS。如果未配置 TLS，将使用纯 HTTP 1.1。
		end

		if node.transport == "ws" then
			v2ray_transport = {
				type = "ws",
				path = node.ws_path or "/",
				headers = (node.ws_host or node.user_agent) and {
					Host = node.ws_host,
					["User-Agent"] = node.user_agent
				} or nil,
			}
			local path, query = (node.ws_path or "/"):match("^(.-)%?(.*)$")
			local params, query_params = {}, {}
			for v in (query or ""):gmatch("[^&]+") do
				local t = api.split(api.UrlDecode(v), '=')
				params[t[1]] = t[2]
				if t[1] ~= "ed" and t[1] ~= "eh" then
					table.insert(query_params, v)
				end
			end
			local ed = tonumber(params.ed)
			if ed then
				-- Consume early-data options while preserving the remaining query.
				v2ray_transport.path = path
				if #query_params > 0 then
					v2ray_transport.path = path .. "?" .. table.concat(query_params, "&")
				end
				v2ray_transport.max_early_data = ed
			end
			v2ray_transport.early_data_header_name = params.eh or "Sec-WebSocket-Protocol"
		end

		if node.transport == "httpupgrade" then
			v2ray_transport = {
				type = "httpupgrade",
				host = node.httpupgrade_host,
				path = node.httpupgrade_path or "/",
				headers = node.user_agent and {
					["User-Agent"] = node.user_agent
				} or nil
			}
		end

		if node.transport == "quic" then
			v2ray_transport = {
				type = "quic"
			}
			--没有额外的加密支持： 它基本上是重复加密。 并且 Xray-core 在这里与 v2ray-core 不兼容。
		end

		if node.transport == "grpc" then
			v2ray_transport = {
				type = "grpc",
				service_name = node.grpc_serviceName,
				idle_timeout = (node.grpc_health_check == "1") and api.format_go_time(node.grpc_idle_timeout, "15s") or nil,
				ping_timeout = (node.grpc_health_check == "1") and api.format_go_time(node.grpc_health_check_timeout, "15s") or nil,
				permit_without_stream = (node.grpc_permit_without_stream == "1") and true or nil,
			}
		end

		local protocol_table = nil

		if node.protocol == "socks" then
			protocol_table = {
				version = "5",
				username = (node.username and node.password) and node.username or nil,
				password = (node.username and node.password) and node.password or nil,
				udp_over_tcp = node.uot == "1" and {
					enabled = true,
					version = 2
				} or nil,
			}
		end

		if node.protocol == "http" then
			protocol_table = {
				username = (node.username and node.password) and node.username or nil,
				password = (node.username and node.password) and node.password or nil,
				path = nil,
				headers = nil,
				tls = tls
			}
		end

		if node.protocol == "shadowsocks" then
			protocol_table = {
				method = node.method or nil,
				password = node.password or "",
				plugin = (node.plugin_enabled and node.plugin) or nil,
				plugin_opts = (node.plugin_enabled and node.plugin_opts) or nil,
				udp_over_tcp = node.uot == "1" and {
					enabled = true,
					version = 2
				} or nil,
				multiplex = mux,
			}
		end

		if node.protocol == "trojan" then
			protocol_table = {
				password = node.password,
				tls = tls,
				multiplex = mux,
				transport = v2ray_transport
			}
		end

		if node.protocol == "vmess" then
			protocol_table = {
				uuid = node.uuid,
				security = node.security,
				alter_id = (node.alter_id) and tonumber(node.alter_id) or 0,
				global_padding = (node.global_padding == "1") and true or false,
				authenticated_length = (node.authenticated_length == "1") and true or false,
				tls = tls,
				packet_encoding = "", --UDP 包编码。(空)：禁用	packetaddr：由 v2ray 5+ 支持	xudp：由 xray 支持
				multiplex = mux,
				transport = v2ray_transport,
			}
		end

		if node.protocol == "vless" then
			protocol_table = {
				uuid = node.uuid,
				flow = (node.tls == '1' and node.flow) and node.flow or nil,
				tls = tls,
				packet_encoding = "xudp", --UDP 包编码。(空)：禁用	packetaddr：由 v2ray 5+ 支持	xudp：由 xray 支持
				multiplex = mux,
				transport = v2ray_transport,
			}
		end

		if node.protocol == "wireguard" then
			if node.wireguard_reserved then
				local bytes = {}
				if not node.wireguard_reserved:match("[^%d,]+") then
					node.wireguard_reserved:gsub("%d+", function(b)
						bytes[#bytes + 1] = tonumber(b)
					end)
				else
					local result = api.base64Decode(node.wireguard_reserved, true)
					for i = 1, #result do
						bytes[i] = result:byte(i)
					end
				end
				node.wireguard_reserved = #bytes > 0 and bytes or nil
			end
			protocol_table = {
				system_interface = nil,
				interface_name = nil,
				local_address = node.wireguard_local_address,
				private_key = node.wireguard_secret_key,
				peer_public_key = node.wireguard_public_key,
				pre_shared_key = node.wireguard_preSharedKey,
				reserved = node.wireguard_reserved,
				mtu = tonumber(node.wireguard_mtu),
				persistent_keepalive_interval = tonumber(node.wireguard_keepAlive),
			}
		end

		if node.protocol == "hysteria" then
			local server_ports = {}
			if node.hysteria_hop then
				node.hysteria_hop = string.gsub(node.hysteria_hop, "-", ":")
				for range in node.hysteria_hop:gmatch("([^,]+)") do
					range = range:gsub("%s", ""):gsub("^%d+$", "%0:%0") -- 核心只接受范围，单个端口也写成范围
					if range:match("^%d+:%d+$") then
						table.insert(server_ports, range)
					end
				end
				if next(server_ports) then result.server_port = nil end
			end
			protocol_table = {
				server_ports = next(server_ports) and server_ports or nil,
				hop_interval = (function()
							if not next(server_ports) then return nil end
							local v = tonumber((node.hysteria_hop_interval or "30"):match("^%d+"))
							return (v and v >= 5) and (v .. "s") or "30s"
						end)(),
				up_mbps = tonumber(node.hysteria_up_mbps),
				down_mbps = tonumber(node.hysteria_down_mbps),
				obfs = node.hysteria_obfs,
				auth = (node.hysteria_auth_type == "base64") and node.hysteria_auth_password or nil,
				auth_str = (node.hysteria_auth_type == "string") and node.hysteria_auth_password or nil,
				stream_receive_window = tonumber(node.hysteria_recv_window_conn),
				connection_receive_window = tonumber(node.hysteria_recv_window),
				disable_path_mtu_discovery = (node.hysteria_disable_mtu_discovery == "1") and true or false,
				tls = tls
			}
		end

		if node.protocol == "shadowtls" then
			protocol_table = {
				version = tonumber(node.shadowtls_version),
				password = (node.shadowtls_version == "2" or node.shadowtls_version == "3") and node.password or nil,
				tls = tls,
			}
		end

		if node.protocol == "tuic" then
			protocol_table = {
				uuid = node.uuid,
				password = node.password,
				congestion_control = node.tuic_congestion_control or "cubic",
				udp_relay_mode = node.tuic_udp_relay_mode or "native",
				udp_over_stream = false,
				zero_rtt_handshake = (node.tuic_zero_rtt_handshake == "1") and true or false,
				heartbeat = (tonumber(node.tuic_heartbeat) or 3) .. "s",
				tls = tls
			}
			node.tuic_alpn = (node.tuic_alpn and node.tuic_alpn ~= "default") and node.tuic_alpn or "h3"
			local alpn = {}
			string.gsub(node.tuic_alpn, '[^,]+', function(w)
				table.insert(alpn, w)
			end)
			if #alpn > 0 then protocol_table.tls.alpn = alpn end
		end

		if node.protocol == "hysteria2" then
			local server_ports = {}
			if node.hysteria2_hop then
				node.hysteria2_hop = string.gsub(node.hysteria2_hop, "-", ":")
				for range in node.hysteria2_hop:gmatch("([^,]+)") do
					range = range:gsub("%s", ""):gsub("^%d+$", "%0:%0") -- 核心只接受范围，单个端口也写成范围
					if range:match("^%d+:%d+$") then
						table.insert(server_ports, range)
					end
				end
				if next(server_ports) then result.server_port = nil end
			end
			if node.hysteria2_realms then
				server_ports = {}
			end
			local interval, interval_max
			if next(server_ports) then
				interval = "30s"
				local t = node.hysteria2_hop_interval or "30s"
				if t:find("-", 1, true) then
					local min, max = t:match("^(%d+)%-(%d+)$")
					min = tonumber(min)
					max = tonumber(max)
					if min and max then
						min = (min >= 5) and min or 5
						max = (max >= min) and max or min
						interval = min .. "s"
						interval_max = max .. "s"
					end
				else
					t = tonumber(t:match("^%d+"))
					t = (t and t >= 5) and t or 30
					interval = t .. "s"
				end
			end
			protocol_table = {
				server_ports = next(server_ports) and server_ports or nil,
				hop_interval = interval,
				hop_interval_max = interval_max,
				up_mbps = (node.hysteria2_up_mbps and tonumber(node.hysteria2_up_mbps)) and tonumber(node.hysteria2_up_mbps) or nil,
				down_mbps = (node.hysteria2_down_mbps and tonumber(node.hysteria2_down_mbps)) and tonumber(node.hysteria2_down_mbps) or nil,
				obfs = (function(t)
					if not t or t == "" then return nil end
					local o = {
						type = t,
						password = node.hysteria2_obfs_password
					}
					if t == "gecko" then
						local min = tonumber(node.hysteria2_obfs_MinPacketSize) or 512
						local max = tonumber(node.hysteria2_obfs_MaxPacketSize) or 1200
						if min <= 0 or min > max or max > 2048 then
							min = 512
							max = 1200
						end
						o.min_packet_size = min
						o.max_packet_size = max
					end
					return o
				end)(node.hysteria2_obfs_type),
				password = node.hysteria2_auth_password or nil,
				idle_timeout = (function(t)
					if not version_ge_1_14_0 then return nil end
					t = tonumber(tostring(t or "30"):match("^%d+"))
					return (t and t >= 4 and t <= 120) and t .. "s" or "30s"
				end)(node.hysteria2_idle_timeout),
				keep_alive_period = (function(t)
					if not version_ge_1_14_0 then return nil end
					t = tonumber(tostring(t or "0"):match("^%d+"))
					return (t and t >= 2 and t <= 60) and t .. "s" or nil
				end)(node.hysteria2_keep_alive_period),
				stream_receive_window = tonumber(node.hysteria2_stream_recv_win) and tonumber(node.hysteria2_stream_recv_win) .. " MB" or nil,
				connection_receive_window = tonumber(node.hysteria2_conn_recv_win) and tonumber(node.hysteria2_conn_recv_win) .. " MB" or nil,
				disable_path_mtu_discovery = version_ge_1_14_0 and (node.hysteria2_disable_mtu_discovery == "1") or nil,
				tls = tls,
				realm = node.hysteria2_realms and (function()
					result.server = nil
					result.server_port = nil
					local realm = api.parse_realm_uri(node.hysteria2_realm_url)
					if realm then
						realm.server_url = (realm.scheme == "realm+http" and "http://" or "https://") .. realm.server_url
						realm.stun_servers = realm.stun_servers or node.hysteria2_realm_stun
						realm.scheme = nil
						realm.address = nil
						realm.port = nil
						realm.port_mapping = (node.hysteria2_realm_upnp == "1") and { enabled = true } or nil
						realm.http_client = "direct_http_client"
						return realm
					end
					return nil
				end)() or nil
			}
		end

		if node.protocol == "anytls" then
			protocol_table = {
				password = (node.password and node.password ~= "") and node.password or "",
				idle_session_check_interval = "30s",
				idle_session_timeout = "30s",
				min_idle_session = 5,
				client_metadata = api.compare_versions(local_version, ">=", "1.13.16") and "anytls/0.0.13" or nil,
				tls = tls
			}
		end

		if node.protocol == "ssh" then
			protocol_table = {
				user = (node.username and node.username ~= "") and node.username or "root",
				password = (node.password and node.password ~= "") and node.password or "",
				private_key = node.ssh_priv_key,
				private_key_passphrase = node.ssh_priv_key_pp,
				host_key = node.ssh_host_key,
				host_key_algorithms = node.ssh_host_key_algo,
				client_version = node.ssh_client_version
			}
		end

		if node.protocol == "naive" then
			protocol_table = {
				username = (node.username and node.username ~= "") and node.username or "",
				password = (node.password and node.password ~= "") and node.password or "",
				insecure_concurrency = tonumber(node.naive_insecure_concurrency or 0) > 0 and tonumber(node.naive_insecure_concurrency) or 0,
				udp_over_tcp = node.uot == "1" and {
					enabled = true,
					version = 2
				} or false,
				extra_headers = node.user_agent and {
					["User-Agent"] = node.user_agent
				} or nil,
				quic = node.naive_quic == "1" and true or false,
				quic_congestion_control = (node.naive_quic == "1" and node.naive_congestion_control) and node.naive_congestion_control or nil,
				tls = tls
			}
		end

		if node.protocol == "masque" then
			local headers = {}
			if node.user_agent and node.user_agent ~= "" then
				headers["user-agent"] = { node.user_agent }
			end
			for line in (node.masque_headers or ""):gsub("\\n", "\n"):gmatch("[^\r\n]+") do
				local key, value = line:match("^%s*([^:]+):%s*(.-)%s*$")
				if key then headers[api.trim(key):lower()] = { value } end
			end
			protocol_table = {
				type = "masque-client",
				username = not headers.authorization and node.username or nil,
				password = not headers.authorization and node.password or nil,
				path = (node.masque_path and node.masque_path ~= "") and node.masque_path or nil,
				headers = next(headers) and headers or nil,
				tls = tls
			}
		end

		if node.protocol == "snell" then
			protocol_table = {
				version = tonumber(node.snell_version),
				psk = node.snell_psk,
				userkey = node.password,
				reuse = node.snell_reuse == "1" and true or false,
				network = node.snell_network,
				obfs_mode = node.snell_version == "4" and node.snell_obfs_mode or nil,
				obfs_host = node.snell_version == "4" and node.snell_obfs_host or nil,
				mode = node.snell_version == "6" and node.snell_mode or nil,
			}
		end

		if protocol_table then
			for key, value in pairs(protocol_table) do
				result[key] = value
			end
		end
	end
	return result
end

-- ShadowTLS 节点由单独的 shadowtls 出站对外连接，返回这个出站；没有启用时返回空值
local function gen_shadowtls(node, outbound)
	if node.shadowtls ~= "1" then return nil end
	local _node = {
		type = "sing-box",
		protocol = "shadowtls",
		shadowtls_version = node.shadowtls_version,
		password = (node.shadowtls_version == "2" or node.shadowtls_version == "3") and node.shadowtls_password or nil,
		address = node.address,
		port = node.port,
		tls = "1",
		tls_serverName = node.shadowtls_serverName,
		utls = node.shadowtls_utls,
		fingerprint = node.shadowtls_fingerprint
	}
	local shadowtls_outbound = gen_outbound(nil, _node, outbound.tag .. "_shadowtls")
	if shadowtls_outbound then
		outbound.detour = outbound.tag .. "_shadowtls"
		outbound.server = nil
		outbound.server_port = nil
	end
	return shadowtls_outbound
end

-- WireGuard 和 MASQUE 节点在核心中是 endpoint，从出站列表移过去
local function move_endpoints(config)
	local endpoints = config.endpoints or {}
	for i = #config.outbounds, 1, -1 do
		local value = config.outbounds[i]
		if value.type == "wireguard" then
			-- https://sing-box.sagernet.org/migration/#migrate-wireguard-outbound-to-endpoint
			local endpoint = {
				type = "wireguard",
				tag = value.tag,
				system = value.system_interface,
				name = value.interface_name,
				mtu = value.mtu,
				address = value.local_address,
				private_key = value.private_key,
				peers = {
					{
						address = value.server,
						port = value.server_port,
						public_key = value.peer_public_key,
						pre_shared_key = value.pre_shared_key,
						allowed_ips = {"0.0.0.0/0", "::/0"},
						persistent_keepalive_interval = value.persistent_keepalive_interval,
						reserved = value.reserved
					}
				},
				domain_resolver = value.domain_resolver,
				detour = value.detour
			}
			endpoints[#endpoints + 1] = endpoint
			if value.bind_interface then
				-- endpoint 自己绑定的网卡不存在时整个核心无法启动，因此另用一个直连出站绑定，只影响这个节点
				endpoint.detour = value.tag .. "_iface"
				config.outbounds[i] = { type = "direct", tag = endpoint.detour, bind_interface = value.bind_interface, routing_mark = 255 }
			else
				table.remove(config.outbounds, i)
			end
		elseif value.type == "masque-client" then
			endpoints[#endpoints + 1] = value
			table.remove(config.outbounds, i)
		end
	end
	if #endpoints > 0 then
		config.endpoints = endpoints
	end
end

function gen_config_server(node)
	GLOBAL.DNS_SERVER, GLOBAL.DNS_HOSTNAME = {}, {} -- 各个服务端在同一个进程中生成
	local endpoints = {}
	local inbounds = {}
	local outbounds = {
		{ type = "direct", tag = "direct" }
	}

	if node.protocol == "masque" then
		node.tls = "1"
		node.reality = nil
	end

	local tls = {
		enabled = true,
		certificate_path = (node.tls_use_pem ~= "1") and node.tls_certificateFile or nil,
		key_path = (node.tls_use_pem ~= "1") and node.tls_keyFile or nil,
		certificate = (node.tls_use_pem == "1" and node.tls_certificate) and api.split(node.tls_certificate:gsub("\\n", "\n"), "\n") or nil,
		key = (node.tls_use_pem == "1" and node.tls_key) and api.split(node.tls_key:gsub("\\n", "\n"), "\n") or nil,
		alpn = (node.alpn and node.alpn ~= "default") and (function()
			local alpn = {}
			string.gsub(node.alpn, '[^,]+', function(w)
				table.insert(alpn, w)
			end)
			if #alpn > 0 then return alpn end
			return nil
		end)() or nil
	}

	if node.tls == "1" and node.reality == "1" then
		tls.certificate_path = nil
		tls.key_path = nil
		tls.certificate = nil
		tls.key = nil
		tls.server_name = node.reality_handshake_server
		tls.reality = {
			enabled = true,
			private_key = node.reality_private_key,
			short_id = {
				node.reality_shortId
			},
			handshake = {
				server = node.reality_handshake_server,
				server_port = tonumber(node.reality_handshake_server_port)
			}
		}
	end

	if node.ech == "1" then
		tls.ech = {
			enabled = true,
			key = node.ech_key and api.split(node.ech_key:gsub("\\n", "\n"), "\n") or nil
		}
	end

	local mux = nil
	if node.mux == "1" then
		mux = {
			enabled = true,
			padding = (node.mux_padding == "1") and true or false,
			brutal = {
				enabled = (node.tcpbrutal == "1") and true or false,
				up_mbps = tonumber(node.tcpbrutal_up_mbps) or 10,
				down_mbps = tonumber(node.tcpbrutal_down_mbps) or 50,
			},
		}
	end

	local v2ray_transport = nil

	if node.transport == "http" then
		v2ray_transport = {
			type = "http",
			host = node.http_host or {},
			path = node.http_path or "/",
		}
	end

	if node.transport == "ws" then
		v2ray_transport = {
			type = "ws",
			path = node.ws_path or "/",
			headers = (node.ws_host ~= nil) and { Host = node.ws_host } or nil,
			early_data_header_name = (node.ws_earlyDataHeaderName) and node.ws_earlyDataHeaderName or "Sec-WebSocket-Protocol"
		}
	end

	if node.transport == "httpupgrade" then
		v2ray_transport = {
			type = "httpupgrade",
			host = node.httpupgrade_host,
			path = node.httpupgrade_path or "/",
		}
	end

	if node.transport == "quic" then
		v2ray_transport = {
			type = "quic"
		}
		--没有额外的加密支持： 它基本上是重复加密。 并且 Xray-core 在这里与 v2ray-core 不兼容。
	end

	if node.transport == "grpc" then
		v2ray_transport = {
			type = "grpc",
			service_name = node.grpc_serviceName,
		}
	end

	local inbound = {
		type = node.protocol,
		tag = "inbound",
		listen = "::",
		listen_port = tonumber(node.port),
	}

	local users = node.users or {}
	local users = nil
	if node.users and #node.users > 0 then
		users = {}
		for i, v in ipairs(node.users) do
			local user = api.uci_get_s(v) or {}
			if user[".type"] == "user" then
				local u = {}
				if node.protocol == "mixed" or node.protocol == "socks" or node.protocol == "http" or node.protocol == "naive" or node.protocol == "masque" then
					u.username = user.username
					u.password = user.password
				end
				if node.protocol == "shadowsocks" or node.protocol == "trojan" or node.protocol == "hysteria2" or node.protocol == "anytls" then
					u.name = user.username
					u.password = user.password
				end
				if node.protocol == "vmess" then
					u.name = user.username
					u.uuid = user.uuid
					u.alterId = 0
				end
				if node.protocol == "vless" then
					u.name = user.username
					u.uuid = user.uuid
					u.flow = node.flow
				end
				if node.protocol == "hysteria" then
					u.name = user.username
					u.auth_str = user.password
				end
				if node.protocol == "tuic" then
					u.name = user.username
					u.password = user.password
					u.uuid = user.uuid
				end
				if node.protocol == "wireguard" then
					u.public_key = user.wireguard_public_key
					u.pre_shared_key = user.wireguard_pre_shared_key
					u.allowed_ips = user.allowed_ips or {}
					u.persistent_keepalive_interval = 0
				end
				if node.protocol == "snell" then
					u.name = user.username
					u.userkey = user.password
				end
				users[#users + 1] = u
			end
		end
		if #users == 0 then
			users = nil
		end
	end

	local protocol_table = nil

	if node.protocol == "masque" then
		tls.alpn = nil
		protocol_table = {
			type = "masque-server",
			users = users,
			path = (node.masque_path and node.masque_path ~= "") and node.masque_path or nil,
			address = node.masque_address,
			mtu = tonumber(node.masque_mtu or 1280),
			tls = tls
		}
	end

	if node.protocol == "mixed" then
		protocol_table = {
			users = users,
			set_system_proxy = false
		}
	end

	if node.protocol == "socks" then
		protocol_table = {
			users = users
		}
	end

	if node.protocol == "http" then
		protocol_table = {
			users = users,
			tls = (node.tls == "1") and tls or nil,
		}
	end

	if node.protocol == "shadowsocks" then
		protocol_table = {
			method = node.method,
			password = node.ss_password,
			users = users,
			multiplex = mux,
		}
	end

	if node.protocol == "vmess" then
		if users then
			protocol_table = {
				users = users,
				tls = (node.tls == "1") and tls or nil,
				multiplex = mux,
				transport = v2ray_transport,
			}
		end
	end

	if node.protocol == "vless" then
		if users then
			protocol_table = {
				users = users,
				tls = (node.tls == "1") and tls or nil,
				multiplex = mux,
				transport = v2ray_transport,
			}
		end
	end

	if node.protocol == "trojan" then
		if users then
			protocol_table = {
				users = users,
				tls = (node.tls == "1") and tls or nil,
				fallback = nil,
				fallback_for_alpn = nil,
				multiplex = mux,
				transport = v2ray_transport,
			}
		end
	end

	if node.protocol == "naive" then
		if users then
			protocol_table = {
				users = users,
				tls = tls
			}
		end
	end

	if node.protocol == "hysteria" then
		protocol_table = {
			up = node.hysteria_up_mbps .. " Mbps",
			down = node.hysteria_down_mbps .. " Mbps",
			up_mbps = tonumber(node.hysteria_up_mbps),
			down_mbps = tonumber(node.hysteria_down_mbps),
			obfs = node.hysteria_obfs,
			users = users,
			stream_receive_window = node.hysteria_recv_window_conn and tonumber(node.hysteria_recv_window_conn) or nil,
			connection_receive_window = node.hysteria_recv_window_client and tonumber(node.hysteria_recv_window_client) or nil,
			max_concurrent_streams = node.hysteria_max_conn_client and tonumber(node.hysteria_max_conn_client) or nil,
			disable_path_mtu_discovery = (node.hysteria_disable_mtu_discovery == "1") and true or false,
			tls = tls
		}
	end

	if node.protocol == "tuic" then
		tls.alpn = (node.tuic_alpn and node.tuic_alpn ~= "default") and (function()
			local alpn = {}
			string.gsub(node.tuic_alpn, '[^,]+', function(w)
				table.insert(alpn, w)
			end)
			if #alpn > 0 then return alpn end
			return nil
		end)() or nil
		protocol_table = {
			users = users,
			congestion_control = node.tuic_congestion_control or "cubic",
			zero_rtt_handshake = (node.tuic_zero_rtt_handshake == "1") and true or false,
			heartbeat = (tonumber(node.tuic_heartbeat) or 3) .. "s",
			tls = tls
		}
	end

	if node.protocol == "hysteria2" then
		protocol_table = {
			up_mbps = (node.hysteria2_ignore_client_bandwidth ~= "1" and node.hysteria2_up_mbps and tonumber(node.hysteria2_up_mbps)) and tonumber(node.hysteria2_up_mbps) or nil,
			down_mbps = (node.hysteria2_ignore_client_bandwidth ~= "1" and node.hysteria2_down_mbps and tonumber(node.hysteria2_down_mbps)) and tonumber(node.hysteria2_down_mbps) or nil,
			obfs = (function(t)
				if not t or t == "" then return nil end
				local o = {
					type = t,
					password = node.hysteria2_obfs_password
				}
				if t == "gecko" then
					local min = tonumber(node.hysteria2_obfs_MinPacketSize) or 512
					local max = tonumber(node.hysteria2_obfs_MaxPacketSize) or 1200
					if min <= 0 or min > max or max > 2048 then
						min = 512
						max = 1200
					end
					o.min_packet_size = min
					o.max_packet_size = max
				end
				return o
			end)(node.hysteria2_obfs_type),
			users = users,
			ignore_client_bandwidth = (node.hysteria2_ignore_client_bandwidth == "1") and true or false,
			tls = tls,
			realm = node.hysteria2_realms and (function()
				local realm = api.parse_realm_uri(node.hysteria2_realm_url)
				if realm then
					realm.server_url = (realm.scheme == "realm+http" and "http://" or "https://") .. realm.server_url
					realm.stun_servers = realm.stun_servers or node.hysteria2_realm_stun
					realm.scheme = nil
					realm.address = nil
					realm.port = nil
					realm.stun_domain_resolver = "direct"
					realm.port_mapping = (node.hysteria2_realm_upnp == "1") and { enabled = true } or nil
					return realm
				end
				return nil
			end)() or nil
		}
	end

	if node.protocol == "anytls" then
		if users then
			protocol_table = {
				users = users,
				tls = (node.tls == "1") and tls or nil,
			}
		end
	end

	if node.protocol == "wireguard" then
		inbound.listen = nil
		inbound.system = node.wireguard_system_interface == "1" and true or false
		inbound.name = "sbwg_" .. node[".name"]
		inbound.mtu = tonumber(node.wireguard_mtu or 1408)
		inbound.address = node.wireguard_local_address
		inbound.private_key = node.wireguard_private_key
		if users then
			inbound.peers = users
		end
	end

	if node.protocol == "snell" then
		protocol_table = {
			users = users,
			version = tonumber(node.snell_version),
			psk = node.snell_psk,
			obfs_mode = node.snell_version == "5" and node.snell_obfs_mode or nil,
			mode = node.snell_version == "6" and node.snell_mode or nil,
		}
	end

	if node.protocol == "direct" then
		protocol_table = {
			network = (node.d_protocol ~= "tcp,udp") and node.d_protocol or nil,
			override_address = node.d_address,
			override_port = tonumber(node.d_port)
		}
	end

	if protocol_table then
		for key, value in pairs(protocol_table) do
			inbound[key] = value
		end
	end

	if node.protocol == "wireguard" or node.protocol == "masque" then
		table.insert(endpoints, inbound)
	else
		table.insert(inbounds, inbound)
	end

	local route = {
		rules = {
			{
				ip_is_private = true,
				action = node.accept_lan == "1" and "route" or "reject",
				outbound = node.accept_lan == "1" and "direct" or nil

			}
		},
		default_domain_resolver = {
			server = "direct"
		}
	}

	if node.outbound_node then
		local outbound = nil
		if node.outbound_node == "_iface" and node.outbound_node_iface then
			outbound = {
				type = "direct",
				tag = "outbound",
				bind_interface = node.outbound_node_iface,
				routing_mark = 255,
			}
			sys.call(string.format("mkdir -p %s && touch %s", api.TMP_IFACE_PATH, api.util.shellquote(api.TMP_IFACE_PATH .. "/" .. node.outbound_node_iface)))
		elseif api.get_server_blocked(node) then
			table.insert(route.rules, { action = "reject" })
		else
			local outbound_node_t = api.uci_get_c(node.outbound_node)
			if node.outbound_node == "_socks" or node.outbound_node == "_http" then
				outbound_node_t = {
					type = node.type,
					protocol = node.outbound_node:gsub("_", ""),
					address = node.outbound_node_address,
					port = tonumber(node.outbound_node_port),
					username = (node.outbound_node_username and node.outbound_node_username ~= "") and node.outbound_node_username or nil,
					password = (node.outbound_node_password and node.outbound_node_password ~= "") and node.outbound_node_password or nil,
				}
			end
			outbound = require("luci.passwall.util_sing-box").gen_outbound(nil, outbound_node_t, "outbound")
			if outbound then
				local shadowtls_outbound = gen_shadowtls(outbound_node_t, outbound)
				if shadowtls_outbound then table.insert(outbounds, shadowtls_outbound) end
				if outbound_node_t.chain_proxy == "3" and outbound_node_t.outbound_iface then
					(shadowtls_outbound or outbound).bind_interface = outbound_node_t.outbound_iface
				end
			end
		end
		if outbound then
			route.final = outbound.tag
			table.insert(outbounds, 1, outbound)
		end
	end

	local config = {
		log = {
			disabled = (not node or node.log == "0") and true or false,
			level = get_log_level(node.loglevel) or "info",
			timestamp = true,
			--output = logfile,
		},
		dns = {
			servers = {{
				type = "local",
				tag = "direct"
			}}
		},
		endpoints = endpoints,
		inbounds = inbounds,
		outbounds = outbounds,
		route = route
	}

	for _, v in pairs(GLOBAL.DNS_SERVER) do v.server.detour = nil end -- 服务端的直连出站没有其他设置，核心不允许指向它
	add_node_dns(config.dns)
	add_ech_dns(config.dns, config.outbounds)
	for index, value in ipairs(config.outbounds) do
		for k, v in pairs(config.outbounds[index]) do
			if k:find("_") == 1 then
				config.outbounds[index][k] = nil
			end
		end
	end
	move_endpoints(config)

	return config
end

function gen_config(var)
	local flag = var["flag"]
	local log = var["log"] or "0"
	local loglevel = var["loglevel"] or "warn"
	local logfile = var["logfile"] or "/dev/null"
	local node_id = var["node"]
	local server_host = var["server_host"]
	local server_port = var["server_port"]
	local tcp_proxy_way = var["tcp_proxy_way"]
	local redir_port = var["redir_port"]
	local local_socks_address = var["local_socks_address"] or "0.0.0.0"
	local local_socks_port = var["local_socks_port"]
	local local_socks_username = var["local_socks_username"]
	local local_socks_password = var["local_socks_password"]
	local local_http_address = var["local_http_address"] or "0.0.0.0"
	local local_http_port = var["local_http_port"]
	local local_http_username = var["local_http_username"]
	local local_http_password = var["local_http_password"]
	local dns_listen_port = var["dns_listen_port"]
	local direct_dns_port = var["direct_dns_port"]
	local direct_dns_udp_server = var["direct_dns_udp_server"]
	local direct_dns_tcp_server = var["direct_dns_tcp_server"]
	local direct_dns_query_strategy = var["direct_dns_query_strategy"]
	local remote_dns_udp_server = var["remote_dns_udp_server"]
	local remote_dns_udp_port = var["remote_dns_udp_port"]
	local remote_dns_quic = var["remote_dns_quic"]
	local remote_dns_tcp_server = var["remote_dns_tcp_server"]
	local remote_dns_tcp_port = var["remote_dns_tcp_port"]
	local remote_dns_tls = var["remote_dns_tls"]
	local remote_dns_doh = var["remote_dns_doh"]
	local remote_dns_http3 = var["remote_dns_http3"]
	local remote_dns_client_ip = var["remote_dns_client_ip"]
	local remote_dns_query_strategy = var["remote_dns_query_strategy"]
	local remote_dns_fake = var["remote_dns_fake"]
	local remote_rewrite_ttl = var["remote_rewrite_ttl"] or "30"
	local dns_cache = var["dns_cache"]
	local dns_socks_address = var["dns_socks_address"]
	local dns_socks_port = var["dns_socks_port"]
	local use_proxy_list = var["use_proxy_list"]
	local use_gfw_list = var["use_gfw_list"]
	local chn_list = var["chn_list"]
	local run_in_global = var["run_in_global"]
	NO_RUN = var["no_run"]

	local dns_domain_rules = {}
	local dns = nil
	local inbounds = {}
	local outbounds = {}
	local rule_set_table = {}
	local COMMON = {}
	local chain_used = false -- 本进程的流量是否要经过链式节点
	local chain_dns -- 没有 DNS 参数的进程用到链式节点时补上的远程 DNS

	local singbox_settings = api.uci_get_c("@global_singbox[0]") or {}

	local route = {
		rules = {}
	}
	local ipv6_wireguard_tags = {}

	local experimental = nil

	function add_rule_set(tab)
		if tab and next(tab) and tab.tag then
			-- 名称取自文件名，不同的规则集可能同名，这时加上序号
			local tag, old, i = tab.tag, rule_set_table[tab.tag], 1
			while old and (old.path ~= tab.path or old.url ~= tab.url) do
				i = i + 1
				tab.tag = tag .. "_" .. i
				old = rule_set_table[tab.tag]
			end
			rule_set_table[tab.tag] = old or tab
		end
	end

	function parse_rule_set(w, rs)
		-- Format: remote:https://raw.githubusercontent.com/lyc8503/sing-box-rules/rule-set-geosite/geosite-netflix.srs'
		-- Format: local:/usr/share/sing-box/geosite-netflix.srs'
		local result = nil
		if w and #w > 0 then
			if w:find("local:") == 1 or w:find("remote:") == 1 then
				local _type = w:sub(1, w:find(":") - 1) -- "local" or "remote"
				w = w:sub(w:find(":") + 1, #w)
				local format = nil
				local filename = w:sub(-w:reverse():find("/") + 1) -- geosite-netflix.srs
				local suffix = ""
				local find_doc = filename:reverse():find("%.")
				if find_doc then
					suffix = filename:sub(-find_doc + 1) -- "srs" or "json"
				end
				if suffix == "srs" then
					format = "binary"
				elseif suffix == "json" then
					format = "source"
				end
				if format then
					local rule_set_tag = filename:sub(1, filename:find("%.") - 1) --geosite-netflix
					if rule_set_tag and #rule_set_tag > 0 then
						if rs then
							rule_set_tag = "rs_" .. rule_set_tag
						end
						result = {
							type = _type,
							tag = rule_set_tag,
							format = format,
							path = _type == "local" and w or nil,
							url = _type == "remote" and w or nil,
							http_client = (_type == "remote" and version_ge_1_14_0) and "remote_http_client" or nil,
							--update_interval = _type == "remote" and "1d" or nil,
						}
					end
				end
			end
		end
		return result
	end

	function geo_rule_set(prefix, rule_name)
		local output_srs_file = "local:" .. GEO_VAR.TO_SRS_PATH .. prefix .. "-" .. rule_name .. ".srs"
		return parse_rule_set(output_srs_file)
	end

	if node_id then
		local node = api.uci_get_c(node_id)
		if node then
			chain_used = chain.is_relayed(node, server_host) or api.has_chain({ { node = node_id } })
			if chain_used and not dns_listen_port then
				-- 域名要经链路查询，不能交给路由器的 DNS；这样的进程不使用 FakeDNS
				chain_dns = api.get_chain_dns()
				remote_dns_tcp_server, remote_dns_tcp_port = chain_dns.remote_dns_tcp_server, chain_dns.remote_dns_tcp_port
				remote_dns_doh, remote_dns_query_strategy = chain_dns.remote_dns_doh, chain_dns.remote_dns_query_strategy
				node.fakedns = nil
			end
			if server_host and server_port then
				-- 经本地转发口连接：前置由调用方负责，证书仍按原服务器域名校验
				if chain.is_relayed(node, server_host) then
					node.chain_proxy = nil
					-- 分片只作用于真正对外连接的最前一跳
					singbox_settings.fragment, singbox_settings.record_fragment = nil, nil
					-- 转发口只有一个端口，端口跳跃不适用
					node.hysteria_hop = nil
					node.hysteria2_hop = nil
					if not node.tls_serverName and not api.is_ip(node.address) then
						node.tls_serverName = node.address
					end
					-- 未加密时核心默认用服务器地址作 Host，这里要换回原地址；加密时用的是上面的域名
					if node.tls ~= "1" then
						local host = api.is_ipv6(node.address) and api.get_ipv6_full(node.address) or node.address
						for _, key in ipairs({"ws_host", "httpupgrade_host"}) do node[key] = node[key] or host end
						for _, key in ipairs({"http_host", "tcp_guise_http_host"}) do node[key] = node[key] or {host} end
					end
				end
				node.address = server_host
				node.port = server_port
			end
		end

		if local_socks_port then
			local inbound = {
				type = "socks",
				tag = "socks-in",
				listen = local_socks_address,
				listen_port = tonumber(local_socks_port),
			}
			if local_socks_username and local_socks_password and local_socks_username ~= "" and local_socks_password ~= "" then
				inbound.users = {
					{
						username = local_socks_username,
						password = local_socks_password
					}
				}
			end
			table.insert(inbounds, inbound)
			table.insert(route.rules, {
				action = "sniff",
				inbound = inbound.tag
			})
		end

		if local_http_port then
			local inbound = {
				type = "http",
				tag = "http-in",
				listen = local_http_address,
				listen_port = tonumber(local_http_port)
			}
			if local_http_username and local_http_password and local_http_username ~= "" and local_http_password ~= "" then
				inbound.users = {
					{
						username = local_http_username,
						password = local_http_password
					}
				}
			end
			table.insert(inbounds, inbound)
		end

		if redir_port then
			local inbound_tproxy = {
				type = "tproxy",
				tag = "tproxy",
				listen = "::",
				listen_port = tonumber(redir_port),
			}
			if tcp_proxy_way ~= "tproxy" then
				local inbound = {
					type = "redirect",
					tag = "redirect_tcp",
					listen = "::",
					listen_port = tonumber(redir_port),
				}
				table.insert(inbounds, inbound)
				table.insert(route.rules, {
					action = "sniff",
					inbound = inbound.tag
				})

				inbound_tproxy.tag = "tproxy_udp"
				inbound_tproxy.network = "udp"
			end

			table.insert(inbounds, inbound_tproxy)
			table.insert(route.rules, {
				action = "sniff",
				inbound = inbound_tproxy.tag
			})
		end

		function get_node_by_id(node_id)
			local section
			if type(node_id) == "table" then
				section = node_id
			elseif type(node_id) == "string" then
				if node_id == "" or node_id == "nil" then return nil end
				section = api.uci_get_c(node_id) or {}
			else
				return nil
			end
			if section[".type"] == "socks" then
				-- 服务可能由其他程序运行，不一定支持 UDP over TCP
				return {
					[".name"] = section[".name"],
					[".type"] = "socks",
					remarks = "socks[%s]" % section.port,
					type = "sing-box",
					protocol = "socks",
					address = "127.0.0.1",
					port = section.port
				}
			end
			if section[".type"] == "nodes" then
				return section
			end
			return nil
		end

		-- 节点缺少必需的设置时只阻断这个节点，不能让整份配置都生成不了。无法生成时返回空值
		local function try_gen_outbound(flag, node, tag, proxy_table)
			local name = node.remarks or node[".name"]
			local ok, result = pcall(function()
				local invalid = node_check.get_invalid(node, "sing-box")
				if invalid then error(invalid, 0) end
				return gen_outbound(flag, node, tag, proxy_table)
			end)
			if ok then return result end
			api.log(2, api.i18n.translatef("Node [%s] is blocked: its settings are incomplete or invalid: %s", name, tostring(result)))
			return nil
		end

		local member_tags = {} -- 分组成员的出站标签，几个分组共用同一个节点时只生成一次
		function gen_urltest_outbound(_node)
			local urltest_id = _node[".name"]
			local urltest_tag = "urltest-" .. urltest_id
			-- existing urltest
			for _, v in ipairs(outbounds) do
				if v.tag == urltest_tag then
					return v, true
				end
			end
			-- new urltest
			local ut_nodes, skipped
			if _node.node_add_mode and _node.node_add_mode == "batch" then
				ut_nodes, skipped = api.get_batch_nodes(_node)
			else
				ut_nodes = _node.urltest_node
			end

			if not NO_RUN and run_in_global then
				api.log(2, api.i18n.translatef("Loading Sing-Box URLTest node [%s] with %s child nodes.", (_node.remarks or ""), #(ut_nodes or {})))
			end

			local valid_nodes = {}
			local valid_node_tags = {}
			for i = 1, #(ut_nodes or {}) do
				local ut_node_id = ut_nodes[i]
				if member_tags[ut_node_id] == nil then
					member_tags[ut_node_id] = gen_outbound_get_tag(flag, ut_node_id, "ut-" .. ut_node_id, { fragment = singbox_settings.fragment == "1" or nil, record_fragment = singbox_settings.record_fragment == "1" or nil }) or false
				end
				local outboundTag = member_tags[ut_node_id]
				-- URLTest 组内的成员标签必须唯一，复用已有出站时也需要去重。
				if outboundTag and outboundTag ~= "block" and not valid_node_tags[outboundTag] then
					valid_node_tags[outboundTag] = true
					valid_nodes[#valid_nodes + 1] = outboundTag
				end
			end
			if #valid_nodes == 0 then
				if (skipped or 0) > 0 then api.log(2, api.i18n.translatef("Group [%s]: %d matching nodes cannot be added because of their chained proxy settings.", _node.remarks or urltest_id, skipped)) end
				return nil
			end
			local outbound = {
				type = "urltest",
				tag = urltest_tag,
				outbounds = valid_nodes,
				url = _node.urltest_url or "https://www.gstatic.com/generate_204",
				interval = (api.format_go_time(_node.urltest_interval) ~= "0s") and api.format_go_time(_node.urltest_interval) or "3m",
				tolerance = (tonumber(_node.urltest_tolerance) or 0) > 0 and tonumber(_node.urltest_tolerance) or 50,
				idle_timeout = (api.format_go_time(_node.urltest_idle_timeout) ~= "0s") and api.format_go_time(_node.urltest_idle_timeout) or "30m",
				interrupt_exist_connections = (_node.urltest_interrupt_exist_connections == "true" or _node.urltest_interrupt_exist_connections == "1") and true or false
			}
			return outbound
		end

		-- 让出站经上一跳 tag 连接服务器；Realms 向 Realm 服务器的请求由单独的 HTTP 客户端发出，也要经过上一跳
		local function set_detour(outbound, tag)
			outbound.detour = tag
			if outbound.realm then outbound.realm.http_client = { detour = tag } end
		end

		function set_outbound_detour(node, outbound, outbounds_table)
			if not node or not outbound or not outbounds_table then return nil end
			local default_outTag = outbound.tag
			local last_insert_outbound = gen_shadowtls(node, outbound)

			if api.has_landing(node) then
				local to_node = get_node_by_id(node.to_node)
				-- Landing Node not support use special node.
				if not to_node or to_node[".type"] == "socks" or (to_node.protocol and to_node.protocol:find("^_")) then
					api.log(2, api.i18n.translatef(not to_node and "Node [%s] is blocked: its landing node [%s] no longer exists." or to_node[".type"] == "socks" and "Node [%s] is blocked: its landing node [%s] is a Socks service."
						or "Node [%s] is blocked: its landing node [%s] is a group or network interface node.", node.remarks or node[".name"], to_node and to_node.remarks or node.to_node))
					return "block"
				else
					local chained_tag = outbound.tag .. " -> " .. to_node[".name"] .. (to_node.remarks and ":" .. to_node.remarks or "")
					for _, o in ipairs(outbounds_table) do
						if o.tag == chained_tag then return chained_tag, last_insert_outbound end
					end
					local is_native = chain.is_native(to_node, "sing-box")
					if api.is_hop_blocked(to_node, not is_native) then return "block" end
					local to_outbound
					if not is_native then
						local tag = to_node[".name"]
						local new_port = api.get_new_port()
						-- 几个节点可以共用同一个落地节点，各有自己的转发口
						local in_tag = tag
						for _, v in ipairs(inbounds) do
							if v.tag == tag then in_tag = tag .. "_" .. new_port end
						end
						table.insert(inbounds, {
							type = "direct",
							tag = in_tag,
							listen = "127.0.0.1",
							listen_port = new_port,
							override_address = to_node.address,
							override_port = chain.relay_port(to_node),
						})
						table.insert(rules, 1, {
							action = "route",
							inbound = {in_tag},
							outbound = outbound.tag,
						})
						if to_node.tls_serverName == nil then
							to_node.tls_serverName = to_node.address
						end
						to_node.address = "127.0.0.1"
						to_node.port = new_port
						to_outbound = try_gen_outbound(flag, to_node, tag, {
							tag = tag,
						})
					else
						to_outbound = try_gen_outbound(flag, to_node)
					end
					-- 没有落地节点的出站时不能只走到上一跳
					if not to_outbound then return "block" end
					to_outbound.tag = outbound.tag .. " -> " .. to_outbound.tag
					to_outbound["_landing"] = true
					to_outbound["_via_relay"] = not is_native or nil
					if is_native then
						local shadowtls_outbound = gen_shadowtls(to_node, to_outbound)
						if shadowtls_outbound then table.insert(outbounds_table, shadowtls_outbound) end
						set_detour(shadowtls_outbound or to_outbound, outbound.tag)
					end
					table.insert(outbounds_table, to_outbound)
					default_outTag = to_outbound.tag
				end
			end
			if node.chain_proxy == "3" and node.outbound_iface then
				local dial_outbound = last_insert_outbound or outbound
				dial_outbound.detour = nil
				dial_outbound.bind_interface = node.outbound_iface
			end
			return default_outTag, last_insert_outbound
		end

		-- 让外部进程连接本地转发口，再由转发口经 front_tag 到达节点服务器；返回改写后的节点副本
		function gen_relay(node, front_tag)
			local new_port = api.get_new_port()
			local in_tag = "relay_" .. node[".name"] .. "_" .. new_port
			table.insert(inbounds, {
				type = "direct",
				tag = in_tag,
				listen = "127.0.0.1",
				listen_port = new_port,
				override_address = node.address,
				override_port = chain.relay_port(node),
			})
			table.insert(rules, 1, {
				action = "route",
				inbound = {in_tag},
				outbound = front_tag,
			})
			node = api.clone(node)
			node.address = "127.0.0.1"
			node.port = new_port
			return node
		end

		-- 生成前置节点的出站（包含它自己的前置），返回其标签；无法生成时返回阻断标签
		local front_tags = {}
		function gen_front(front_id, proxy_table)
			if front_tags[front_id] then return front_tags[front_id] end
			local front_node = get_node_by_id(front_id)
			local front_tag
			if front_node and front_node.protocol == "_urltest" then
				local group_outbound, exist = gen_urltest_outbound(front_node)
				if group_outbound then
					if not exist then table.insert(outbounds, group_outbound) end
					front_tag = group_outbound.tag
				end
			elseif front_node and front_node.protocol ~= "_shunt" then
				front_tag = gen_outbound_get_tag(flag, front_id, front_id, {
					fragment = proxy_table.fragment,
					record_fragment = proxy_table.record_fragment,
					as_front = true
				})
			end
			if not front_tag then
				api.log(2, api.i18n.translatef("Preproxy node [%s] is blocked: it has no available outbound.", front_node and front_node.remarks or front_id))
			end
			front_tags[front_id] = front_tag or "block"
			return front_tags[front_id]
		end

		-- Avoid generating duplicate nested processes
		-- 前置相同时，共用节点已经另起的进程。作为别人的落地节点生成的出站要经过那个节点，不能复用
		local function find_proxy_outbound(node, front_tag, as_hop)
			local flag_proxy_tag = "socks <- " .. node[".name"]
			for _, outbound in ipairs(outbounds) do
				if outbound["_flag_proxy_tag"] == flag_proxy_tag and outbound["_chain_front"] == front_tag and outbound["_as_hop"] == as_hop and not outbound["_landing"] then return outbound end
			end
		end

		function gen_outbound_get_tag(flag, node_id, tag, proxy_table)
			if not node_id or node_id == "" or node_id == "nil" then return nil end
			local node = get_node_by_id(node_id)
			if not tag then tag = node[".name"] end
			if node then
				if node[".type"] == "socks" and api.is_socks_blocked(node[".name"], var["node"]) then return "block" end
				local front_id, front_tag, relayed
				-- 节点自身排在它的前置之前
				local insert_index = #outbounds + 1
				local is_special = node.protocol and node.protocol:find("^_")
				if not is_special then
					front_id = proxy_table.front_id or chain.front_id(node)
				end
				if front_id then
					local ok, err, ids = api.check_chain(node, proxy_table.front_id)
					if not ok then
						api.log(2, api.i18n.translatef(err == "loop" and "Node [%s] is blocked: its proxy chain forms a loop: %s" or "Node [%s] is blocked: its proxy chain lacks a preproxy node: %s",
							node.remarks or node[".name"], api.get_chain_text(ids)))
						return "block"
					end
					-- 另一核心的节点由自己的进程处理自身的前置；规则级前置只有这里知道，须由这里接入
					local is_native = proxy_table.front_id and chain.is_native(node, "sing-box") or node.type == "sing-box" or node.type == "Socks"
					if is_native or chain.is_external(node) or proxy_table.front_id then
						if api.is_hop_blocked(node, not is_native) then return "block" end
						front_tag = gen_front(front_id, proxy_table)
						if front_tag == "block" then return "block" end
						if not is_native then
							if not find_proxy_outbound(node, front_tag, proxy_table.as_hop) then node = gen_relay(node, front_tag) end
							relayed = true
						end
						-- 规则级前置只替换节点自己的前置，落地节点仍要接上
						if node.chain_proxy ~= "2" then node.chain_proxy = nil end
					end
				elseif proxy_table.as_front and node.chain_proxy == "2" then
					-- 作为前置时不带入它自己的落地节点；另一核心的节点要告诉它的进程
					proxy_table.as_hop = node.type == "Xray" and api.has_landing(node) or nil
					node.chain_proxy = nil
				end
				-- 另一核心的节点由自己的进程接上落地节点、绑定出口网卡，这里不再重复；网卡节点不另起进程，仍由这里接上
				if not relayed and node.type == "Xray" and node.protocol ~= "_iface" then
					-- 负载均衡分组接在其他节点之前时，它的进程不能使用直连后备
					if proxy_table.as_front and node.protocol == "_balancing" and select(2, api.follow_fallback(node)) then proxy_table.as_hop = true end
					node.chain_proxy = nil
				end
				local outbound, exist
				if node.protocol == "_urltest" then
					outbound, exist = gen_urltest_outbound(node)
					-- 没有成员时返回空值会改走默认出口甚至直连
					if not outbound then
						api.log(2, api.i18n.translatef("URLTest node [%s] is blocked: it has no available child nodes.", node.remarks or node[".name"]))
						return "block"
					end
					if exist and not node.chain_proxy then
						return outbound.tag
					end
				elseif node.protocol == "_iface" then
					if (node.iface or "") == "" then
						api.log(2, api.i18n.translatef("Node [%s] is blocked: no network interface is set.", node.remarks or node[".name"]))
						return "block"
					end
					outbound = {
						tag = tag,
						type = "direct",
						bind_interface = node.iface,
						routing_mark = 255,
					}
					sys.call(string.format("mkdir -p %s && touch %s", api.TMP_IFACE_PATH, api.util.shellquote(api.TMP_IFACE_PATH .. "/" .. node.iface)))
				elseif is_special and node.type == "sing-box" then
					-- 分流节点等不能作为一个出站使用
					api.log(2, api.i18n.translatef("Node [%s] is blocked: it has no available outbound.", node.remarks or node[".name"]))
					return "block"
				else
					outbound = find_proxy_outbound(node, front_tag, proxy_table.as_hop)
					if outbound then
						outbound = api.clone(outbound)
						outbound.tag = tag
					else
						-- 分片只作用于真正对外连接的最前一跳
						outbound = try_gen_outbound(flag, node, tag, front_tag and { tag = relayed and front_tag or nil } or proxy_table)
					end
				end
				if outbound then
					if front_tag then
						outbound["_chain_front"] = front_tag
						outbound["_via_relay"] = relayed
						-- 自动切换靠 ut- 前缀复用成员，成员标签须保留前缀
						if not tag:find("^ut%-") then
							outbound.tag = front_tag .. " -> " .. outbound.tag
						end
					end
					for _, _outbound in ipairs(outbounds) do
						if not exist and _outbound.tag == outbound.tag then return outbound.tag end
					end
					local default_outbound_tag, last_insert_outbound = set_outbound_detour(node, outbound, outbounds)
					-- 落地节点被阻断时不留下上一跳的出站，否则会被当成完整的节点复用
					if default_outbound_tag == "block" then return "block" end
					if front_tag and not relayed then
						-- ShadowTLS 节点真正对外连接的是 shadowtls 出站
						set_detour(last_insert_outbound or outbound, front_tag)
					end
					if not exist then table.insert(outbounds, front_tag and insert_index or #outbounds + 1, outbound) end
					if last_insert_outbound then
						table.insert(outbounds, last_insert_outbound)
					end
					return default_outbound_tag
				end
				-- 节点存在却没有出站：返回空值会改走默认出口
				return "block"
			end
		end

		rules = {}
		local rule_names = {} -- 由分流规则生成的路由规则对应的规则名
		local exit_tags = {} -- 分流规则实际使用的出口，包含完整的链路
		local proxied_rules = {} -- 不该直连的分流规则：目标是节点，或因目标不可用而阻断（不包括用户主动选择的阻断）
		local chained_ids = {} -- 几条规则共用同一个目标时，只查找一次它是否用到链式节点

		-- 选择下载远程规则集的出口，并返回核心启动时能否使用它。默认节点不是普通出口时选一个可用节点（urltest 优先）；
		-- 用到链式节点时只从 exit_tags 中选，否则可能只经过链路中的一跳。没有可用的出口时返回空值
		local function get_download_tag()
			local outbound_map, ready_tags = {}, {}
			for _, v in ipairs(outbounds) do outbound_map[v.tag] = v end
			-- 规则集在入口开始监听之前下载，那时转发口、WireGuard 和 MASQUE 都还不能用
			local function is_ready(tag)
				if ready_tags[tag] == nil then
					ready_tags[tag] = false
					local v = outbound_map[tag] or {}
					local ready = not v["_via_relay"] and v.type ~= "wireguard" and v.type ~= "masque" and (not v.detour or is_ready(v.detour))
					for _, member in ipairs(v.outbounds or {}) do ready = ready and is_ready(member) end
					ready_tags[tag] = ready
				end
				return ready_tags[tag]
			end
			local default_tag = COMMON.default_outbound_tag
			if default_tag == nil and not chain_used then return nil, true end
			local tags, other_tags, groups = {}, {}, {}
			if default_tag and default_tag ~= "block" and default_tag ~= "direct" then
				if is_ready(default_tag) then return default_tag, true end
				table.insert(groups, default_tag)
			end
			for _, v in ipairs(outbounds) do
				local usable
				if chain_used then
					usable = exit_tags[v.tag]
				else
					usable = not v["_flag_proxy_tag"] and not v.detour and v["_id"] and ((v.server and (v.server_port or v.server_ports)) or v.type == "urltest")
				end
				if usable then table.insert(v.type == "urltest" and groups or v["_flag_proxy_tag"] and other_tags or tags, v.tag) end
			end
			for _, list in ipairs({ groups, tags, other_tags }) do
				for _, tag in ipairs(list) do
					if is_ready(tag) then return tag, true end
				end
			end
			local tag = groups[1] or tags[1] or other_tags[1]
			return tag, not tag and not chain_used
		end

		-- 核心启动时只要有一个规则集用不了，就会拒绝整份配置：远程的下载不了，或者本地文件不存在。这时用固定的内容代替：
		-- 不该直连的规则匹配全部流量，否则它们的流量会落到后面的规则而直连；其他规则不匹配。
		-- can_download 表示启动时能下载远程规则集；can_update 表示启动后才能下载，固定的内容只用到下载完成为止
		local function replace_rule_sets(can_download, can_update)
			-- srs 是用 sing-box rule-set compile 转换 rule 得到的
			local CONTENTS = {
				all = {
					rule = { domain_regex = {".*"}, ip_cidr = {"0.0.0.0/0", "::/0"} },
					srs = "SRS\1\120\218\98\100\96\97\100\210\211\98\99\100\128\0\38\22\16\201\242\255\255\255\255\2\12\104\64\224\63\58\96\0\4\0\0\255\255\95\102\21\125"
				},
				none = {
					rule = { domain = {"blocked.invalid"} },
					srs = "SRS\1\120\218\98\100\96\98\96\100\0\131\6\8\35\107\213\170\85\252\41\153\57\137\101\121\153\122\41\169\217\201\249\57\73\255\25\0\1\0\0\255\255\126\146\9\229"
				}
			}
			local logged = {}
			local function is_usable(rule_set)
				if rule_set.type == "remote" then return can_download or rule_set.initial_path ~= nil end
				return rule_set.type ~= "local" or NO_RUN or fs.access(rule_set.path)
			end
			local function get_initial_path(name, format)
				local path = CACHE_PATH .. "/singbox_" .. flag .. "_" .. name .. (format == "binary" and ".srs" or ".json")
				fs.mkdirr(CACHE_PATH)
				fs.writefile(path, format == "binary" and CONTENTS[name].srs or jsonc.stringify({ version = 1, rules = { CONTENTS[name].rule } }))
				return path
			end
			local function replace(rule, rule_name)
				local is_proxied = proxied_rules[rule_name] or false
				for i, tag in ipairs(rule.rule_set or {}) do
					local rule_set = rule_set_table[tag]
					if not is_usable(rule_set) then
						local name = is_proxied ~= (rule.invert or false) and "all" or "none"
						local new_tag = tag .. "_" .. name
						local remarks, log_key = api.uci_get_c(rule_name, "remarks") or rule_name, rule_name .. (rule_set.path or "")
						if rule_set.type == "local" and not logged[log_key] then
							api.log(2, api.i18n.translatef(is_proxied and "Shunt rule [%s]: the rule set file %s does not exist, so this rule matches all traffic that may belong to it." or "Shunt rule [%s]: the rule set file %s does not exist, so it is ignored.", remarks, rule_set.path))
						elseif not can_update and not logged[log_key] then
							api.log(2, api.i18n.translatef(is_proxied and "Shunt rule [%s]: its remote rule sets cannot be downloaded through the proxy chain, so this rule matches all traffic that may belong to them." or "Shunt rule [%s]: its remote rule sets cannot be downloaded through the proxy chain, so they are ignored.", remarks))
						end
						logged[log_key] = true
						if not rule_set_table[new_tag] then
							local new_rule_set = { type = "inline", tag = new_tag, rules = { api.clone(CONTENTS[name].rule) } }
							if rule_set.type == "remote" and can_update then
								new_rule_set = api.clone(rule_set)
								new_rule_set.tag = new_tag
								new_rule_set.initial_path = get_initial_path(name, rule_set.format)
								new_rule_set.update_interval = "10m" -- 启动后的第一次下载失败时，核心要等到下一次更新才会重试
							end
							rule_set_table[new_tag] = new_rule_set
						end
						rule.rule_set[i] = new_tag
					end
				end
			end
			for _, rule in ipairs(rules) do replace(rule, rule_names[rule]) end
			for _, value in ipairs(dns_domain_rules) do replace(value, value.shunt_tag) end
			for tag, v in pairs(rule_set_table) do
				if not is_usable(v) then rule_set_table[tag] = nil end
			end
		end

		if node and node.protocol == "_shunt" then
			inner_fakedns = node.fakedns or "0"

			local function gen_shunt_node(rule_name, _node_id)
				if not rule_name then return nil, nil end
				if not _node_id then _node_id = node[rule_name] end
				if _node_id == "_direct" then
					return "direct"
				elseif _node_id == "_blackhole" then
					return "block"
				elseif _node_id == "_default" and rule_name ~= "default" then
					return "default"
				elseif _node_id then
					local blocked = api.get_rule_blocked(node, rule_name == "default" and "default_node" or rule_name)
					if blocked then
						api.log(2, api.i18n.translatef("Shunt rule [%s] is blocked: %s", rule_name == "default" and api.i18n.translate("Default") or api.uci_get_c(rule_name, "remarks") or rule_name, blocked))
						return "block"
					end
					local target_node = get_node_by_id(_node_id)
					local outbound_tag = gen_outbound_get_tag(flag, _node_id, rule_name, {
						fragment = singbox_settings.fragment == "1",
						record_fragment = singbox_settings.record_fragment == "1",
						front_id = api.get_rule_front(node, rule_name == "default" and "default_node" or rule_name)
					})
					if target_node and target_node.protocol == "wireguard" then
						local addresses = target_node.wireguard_local_address
						local has_address = false
						local ipv6_only = true
						if type(addresses) ~= "table" then addresses = { addresses } end
						for _, address in ipairs(addresses) do
							if address and address ~= "" then
								has_address = true
								local ip = address:match("^([^/]+)")
								if not api.is_ipv6(ip) then ipv6_only = false end
							end
						end
						if outbound_tag and outbound_tag ~= "block" and has_address and ipv6_only then
							ipv6_wireguard_tags[outbound_tag] = true
						end
					end
					-- 默认节点已不存在时核心用第一个出站，用到链式节点时它可能只是链路中的一跳
					if not outbound_tag and rule_name == "default" and chain_used then
						api.log(2, api.i18n.translatef("Shunt rule [%s] is blocked: %s", api.i18n.translate("Default"), api.i18n.translate("the target node no longer exists, while other rules use proxy chains")))
						return "block"
					end
					return outbound_tag
				end
				return nil
			end

			--default_node
			local default_node_id = node.default_node or "_direct"
			COMMON.default_outbound_tag = gen_shunt_node("default", default_node_id)

			-- 分流节点的 FakeDNS 由各条规则决定，全局选项此时在页面上不显示。默认直连时不使用，旧配置里可能还留着设置
			remote_dns_fake = inner_fakedns == "1" and node["default_fakedns"] == "1" and COMMON.default_outbound_tag ~= "direct"

			--shunt rule
			local function foreach_shunt_rule(callback)
				api.uci_foreach_c("shunt_rules", callback)

				if use_gfw_list ~= "1" or chn_list ~= "0" then return end

				-- GFW 模式下使用分流节点时添加特定规则
				local function read_proxy_list(path)
					if use_proxy_list ~= "1" then return "" end
					local map, list = {}, {}
					local f = io.open(path)
					if f then
						for line in f:lines() do
							if line ~= "" and not line:find("#", 1, true) and not map[line] then
								map[line] = 1
								list[#list + 1] = line
							end
						end
						f:close()
					end
					return table.concat(list, "\n")
				end

				local domain_list = read_proxy_list("/etc/passwall/rules/proxy_host")
				local ip_list = read_proxy_list("/etc/passwall/rules/proxy_ip")

				local bin = api.finded_com("geoview")
				if bin then
					local geo_file = (api.uci_get_c("@global_rules[0]", "v2ray_location_asset") or "/usr/share/v2ray/"):match("^(.*)/") .. "/geosite.dat"
					local gfw_rule
					if sys.call(api.util.shellquote(bin) .. " -type geosite -input " .. api.util.shellquote(geo_file) .. ' 2>/dev/null | grep -q "^GFW$"') == 0 then
						gfw_rule = "geosite:gfw"
					elseif api.compare_versions(api.get_app_version("geoview"), ">=", "0.2.8") then
						local output = GEO_VAR.TO_SRS_PATH .. "geosite-gfw.srs"
						if not fs.access(output) then
							fs.mkdirr(GEO_VAR.TO_SRS_PATH)
							local cmd = string.format("%s -type geosite -action convert -input /usr/share/passwall/rules/gfwlist -list '*' -output %s -format srs",
								api.util.shellquote(bin), api.util.shellquote(output))
							if api.exec_call(cmd) ~= 0 then fs.unlink(output) end
						end
						gfw_rule = fs.access(output) and ("rule-set:local:" .. output) or nil
					end
					if gfw_rule then
						domain_list = (domain_list == "") and gfw_rule or domain_list .. "\n" .. gfw_rule
					end
				end

				if domain_list ~= "" or ip_list ~= "" then
					node["GFW_Mode_List"] = "_default"
					callback({
						[".name"] = "GFW_Mode_List",
						remarks = "GFW_Mode_List",
						domain_list = (domain_list ~= "") and domain_list or nil,
						ip_list = (ip_list ~= "") and ip_list or nil,
						group = node["shunt_group"]
					})
				end
			end
			foreach_shunt_rule(function(e)
				if node["shunt_group"] ~= e.group then
					return
				end
				local outboundTag = gen_shunt_node(e[".name"])
				if outboundTag and e.remarks then
					local target_id = node[e[".name"]]
					if outboundTag == "default" then
						outboundTag, target_id = COMMON.default_outbound_tag, default_node_id
						if not outboundTag then return end -- 默认节点已不存在，核心不接受没有出口的规则
					end
					if outboundTag and outboundTag ~= "block" and outboundTag ~= "direct" then exit_tags[outboundTag] = true end
					proxied_rules[e[".name"]] = chain_used and outboundTag ~= "direct" and target_id ~= "_blackhole"
					local is_chained = chain_used and outboundTag ~= "direct" and outboundTag ~= COMMON.default_outbound_tag and api.is_rule_chained(node, e[".name"], chained_ids)
					local protocols = nil
					if e["protocol"] and e["protocol"] ~= "" then
						protocols = {}
						string.gsub(e["protocol"], '[^' .. " " .. ']+', function(w)
							table.insert(protocols, w)
						end)
					end

					local inboundTag = nil
					if e["inbound"] and e["inbound"] ~= "" then
						inboundTag = {}
						if e["inbound"]:find("tproxy") then
							if redir_port then
								if tcp_proxy_way == "tproxy" then
									table.insert(inboundTag, "tproxy")
								else
									table.insert(inboundTag, "redirect_tcp")
									table.insert(inboundTag, "tproxy_udp")
								end
							end
						end
						if e["inbound"]:find("socks") then
							if local_socks_port then
								table.insert(inboundTag, "socks-in")
							end
						end
					end

					-- DNS 不分入口：规则限定的入口不是发出 DNS 查询的客户端所用的入口时，这些域名不能按它解析，走链路的规则除外
					local use_dns = not inboundTag or is_chained or inboundTag[1] ~= nil and not (dns_listen_port and inboundTag[1] == "socks-in")

					local rule = {
						action = "route",
						inbound = inboundTag,
						outbound = outboundTag,
						protocol = protocols
					}

					if outboundTag == "block" then
						rule.action = "reject"
						rule.outbound = nil
					end

					if e.network then
						local network = {}
						string.gsub(e.network, '[^' .. "," .. ']+', function(w)
							w = api.trim(w)
							if w ~= "" then table.insert(network, w) end
						end)
						rule.network = #network > 0 and network or nil
					end

					if e.source then
						local source_ip_cidr = {}
						local is_private = false
						string.gsub(e.source, '[^' .. " " .. ']+', function(w)
							if w:find("geoip") == 1 then
								local _geoip = w:sub(1 + #"geoip:")     --适配srs
								if _geoip == "private" then
									is_private = true
								end
							else
								table.insert(source_ip_cidr, w)
							end
						end)
						rule.source_ip_is_private = is_private and true or nil
						rule.source_ip_cidr = #source_ip_cidr > 0 and source_ip_cidr or nil
						if is_private or #source_ip_cidr > 0 then rule.rule_set_ip_cidr_match_source = true end
					end

					--[[
					-- Too low usage rate, hidden
					if e.sourcePort then
						local source_port = {}
						local source_port_range = {}
						string.gsub(e.sourcePort, '[^' .. "," .. ']+', function(w)
							if tonumber(w) and tonumber(w) >= 1 and tonumber(w) <= 65535 then
								table.insert(source_port, tonumber(w))
							else
								table.insert(source_port_range, w)
							end
						end)
						rule.source_port = #source_port > 0 and source_port or nil
						rule.source_port_range = #source_port_range > 0 and source_port_range or nil
					end
					]]--

					if e.port then
						local port = {}
						local port_range = {}
						string.gsub(e.port, '[^' .. "," .. ']+', function(w)
							w = api.trim(w)
							if w == "" then return end
							if tonumber(w) and tonumber(w) >= 1 and tonumber(w) <= 65535 then
								table.insert(port, tonumber(w))
							else
								table.insert(port_range, w)
							end
						end)
						rule.port = #port > 0 and port or nil
						rule.port_range = #port_range > 0 and port_range or nil
					end

					local rule_set = {}
					local has_domain_match = false

					if e.domain_list then
						local domain_table = {
							shunt_tag = e[".name"],
							outboundTag = outboundTag,
							domain = {},
							domain_suffix = {},
							domain_keyword = {},
							domain_regex = {},
							rule_set = {},
							fakedns = nil,
							is_chained = is_chained,
							invert = e.invert == "1" and true or nil
						}
						string.gsub(e.domain_list, '[^' .. "\r\n" .. ']+', function(w)
							w = api.trim(w)
							if w == "" or w:find("#") == 1 then return end
							if w:find("geosite:") == 1 then
								local _geosite = w:sub(1 + #"geosite:")  --适配srs
								local t = geo_rule_set("geosite", _geosite)
								if t then
									GEO_VAR.SITE_TAGS[_geosite] = true
									add_rule_set(t)
									table.insert(rule_set, t.tag)
									table.insert(domain_table.rule_set, t.tag)
								end
							elseif w:find("regexp:") == 1 then
								table.insert(domain_table.domain_regex, w:sub(1 + #"regexp:"))
							elseif w:find("full:") == 1 then
								table.insert(domain_table.domain, w:sub(1 + #"full:"))
							elseif w:find("domain:") == 1 then
								table.insert(domain_table.domain_suffix, w:sub(1 + #"domain:"))
							elseif w:find("rule-set:", 1, true) == 1 or w:find("rs:") == 1 then
								w = w:sub(w:find(":") + 1, #w)
								local t = parse_rule_set(w, true)
								if t then
									add_rule_set(t)
									table.insert(rule_set, t.tag)
									table.insert(domain_table.rule_set, t.tag)
								end
							else
								table.insert(domain_table.domain_keyword, w)
							end
						end)
						rule.domain = #domain_table.domain > 0 and domain_table.domain or nil
						rule.domain_suffix = #domain_table.domain_suffix > 0 and domain_table.domain_suffix or nil
						rule.domain_keyword = #domain_table.domain_keyword > 0 and domain_table.domain_keyword or nil
						rule.domain_regex = #domain_table.domain_regex > 0 and domain_table.domain_regex or nil
						rule.rule_set = #domain_table.rule_set > 0 and domain_table.rule_set or nil
						has_domain_match = rule.domain or rule.domain_suffix or rule.domain_keyword or rule.domain_regex or rule.rule_set
						if inner_fakedns == "1" and node[e[".name"] .. "_fakedns"] == "1" then
							domain_table.fakedns = true
						end

						if outboundTag and has_domain_match then
							if use_dns then
								table.insert(dns_domain_rules, api.clone(domain_table))
							elseif domain_table.invert then
								-- 反选的规则匹配其他入口的全部流量
								table.insert(dns_domain_rules, { shunt_tag = e[".name"], outboundTag = outboundTag, domain = {}, is_chained = is_chained, fakedns = domain_table.fakedns })
							end
						end
					end

					if e.ip_list then
						local ip_cidr = {}
						local is_private = false
						string.gsub(e.ip_list, '[^' .. "\r\n" .. ']+', function(w)
							w = api.trim(w)
							if w == "" or w:find("#") == 1 then return end
							if w:find("geoip:") == 1 then
								local _geoip = w:sub(1 + #"geoip:")     --适配srs
								if _geoip == "private" then
									is_private = true
								else
									local t = geo_rule_set("geoip", _geoip)
									if t then
										GEO_VAR.IP_TAGS[_geoip] = true
										add_rule_set(t)
										table.insert(rule_set, t.tag)
									end
								end
							elseif w:find("rule-set:", 1, true) == 1 or w:find("rs:") == 1 then
								w = w:sub(w:find(":") + 1, #w)
								local t = parse_rule_set(w, true)
								if t then
									add_rule_set(t)
									table.insert(rule_set, t.tag)
								end
							else
								table.insert(ip_cidr, w)
							end
						end)

						rule.ip_is_private = is_private and true or nil
						rule.ip_cidr = #ip_cidr > 0 and ip_cidr or nil
					end

					rule.rule_set = #rule_set > 0 and rule_set or nil --适配srs
					-- 空的入口列表会匹配所有入口。规则限定的入口在本实例中不存在时不输出；反选的规则除外，它本来就匹配其他入口
					if inboundTag and #inboundTag == 0 and e.invert ~= "1" then return end
					if not (has_domain_match or rule.ip_cidr or rule.ip_is_private or rule.rule_set or
						rule.network or rule.port or rule.port_range) then
						return
					end
					rule.invert = e.invert == "1" and true or nil

					if ipv6_wireguard_tags[outboundTag] and has_domain_match then
						-- 纯 IPv6 WireGuard 出口先按 IPv6 解析目标域名。
						local resolve_rule = api.clone(rule)
						resolve_rule.action = "resolve"
						resolve_rule.strategy = "ipv6_only"
						-- 走链路的规则只能用它自己的远程 DNS；没有 DNS 参数的进程没有远程 DNS
						resolve_rule.server = not (dns_listen_port or chain_dns) and "direct" or is_chained and e[".name"] or "remote"
						resolve_rule.outbound = nil
						table.insert(rules, resolve_rule)
						rule_names[resolve_rule] = e[".name"]
					end
					table.insert(rules, rule)
					rule_names[rule] = e[".name"]
				end
			end)

			-- Reject QUIC or UDP/443 traffic when sniffing did not resolve a domain.
			-- Keep this after user shunt rules and before the GFW direct fallback.
			table.insert(rules, {
				type = "logical",
				mode = "and",
				rules = {
					{
						type = "logical",
						mode = "or",
						rules = {
							{ network = { "udp" }, port = { 443 } },
							{ protocol = { "quic" } }
						}
					},
					{
						domain_regex = { ".+" },
						invert = true
					}
				},
				action = "reject"
			})

			if use_gfw_list == "1" and chn_list == "0" then  -- GFW 模式下使用分流节点时添加兜底规则
				table.insert(rules, {
					action = "route",
					port_range = { "0:65535" },
					outbound = "direct"
				})
			end
		else
			COMMON.default_outbound_tag = node and gen_outbound_get_tag(flag, node, nil, {
				fragment = singbox_settings.fragment == "1" or nil,
				record_fragment = singbox_settings.record_fragment == "1" or nil,
				as_front = var["as_hop"] == "1" or nil,
			})
			-- 没有出口时核心会用第一个出站直连，因此要明确阻断
			if not COMMON.default_outbound_tag then
				api.log(2, api.i18n.translatef(node and "Node [%s] is blocked: it has no available outbound." or "Node [%s] is blocked: it no longer exists.", node and node.remarks or api.get_lost_remarks(node_id)))
				COMMON.default_outbound_tag = "block"
			end
		end

		local is_ready
		COMMON.download_tag, is_ready = get_download_tag()
		if (next(GEO_VAR.SITE_TAGS) or next(GEO_VAR.IP_TAGS)) and not NO_RUN then
			convert_geofile() -- geo 规则先转换成本地规则集
		end
		replace_rule_sets(is_ready or not (chain_used or version_ge_1_14_0), COMMON.download_tag and version_ge_1_14_0)

		for index, value in ipairs(rules) do
			table.insert(route.rules, rules[index])
		end
	end

	if COMMON.default_outbound_tag then
		route.final = COMMON.default_outbound_tag
	end

	if dns_listen_port or chain_dns then
		dns = {
			servers = {},
			rules = {},
			disable_cache = (dns_cache and dns_cache == "0") and true or false,
			disable_expire = false, --禁用 DNS 缓存过期。
			independent_cache = false, --使每个 DNS 服务器的缓存独立，以满足特殊目的。如果启用，将轻微降低性能。
			reverse_mapping = true, --在响应 DNS 查询后存储 IP 地址的反向映射以为路由目的提供域名。
		}

		local default_outTag = COMMON.default_outbound_tag

		if dns_socks_address and dns_socks_port then
			default_outTag = "dns_socks_out"
			table.insert(outbounds, 1, {
				type = "socks",
				tag = default_outTag,
				server = dns_socks_address,
				server_port = tonumber(dns_socks_port)
			})
		end

		remote_strategy = "prefer_ipv6"
		if remote_dns_query_strategy == "UseIPv4" then
			remote_strategy = "ipv4_only"
		elseif remote_dns_query_strategy == "UseIPv6" then
			remote_strategy = "ipv6_only"
		end

		local remote_server = {
			tag = "remote",
			domain_resolver = "direct",
			detour = default_outTag,
		}

		if remote_dns_udp_server then
			local server_port = tonumber(remote_dns_udp_port) or 53
			remote_server.type = "udp"
			remote_server.server = remote_dns_udp_server
			remote_server.server_port = server_port
			if remote_dns_quic then
				remote_server.type = "quic"
				remote_server.server_port = tonumber(remote_dns_udp_port) or 853
			end
		elseif remote_dns_tcp_server then
			local server_port = tonumber(remote_dns_tcp_port) or 53
			remote_server.type = "tcp"
			remote_server.server = remote_dns_tcp_server
			remote_server.server_port = server_port
			if remote_dns_tls then
				remote_server.type = "tls"
				remote_server.server_port = tonumber(remote_dns_tcp_port) or 853
			end
		elseif remote_dns_doh then
			local _a = api.parseDoH(remote_dns_doh)
			if _a then
				remote_server.type = "https"
				if remote_dns_http3 then
					remote_server.type = "h3"
				end
				remote_server.server = _a.hostname
				remote_server.server_port = _a.port or 443
				remote_server.path = _a.pathname or ""

				if api.datatypes.hostname(_a.hostname) then
					if _a.hostip then
						if not hosts_predefined then hosts_predefined = {} end
						hosts_predefined[_a.hostname] = _a.hostip
						remote_server_domain_resolver = "hosts"
					else
						GLOBAL.DNS_HOSTNAME[_a.hostname] = true
						remote_server_domain_resolver = "direct"
					end
				end
			end
		end

		if api.is_local_ip(remote_server.server) then  --dns为本地ip，不走代理
			remote_server.detour = "direct"
		end

		if remote_server_domain_resolver then
			remote_server.domain_resolver = remote_server_domain_resolver
		end

		table.insert(dns.servers, remote_server)

		fakedns_tag = "remote_fakeip"
		if remote_dns_fake or inner_fakedns == "1" then
			table.insert(dns.servers, {
				tag = fakedns_tag,
				type = "fakeip",
				inet4_range = "198.18.0.0/16",
				inet6_range = "2001:2::/48",
			})

			if not experimental then
				experimental = {}
			end
			experimental.cache_file = {
				enabled = true,
				store_fakeip = true,
				path = api.CACHE_PATH .. "/singbox_" .. flag .. ".db"
			}
		end

		if direct_dns_udp_server or direct_dns_tcp_server then
			local domain = {}
			local nodes_domain_text = sys.exec([[uci show passwall | sed -n "s/.*\.address='\([^']*\)'/\1/p" | sort -u]])
			string.gsub(nodes_domain_text, '[^' .. "\r\n" .. ']+', function(w)
				w = (w or ""):lower()
				if not api.vps_domain_exclude(w) and api.datatypes.hostname(w) and not GLOBAL.VPS_EXCLUDE[w] then
					table.insert(domain, w)
				end
			end)
			if #domain > 0 then
				table.insert(dns_domain_rules, 1, {
					outboundTag = "direct",
					domain = domain
				})
			end

			direct_strategy = "prefer_ipv6"
			if direct_dns_query_strategy == "UseIPv4" then
				direct_strategy = "ipv4_only"
			elseif direct_dns_query_strategy == "UseIPv6" then
				direct_strategy = "ipv6_only"
			end

			local direct_dns_server, port, type
			if direct_dns_udp_server then
				port = tonumber(direct_dns_port) or 53
				direct_dns_server = direct_dns_udp_server
				type = "udp"
			elseif direct_dns_tcp_server then
				port = tonumber(direct_dns_port) or 53
				direct_dns_server = direct_dns_tcp_server
				type = "tcp"
			end

			table.insert(dns.servers, {
				tag = "direct",
				type = type,
				server = direct_dns_server,
				server_port = port,
				detour = "direct",
			})
		else
			table.insert(dns.servers, { type = "local", tag = "direct" })
		end

		local default_dns_flag = "remote"
		if dns_socks_address and dns_socks_port then
		else
			if node_id and (redir_port or chain_dns) then
				local node = get_node_by_id(node_id)
				if node and node.protocol == "_shunt" and COMMON.default_outbound_tag == "direct" then
					default_dns_flag = "direct"
				end
			else default_dns_flag = "direct"
			end
		end
		dns.final = default_dns_flag
		dns.strategy = "prefer_ipv6"

		-- 复制一条规则，只用于指定类型的查询。反选作用于规则的全部条件，因此查询类型要放在它外面
		local function clone_for_query_type(rule, query_type)
			rule = api.clone(rule)
			if not rule.invert then
				rule.query_type = query_type
				return rule
			end
			local match = {}
			for _, key in ipairs({"domain", "domain_suffix", "domain_keyword", "domain_regex", "rule_set", "invert"}) do
				match[key], rule[key] = rule[key], nil
			end
			rule.type = "logical"
			rule.mode = "and"
			rule.rules = { { query_type = query_type }, match }
			return rule
		end

		--按分流顺序DNS
		if dns_domain_rules and #dns_domain_rules > 0 then
			for index, value in ipairs(dns_domain_rules) do
				if value.outboundTag and (value.domain or value.domain_suffix or value.domain_keyword or value.domain_regex or value.rule_set) then
					local dns_rule = {
						action = "route",
						server = value.outboundTag,
						domain = (value.domain and #value.domain > 0) and value.domain or nil,
						domain_suffix = (value.domain_suffix and #value.domain_suffix > 0) and value.domain_suffix or nil,
						domain_keyword = (value.domain_keyword and #value.domain_keyword > 0) and value.domain_keyword or nil,
						domain_regex = (value.domain_regex and #value.domain_regex > 0) and value.domain_regex or nil,
						rule_set = (value.rule_set and #value.rule_set > 0) and value.rule_set or nil,  --适配srs
						disable_cache = false,
						invert = value.invert,
					}
					if value.outboundTag == "block" then
						dns_rule.action = "predefined"
						dns_rule.rcode = "NOERROR"
						dns_rule.server = nil
						dns_rule.disable_cache = nil
					end
					if value.outboundTag == "direct" then
						local block_rule
						if direct_strategy == "ipv4_only" then
							block_rule = clone_for_query_type(dns_rule, { "AAAA" })
						elseif direct_strategy == "ipv6_only" then
							block_rule = clone_for_query_type(dns_rule, { "A" })
						end
						if block_rule then
							block_rule.action = "predefined"
							block_rule.rcode = "NOERROR"
							block_rule.disable_cache = nil
							block_rule.server = nil
							table.insert(dns.rules, block_rule)
						end
					end
					if value.outboundTag ~= "block" and value.outboundTag ~= "direct" then
						dns_rule.server = "remote"
						dns_rule.rewrite_ttl = tonumber(remote_rewrite_ttl)
						if true then
							local block_rule
							if remote_strategy == "ipv4_only" then
								block_rule = clone_for_query_type(dns_rule, { "AAAA" })
							elseif remote_strategy == "ipv6_only" then
								block_rule = clone_for_query_type(dns_rule, { "A" })
							end
							if block_rule then
								block_rule.action = "predefined"
								block_rule.rcode = "NOERROR"
								block_rule.disable_cache = nil
								block_rule.server = nil
								block_rule.rewrite_ttl = nil
								table.insert(dns.rules, block_rule)
							end
						end
						dns_rule.client_subnet = remote_dns_client_ip
						local ipv4_remote_dns = remote_server.server and api.is_ip(remote_server.server) and not api.is_ipv6(remote_server.server)
						local is_unreachable = ipv6_wireguard_tags[value.outboundTag] and ipv4_remote_dns
						if is_unreachable and value.is_chained then
							api.log(2, api.i18n.translatef("Shunt rule [%s]: its node only has an IPv6 address and cannot reach the IPv4 remote DNS, so its domain names cannot be resolved. Use an IPv6 remote DNS.", api.uci_get_c(value.shunt_tag, "remarks") or value.shunt_tag))
						end
						if value.outboundTag ~= COMMON.default_outbound_tag and (remote_server.address or remote_server.server) and (not is_unreachable or value.is_chained) then
							local remote_dns_server = api.clone(remote_server)
							remote_dns_server.tag = value.shunt_tag
							local is_local = (remote_server.address and api.is_local_ip(remote_server.address)) or
									(remote_server.server and api.is_local_ip(remote_server.server))  --dns为本地ip，不走代理
							remote_dns_server.detour = is_local and "direct" or value.outboundTag
							table.insert(dns.servers, remote_dns_server)
							dns_rule.server = remote_dns_server.tag
						end
						if value.fakedns then
							local fakedns_dns_rule = clone_for_query_type(dns_rule, remote_strategy == "ipv4_only" and { "A" } or remote_strategy == "ipv6_only" and { "AAAA" } or { "A", "AAAA" })
							fakedns_dns_rule.server = fakedns_tag
							fakedns_dns_rule.rewrite_ttl = 1
							fakedns_dns_rule.disable_cache = true
							fakedns_dns_rule.client_subnet = nil
							table.insert(dns.rules, fakedns_dns_rule)
						end
					end
					table.insert(dns.rules, dns_rule)
				end
			end
		end
		if default_dns_flag == "remote" then
			local block_rule
			local dns_rule_query_type = { "A", "AAAA" }
			if remote_strategy == "ipv4_only" then
				block_rule = {
					query_type = { "AAAA" },
					action = "predefined",
					rcode = "NOERROR"
				}
				dns_rule_query_type = { "A" }
			elseif remote_strategy == "ipv6_only" then
				block_rule = {
					query_type = { "A" },
					action = "predefined",
					rcode = "NOERROR"
				}
				dns_rule_query_type = { "AAAA" }
			end
			if block_rule then
				table.insert(dns.rules, block_rule)
			end
			if remote_dns_fake then
				-- When default is not direct and enable fakedns, default DNS use FakeDNS.
				local fakedns_dns_rule = {
					query_type = dns_rule_query_type,
					server = fakedns_tag,
					disable_cache = true,
					rewrite_ttl = 1
				}
				table.insert(dns.rules, fakedns_dns_rule)
			end
			local remote_dns_rule = {
				server = "remote",
				disable_cache = true,
				rewrite_ttl = tonumber(remote_rewrite_ttl)
			}
			table.insert(dns.rules, remote_dns_rule)
		end
		if remote_server.detour == "block" then
			-- 默认节点被阻断：用空的 hosts 服务器代替远程 DNS，不建立任何连接
			for key in pairs(remote_server) do remote_server[key] = nil end
			remote_server.tag = "remote"
			remote_server.type = "hosts"
			remote_server.predefined = { ["blocked.invalid"] = "127.0.0.1" }
		end
		if dns_listen_port then
			local dns_in_inbound = {
				type = "direct",
				tag = "dns-in",
				listen = "127.0.0.1",
				listen_port = tonumber(dns_listen_port),
			}
			table.insert(inbounds, dns_in_inbound)
			table.insert(route.rules, {
				action = "sniff",
				inbound = dns_in_inbound.tag
			})
			table.insert(route.rules, 1, {
				action = "hijack-dns",
				inbound = dns_in_inbound.tag
			})
		end
	end

	if not dns then
		dns = {
			servers = {{
				type = "local",
				tag = "direct"
			}}
		}
	end

	route.default_domain_resolver = {
		server = "direct"
	}

	add_node_dns(dns)
	add_ech_dns(dns, outbounds)

	table.insert(dns.servers, {
		tag = "hosts",
		type = "hosts",
		predefined = (hosts_predefined and next(hosts_predefined) ~= nil) and hosts_predefined or nil
	})
	if not version_ge_1_14_0 then
		table.insert(dns.rules, 1, {
			ip_accept_any = true,
			server = "hosts"
		})
	else
		table.insert(dns.rules, 1, {
			preferred_by = "hosts",
			action = "route",
			server = "hosts"
		})
	end

	-- 规则集同时含有域名和 IP 时，核心会把每个域名都先交给这条规则的 DNS 查询，再核对结果中的 IP：走链路的域名会被直连 DNS 查询，
	-- 阻断规则则匹配全部域名。1.14 起只要有规则限定了 query_type 就只比较域名
	local has_rule_set, has_query_type
	for _, rule in ipairs(dns.rules) do
		for _, match in ipairs(rule.rules or { rule }) do
			has_rule_set = has_rule_set or match.rule_set ~= nil
			has_query_type = has_query_type or match.query_type ~= nil
		end
	end
	if has_rule_set and not (has_query_type and version_ge_1_14_0) then
		if chain_used and version_ge_1_14_0 then
			table.insert(dns.rules, { query_type = { "A", "AAAA" }, action = "route", server = dns.final }) -- 与默认的 DNS 相同
		else
			-- 改为把规则集中的 IP 与来源地址比较。来源是路由器自己，规则集含有 127.0.0.0/8 时会匹配全部域名，所以只在没有其他办法时使用
			for _, rule in ipairs(dns.rules) do
				for _, match in ipairs((chain_used or rule.action == "predefined") and (rule.rules or { rule }) or {}) do
					if match.rule_set then match.rule_set_ip_cidr_match_source = true end
				end
			end
		end
	end

	if COMMON.default_outbound_tag == "block" then
		route.final = nil
		table.insert(route.rules, {
			action = "reject"
		})
	end

	if next(rule_set_table) then
		route.rule_set = {}
		for k, v in pairs(rule_set_table) do
			-- 1.14 之前没有单独的 HTTP 客户端，不指定出口时使用第一个出站
			if chain_used and v.type == "remote" and not version_ge_1_14_0 then v.download_detour = COMMON.download_tag end
			table.insert(route.rule_set, v)
		end
	end

	local http_clients
	if outbounds then
		http_clients = {
			{
				tag = "remote_http_client",
				detour = COMMON.download_tag
			},
			{
				tag = "direct_http_client",
				detour = "direct"
			}
		}
	end

	if inbounds or outbounds then
		local config = {
			log = {
				disabled = log == "0" and true or false,
				level = get_log_level(loglevel),
				timestamp = true,
				output = logfile,
			},
			-- DNS
			dns = dns,
			-- 传入连接
			inbounds = inbounds,
			-- 传出连接
			outbounds = outbounds,
			-- 路由
			route = route,
			-- 实验性
			experimental = experimental,
			-- HTTP Client
			http_clients = version_ge_1_14_0 and http_clients or nil,
		}
		table.insert(outbounds, {
			type = "direct",
			tag = "direct",
			routing_mark = 255,
		})
		for index, value in ipairs(config.outbounds) do
			if not value["_flag_proxy_tag"] and not value.detour and value["_id"] and value.server and (value.server_port or value.server_ports) and not NO_RUN then
				sys.call(string.format("echo '%s' >> %s", value["_id"], api.TMP_PATH .. "/direct_node_list"))
			end
			if not value.detour and not value.bind_interface and value.server then
				value.detour = "direct"
			end
			if value.server and not api.datatypes.hostname(value.server) and not value.realm
				and value.domain_resolver and value.domain_resolver.server ~= ECH_DNS_TAG then
				value.domain_resolver = nil
			end
			for k, v in pairs(config.outbounds[index]) do
				if k:find("_") == 1 then
					config.outbounds[index][k] = nil
				end
			end
		end
		move_endpoints(config)
		return jsonc.stringify(config, 1)
	end
end

function gen_proto_config(var)
	local local_socks_address = var["local_socks_address"] or "0.0.0.0"
	local local_socks_port = var["local_socks_port"]
	local local_socks_username = var["local_socks_username"]
	local local_socks_password = var["local_socks_password"]
	local local_http_address = var["local_http_address"] or "0.0.0.0"
	local local_http_port = var["local_http_port"]
	local local_http_username = var["local_http_username"]
	local local_http_password = var["local_http_password"]
	local server_proto = var["server_proto"]
	local server_address = var["server_address"]
	local server_port = var["server_port"]
	local server_username = var["server_username"]
	local server_password = var["server_password"]

	local inbounds = {}
	local outbounds = {}

	if local_socks_address and local_socks_port then
		local inbound = {
			type = "socks",
			tag = "socks-in",
			listen = local_socks_address,
			listen_port = tonumber(local_socks_port),
		}
		if local_socks_username and local_socks_password and local_socks_username ~= "" and local_socks_password ~= "" then
			inbound.users = {
				{
					username = local_socks_username,
					password = local_socks_password
				}
			}
		end
		table.insert(inbounds, inbound)
	end

	if local_http_address and local_http_port then
		local inbound = {
			type = "http",
			tag = "http-in",
			tls = nil,
			listen = local_http_address,
			listen_port = tonumber(local_http_port),
		}
		if local_http_username and local_http_password and local_http_username ~= "" and local_http_password ~= "" then
			inbound.users = {
				{
					username = local_http_username,
					password = local_http_password
				}
			}
		end
		table.insert(inbounds, inbound)
	end

	if server_proto ~= "nil" and server_address ~= "nil" and server_port ~= "nil" then
		local outbound = {
			type = server_proto,
			tag = "out",
			server = server_address,
			server_port = tonumber(server_port),
			username = (server_username and server_password) and server_username or nil,
			password = (server_username and server_password) and server_password or nil,
		}
		if outbound then table.insert(outbounds, outbound) end
	end

	local config = {
		log = {
			disabled = true,
			level = "warn",
			timestamp = true,
		},
		-- 传入连接
		inbounds = inbounds,
		-- 传出连接
		outbounds = outbounds,
	}
	return jsonc.stringify(config, 1)
end

_G.gen_config = gen_config
_G.gen_proto_config = gen_proto_config
_G.geo_convert_srs = geo_convert_srs

if arg[1] then
	local func =_G[arg[1]]
	if func then
		local var = nil
		if arg[2] then
			var = jsonc.parse(arg[2])
		end
		print(func(var))
	end
end
