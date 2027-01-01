module("luci.passwall.api", package.seeall)
appname = "passwall"
c_config = "passwall"
s_config = "passwall_server"
local com = require "luci.passwall.com"
nixio = require "nixio"
require "nixio.util"
fs = require "nixio.fs"
sys = require "luci.sys"
uci = require "luci.model.uci".cursor()
util = require "luci.util"
datatypes = require "luci.cbi.datatypes"
jsonc = require "luci.jsonc"
i18n = require "luci.i18n"
chain = require "luci.passwall.chain"

curl_args = { "-skfL", "--connect-timeout 3", "--retry 3", "-H 'Accept: */*'" }
DIRECT_GID = 9911
OPENWRT_ARCH = nil
DISTRIB_ARCH = nil
OPENWRT_BOARD = nil

LOCK_PREFIX = "/var/lock/" .. c_config
LOG_FILE = "/tmp/log/" .. c_config .. ".log"
TMP_PATH = "/tmp/etc/" .. c_config
CACHE_PATH = TMP_PATH .. "_tmp"
S_TMP_PATH = "/tmp/etc/" .. s_config
TMP_IFACE_PATH = TMP_PATH .. "/iface"

local lang = uci:get("luci", "main", "lang") or "auto"
if lang == "auto" then
	local auto_lang = uci:get(c_config, "@global[0]", "auto_lang")
	if auto_lang then lang = auto_lang end
end
if lang == "auto" then
	lang = i18n.default
	for k in util.kspairs(uci:get_all("luci", "languages") or {}) do
		if k:sub(1, 1) ~= "." and k ~= "en" then
			lang = k
			break
		end
	end
end
i18n.setlanguage(lang)

function echolog(...)
	local result = table.concat({...}, " ")
	local f, err = io.open(LOG_FILE, "a")
	if f and err == nil then
		f:write(result .. "\n")
		f:close()
	end
end

function echolog_date(...)
	local result = os.date("%Y-%m-%d %H:%M:%S: ") .. table.concat({...}, " ")
	echolog(result)
end

function format_log(level, ...)
	local prefix = level > 0 and (string.rep("  ", level) .. "- ") or ""
	return prefix .. table.concat({...}, " ")
end

function log(level, ...)
	echolog_date(format_log(level, ...))
end

function is_old_uci()
	return sys.call("grep -E 'require[ \t]*\"uci\"' /usr/lib/lua/luci/model/uci.lua >/dev/null 2>&1") == 0
end

function uci_del(config, section, option)
	if option then
		return uci:delete(config, section, option)
	else
		return uci:delete(config, section)
	end
end

function uci_get(config, section, option)
	if not section then
		return uci:get_all(config)
	elseif option then
		return uci:get(config, section, option) or nil
	else
		return uci:get_all(config, section)
	end
end

function uci_set(config, section, option, value)
	if type(value) == "number" then
		value = value .. ""
	end
	if #value > 0 then
		if option then
			if type(value) == "table" then
				return uci:set_list(config, section, option, value)
			else
				return uci:set(config, section, option, value)
			end
		else
			return uci:set(config, section, value)
		end
	else
		return uci_del(config, section, option)
	end
end

function uci_del_c(section, option)
	return uci_del(c_config, section, option)
end

function uci_foreach_c(stype, func)
	uci:foreach(c_config, stype, func)
end

function uci_get_c(section, option)
	return uci_get(c_config, section, option)
end

function uci_set_c(section, option, value)
	return uci_set(c_config, section, option, value)
end

function uci_save_c(commit, apply)
	return uci_save(uci, c_config, commit, apply)
end

function uci_del_s(section, option)
	return uci_del(s_config, section, option)
end

function uci_foreach_s(stype, func)
	uci:foreach(s_config, stype, func)
end

function uci_get_s(section, option)
	return uci_get(s_config, section, option)
end

function uci_set_s(section, option, value)
	return uci_set(s_config, section, option, value)
end

function uci_save_s(commit, apply)
	return uci_save(uci, s_config, commit, apply)
end

function uci_save(cursor, config, commit, apply)
	if not cursor then cursor = uci end
	if is_old_uci() then
		cursor:save(config)
		if commit then
			cursor:commit(config)
			if apply then
				sys.call("/etc/init.d/" .. config .. " reload > /dev/null 2>&1 &")
			end
		end
	else
		commit = true
		if commit then
			if apply then
				cursor:commit(config)
			else
				sh_uci_commit(config)
			end
		end
	end
end

-- 值可能来自页面或订阅，整个参数加引号，原样交给 uci
local function sh_uci(action, config, section, option, val)
	local name = config .. "." .. section .. "." .. option
	return exec_call("uci -q " .. action .. " " .. util.shellquote(val and (name .. "=" .. val) or name))
end

function sh_uci_get(config, section, option)
	local _, val = sh_uci("get", config, section, option)
	return val
end

function sh_uci_set(config, section, option, val, commit)
	sh_uci("set", config, section, option, val)
	if commit then sh_uci_commit(config) end
end

function sh_uci_del(config, section, option, commit)
	sh_uci("delete", config, section, option)
	if commit then sh_uci_commit(config) end
end

function sh_uci_add_list(config, section, option, val, commit)
	sh_uci("del_list", config, section, option, val)
	sh_uci("add_list", config, section, option, val)
	if commit then sh_uci_commit(config) end
end

function sh_uci_commit(config)
	exec_call(string.format("uci -q commit %s", config))
end

-- utils.sh 用 eval 读写变量，变量名含有其他字符时会被当成命令
local function is_cache_key(key)
	return type(key) == "string" and key:match("^[%w_]+$") ~= nil
end

function del_cache_var(key)
	if not is_cache_key(key) then return end
	sys.call(string.format(". /usr/share/passwall/utils.sh ; del_cache_var %s", key))
end

function set_cache_var(key, val)
	if not is_cache_key(key) then return end
	sys.call(string.format(". /usr/share/passwall/utils.sh ; set_cache_var %s %s", key, util.shellquote(tostring(val))))
end

function get_cache_var(key)
	if not is_cache_key(key) then return end
	local val = sys.exec(string.format(". /usr/share/passwall/utils.sh ; echo -n $(get_cache_var %s)", key))
	if val == "" then val = nil end
	return val
end

function get_new_port(start_port, protocol)
	start_port = tonumber(start_port) or "auto"
	if protocol ~= "tcp" and protocol ~= "udp" then protocol = "tcp,udp" end
	local cmd_format = ". /usr/share/passwall/utils.sh ; echo -n $(get_new_port %s %s)"
	return tonumber(sys.exec(string.format(cmd_format, util.shellquote(tostring(start_port)), util.shellquote(protocol))))
end

function exec_call(cmd)
	math.randomseed(os.time())
	local tag = "\x01__RC__" .. tostring(math.random(100000, 999999)) .. "\x01"
	local f = io.popen('(' .. cmd .. ') 2>&1; printf "\\n' .. tag .. '%d" "$?"')
	local out = f:read("*a") or ""
	f:close()
	local rc = out:match(tag .. "(%d+)%s*$")
	if not rc then
		return 255, trim(out)
	end
	out = out:gsub("\n?" .. tag .. "%d+%s*$", "")
	return tonumber(rc), trim(out)
end

function exec_call_as_gid(cmd, gid)
	local reader, writer = nixio.pipe()
	if not reader then return 255, "Unable to create command pipe" end
	local pid = nixio.fork()
	if not pid then
		reader:close()
		writer:close()
		return 255, "Unable to fork command"
	elseif pid == 0 then
		reader:close()
		nixio.dup(writer, nixio.stdout)
		nixio.dup(writer, nixio.stderr)
		writer:close()
		if not nixio.setgid(gid) then os.exit(1) end
		nixio.exec("/bin/sh", "-c", cmd)
		os.exit(127)
	end
	writer:close()
	local out = reader:readall() or ""
	reader:close()
	local _, status, code = nixio.waitpid(pid)
	return status == "exited" and code or 255, trim(out)
end

function exec_call_as_direct(cmd)
	return exec_call_as_gid(cmd, DIRECT_GID)
end

-- is_binary：解码的是密钥、指纹等二进制内容，保留其中值为 0 的字节
function base64Decode(text, is_binary)
	if type(text) ~= "string" then return "" end
	local encoded = text:gsub("%z", ""):gsub("%c", ""):gsub("_", "/"):gsub("-", "+"):gsub("=+$", "")
	if encoded == "" then return text end
	if not encoded:match("^[A-Za-z0-9+/]*$") then return text end
	local mod4 = #encoded % 4
	if mod4 == 1 then return text end
	local padded = encoded .. string.rep("=", (4 - mod4) % 4)
	local result = nixio.bin.b64decode(padded)
	if not result then return text end
	-- Verify that the normalized input is canonical Base64.
	local reencoded = nixio.bin.b64encode(result):gsub("=+$", "")
	if reencoded ~= encoded then return text end
	return is_binary and result or (result:gsub("%z", ""))
end

function base64Encode(text)
	if not text then return nil end
	return nixio.bin.b64encode(text)
end

function UrlEncode(szText)
	if type(szText) ~= "string" then return "" end
	return (szText:gsub("([^%w%-_%.%~])", function(c)
		return string.format("%%%02X", string.byte(c))
	end))
end

function UrlDecode(szText)
	if type(szText) ~= "string" then return "" end
	return szText and szText:gsub("%+", " "):gsub("%%(%x%x)", function(h)
		return string.char(tonumber(h, 16))
	end) or nil
end

-- 计算文件 MD5
function md5_file(path)
	if type(path) ~= "string" then return "" end
	local quoted = "'" .. path:gsub("'", "'\\''") .. "'"
	local out = sys.exec("md5sum " .. quoted)
	if not out then return "" end
	return out:sub(1, 32)
end

-- 计算字符串 MD5
function md5_string(str)
	if type(str) ~= "string" then return "" end
	local path = trim(sys.exec("mktemp /tmp/md5.XXXXXX") or "")
	if path == "" then return "" end
	local md5 = fs.writefile(path, str) == #str and md5_file(path) or ""
	fs.unlink(path)
	return md5
end

-- 校验文件 SHA256
function verify_sha256(file, digest)
	if type(digest) ~= "string" then return false end
	local expected = digest:match("^sha256:(%x+)$")
	if not expected or #expected ~= 64 then return false end
	local code, output = exec_call("sha256sum " .. util.shellquote(file))
	local actual = output:match("^(%x+)%s")
	return code == 0 and actual ~= nil and actual:lower() == expected:lower()
end

--提取URL中的域名和端口(no ip)
function get_domain_port_from_url(url)
	local scheme, domain, port = string.match(url, "^(https?)://([%w%.%-]+):?(%d*)")
	if not domain then
		scheme, domain, port = string.match(url, "^(https?)://(%b[])([^:/]*)/?")
	end
	if not domain then return nil, nil end
	if domain:sub(1, 1) == "[" then domain = domain:sub(2, -2) end
	port = port ~= "" and tonumber(port) or (scheme == "https" and 443 or 80)
	if datatypes.ipaddr(domain) or datatypes.ip6addr(domain) then return nil, nil end
	return domain, port
end

function resolve_domain(domain, dns)
	dns = dns or get_cache_var("LOCAL_DNS") or "223.5.5.5"
	local address, port = dns:match("^(.-)#(%d+)$")
	if not address then address, port = dns:match("^%[(.-)%]:(%d+)$") end
	if not address then address, port = dns:match("^([^:]+):(%d+)$") end
	address = (address or dns):gsub("^%[(.-)%]$", "%1")
	port = port or "53"
	local server = datatypes.ip6addr(address) and ("[" .. address .. "]") or address
	local dns_servers = {server .. ":" .. port, address .. "#" .. port, "223.5.5.5"}
	local version = sys.exec("LC_ALL=C busybox nslookup -v 2>&1"):match("BusyBox v(%d+%.%d+%.%d+)")
	if version and compare_versions(version, "<", "1.35.0") then
		dns_servers[1], dns_servers[2] = dns_servers[2], dns_servers[1]
	end
	local rc, result
	for _, dns_server in ipairs(dns_servers) do
		rc, result = exec_call_as_direct("LC_ALL=C busybox nslookup " .. util.shellquote(domain) .. " " .. util.shellquote(dns_server))
		local ips, seen, answer = {}, {}, false
		for line in result:gmatch("[^\r\n]+") do
			if line:match("^%s*Name:") then answer = true end
			local ip = answer and line:match("^%s*Address%s*%d*:%s*(%S+)")
			if ip and (datatypes.ip4addr(ip) or datatypes.ip6addr(ip)) and not seen[ip] then
				ips[#ips + 1] = ip
				seen[ip] = true
			end
		end
		if #ips > 0 then return ips end
	end
	return nil, result, rc
end

function curl_base(url, file, args, direct)
	if not args then args = {} end
	if file then
		args[#args + 1] = "-o " .. util.shellquote(file)
	end
	local cmd = string.format("curl %s %s", table_join(args), util.shellquote(url))
	if direct then return exec_call_as_direct(cmd) end
	return exec_call(cmd)
end

function curl_proxy(url, file, args)
	--使用代理
	local socks_server = get_cache_var("GLOBAL_SOCKS_server")
	if socks_server and socks_server ~= "" then
		if not args then args = {} end
		local tmp_args = clone(args)
		tmp_args[#tmp_args + 1] = "-x " .. util.shellquote("socks5h://" .. socks_server)
		return curl_base(url, file, tmp_args)
	end
	return nil, nil
end

function curl_logic(url, file, args)
	local return_code, result = curl_proxy(url, file, args)
	if not return_code or return_code ~= 0 then
		return_code, result = curl_direct(url, file, args)
	end
	return return_code, result
end

function curl_direct(url, file, args)
	if get_cache_var("ENABLED_DEFAULT_ACL") ~= "1" and get_cache_var("ENABLED_ACLS") ~= "1" then
		return curl_base(url, file, args)
	end
	local tmp_args = clone(args or {})
	tmp_args[#tmp_args + 1] = "--noproxy '*'"
	local domain, port = get_domain_port_from_url(url)
	if domain then
		local ips, err = resolve_domain(domain)
		if not ips then return 6, err end
		for i, ip in ipairs(ips) do
			if datatypes.ip6addr(ip) then ips[i] = "[" .. ip .. "]" end
		end
		tmp_args[#tmp_args + 1] = "--resolve " .. util.shellquote(domain .. ":" .. port .. ":" .. table.concat(ips, ","))
	end
	return curl_base(url, file, tmp_args, true)
end

function curl_auto(url, file, args)
	if (uci_get_c("@global[0]", "localhost_proxy") or "1") == "1" then
		return curl_base(url, file, args)
	end
	return curl_logic(url, file, args)
end

-- 写进网页的文字。luci.util 里的同名函数在新版 LuCI 中已弃用，每次调用都会写一条警告
function pcdata(text)
	return require("luci.template.parser").pcdata(tostring(text))
end

-- 写进网页脚本的数据。名称里的 </script> 或 <!-- 会让后面的脚本失效，所以 < 用转义写法
function to_js(data)
	return (jsonc.stringify(data):gsub("<", "\\u003c"))
end

function url(...)
	local url = string.format("admin/services/%s", appname)
	local args = { ... }
	for i, v in pairs(args) do
		if v ~= "" then
			url = url .. "/" .. v
		end
	end
	return require "luci.dispatcher".build_url(url)
end

function trim(s)
	if type(s) ~= "string" then return "" end
	local i, j = 1, #s
	while i <= j and s:byte(i) <= 32 do i = i + 1 end
	while j >= i and s:byte(j) <= 32 do j = j - 1 end
	if i > j then return "" end
	return s:sub(i, j)
end

-- 分割字符串
function split(full, sep)
	if full then
		full = full:gsub("%z", "") -- 这里不是很清楚 有时候结尾带个\0
		local off, result = 1, {}
		while true do
			local nStart, nEnd = full:find(sep, off)
			if not nEnd then
				local res = string.sub(full, off, string.len(full))
				if #res > 0 then -- 过滤掉 \0
					table.insert(result, res)
				end
				break
			else
				table.insert(result, string.sub(full, off, nStart - 1))
				off = nEnd + 1
			end
		end
		return result
	end
	return {}
end

function is_exist(table, value)
	for index, k in ipairs(table) do
		if k == value then
			return true
		end
	end
	return false
end

function repeat_exist(table, value)
	local count = 0
	for index, k in ipairs(table) do
		if k:find("-") and k == value then
			count = count + 1
		end
	end
	if count > 1 then
		return true
	end
	return false
end

-- 路径里只有 * 是通配符，其他字符原样处理
function remove(...)
	for i = 1, select("#", ...) do
		local value = select(i, ...)
		if type(value) == "string" and #value > 0 and value ~= "/" then
			sys.call("rm -rf -- " .. util.shellquote(value):gsub("%*", "'*'"))
		end
	end
end

function is_install(package)
	if package and #package > 0 then
		local file_path = "/usr/lib/opkg/info"
		local file_ext = ".control"
		local has = sys.call("[ -d " .. file_path .. " ]")
		if has ~= 0 then
			file_path = "/lib/apk/packages"
			file_ext = ".list"
		end
		return sys.call("[ -s " .. util.shellquote(file_path .. "/" .. package .. file_ext) .. " ]") == 0
	end
	return false
end

function get_args(arg)
	local var = {}
	for i, arg_k in pairs(arg) do
		if i > 0 then
			local v = arg[i + 1]
			if v then
				if repeat_exist(arg, v) == false then
					var[arg_k] = v
				end
			end
		end
	end
	return var
end

function get_function_args(arg)
	local var = nil
	if arg and #arg > 1 then
		local param = {}
		for i = 2, #arg do
			param[#param + 1] = arg[i]
		end
		var = get_args(param)
	end
	return var
end

function strToTable(str)
	if str == nil or type(str) ~= "string" then
		return {}
	end

	return loadstring("return " .. str)()
end

function is_json(str)
	if str and jsonc.parse(str) then
		return true
	end
	return false
end
datatypes.json = is_json

function is_timehhmm(str)
	local hour, minute = string.match(str, "^(%d?%d):(%d%d)$")
	if hour and minute then
		hour = tonumber(hour)
		minute = tonumber(minute)
		if hour >= 0 and hour <= 23 and minute >= 0 and minute <= 59 then
			return true
		end
	end
	return false
end
datatypes.timehhmm = is_timehhmm

function is_uuid(str)
	local pattern = "^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$"
	return string.match(str, pattern) ~= nil
end
datatypes.uuid = is_uuid

function is_normal_node(e)
	if e and e.type and e.protocol and (e.protocol == "_balancing" or e.protocol == "_shunt" or e.protocol == "_iface" or e.protocol == "_urltest") then
		return false
	end
	return true
end

function is_special_node(e)
	return is_normal_node(e) == false
end

-- 去掉包着整个地址的方括号。luci.ip 只读取前 93 个字符，更长的内容不会检查，因此直接排除
local function strip_brackets(val)
	val = val:match("^%[(.*)%]$") or val
	return #val <= 93 and val or ""
end

function is_ip(val)
	return datatypes.ipaddr(strip_brackets(trim(val):lower())) or false
end

function is_ipv6(val)
	return datatypes.ip6addr(strip_brackets(trim(val):lower())) or false
end

function is_local_ip(ip)
	ip = trim(ip):lower()
	ip = ip:gsub("^[%w%d]+://", "")   -- 去掉协议头
		:gsub("[/,].*$", "")       -- 去掉路径和逗号后面的解析结果
	ip = ip:match("^%[(.-)%]") or ip   -- 去掉IPv6方括号和后面的端口
	if not is_ip(ip) then
		ip = ip:gsub("[:#]%d+$", "")  -- 去掉端口
	end
	-- 域名也可能以 10. 或 fd 开头，当成本地地址会让远程 DNS 不走代理
	if not is_ip(ip) then return false end
	return ip:match("^127%.") or ip:match("^10%.") or
		ip:match("^172%.1[6-9]%.") or ip:match("^172%.2[0-9]%.") or
		ip:match("^172%.3[0-1]%.") or ip:match("^192%.168%.") or
		ip == "::1" or ip:match("^f[cd]") or ip:match("^fe[89ab]")
end

function is_ipv6addrport(val)
	local address, port = val:match("^%[(.-)%]:([0-9]+)$")
	if address and datatypes.ip6addr(strip_brackets(address)) and datatypes.port(port) then
		return true
	end
	return false
end

function get_ipv6_only(val)
	local result = ""
	local inner = strip_brackets(val)
	if datatypes.ip6addr(inner) then
		result = inner
	end
	return result
end

function get_ipv6_full(val)
	local result = ""
	if is_ipv6(val) then
		result = val
		if not val:match("%[.-%]") then
			result = "[" .. result .. "]"
		end
	end
	return result
end

function get_ip_type(val)
	if is_ipv6(val) then
		return "6"
	elseif datatypes.ip4addr(val) then
		return "4"
	end
	return ""
end

function is_mac(val)
	return datatypes.macaddr(val)
end

function ip_or_mac(val)
	if val then
		if get_ip_type(val) == "4" then
			return "ip"
		end
		if is_mac(val) then
			return "mac"
		end
	end
	return ""
end

function iprange(val)
	if val then
		local ipStart, ipEnd = val:match("^([^/]+)-([^/]+)$")
		if (ipStart and datatypes.ip4addr(ipStart)) and (ipEnd and datatypes.ip4addr(ipEnd)) then
			return true
		end
	end
	return false
end

function get_domain_from_url(url)
	local domain = string.match(url, "//([^/]+)")
	if domain then
		return domain
	end
	return url
end

function get_valid_nodes()
	local show_node_info = uci_get_c("@global_other[0]", "show_node_info") or "0"
	local nodes = {}
	local default_nodes = {}
	local other_nodes = {}
	uci_foreach_c("nodes", function(e)
		e.id = e[".name"]
		if e.type and e.remarks then
			local type_name = e.type
			if e.type == "sing-box" then type_name = "Sing-Box" end
			if e.protocol and (e.protocol == "_balancing" or e.protocol == "_shunt" or e.protocol == "_iface" or e.protocol == "_urltest") then
				e["remark"] = trim("%s：[%s]" % {type_name .. " " .. i18n.translatef(e.protocol), e.remarks})
				e["node_type"] = "special"
				if not e.group or e.group == "" then
					default_nodes[#default_nodes + 1] = e
				else
					other_nodes[#other_nodes + 1] = e
				end
			end
			local port = e.port or e.hysteria_hop or e.hysteria2_hop
			local is_realm = (e.type == "Hysteria2" or e.protocol == 'hysteria2') and e.hysteria2_realms or nil
			if (port and e.address) or is_realm then
				local address = e.address
				if is_ip(address) or datatypes.hostname(address) or is_realm then
					if (e.type == "sing-box" or e.type == "Xray") and e.protocol then
						local protocol = e.protocol
						if protocol == "vmess" then
							protocol = "VMess"
						elseif protocol == "vless" then
							protocol = "VLESS"
						elseif protocol == "shadowsocks" then
							protocol = "SS"
						elseif protocol == "shadowsocksr" then
							protocol = "SSR"
						elseif protocol == "wireguard" then
							protocol = "WG"
						elseif protocol == "hysteria" then
							protocol = "HY"
						elseif protocol == "hysteria2" then
							protocol = "HY2"
						elseif protocol == "anytls" then
							protocol = "AnyTLS"
						elseif protocol == "ssh" then
							protocol = "SSH"
						else
							protocol = protocol:gsub("^%l",string.upper)
						end
						type_name = type_name .. " " .. protocol
					end
					if is_ipv6(address) then address = get_ipv6_full(address) end
					type_name = is_realm and type_name .. " Realm" or type_name
					e["remark"] = trim("%s：[%s]" % {type_name, e.remarks})
					if show_node_info == "1" then
						port = (port or ""):gsub(":", "-")
						if not is_realm then
							e["remark"] = trim("%s：[%s] %s:%s" % {type_name, e.remarks, address, port})
						end
					end
					e.node_type = "normal"
					if not e.group or e.group == "" then
						default_nodes[#default_nodes + 1] = e
					else
						other_nodes[#other_nodes + 1] = e
					end
				end
			end
		end
	end)
	for i = 1, #default_nodes do nodes[#nodes + 1] = default_nodes[i] end
	for i = 1, #other_nodes do nodes[#nodes + 1] = other_nodes[i] end
	return nodes
end

-- Socks 服务在节点选择框里的名称，服务或总开关没有打开时注明。第二个返回值表示是否打开。main_switch：总开关的值，已读取过时传入
function get_socks_remarks(s, main_switch)
	local remarks = i18n.translate("Socks Config") .. " [" .. (s.port or "") .. " " .. i18n.translate("Port") .. "]"
	local enabled = s.enabled == "1" and (main_switch or uci_get_c("@global[0]", "socks_enabled")) == "1"
	return enabled and remarks or i18n.translatef("%s (not enabled)", remarks), enabled
end

function get_node_list(valid_nodes)
	local node_list = {
		socks_list = {},
		normal_list = {},
	}
	local main_switch = uci_get_c("@global[0]", "socks_enabled") or "0"
	uci_foreach_c("socks", function(s)
		if s.enabled == "1" and s.node then
			node_list.socks_list[#node_list.socks_list + 1] = {
				id = s[".name"],
				remark = (get_socks_remarks(s, main_switch)),
				group = "Socks"
			}
		end
	end)
	for k, e in ipairs(valid_nodes or get_valid_nodes()) do
		if e.node_type == "normal" then
			node_list.normal_list[#node_list.normal_list + 1] = {
				id = e[".name"],
				remark = e["remark"],
				type = e["type"],
				chain_proxy = e["chain_proxy"],
				group = e["group"]
			}
		end
		if e.protocol and e.protocol:find("^_") then
			local proto = e.protocol:sub(2)
			if not node_list[proto .. "_list"] then
				node_list[proto .. "_list"] = {}
			end
			node_list[proto .. "_list"][#node_list[proto .. "_list"] + 1] = {
				id = e[".name"],
				remark = e["remark"],
				group = e["group"],
				o = e,
			}
		end
	end
	return node_list
end

function get_node_remarks(n)
	local remarks = ""
	if n then
		local type_name = n.type
		if n.type == "sing-box" then type_name = "Sing-Box" end
		if n.protocol and (n.protocol == "_balancing" or n.protocol == "_shunt" or n.protocol == "_iface" or n.protocol == "_urltest") then
			remarks = trim("%s：[%s]" % {type_name .. " " .. i18n.translatef(n.protocol), n.remarks})
		else
			if (n.type == "sing-box" or n.type == "Xray") and n.protocol then
				local protocol = n.protocol
				if protocol == "vmess" then
					protocol = "VMess"
				elseif protocol == "vless" then
					protocol = "VLESS"
				elseif protocol == "shadowsocks" then
					protocol = "SS"
				elseif protocol == "shadowsocksr" then
					protocol = "SSR"
				elseif protocol == "wireguard" then
					protocol = "WG"
				elseif protocol == "hysteria" then
					protocol = "HY"
				elseif protocol == "hysteria2" then
					protocol = "HY2"
				elseif protocol == "anytls" then
					protocol = "AnyTLS"
				elseif protocol == "ssh" then
					protocol = "SSH"
				else
					protocol = protocol:gsub("^%l",string.upper)
				end
				type_name = type_name .. " " .. protocol
			end
			if (n.type == "Hysteria2" or n.protocol == 'hysteria2') and n.hysteria2_realms then
				type_name = type_name .. " Realm"
			end
			remarks = trim("%s：[%s]" % {type_name, n.remarks})
		end
	end
	return remarks
end

function get_full_node_remarks(n)
	local remarks = get_node_remarks(n)
	if #remarks > 0 then
		local port = n.port or n.hysteria_hop or n.hysteria2_hop
		if n.address and port then
			port = port:gsub(":", "-")
			remarks = remarks .. " " .. n.address .. ":" .. port
		end
	end
	return remarks
end

function get_random_normal_node(exclude_id)
	local exclude_id_lookup = {}
	if type(exclude_id) == "table" then
		for i, v in ipairs(exclude_id) do
			exclude_id_lookup[v] = true
		end
	elseif type(exclude_id) == "string" then
		exclude_id_lookup[exclude_id] = true
	end
	local normal_list = {}
	for k, e in ipairs(get_valid_nodes()) do
		if e.node_type == "normal" and not exclude_id_lookup[e[".name"]] then
			normal_list[#normal_list + 1] = e
		end
	end
	if #normal_list > 0 then
		math.randomseed(os.time())
		local num = math.random(1, #normal_list)
		return normal_list[num]
	end
	return nil
end

function gen_uuid()
	local uuid = sys.exec("echo -n $(cat /proc/sys/kernel/random/uuid)")
	return uuid
end

function gen_random_char(length)
	if not length then length = 8 end
	return sys.exec("echo -n $(head /dev/urandom | tr -dc A-Za-z0-9 | head -c %s)" % length)
end

function chmod_755(file)
	if file and file ~= "" then
		if not fs.access(file, "rwx", "rx", "rx") then
			fs.chmod(file, 755)
		end
	end
end

function get_customed_path(e)
	return uci_get_c("@global_app[0]", e .. "_file")
end

function finded_com(e)
	local bin = get_app_path(e)
	if not bin then return end
	local s = sys.exec("echo -n $(type -t -p " .. util.shellquote(bin) .. " | head -n1)")
	if s == "" then
		s = nil
	end
	return s
end

function finded(e)
	return sys.exec(string.format("echo -n $(type -t -p %s -p %s %s | head -n1)",
		util.shellquote("/bin/" .. e), util.shellquote("/usr/bin/" .. e), util.shellquote(e)))
end

function is_finded(e)
	return finded(e) ~= "" and true or false
end

function get_transparent_proxy_support()
	local modules = "\n" .. (fs.readfile("/proc/modules") or "")

	local function loaded(name)
		return modules:find("\n" .. name .. " ", 1, true) ~= nil
	end

	local nft = loaded("nft_redir") and loaded("nft_tproxy")
	local ipt = loaded("xt_REDIRECT") and loaded("xt_TPROXY")
	if (nft or ipt) and (loaded("ip6table_mangle") or loaded("nft_tproxy")) then
		return true, true
	end

	-- Keep both options visible when built-in kernel support cannot be verified.
	if not fs.access("/proc/config.gz") then
		return true, true
	end

	local config = "\n" .. (sys.exec("zcat /proc/config.gz 2>/dev/null") or "") .. "\n"
	local function available(module_name, config_name)
		return loaded(module_name) or config:find("\nCONFIG_" .. config_name .. "=y\n", 1, true) ~= nil
	end

	nft = nft or (available("nft_redir", "NFT_REDIR") and available("nft_tproxy", "NFT_TPROXY"))
	ipt = ipt or (available("xt_REDIRECT", "NETFILTER_XT_TARGET_REDIRECT")
		and available("xt_TPROXY", "NETFILTER_XT_TARGET_TPROXY"))

	local has_ipv6 = (nft and (loaded("nft_tproxy") or available("nf_tproxy_ipv6", "NF_TPROXY_IPV6")))
		or (ipt and available("ip6table_mangle", "IP6_NF_MANGLE"))

	return nft or ipt, has_ipv6
end

function clone(org)
	local function copy(org, res)
		for k,v in pairs(org) do
			if type(v) ~= "table" then
				res[k] = v;
			else
				res[k] = {};
				copy(v, res[k])
			end
		end
	end

	local res = {}
	copy(org, res)
	return res
end

function get_bin_version_cache(file, cmd, sb_tags)
	if file and file ~= "" and fs.access(file) then
		chmod_755(file)
		local stat = fs.stat(file)
		local cache_file
		if stat and stat.dev and stat.ino and stat.size and stat.mtime and stat.ctime then
			-- Use metadata to avoid hashing the entire binary on every lookup.
			cache_file = CACHE_PATH .. "/binver_" .. table.concat({stat.dev, stat.ino, stat.size, stat.mtime, stat.ctime}, "_")
			local cached = fs.readfile(cache_file)
			local version = cached and trim(cached:match("^[^\n]*"))
			if version and version ~= "" then
				if sb_tags then
					return version, trim(cached:match("^[^\n]*\n([^\n]*)"))
				end
				return version
			end
		end
		local version, tags
		if sb_tags then
			local output = sys.exec(string.format("%s %s", util.shellquote(file), cmd))
			version = output:match("^sing%-box%s+version%s+(%S+)") or ""
			tags = trim(output:match("\nTags:[ \t]*([^\r\n]*)"))
		else
			version = sys.exec(string.format("echo -n $(%s %s)", util.shellquote(file), cmd))
		end
		if version and version ~= "" then
			if cache_file then
				fs.mkdirr(CACHE_PATH)
				fs.writefile(cache_file, sb_tags and (version .. "\n" .. tags .. "\n") or version)
			end
			if sb_tags then return version, tags end
			return version
		end
	end
	return ""
end

function get_app_path(app_name)
	if com[app_name] then
		local def_path = com[app_name].default_path
		local path = uci_get_c("@global_app[0]", app_name:gsub("%-","_") .. "_file")
		path = path and (#path>0 and path or def_path) or def_path
		return path
	end
end

function get_app_version(app_name, file)
	if file == nil then file = get_app_path(app_name) end
	local version = get_bin_version_cache(file, com[app_name].cmd_version, app_name == "sing-box")
	return version
end

function get_singbox_tags()
	local file = get_app_path("sing-box")
	local _, tags = get_bin_version_cache(file, com["sing-box"].cmd_version, true)
	return tags or ""
end

local function is_file(path)
	if path and #path > 1 then
		if fs.stat(path, "type") == "reg" then
			return true
		end
	end
	return nil
end

local function is_dir(path)
	if path and #path > 1 then
		if fs.stat(path, "type") == "dir" then
			return true
		end
	end
	return nil
end

local function get_final_dir(path)
	-- 一直找到根目录都不存在时停下，否则会无限循环
	if #path < 2 or is_dir(path) then
		return path
	else
		return get_final_dir(fs.dirname(path))
	end
end

local function get_free_space(dir)
	dir = util.shellquote(dir or "/")
	if sys.call("df -k " .. dir .. " >/dev/null 2>&1") == 0 then
		return tonumber(sys.exec("echo -n $(df -k " .. dir .. " | awk 'NR>1' | awk '{print $4}')"))
	end
	return 0
end

local function get_file_space(file)
	if file == nil then return 0 end
	if fs.access(file) then
		return tonumber(sys.exec("echo -n $(du -k " .. util.shellquote(file) .. " | awk '{print $1}')"))
	end
	return 0
end

function _unpack(t, i)
	i = i or 1
	if t[i] ~= nil then return t[i], _unpack(t, i + 1) end
end

function table_join(t, s)
	if not s then
		s = " "
	end
	local str = ""
	for index, value in ipairs(t) do
		str = str .. t[index] .. (index == #t and "" or s)
	end
	return str
end

local function exec(cmd, args, writer, timeout)
	local os = require "os"
	local nixio = require "nixio"

	local fdi, fdo = nixio.pipe()
	local pid = nixio.fork()

	if pid > 0 then
		fdo:close()

		if writer or timeout then
			local starttime = os.time()
			while true do
				if timeout and os.difftime(os.time(), starttime) >= timeout then
					nixio.kill(pid, nixio.const.SIGTERM)
					return 1
				end

				if writer then
					local buffer = fdi:read(2048)
					if buffer and #buffer > 0 then
						writer(buffer)
					end
				end

				local wpid, stat, code = nixio.waitpid(pid, "nohang")

				if wpid and stat == "exited" then return code end

				if not writer and timeout then nixio.nanosleep(1) end
			end
		else
			local wpid, stat, code = nixio.waitpid(pid)
			return wpid and stat == "exited" and code
		end
	elseif pid == 0 then
		nixio.dup(fdo, nixio.stdout)
		fdi:close()
		fdo:close()
		nixio.exece(cmd, args, nil)
		nixio.stdout:close()
		os.exit(1)
	end
end

function compare_versions(ver1, comp, ver2)
	local table = table

	if not ver1 then ver1 = "" end
	if not ver2 then ver2 = "" end

	local av1 = util.split(ver1, "[%.%-]", nil, true)
	local av2 = util.split(ver2, "[%.%-]", nil, true)

	local max = table.getn(av1)
	local n2 = table.getn(av2)
	if (max < n2) then max = n2 end

	local function version_part(value)
		local number = tonumber(value)
		if number then return number end
		local revision = type(value) == "string" and value:match("^[rR](%d+)$")
		return tonumber(revision) or 0
	end

	for i = 1, max, 1 do
		local s1 = version_part(av1[i] or 0)
		local s2 = version_part(av2[i] or 0)

		if comp == "~=" and (s1 ~= s2) then return true end
		if (comp == "<" or comp == "<=") and (s1 < s2) then return true end
		if (comp == ">" or comp == ">=") and (s1 > s2) then return true end
		if (s1 ~= s2) then return false end
	end

	return not (comp == "<" or comp == ">")
end

local function auto_get_arch()
	local arch = nixio.uname().machine or ""
	if not OPENWRT_ARCH and fs.access("/usr/lib/os-release") then
		OPENWRT_ARCH = sys.exec("echo -n $(grep 'OPENWRT_ARCH' /usr/lib/os-release | awk -F '[\\042\\047]' '{print $2}')")
		OPENWRT_BOARD = sys.exec("echo -n $(grep 'OPENWRT_BOARD' /usr/lib/os-release | awk -F '[\\042\\047]' '{print $2}')")
		if OPENWRT_ARCH == "" then OPENWRT_ARCH = nil end
		if OPENWRT_BOARD == "" then OPENWRT_BOARD = nil end
	end
	if not DISTRIB_ARCH and fs.access("/etc/openwrt_release") then
		DISTRIB_ARCH = sys.exec("echo -n $(grep 'DISTRIB_ARCH' /etc/openwrt_release | awk -F '[\\042\\047]' '{print $2}')")
		if DISTRIB_ARCH == "" then DISTRIB_ARCH = nil end
	end

	if arch:match("^i[%d]86$") then
		arch = "x86"
	elseif arch:match("armv5") then  -- armv5l
		arch = "armv5"
	elseif arch:match("armv6") then
		arch = "armv6"
	elseif arch:match("armv7") then  -- armv7l
		arch = "armv7"
	end

	if OPENWRT_ARCH or DISTRIB_ARCH then
		if arch == "mips" then
			if OPENWRT_ARCH and OPENWRT_ARCH:match("mipsel") == "mipsel"
			or DISTRIB_ARCH and DISTRIB_ARCH:match("mipsel") == "mipsel" then
				arch = "mipsel"
			end
		elseif arch == "armv7" then
			if OPENWRT_ARCH and not OPENWRT_ARCH:match("vfp") and not OPENWRT_ARCH:match("neon")
			or DISTRIB_ARCH and not DISTRIB_ARCH:match("vfp") and not DISTRIB_ARCH:match("neon") then
				arch = "armv5"
			end
		end
	end

	if arch == "aarch64" and OPENWRT_BOARD and OPENWRT_BOARD:match("rockchip") ~= nil then
		arch = "rockchip"
	end

	return trim(arch)
end

function parseURL(url_str, opaque)
	if type(url_str) ~= "string" then return nil end
	local res = {}

	-- 1. Get Scheme (http://)
	local rest = url_str
	local scheme, s_rest = url_str:match("^([%w%.%-%+]+)://(.*)$")
	if scheme then
		res.protocol = scheme
		rest = s_rest
	end

	-- Split the fragment first so a '?' inside it stays part of the fragment.
	-- Keep both fields raw and omit the leading '#' and '?'.
	local hash_pos = rest:find("#", 1, true)
	if hash_pos then
		res.hash = rest:sub(hash_pos + 1)
		rest = rest:sub(1, hash_pos - 1)
	end
	local search_pos = rest:find("?", 1, true)
	if search_pos then
		res.search = rest:sub(search_pos + 1)
		rest = rest:sub(1, search_pos - 1)
	end

	-- Some share links encode the payload as a whole, including any slashes.
	if opaque then
		res.payload = rest
		return res
	end

	-- 2. Get Authority (user:pass@host:port) and Path
	local authority, path = rest:match("^([^/]+)(.*)$")
	if not authority then return nil end
	if path ~= "" then
		res.pathname = path
	end

	-- 3. Process Auth info (user:pass@)
	-- Use [^@]+ to match the content before the leftmost @.
	local user_info, host_port = authority:match("^([^@]+)@(.+)$")
	if user_info then
		res.userinfo = user_info
		local u, p = user_info:match("^([^:]+):?(.*)$")
		res.username = u or ""
		res.password = p or ""
	else
		host_port = authority
	end

	-- 4. Handles Host and Port (IPv6 compatible)
	-- First look for square brackets [], if not found, then look for regular colons.
	local ipv6_host, ipv6_port = host_port:match("^%[(.+)%]:(%d+)$")
	if ipv6_host then
		res.hostname = ipv6_host
		res.port = tonumber(ipv6_port)
	else
		-- Check if it's an IPv6 address with parentheses but no port number: [2001:db8::1]
		local pure_ipv6 = host_port:match("^%[(.+)%]$")
		if pure_ipv6 then
			res.hostname = pure_ipv6
		else
			-- IPv4 or hostname match
			local h, p = host_port:match("^([^:]+):(%d+)$")
			if h and p then
				res.hostname = h
				res.port = tonumber(p)
			else
				res.hostname = host_port
			end
		end
	end

	res.host = host_port
	return res
end

function parseDoH(doh_str)
	doh_str = trim(doh_str)
	if doh_str == "" then return nil end

	local url_part, ip_part
	if doh_str:find(",", 1, true) then
		url_part, ip_part = doh_str:match("^([^,]+),(.+)$")
	else
		url_part = doh_str
	end

	local res = parseURL(url_part)
	if not res then return nil end

	res.url = url_part
	if ip_part and ip_part ~= "" and is_ip(ip_part) then
		res.hostip = ip_part
	end

	return res
end

local default_file_tree = {
	x86_64  = "amd64",
	x86     = "386",
	aarch64 = "arm64",
	rockchip = "arm64",
	mips    = "mips",
	mips64  = "mips64",
	mipsel  = "mipsel",
	mips64el = "mips64el",
	armv5   = "arm.*5",
	armv6   = "arm.*6[^4]*",
	armv7   = "arm.*7",
	armv8   = "arm64",
	riscv64 = "riscv64"
}

local function get_api_json(url)
	local gh_proxy = uci_get_c("@global_app[0]", "gh_proxy_url") or ""
	local return_code, content
	if gh_proxy ~= "" then
		if gh_proxy:sub(-1) ~= "/" then gh_proxy = gh_proxy .. "/" end
		url = gh_proxy .. url
		return_code, content = curl_direct(url, nil, curl_args)
	else
		return_code, content = curl_auto(url, nil, curl_args)
	end
	if return_code ~= 0 or content == "" then return {} end
	return jsonc.parse(content) or {}
end

local function check_path(app_name)
	local path = get_app_path(app_name) or ""
	if path == "" then
		return {
			code = 1,
			error = i18n.translatef("You did not fill in the %s path. Please save and apply then update manually.", app_name)
		}
	end
	return {
		code = 0,
		app_path = path
	}
end

local function cache_update_digests(app_name, assets)
	local digests = {}
	for _, asset in ipairs(assets) do
		-- 地址会写进 curl 命令，含有其他字符的不登记，也就不会下载
		if (asset.browser_download_url or ""):match("^https://[%w._%%/+~-]+$") and type(asset.digest) == "string" then
			digests[asset.browser_download_url] = asset.digest
		end
	end
	fs.mkdirr(CACHE_PATH)
	fs.writefile(CACHE_PATH .. "/update_" .. app_name .. ".json", jsonc.stringify(digests))
end

function to_check(arch, app_name)
	local result = check_path(app_name)
	if result.code ~= 0 then
		return result
	end

	if not arch or arch == "" then arch = auto_get_arch() end

	local file_tree = com[app_name].file_tree[arch] or default_file_tree[arch] or ""

	if file_tree == "" then
		return {
			code = 1,
			error = i18n.translate("Can't determine ARCH, or ARCH not supported.")
		}
	end

	local local_version = get_app_version(app_name)
	local match_file_name = string.format(com[app_name].match_fmt_str, file_tree)
	local json = get_api_json(com[app_name]:get_url())

	if #json > 0 then
		json = json[1]
	end

	if json.tag_name == nil then
		return {
			code = 1,
			error = i18n.translate("Get remote version info failed.")
		}
	end

	local remote_version = json.tag_name
	if com[app_name].remote_version_str_replace then
		remote_version = remote_version:gsub(com[app_name].remote_version_str_replace, "")
	end
	local has_update = compare_versions(local_version:match("[^v]+"), "<", remote_version:match("[^v]+"))
--[[
	if not has_update then
		return {
			code = 0,
			local_version = local_version,
			remote_version = remote_version
		}
	end
]]--
	local asset = {}
	for _, v in ipairs(json.assets) do
		if v.name and v.name:match(match_file_name) then
			asset = v
			break
		end
	end
	if not asset.browser_download_url then
		return {
			code = 1,
			local_version = local_version,
			remote_version = remote_version,
			html_url = json.html_url,
			data = asset,
			error = i18n.translate("New version found, but failed to get new version download url.")
		}
	end

	cache_update_digests(app_name, {asset})
	return {
		code = 0,
		has_update = has_update,
		local_version = local_version,
		remote_version = remote_version,
		html_url = json.html_url,
		data = asset
	}
end

function to_download(app_name, url, size, task_id, keep_files)
	local result = app_name == appname and {code = 0} or check_path(app_name)
	if result.code ~= 0 then
		return result
	end

	if not url or url == "" then
		return {code = 1, error = i18n.translate("Download url is required.")}
	end

	local digests = jsonc.parse(fs.readfile(CACHE_PATH .. "/update_" .. app_name .. ".json") or "{}")
	local digest = type(digests) == "table" and digests[url]
	if type(digest) ~= "string" then
		return {code = 1, error = i18n.translate("This file has no verification data. Please check for updates again.")}
	end

	if not keep_files then remove("/tmp/" .. app_name .. "_download.*") end

	local tmp_file
	if task_id and task_id:match(app_name == appname and "^[%w_-]+%.[1-9]%d*$" or "^[%w_-]+$") then
		tmp_file = "/tmp/" .. app_name .. "_download." .. task_id
		remove(tmp_file)
	else
		tmp_file = trim(util.exec("mktemp -u -t " .. app_name .. "_download.XXXXXX"))
	end

	if size then
		local kb1 = get_free_space("/tmp")
		if (tonumber(size) or 0) > tonumber(kb1) then
			return {code = 1, error = i18n.translatef("%s not enough space.", "/tmp")}
		end
	end

	local _curl_args = clone(curl_args)
	table.insert(_curl_args, "--speed-limit 51200 --speed-time 15 --max-time 300")

	local gh_proxy = uci_get_c("@global_app[0]", "gh_proxy_url") or ""
	local return_code, result
	if gh_proxy ~= "" then
		if gh_proxy:sub(-1) ~= "/" then gh_proxy = gh_proxy .. "/" end
		url = gh_proxy .. url
		return_code, result = curl_direct(url, tmp_file, _curl_args)
	else
		return_code, result = curl_auto(url, tmp_file, _curl_args)
	end
	result = return_code == 0

	if not result then
		exec("/bin/rm", {"-f", tmp_file})
		return {
			code = 1,
			error = i18n.translatef("File download failed or timed out: %s", url)
		}
	end

	if not verify_sha256(tmp_file, digest) then
		exec("/bin/rm", {"-f", tmp_file})
		return {code = 1, error = i18n.translate("File verification failed.")}
	end

	return {code = 0, file = tmp_file, zip = com[app_name].zipped }
end

function to_download_progress(app_name, task_id, total_size)
	if not com[app_name] or type(task_id) ~= "string" or not task_id:match("^[%w_-]+$") then
		return {code = 1, error = i18n.translate("Invalid download task.")}
	end

	total_size = tonumber(total_size) or 0
	local tmp_file = "/tmp/" .. app_name .. "_download." .. task_id
	local downloaded
	if app_name == appname then
		local part = 1
		downloaded = 0
		while true do
			local size = fs.stat(tmp_file .. "." .. part, "size")
			if not size then break end
			downloaded = downloaded + size
			part = part + 1
		end
	else
		downloaded = tonumber((fs.stat(tmp_file, "size"))) or 0
	end
	local percent
	if total_size > 0 then
		-- The download request has not completed yet, so leave 100% for its success callback.
		percent = math.min(99, math.floor(downloaded * 100 / total_size))
	end

	return {code = 0, downloaded = downloaded, total = total_size, percent = percent}
end

-- 页面传回的路径只能是本插件自己下载或解压的：/tmp/<组件>_download.<编号> 或 /tmp/<组件>_extract.<编号>
local function is_update_file(app_name, kind, file)
	local prefix = "/tmp/" .. app_name .. "_" .. kind .. "."
	return type(file) == "string" and file:sub(1, #prefix) == prefix and file:sub(#prefix + 1):match("^[%w_-]+$") ~= nil
end

function to_extract(app_name, file, subfix)
	local result = check_path(app_name)
	if result.code ~= 0 then
		return result
	end

	if not is_update_file(app_name, "download", file) or not fs.access(file) then
		return {code = 1, error = i18n.translate("File path required.")}
	end

	local tools_name
	if com[app_name].zipped then
		if not com[app_name].zipped_suffix or com[app_name].zipped_suffix == "zip" then
			tools_name = "unzip"
		end
		if com[app_name].zipped_suffix and com[app_name].zipped_suffix == "tar.gz" then
			tools_name = "tar"
		end
		if tools_name then
			if sys.exec("echo -n $(command -v %s)" % { tools_name }) == "" then
				exec("/bin/rm", {"-f", file})
				return {
					code = 1,
					error = i18n.translatef("Not installed %s, Can't unzip!", tools_name)
				}
			end
		end
	end

	remove("/tmp/" .. app_name .. "_extract.*")

	local new_file_size = get_file_space(file)
	local tmp_free_size = get_free_space("/tmp")
	if tmp_free_size <= 0 or tmp_free_size <= new_file_size then
		return {code = 1, error = i18n.translatef("%s not enough space.", "/tmp")}
	end

	local tmp_dir = trim(util.exec("mktemp -d -t ".. app_name .."_extract.XXXXXX"))

	local output = {}

	if tools_name then
		if tools_name == "unzip" then
			local bin = sys.exec("echo -n $(command -v unzip)")
			exec(bin, {"-o", file, app_name, "-d", tmp_dir}, function(chunk) output[#output + 1] = chunk end)
		elseif tools_name == "tar" then
			local bin = sys.exec("echo -n $(command -v tar)")
			if com[app_name].zipped_suffix == "tar.gz" then
				exec(bin, {"-zxf", file, "-C", tmp_dir}, function(chunk) output[#output + 1] = chunk end)
				sys.call("/bin/mv -f " .. tmp_dir .. "/*/" .. com[app_name].name:lower() .. " " .. tmp_dir)
			end
		end
	end

	local files = util.split(table.concat(output))

	exec("/bin/rm", {"-f", file})

	return {code = 0, file = tmp_dir}
end

function to_move(app_name,file)
	local result = check_path(app_name)
	if result.code ~= 0 then
		return result
	end

	local app_path = result.app_path
	local bin_path = file
	local rm_tmp = "/tmp/" .. app_name .. "_download.*"
	if is_update_file(app_name, "extract", file) then
		bin_path = file .. "/" .. com[app_name].name:lower()
		rm_tmp = "/tmp/" .. app_name .. "_extract.*"
	elseif not is_update_file(app_name, "download", file) then
		remove(rm_tmp)
		return {code = 1, error = i18n.translate("Client file is required.")}
	end

	local new_version = get_app_version(app_name, bin_path)
	if new_version == "" then
		remove(rm_tmp)
		return {
			code = 1,
			error = i18n.translate("The client file is not suitable for current device.") .. app_name .. "__" .. bin_path
		}
	end

	local old_app_size = 0
	if fs.access(app_path) then
		old_app_size = get_file_space(app_path)
	end
	local new_app_size = get_file_space(bin_path)
	local final_dir = get_final_dir(app_path)
	local final_dir_free_size = get_free_space(final_dir)
	if final_dir_free_size > 0 then
		final_dir_free_size = final_dir_free_size + old_app_size
		if new_app_size > final_dir_free_size then
			remove(rm_tmp)
			return {code = 1, error = i18n.translatef("%s not enough space.", final_dir)}
		end
	end

	result = sys.call(string.format("/etc/init.d/passwall update_core %s %s %s >/dev/null 2>&1",
		util.shellquote(app_name), util.shellquote(bin_path), util.shellquote(app_path))) == 0
	remove(rm_tmp)

	if not result or not fs.access(app_path) then
		return {
			code = 1,
			error = i18n.translatef("Can't move new file to path: %s", app_path)
		}
	end

	return {code = 0}
end

function get_version()
	local version
	local version_file = CACHE_PATH .. "/passwall_version"
	sys.call("mkdir -p " .. CACHE_PATH)
	if fs.access(version_file) then
		version = fs.readfile(version_file)
	else
		version = sys.exec("opkg list-installed luci-app-passwall 2>/dev/null | awk '{print $3}'")
		if not version or version == "" then
			version = sys.exec("apk --no-network list --installed luci-app-passwall 2>/dev/null | awk '{print $1}' | cut -d'-' -f4-")
		end
		version = (version or ""):match("^%s*(.-)%s*$")
		if version ~= "" then
			fs.writefile(version_file, version)
		end
	end
	version = (version or ""):match("^%s*(.-)%s*$")
	-- Normalize APK's -rN release notation while retaining the release number.
	return (version:gsub("%-r(%d+)$", "-%1"))
end

-- 版本清单带有安装包的校验值，因此必须验证 HTTPS 证书（curl_args 中的 -k 不适用）。
-- 设了 GitHub 代理也先直接向 GitHub 取清单，这样能查出代理改动过的安装包；连不上时才用代理的清单
local function get_release_list()
	local url = com[appname]:get_url()
	local gh_proxy = uci_get_c("@global_app[0]", "gh_proxy_url") or ""
	local args = { "-sfL", "--proto =https", "--connect-timeout 5", "--max-time 20", "--retry 1" }
	local function parse(code, content)
		local list = code == 0 and jsonc.parse(content or "")
		return type(list) == "table" and #list > 0 and list
	end
	if gh_proxy == "" then
		return parse(curl_auto(url, nil, args)) or {}
	end
	if gh_proxy:sub(-1) ~= "/" then gh_proxy = gh_proxy .. "/" end
	return parse(curl_auto(url, nil, { "-sfL", "--proto =https", "--connect-timeout 3", "--max-time 8" })) or
		parse(curl_direct(gh_proxy .. url, nil, args)) or {}
end

local function get_current_language()
	local lang = uci:get("luci", "main", "lang") or "auto"
	-- 自动选择时，用最近一次打开页面时浏览器的语言
	if lang == "auto" then lang = uci:get(c_config, "@global[0]", "auto_lang") or "" end
	lang = lang:lower():gsub("_", "-")
	if lang == "zh" or lang == "zh-sg" or lang:match("^zh%-hans") then return "zh-cn" end
	if lang == "zh-hk" or lang == "zh-mo" or lang:match("^zh%-hant") then return "zh-tw" end
	return lang:match("^[a-z][a-z0-9%-]*$") or ""
end

-- 返回当前版本、最新版本，以及 releases：可安装的版本列表（新版本在前），各带 packages：主程序和要一起安装的语言包。
-- 已装 Xray 低于要求的版本带 need_xray，且不登记校验值，下载时会被拒绝。
function to_check_self()
	local prefix, extension
	if sys.call("command -v apk >/dev/null 2>&1") == 0 then
		prefix, extension = "25.12+_", ".apk"
	else
		local kernel = trim(sys.exec("uname -r 2>/dev/null")):match("^(%d+%.%d+)")
		if not kernel then return {code = 1} end
		prefix = compare_versions(kernel, "<", "5.11") and "22.03-_" or "23.05-24.10_"
		extension = ".ipk"
	end

	local function get_language(name)
		return name:match("^luci%-i18n%-" .. appname .. "%-([a-z][a-z0-9%-]-)[_%-]%d")
	end
	local list, languages, checked = get_release_list(), {}, {}
	-- 装了哪种语言包就更新哪种，不多装；一个都没有装时，安装界面正在使用的语言
	for _, release in ipairs(list) do
		for _, asset in ipairs(release.assets or {}) do
			local code = get_language((asset.name or ""):sub(#prefix + 1))
			if code and not checked[code] then
				checked[code] = true
				languages[code] = is_install("luci-i18n-" .. appname .. "-" .. code) or nil
			end
		end
	end
	if not next(languages) then languages[get_current_language()] = true end

	local local_version = get_version()
	local xray_version = finded_com("xray") and get_app_version("xray") or ""
	local releases, assets = {}, {}
	local download_url = com[appname]:get_url():match("^.-/releases/") .. "download/"
	for _, release in ipairs(list) do
		local main, translations, codes = nil, {}, {}
		for _, asset in ipairs(release.assets or {}) do
			local name, url = asset.name or "", asset.browser_download_url or ""
			-- 清单可能来自代理，只接受本仓库这次发布的文件
			local trusted = url:sub(1, #download_url) == download_url and
				url:sub(#download_url + 1):match("^([%w._-]+)/[%w._%%+-]+$") == release.tag_name
			if trusted and name:sub(1, #prefix) == prefix and name:sub(-#extension) == extension then
				name = name:sub(#prefix + 1)
				local code = get_language(name)
				if name:match("^luci%-app%-" .. appname .. "[_%-]%d") then
					asset.package_name = "luci-app-" .. appname
					main = asset
				elseif code and languages[code] then
					asset.package_name = "luci-i18n-" .. appname .. "-" .. code
					if not translations[code] then codes[#codes + 1] = code end
					translations[code] = asset
				end
			end
		end
		if release.tag_name and main then
			table.sort(codes)
			local packages = { main }
			for _, code in ipairs(codes) do packages[#packages + 1] = translations[code] end
			local need_xray
			if xray_version ~= "" and release.min_xray and compare_versions(xray_version, "<", release.min_xray) then
				need_xray = release.min_xray
			else
				for _, asset in ipairs(packages) do assets[#assets + 1] = asset end
			end
			releases[#releases + 1] = {
				version = release.tag_name, html_url = release.html_url, date = release.published_at,
				notes = release.body, need_xray = need_xray, packages = packages,
				newer = compare_versions(local_version, "<", release.tag_name)
			}
		end
	end
	local latest = releases[1]
	if not latest then
		return {code = 1, local_version = local_version, error = i18n.translate("Get remote version info failed.")}
	end
	cache_update_digests(appname, assets)

	return {
		code = 0, has_update = compare_versions(local_version, "<", latest.version),
		local_version = local_version, remote_version = latest.version, xray_version = xray_version,
		html_url = latest.html_url, need_xray = latest.need_xray,
		-- 必须另外复制一份：同一张表第二次出现时，luci.jsonc 写成 null
		packages = clone(latest.packages), releases = releases
	}
end

-- packages 按下载顺序给出各安装包的名称，version 为所选版本，安装后据此核对
function to_install_self(id, force, packages, version)
	if not id or not id:match("^[%w_-]+$") or type(packages) ~= "table" or #packages == 0 or
		not version or not version:match("^[%w._-]+$") then return {code = 1} end
	local dir = "/tmp/" .. appname .. "_luci_update." .. id
	local manager = sys.call("command -v apk >/dev/null 2>&1") == 0 and "apk" or "opkg"
	local extension = manager == "apk" and ".apk" or ".ipk"
	local status_dir = "/www/luci-static/resources/" .. appname .. "-update"
	local status = status_dir .. "/" .. id .. ".json"
	if not fs.mkdir(dir) then return {code = 1} end
	fs.mkdir(status_dir)
	for part, package in ipairs(packages) do
		local name = type(package) == "table" and package.package_name
		if type(name) ~= "string" or not name:match("^luci%-[a-z0-9%-]+$") then
			remove(dir)
			return {code = 1}
		end
		local file = "/tmp/" .. appname .. "_download." .. id .. "." .. part
		local target = dir .. "/" .. name .. extension
		if not fs.rename(file, target) then
			remove(dir)
			return {code = 1, error = i18n.translate("File verification failed.")}
		end
	end
	local script = dir .. "/luci_update.sh"
	if exec("/bin/cp", {"/usr/share/" .. appname .. "/luci_update.sh", script}) ~= 0 then
		remove(dir)
		return {code = 1}
	end
	chmod_755(script)
	fs.writefile(status, '{"installing":true}')
	sys.call("nohup " .. script .. " " .. dir .. " " .. status .. " " .. manager .. " " ..
		(force == "1" and "1" or "0") .. " " .. version .. " >/dev/null 2>&1 </dev/null &")
	return {code = 0}
end

function is_js_luci()
	return fs.stat("/www/luci-static/resources/uci.js", "type") == "reg"
end

function set_default_cbi()
	local cbi = require "luci.cbi"
	if true then
		--Map
		local Map = cbi.Map
		local default_init = Map.__init__
		function Map.__init__(self, config, ...)
			if not config then config = c_config end
			default_init(self, config, ...)
			self.api = require "luci.passwall.api"
			if is_js_luci() == true then
				self.apply_on_parse = false
				self.is_js_luci = true
			end
		end
		function Map.foreach(self, stype, func)
			self.uci:foreach(self.config, stype, func)
		end
		-- 流量会被阻断的原因，见 get_blocked_checker。保存之后、显示时才能调用，一次请求只读取一次设置
		function Map.get_blocked(self, section, option)
			self.blocked_checker = self.blocked_checker or get_blocked_checker()
			return self.blocked_checker(section, option)
		end
		-- 在节点选择框下方说明所选节点的流量为什么会被阻断
		function Map.show_blocked(self, field)
			function field.get_blocked(field, section)
				local saved = self:get(section) or {}
				saved[field.option] = field:cfgvalue(section) -- 切换节点预览时还没有保存
				return self:get_blocked(saved, field.option)
			end
		end
		function Map.template_path(self, template)
			return appname .. template
		end
		function Map.appendTemplate(self, template, data)
			local obj = cbi.Template(self:template_path(template))
			obj.map = self
			if data and next(data) then
				for k, v in pairs(data) do
					obj[k] = v
				end
			end
			self:append(obj)
			return obj
		end

		local lang = uci:get("luci", "main", "lang") or "auto"
		if lang == "auto" then
			local http = require "luci.http"
			local aclang = http.getenv("HTTP_ACCEPT_LANGUAGE") or ""
			for lpat in aclang:gmatch("[%w-]+") do
				lpat = lpat and lpat:gsub("-", "_")
				if uci:get("luci", "languages", lpat) then
					lang = lpat
					break
				end
				lpat = lpat and lpat:lower()
				if uci:get("luci", "languages", lpat) then
					lang = lpat
					break
				end
			end
			if lang ~= "auto" and lang ~= uci:get(c_config, "@global[0]", "auto_lang") then
				sh_uci_set(c_config, "@global[0]", "auto_lang", lang, true)
			end
		end
	end
	if true then
		--AbstractSection
		local AbstractSection = cbi.AbstractSection
		function AbstractSection.appendTemplate(self, template, data)
			local obj = cbi.Template(self.map:template_path(template))
			obj.map = self.map
			obj.section = self
			if data and next(data) then
				for k, v in pairs(data) do
					obj[k] = v
				end
			end
			self:append(obj)
			return obj
		end
	end
	if true then
		--AbstractValue
		local AbstractValue = cbi.AbstractValue
		local default_parse = AbstractValue.parse
		-- 提交时选项是否显示，规则与 cbi.js 相同：任意一组条件成立就显示
		local function is_shown(self, section)
			local deps = jsonc.parse(self:deplist2json(section)) or {}
			for _, dep in ipairs(deps) do
				local matched = true
				for name, want in pairs(dep) do
					if name ~= "!reverse" then
						local value = require "luci.http".formvalue(name) or ""
						if type(value) == "table" then value = value[1] end
						if type(want) == "boolean" then
							want, value = want and 1 or 0, value == "" and 0 or tonumber(value)
						end
						matched = matched and value == want
					end
				end
				if matched ~= (dep["!reverse"] ~= nil) then return true end
			end
			return #deps == 0
		end
		-- 隐藏的选项不会提交，LuCI 会把其中已有值的必填项当成漏填，整页都无法保存，所以隐藏时按选填处理。
		-- 新版 LuCI 的下拉输入框没有值时也不提交，从来没有填过的必填项会被当成没有改动而放行，所以显示时要报漏填
		function AbstractValue.parse(self, section, novld)
			local rmempty = self.rmempty
			if not rmempty and not self.optional and self:formvalue(section) == nil then
				self.rmempty = not is_shown(self, section)
				if not self.rmempty and not novld and self:cfgvalue(section) == nil then self:add_error(section, "missing") end
			end
			default_parse(self, section, novld)
			self.rmempty = rmempty
		end
	end
	if true then
		--Table
		local Table = cbi.Table
		local default_init = Table.__init__
		function Table.__init__(self, form, ...)
			default_init(self, form, ...)
			-- Table 的 map 是独立数据源，需要从所属表单传递 API
			self.map.api = form.api
		end
	end
	if true then
		--TextValue
		local TextValue = cbi.TextValue
		local default_init = TextValue.__init__
		function TextValue.__init__(self, ...)
			default_init(self, ...)
			self.template  = appname .. "/cbi/tvalue"
		end
	end
	if true then
		--DynamicList
		local DynamicList = cbi.DynamicList
		function DynamicList.write(self, section, value)
			local new_t = {}
			if type(value) == "table" then
				new_t = table_remove_duplicates(value)
			else
				new_t = { value }
			end
			local new_val
			if self.cast == "string" then
				new_val = table.concat(new_t, " ")
			else
				new_val = new_t
			end
			return cbi.AbstractValue.write(self, section, new_val)
		end
	end
	if true then
		--ListValue, MultiValue
		-- 已保存、但不在候选里的值照样接受；用 LuCI 自带模板显示时临时补上，只影响这一行
		local ListValue, MultiValue = cbi.ListValue, cbi.MultiValue
		local function render_with(self, section, get_items, default_render, ...)
			local keylist, vallist, deplist, cfgvalue = self.keylist, self.vallist, self.deplist, rawget(self, "cfgvalue")
			-- 每读取一次设置就是一次 ubus 调用，节点多时很慢，所以显示期间只读取一次
			local value = self:cfgvalue(section)
			self.cfgvalue = function() return value end
			local items = get_items(value)
			if #items > 0 then
				self.keylist, self.vallist, self.deplist = clone(keylist), clone(vallist), clone(deplist)
				for _, item in ipairs(items) do
					-- 没有选中的值时浏览器选中第一项，所以“请选择”要放在最前面
					local index = item.key == "" and 1 or #self.keylist + 1
					table.insert(self.keylist, index, item.key)
					table.insert(self.vallist, index, item.label)
					table.insert(self.deplist, index, {})
				end
			end
			default_render(self, section, ...)
			self.keylist, self.vallist, self.deplist, self.cfgvalue = keylist, vallist, deplist, cfgvalue
		end

		local list_validate, list_render = ListValue.validate, ListValue.render
		function ListValue.validate(self, value, section)
			return list_validate(self, value) or (section and value and value == self:cfgvalue(section) and value or nil)
		end
		function ListValue.render(self, section, ...)
			render_with(self, section, function(value)
				if self.template ~= "cbi/lvalue" then return {} end
				local labels = {}
				for _, key in ipairs(self.keylist) do labels[key] = true end
				return { get_extra_choice(self, section, type(value) == "string" and value or nil, labels) }
			end, list_render, ...)
		end

		local multi_validate, multi_render = MultiValue.validate, MultiValue.render
		function MultiValue.validate(self, value, section)
			local keylist = self.keylist
			self.keylist = clone(keylist)
			for _, saved in ipairs(section and self:valuelist(section) or {}) do self.keylist[#self.keylist + 1] = saved end
			local result = multi_validate(self, value)
			self.keylist = keylist
			return result
		end
		function MultiValue.render(self, section, ...)
			render_with(self, section, function()
				return self.template == "cbi/mvalue" and get_unlisted(self, section, self:valuelist(section)) or {}
			end, multi_render, ...)
		end
	end
	if true then
		--HideValue
		local HideValue = util.class(cbi.DummyValue)
		function HideValue.__init__(self, ...)
			cbi.DummyValue.__init__(self, ...)
			self.template = self.map:template_path("/cbi/hidevalue")
			self.value = "1"
		end
		cbi.HideValue = HideValue
	end
end

-- 预览只改变本次 GET 的显示值。提交时按表单重建控件，保留原 cfgvalue 供 CBI 比较和写入。
function cbi_preview(option, key, choices)
	local http = require "luci.http"
	local section = option.section.section
	if http.getenv("REQUEST_METHOD") ~= "GET" or http.formvalue("cbi.submit") then
		return option:formvalue(section) or option:cfgvalue(section)
	end
	local value = http.formvalue("pw_" .. key)
	if type(value) == "string" and (not choices or choices[value]) then
		option.cfgvalue = function() return value end
		return value, true
	end
	return option:cfgvalue(section)
end

function cbi_preview_node(s, nodes)
	local choices = {}
	for _, node in ipairs(nodes) do
		if node.protocol == "_shunt" then choices[node.id] = true end
	end
	local id, preview = cbi_preview(s.fields.node, "node", choices)
	if preview and s.fields.use_global_config then
		-- ACL 必须处于独立选择节点的状态，分流页签才可见。
		s.fields.mode.cfgvalue = function() return "1" end
		s.fields.use_global_config.cfgvalue = function() return "0" end
	end
	return id
end

function cbi_preview_protocol(s, parent)
	local option = s.fields.protocol
	local choices = {}
	for _, key in ipairs(option.keylist) do choices[key] = true end
	local protocol = cbi_preview(option, "protocol", choices)
	if not choices[protocol] then protocol = option.keylist[1] end
	parent.val.protocol = protocol
	return protocol
end

function set_type_cbi(s)
	local cbi = require "luci.cbi"
	local s1 = s.parent
	function s.option(s_self, class, option, ...)
		local obj  = class(s_self.map, s_self, option, ...)
		obj.config_option = option
		obj.option_prefix = s_self.option_prefix
		obj.option = s_self.option_prefix .. option
		obj.cfgvalue = function(self, section)
			local v
			if self.rewrite_option then
				v = self.map:get(section, self.rewrite_option)
			else
				v = self.map:get(section, self.config_option)
			end
			if util.instanceof(self, cbi.MultiValue) then
				if v and self.cast == "table" then
					return table.concat(v, " ")
				end
			end
			return v
		end
		obj.is_current = function(self, section)
			return self.map:get(section, "type") == s_self.type_name
				and (option == "protocol" or not s1.val.protocol or self.map:get(section, "protocol") == s1.val.protocol)
		end
		obj.write = function(self, section, value)
			if s1.fields["type"]:formvalue(s_self.section) == s_self.type_name then
				local new_val = value
				if util.instanceof(self, cbi.DynamicList) then
					local new_t = {}
					if type(value) == "table" then
						new_t = table_remove_duplicates(value)
					else
						new_t = { value }
					end
					if self.cast == "string" then
						new_val = table.concat(new_t, " ")
					else
						new_val = new_t
					end
				end
				if util.instanceof(self, cbi.MultiValue) then
					local new_t = {}
					if type(value) == "table" then
						new_t = table_remove_duplicates(value)
					else
						string.gsub(value, '[^' .. " " .. ']+', function(v)
							new_t[#new_t + 1] = v
						end)
					end
					if self.cast == "string" then
						new_val = table.concat(new_t, " ")
					else
						new_val = new_t
					end
				end
				if self.rewrite_option then
					self.map:set(section, self.rewrite_option, new_val)
				else
					self.map:set(section, self.config_option, new_val)
				end
			end
		end
		obj.remove = function(self, section)
			if s1.fields["type"]:formvalue(s_self.section) == s_self.type_name then
				if self.rewrite_option then
					self.map:del(section, self.rewrite_option)
				else
					self.map:del(section, self.config_option)
				end
			end
		end
		obj.deplist2json = function(self, section, deplist)
			local deps, i, d = { }
			if type(self.deps) == "table" then
				if not next(self.deps) then
					self:depends({ type = s.type_name })
				end
				local list = deplist or self.deps
				for i, d in ipairs(list) do
					if s.type_name and not d["type"] then
						d["type"] = s.type_name
					end
					local a, k, v = { }
					for k, v in pairs(d) do
						if k:find("!", 1, true) then
							a[k] = v
						elseif k:find("^", 1, true) then
							a[k:sub(2)] = v
						elseif k:find(".", 1, true) then
							a['cbid%s' % k] = v
						elseif s_self.fields[k] then
							a['cbid.%s.%s.%s' %{ self.config, section, s_self.fields[k].option }] = v
						else
							a['cbid.%s.%s.%s' %{ self.config, section, k }] = v
						end
					end
					deps[#deps+1] = a
				end
			end
			return util.serialize_json(deps)
		end
		s_self:append(obj)
		s_self.fields[option] = obj
		return obj
	end
end

function type_cbi_section(s, s2)
	if not s2.fields.protocol then
		local type_option = s.fields.type
		local write_type = type_option.write
		function type_option.write(self, section, value)
			if value == s2.type_name then
				self.map:del(section, "protocol")
			end
			return write_type(self, section, value)
		end
	end
	-- 当前核心不支持已保存的协议时只显示协议：其他设置是否显示取决于协议，这时显示不全，没有显示的在保存时会被删掉
	local protocol = (s2.type_name == "Xray" or s2.type_name == "sing-box") and s2.fields.protocol
	if protocol then
		local choices = { [""] = true }
		for _, key in ipairs(protocol.keylist) do choices[key] = true end
		local value = cbi_preview(protocol, "protocol", choices)
		s.only_protocol = value and not choices[value] and protocol:is_current(s2.section) or nil
	end
	for i, v in ipairs(s2.children) do
		local o = s2.children[i]
		if not s.only_protocol or o == protocol then
			o.section = s
			s:append(o)
			s.fields[o.option] = o
		end
	end
end

function return_map(map)
	local cbi = require "luci.cbi"
	if true then
		-- header
		local header = cbi.Template(appname .. "/cbi/header")
		header.map = map
		table.insert(map.children, 1, header)
	end
	if true then
		-- footer
		local footer = cbi.Template(appname .. "/cbi/footer")
		footer.map = map
		map:append(footer)
	end
	return map
end

function get_std_domain(domain)
	domain = trim(domain)
	if domain == "" then return "" end
	-- 含 # → ""
	for i = 1, #domain do
		if domain:byte(i) == 35 then return "" end -- '#'
	end
	local len = #domain
	local si, ei = 1, len
	-- 去前缀 '.'
	while si <= len and domain:byte(si) == 46 do si = si + 1 end
	-- 去后缀 '.'
	while ei >= si and domain:byte(ei) == 46 do ei = ei - 1 end
	if si > ei then return "" end
	domain = domain:sub(si, ei)
	len = #domain
	-- 是否有 '*'
	local star = false
	for i = 1, len do
		if domain:byte(i) == 42 then star = true break end
	end
	if not star then return domain end
	-- 切割 label
	local parts, pstart = {}, 1
	for i = 1, len + 1 do
		local b = (i <= len) and domain:byte(i) or 46 -- '.' 作为结束
		if b == 46 then
			parts[#parts + 1] = domain:sub(pstart, i - 1)
			pstart = i + 1
		end
	end
	-- 从右向左找含 '*' ,并删除包含 '*' 的部分及其左边部分
	for i = #parts, 1, -1 do
		local s = parts[i]
		local has = false
		for j = 1, #s do
			if s:byte(j) == 42 then has = true break end
		end
		if has then
			if i == #parts then return "" end
			local out = parts[i + 1]
			for k = i + 2, #parts do
				out = out .. "." .. parts[k]
			end
			return out
		end
	end
	return domain
end

function format_go_time(input, default)
	input = input and trim(input)
	local N = 0
	if input and input:match("^%d+$") then
		N = tonumber(input)
	elseif input and input ~= "" then
		for value, unit in input:gmatch("(%d+)%s*([hms])") do
			value = tonumber(value)
			if unit == "h" then
				N = N + value * 3600
			elseif unit == "m" then
				N = N + value * 60
			elseif unit == "s" then
				N = N + value
			end
		end
	end
	if N <= 0 then
		return default or "0s"
	end
	local result = ""
	local h = math.floor(N / 3600)
	local m = math.floor(N % 3600 / 60)
	local s = N % 60
	if h > 0 then result = result .. h .. "h" end
	if m > 0 then result = result .. m .. "m" end
	if s > 0 or result == "" then result = result .. s .. "s" end
	return result
end

function match_node_rule(name, rule)
	if not name then return false end
	if not rule or rule == "" then return true end
	-- split rule by || into OR groups
	local function split_or(expr)
		local t = {}
		for part in (expr .. "||"):gmatch("(.-)%|%|") do
			part = trim(part)
			if part ~= "" then
				table.insert(t, part)
			end
		end
		return t
	end
	-- split rule by &&
	local function split_and(expr)
		local t = {}
		for part in (expr .. "&&"):gmatch("(.-)%&%&") do
			part = trim(part)
			if part ~= "" then
				table.insert(t, part)
			end
		end
		return t
	end
	-- match single condition
	local function match_cond(str, cond)
		if cond == "" then
			return true
		end
		-- exclude: !xxx
		if cond:sub(1, 1) == "!" then
			local k = cond:sub(2)
			if k == "" then return true end
			return not str:find(k, 1, true)
		end
		-- prefix: ^xxx
		if cond:sub(1, 1) == "^" then
			local k = cond:sub(2)
			return str:sub(1, #k) == k
		end
		-- suffix: xxx$
		if cond:sub(-1) == "$" then
			local k = cond:sub(1, -2)
			return str:sub(-#k) == k
		end
		-- contains
		return str:find(cond, 1, true) ~= nil
	end
	-- check if all conditions in AND group match
	local function match_and_group(str, group_expr)
		for _, cond in ipairs(split_and(group_expr)) do
			if not match_cond(str, cond) then
				return false
			end
		end
		return true
	end
	-- OR logic: return true if any group matches
	for _, group in ipairs(split_or(rule)) do
		if match_and_group(name, group) then
			return true
		end
	end
	return false
end

-- 正在为页面查找阻断原因时使用，见 get_blocked_checker。sections：预先读出的全部节点和 Socks 服务，不能修改；
-- reasons：已经查过的结果；saved：已经读出的其他设置
local checking

local function get_chain_section(id)
	if not id or id == "" then return nil end
	if checking then return checking.sections[id] end
	local section = uci_get_c(id)
	if type(section) ~= "table" then return nil end
	return (section[".type"] == "nodes" or section[".type"] == "socks") and section or nil
end

-- 为页面查找时，同一项设置只读取一次
local function read_once(key, read)
	if not checking then return read() end
	local saved = checking.saved
	if saved[key] == nil then saved[key] = read() end
	return saved[key]
end

local function each_section(section_type, fn)
	if not checking or section_type ~= "nodes" and section_type ~= "socks" then return uci_foreach_c(section_type, fn) end
	for _, s in pairs(checking.sections) do
		if s[".type"] == section_type then fn(s) end
	end
end

local function get_all_rules()
	return read_once("rules", function()
		local rules = {}
		uci_foreach_c("shunt_rules", function(e) rules[#rules + 1] = e end)
		return rules
	end)
end

-- 分流节点生效的规则名：换过规则组后，原来那组规则的设置仍会留在节点里。
-- is_socks：由 Socks 服务使用，限定了透明代理入口的规则不起作用
local function get_shunt_rules(node, is_socks)
	local names = {}
	for _, e in ipairs(get_all_rules()) do
		local inbound = is_socks and e.inbound or ""
		if e.group == node.shunt_group and (inbound == "" or inbound:find("socks")) then names[#names + 1] = e[".name"] end
	end
	return names
end

local function get_socks_rules(node) return get_shunt_rules(node, true) end

-- 规则显示的名称；option 是规则名或 default_node
local function get_rule_remarks(option)
	if option == "default_node" then return i18n.translate("Default") end
	for _, e in ipairs(get_all_rules()) do
		if e[".name"] == option then return e.remarks or option end
	end
	return option
end

-- 分流规则生效的前置；target_option 是规则名或 default_node。目标是直连、黑洞等，或前置就是目标节点时不生效，返回 nil
function get_rule_front(node, target_option)
	local target, front = node[target_option], node[(target_option == "default_node" and "default" or target_option) .. "_proxy_tag"]
	if not target or target:find("^_") or front == "" or front == target then return nil end
	return front
end

-- 地址、端口相同的节点靠账户、路径、域名等区分
local IDENTITY_KEYS = {
	"protocol", "transport", "uuid", "username", "password", "hysteria_auth_password", "hysteria2_auth_password", "snell_psk", "shadowtls_password",
	"wireguard_public_key", "wireguard_secret_key", "masque_warp_public_key", "masque_warp_private_key", "reality_publicKey", "reality_shortId",
	"ws_path", "http_path", "xhttp_path", "httpupgrade_path", "tcp_guise_http_path", "grpc_serviceName", "masque_path",
	"ws_host", "http_host", "xhttp_host", "httpupgrade_host", "tcp_guise_http_host", "tls_serverName", "shadowtls_serverName",
	"plugin_opts", "protocol_param", "obfs_param"
}

local function checksum(text)
	local sum = 0
	for i = 1, #text do sum = (sum * 131 + text:byte(i)) % 2147483647 end
	return sum
end

-- 以上字段合在一起的校验值。已删除节点的记录里不留下账户信息，只留这一个值：不能还原出内容，不知道其余字段时也不能用来核对密码
function get_node_digest(node)
	local fields = {}
	for i, key in ipairs(IDENTITY_KEYS) do
		local value = node[key] or ""
		fields[i] = type(value) == "table" and table.concat(value, "\0") or value
	end
	return tostring(checksum(table.concat(fields, "\n")))
end

local function get_name_digest(name)
	return ("%06x"):format(checksum(name or "") % 16777216)
end

local function get_place(node)
	return table.concat({ node.remarks or "", node.type or "", (node.address or ""):lower(), node.port or "" }, "\n")
end

-- 各组现有节点的备注，键为小写的组名。节点被删除后，要靠它判断重新订阅到的是不是同一个节点，因此要在删除之前取得
function get_group_names()
	local groups = {}
	uci_foreach_c("nodes", function(s)
		local key, name = (s.group or ""):lower(), s.remarks or ""
		local group = groups[key] or { digests = {}, count = {} }
		groups[key] = group
		if not group.count[name] then group.digests[#group.digests + 1] = get_name_digest(name) end
		for _, v in ipairs({ name, get_place(s) }) do group.count[v] = (group.count[v] or 0) + 1 end
	end)
	return groups
end

local function get_group(node, group_names)
	return node.type and group_names and group_names[(node.group or ""):lower()]
end

-- 已删除节点的记录；node 本身是记录时，补上同组后来出现的重名。group_names 见 get_group_names。
-- digest：账户等的校验值；names：丢失时同组各个备注的校验值，为 * 时只按原来的备注找回；twins：同组有重名的节点，为 node 时连类型、地址和端口都相同
local LOST_KEYS = { ".name", ".type", "add_mode", "type", "remarks", "address", "port", "group", "chain_proxy", "preproxy_node", "to_node", "chain_proxy_sub" }
function get_lost_record(node, group_names)
	local record = { digest = node.digest, names = node.names, twins = node.twins }
	for _, key in ipairs(LOST_KEYS) do record[key] = node[key] end
	if node[".type"] == "socks" and not node.is_record then record.remarks = i18n.translate("Socks Config") .. " [" .. tostring(node.port) .. "]" end
	if node.type and not node.is_record then record.digest = get_node_digest(node) end
	local group = get_group(node, group_names)
	if group and (group.count[get_place(node)] or 0) > 1 then
		record.twins = "node"
	elseif group and (group.count[node.remarks or ""] or 0) > 1 then
		record.twins = record.twins or "name"
	end
	return record
end

-- 同组是否有过备注为 name 的节点；node 是现有的节点，或已删除节点的记录
function is_known_name(node, name, group_names)
	local group = get_group(node, group_names)
	if group and group.count[name] or node.names == "*" then return true end
	return (node.names or ""):find(get_name_digest(name), 1, true) ~= nil
end

-- 前置节点、落地节点，以及链路上的目标节点（设了规则级前置，或自己带有前置、落地）被删除时，引用要保留：
-- 清掉会让流量直连或链路变短，保留则由生成配置时阻断。
-- 订阅节点每次更新都会换编号，因此另外记下原节点，重新订阅后按记录找回。
-- by_name：以后只按原来的备注找回
function save_lost_node(id, option, node, set, group_names, by_name)
	local record, group = get_lost_record(node, group_names), get_group(node, group_names)
	if by_name then
		record.names = "*"
	elseif group and not record.names then
		-- 每处引用都有一份记录，节点很多的分组不记各个备注
		record.names = #group.digests <= 512 and table.concat(group.digests, ",") or "*"
	end
	(set or uci_set_c)(id, option .. "_lost", jsonc.stringify(record))
end

-- 节点在页面上删除之前调用，记下服务端选用的出口节点。服务端在另一个配置文件里，有改动时在这里保存。is_deleted(id)：节点是否要删除
function save_lost_outbounds(is_deleted, group_names)
	local changed = false
	uci_foreach_s("server", function(s)
		local node = is_deleted(s.outbound_node) and get_chain_section(s.outbound_node)
		if node then
			save_lost_node(s[".name"], "outbound_node", node, uci_set_s, group_names)
			changed = true
		end
	end)
	if changed then uci_save_s(true) end
end

-- 已删除节点的记录，写坏的当作没有
local function parse_record(value)
	local record = type(value) == "string" and jsonc.parse(value)
	return type(record) == "table" and record or nil
end

-- 返回 option 引用的已删除节点的记录；引用后来改过时，旧记录不再适用
function get_lost_node(section, option)
	local record = parse_record(section[option .. "_lost"])
	if not record or record[".name"] ~= section[option] then return nil end
	record.is_record = true
	return record
end

-- 已不存在的节点显示的名称：引用它的设置里保留了记录时用记录里的，没有时只能用编号
function get_lost_remarks(id)
	local names = read_once("lost_names", function()
		local names = {}
		-- 为页面查找时，主节点和访问控制自己的记录由 check_reference 处理
		for _, section_type in ipairs(checking and { "nodes", "socks" } or { "nodes", "socks", "global", "acl_rule" }) do
			each_section(section_type, function(s)
				for option, value in pairs(s) do
					local record = option:find("_lost$") and parse_record(value)
					if record and record[".name"] then names[record[".name"]] = record.remarks end
				end
			end)
		end
		return names
	end)
	return names[id] or id
end

-- 订阅组改名时，节点的分组、按组批量添加的设置和已删除节点的记录跟着改名
function rename_group(map, old, new)
	old = old:lower()
	-- 记录属于这个组时，返回改名后的记录
	local function rename_record(value)
		local record = parse_record(value)
		if not record or (record.group or ""):lower() ~= old then return nil end
		record.group = new
		return jsonc.stringify(record)
	end
	for _, section_type in ipairs({ "global", "socks", "acl_rule", "subscribe_list", "nodes" }) do
		map:foreach(section_type, function(s)
			local id = s[".name"]
			if section_type == "nodes" and s.group and s.group:lower() == old then map:set(id, "group", new) end
			for option, value in pairs(s) do
				if option == "node_group" or option == "backup_node_group" then
					local groups = {}
					for g in value:gmatch("%S+") do groups[#groups + 1] = UrlDecode(g):lower() == old and UrlEncode(new) or g end
					map:set(id, option, table.concat(groups, " "))
				elseif option:find("_lost$") then
					local record = rename_record(value)
					if record then map:set(id, option, record) end
				end
			end
		end)
	end
	-- 服务端的记录在另一个配置文件里，有改动时随本页一起保存
	local records = {}
	uci_foreach_s("server", function(s) records[s[".name"]] = rename_record(s.outbound_node_lost) end)
	if next(records) then map:chain(s_config) end
	for id, record in pairs(records) do map.uci:set(s_config, id, "outbound_node_lost", record) end
end

local function get_unlisted_label(field, section, value)
	if not field.group then
		return i18n.translatef("%s (not available)", field.encoded and UrlDecode(value) or value)
	end
	-- 负载均衡的条目可以直接填写地址
	if not value:find("^[%w_]+$") then return value end
	local node = get_chain_section(value)
	if not node and not value:find("^_") then
		local saved, option = field.map:get(section), field.config_option or field.option
		if field.get_saved then saved, option = field:get_saved(section) end
		local lost = type(saved) == "table" and get_lost_node(saved, option)
		return i18n.translate("Deleted node") .. ": " .. (lost and lost.remarks or value)
	end
	if node and node[".type"] == "socks" then
		local remarks, enabled = get_socks_remarks(node)
		return enabled and i18n.translatef("%s (not available)", remarks) or remarks, "Socks"
	end
	return i18n.translatef("%s (not available)", node and node.type and node.remarks and get_node_remarks(node) or value), node and node.group
end

-- 已保存、但不在候选里的值对应的选项，例如引用的节点已删除、Socks 服务已停用、当前核心不支持。
-- 补上才能如实显示，保存其他设置时才不会被换成别的或丢掉。values：保存的值；listed：以候选的值为键的表，已有时传入可省去重建。
-- 选项可以带有这些属性：group 表示是节点选择框；encoded 表示值经过网址编码；
-- is_current(section) 返回保存的值是否属于现在的类型和协议；get_saved(section) 返回值实际所在的配置和选项名
function get_unlisted(field, section, values, listed)
	local items = {}
	if not listed then
		listed = {}
		for _, key in ipairs(field.keylist) do listed[key] = true end
	end
	for _, value in ipairs(type(values) == "table" and values or { values }) do
		if value ~= "" and not listed[value] then
			-- 换了类型或协议后，原来的值与现在的选项无关；对节点的引用则一直有效
			if not field.group and field.is_current and not field:is_current(section) then return {} end
			local label, group = get_unlisted_label(field, section, value)
			items[#items + 1] = { key = value, label = label, group = group }
		end
	end
	return items
end

-- 单选框要为这一行补上的选项，不需要时返回 nil。
-- is_used(section)：返回保存的设置是否正在使用这个选项；节点选择框没有指定时一律视为正在使用
function get_extra_choice(field, section, value, labels)
	if value and value ~= "" then return get_unlisted(field, section, value, labels)[1] end
	-- 没有值时页面默认选中第一项，保存其他设置时会一起写入。正在使用的要显示“请选择”，没有用到的照官方默认
	local is_used = field.group ~= nil
	if field.is_used then is_used = field:is_used(section) end
	if not is_used or field.default or labels[""] then return nil end
	return { key = "", label = i18n.translate("-- Please choose --") }
end

-- 分流规则或默认节点得不到完整链路时返回原因，生成配置时据此阻断；否则返回 nil。target_option 是规则名或 default_node
function get_rule_blocked(node, target_option)
	local target, front = get_chain_section(node[target_option]), get_rule_front(node, target_option)
	if not target then
		return front and i18n.translate("it has a preproxy node, but the target node no longer exists") or get_lost_node(node, target_option) and i18n.translate("the target node no longer exists, and it was part of a proxy chain") or nil
	end
	if front and target.protocol and target.protocol:find("^_") then return i18n.translate("it has a preproxy node, but the target is a group or network interface node, which cannot be used after other nodes") end
	-- Socks 服务在路由器自己的端口上，前置节点连接不到
	if front and target[".type"] == "socks" then return i18n.translate("it has a preproxy node, but the target is a Socks service, which cannot be used after other nodes") end
	return nil
end

-- 节点选择了落地节点，流量经过它之后还要去往另一个节点
function has_landing(node)
	return node.chain_proxy == "2" and (node.to_node or "") ~= ""
end

-- 节点自己带有前置或落地，换成没有这些设置的节点会让流量少经过一跳
function is_chained(node)
	return chain.front_id(node) ~= nil or has_landing(node)
end

-- 服务端选用的用户中可以使用的：仍然存在，并且填写了认证要用的内容。没有密码的用户会让核心接受空的用户名和密码
local USER_KEYS = { vmess = "uuid", vless = "uuid", wireguard = "wireguard_public_key" }
function get_server_users(server)
	local is_core = server.type == "Xray" or server.type == "sing-box"
	local key, ids = is_core and USER_KEYS[server.protocol] or "password", {}
	local users = server.user
	if is_core or server.type == "Hysteria2" then users = server.users end
	for _, id in ipairs(type(users) == "table" and users or { users }) do
		local user = id ~= "" and uci_get_s(id)
		if type(user) == "table" and user[".type"] == "user" and (user[key] or "") ~= "" and (server.type ~= "Socks" or (user.username or "") ~= "") then ids[#ids + 1] = id end
	end
	return ids
end

-- 服务端要按用户认证，却没有可以使用的用户时返回原因。有些协议会因此变成不需要密码，
-- 所以 server_app.lua 不启动这样的服务端，服务端页面也显示同样的原因
function get_server_user_error(server)
	local is_needed
	if server.type == "Socks" then
		is_needed = server.auth == "1"
	elseif server.custom == "1" then
		is_needed = false
	elseif server.type == "SS-Rust" or server.type == "SSR" then
		-- 没有密码时会使用空密码；SS-Rust 不加密的方式本来就不用密码
		is_needed = server.type == "SSR" or server.method ~= "none" and server.method ~= "plain"
	else
		-- 没有选择用户就是不需要认证，由用户决定；转发流量的协议不用用户
		is_needed = #(server.users or "") > 0 and not (server.type ~= "Hysteria2" and (server.protocol == "tunnel" or server.protocol == "direct"))
	end
	if not is_needed or #get_server_users(server) > 0 then return nil end
	return i18n.translate("no user is selected, or the selected user no longer exists or has no username or password")
end

-- 服务端可以选用一个节点作出口，但不支持它再经过其他节点：节点已不存在或得不到完整链路时返回原因，生成配置时据此阻断
function get_server_blocked(server)
	local id = server.outbound_node or ""
	if id == "_iface" and (server.outbound_node_iface or "") == "" then return i18n.translate("no network interface is set") end
	if id == "" or id:find("^_") then return nil end
	local node = get_chain_section(id)
	if not node then return i18n.translate("the outbound node no longer exists") end
	if node[".type"] ~= "nodes" or (node.protocol or ""):find("^_") then return i18n.translate("the outbound is not a single node") end
	return is_chained(node) and i18n.translate("the outbound node has a preproxy or landing node, which the server does not support") or nil
end

-- 负载均衡节点的后备是另一个负载均衡节点时逐个往后找。stops：不能再指回的分组 id 集合。
-- 返回后备指回的分组 id（没有循环时为 nil），以及最后的后备是否会直连
function follow_fallback(node, stops)
	local seen, is_direct = clone(stops or {}), true
	while true do
		seen[node[".name"]] = true
		local id = node.fallback_node or ""
		if id == "_direct" then return nil, is_direct end
		if seen[id] then return id, false end
		node = get_chain_section(id)
		if not node or node.protocol ~= "_balancing" then return nil, false end
		-- 后面接有落地节点的分组本来就不使用直连后备
		if has_landing(node) then is_direct = false end
	end
end

-- Socks 服务可以切换到的后备节点：去掉正在使用的和重复的。ids：设置的列表，或按组批量添加的
local function get_backup_nodes(section, ids)
	local backup_nodes, seen = {}, {}
	for _, id in ipairs(ids or {}) do
		if id ~= section.node and not seen[id] then
			seen[id] = true
			backup_nodes[#backup_nodes + 1] = id
		end
	end
	return backup_nodes
end

-- 分流、负载均衡类节点的成员，或 Socks 服务启用自动切换时的后备节点。
-- get_batch(node_group, match_rule)：返回按组批量添加的节点
-- get_rules(node)：返回分流节点生效的规则名。分流节点只能由主节点、访问控制和 Socks 服务使用，不提供时按 Socks 服务使用计算
local function get_alternatives(section, get_batch, get_rules)
	if section[".type"] ~= "socks" then
		return chain.members(section, function(node) return get_batch(node.node_group, node.node_match_rule) end, get_rules or get_socks_rules, get_chain_section)
	end
	if section.enable_autoswitch ~= "1" then return {} end
	if section.backup_node_add_mode == "batch" then
		return get_batch(section.backup_node_group, section.backup_node_match_rule)
	end
	return get_backup_nodes(section, section.autoswitch_backup_node)
end

-- 供 get_alternatives 使用：返回分组或 Socks 服务按组批量添加的节点
local function get_batch_of(section)
	return function(node_group, match_rule)
		return (get_batch_nodes({ [".name"] = section[".name"], node_group = node_group, node_match_rule = match_rule }))
	end
end

-- 访问控制的这一项是否使用自己的节点；没有写明模式时不代理，与 app.sh 一致
local function is_acl_active(section)
	return section.enabled == "1" and (section.mode or "0") ~= "0" and section.use_global_config ~= "1"
end

-- 链路中的各跳：用作前置、落地的，接有落地节点的分组，以及流量经过它们时会用到的。返回以 id 为键的集合。
-- 其中的 Socks 服务和分组所用的节点不见时，不能照平时换成别的节点，否则链路会经过用户没有选择的节点
function get_hops()
	local hops, ids = {}, {}
	local function add(id)
		if id and id ~= "" and not hops[id] then hops[id], ids[#ids + 1] = true, id end
	end
	each_section("nodes", function(s)
		if s.protocol == "_shunt" then
			local options = get_shunt_rules(s)
			options[#options + 1] = "default_node"
			for _, option in ipairs(options) do add(get_rule_front(s, option)) end
		else
			add(chain.front_id(s))
			if has_landing(s) and (s.protocol or ""):find("^_") then add(s[".name"]) end
		end
	end)
	uci_foreach_c("subscribe_list", function(s)
		if s.chain_proxy == "1" then add(s.preproxy_node) end
	end)
	-- 按组批量添加的都是普通节点，不必查找
	local function alternatives(section) return get_alternatives(section, function() return {} end) end
	for _, id in ipairs(ids) do
		local s = get_chain_section(id)
		for _, next_id in ipairs(s and chain.next_ids(s, alternatives) or {}) do add(next_id) end
	end
	return hops
end

-- 这些设置（主节点、访问控制、Socks 服务等，节点写在 node 选项里）用到的节点里，是否有前置、落地，或已丢失的链式节点，
-- 包括经分组、分流规则和 Socks 服务间接用到的
function has_chain(sections)
	local ids, seen, lost = {}, {}, false
	local function add(id)
		if id and id ~= "" and not seen[id] then seen[id], ids[#ids + 1] = true, id end
	end
	local function use(section)
		add(section.node)
		if not get_chain_section(section.node or "") and get_lost_node(section, "node") then lost = true end
	end
	for _, section in ipairs(sections) do use(section) end
	for _, id in ipairs(ids) do
		local s = get_chain_section(id)
		if s then
			if is_chained(s) then return true end
			if s[".type"] == "socks" then use(s) end
			if s.protocol == "_shunt" then
				local options = get_shunt_rules(s)
				options[#options + 1] = "default_node"
				for _, option in ipairs(options) do
					if get_rule_front(s, option) or get_rule_blocked(s, option) then return true end
				end
			end
			for _, next_id in ipairs(chain.next_ids(s, function(section) return get_alternatives(section, get_batch_of(section), get_shunt_rules) end)) do add(next_id) end
		end
	end
	return lost
end

-- 透明代理（主节点和启用的访问控制）是否用到链式节点。
-- 用到时，重启期间和启动失败时都要阻断原来走代理的流量，不能直连
function is_chain_used()
	local sections = {}
	if uci_get_c("@global[0]", "enabled") == "1" then sections[#sections + 1] = uci_get_c("@global[0]") end
	if uci_get_c("@global[0]", "acl_enable") == "1" then
		uci_foreach_c("acl_rule", function(s)
			if is_acl_active(s) then sections[#sections + 1] = s end
		end)
	end
	return has_chain(sections)
end

-- 分流规则的流量是否要经过链式节点，或已经因此被阻断；与默认节点用同一条链路时，跟随默认出口就不会走错，不算在内。
-- chained_ids：记下各个目标的查找结果，由调用方提供
function is_rule_chained(node, rule_name, chained_ids)
	local id, front_id = node[rule_name], get_rule_front(node, rule_name)
	if id == node.default_node and front_id == get_rule_front(node, "default_node") then return false end
	if front_id or get_rule_blocked(node, rule_name) then return true end
	if not id then return false end
	if chained_ids[id] == nil then chained_ids[id] = has_chain({ { node = id } }) end
	return chained_ids[id]
end

-- Socks 服务等进程没有 DNS 参数，平时用路由器的 DNS 解析域名。用到链式节点时改用全局设置中的远程 DNS，
-- 让这些域名也经链路查询；返回的各项与启动参数同名
function get_chain_dns()
	local global = uci_get_c("@global[0]") or {}
	local dns = { remote_dns_query_strategy = global.filter_proxy_ipv6 == "1" and "UseIPv4" or "UseIP" }
	if global.v2ray_dns_mode == "doh" or global.v2ray_dns_mode == "http3" then
		dns.remote_dns_doh = global.remote_dns_doh or "https://1.1.1.1/dns-query"
	else
		local server = parseURL(global.remote_dns) or { hostname = "1.1.1.1" }
		dns.remote_dns_tcp_server, dns.remote_dns_tcp_port = server.hostname, server.port or 53
	end
	return dns
end

-- 流量经过 id 之后可能去往的节点。会绕回来的节点不会被批量添加，不必查找
local function get_next_ids(id)
	local section = get_chain_section(id)
	return section and chain.next_ids(section, function(e) return get_alternatives(e, function() return {} end) end) or {}
end

-- Socks 服务由单独的进程运行。作目标或前置时，没有启用，或流量又会回到 node_id（当前进程使用的节点）而原地打转，都返回原因
local function get_socks_blocked(id, node_id)
	local s = get_chain_section(id)
	local is_on = read_once("socks_enabled", function() return uci_get_c("@global[0]", "socks_enabled") or "0" end)
	if is_on ~= "1" or s.enabled ~= "1" then
		return i18n.translatef("Socks service [%s] is not enabled, so the traffic that uses it is blocked.", s.port or id)
	end
	local ids = chain.find_cycle(id, node_id, get_next_ids)
	return ids and i18n.translatef("Node [%s] is blocked: its proxy chain forms a loop: %s", "Socks:" .. (s.port or id), get_chain_text(ids)) or nil
end

-- 生成配置时使用：被阻断时写日志并返回 true
function is_socks_blocked(id, node_id)
	local reason = get_socks_blocked(id, node_id)
	if reason then log(2, reason) end
	return reason ~= nil
end

-- 校验节点的完整链路。node 可以是改写过的副本（例如带上尚未保存的前置）；front 为规则级前置。
-- 返回 true, nil, 完整路径；或 false, "missing"|"loop", 出错路径（均为 id 列表，最前一跳在首位）
function check_chain(node, front)
	local function get_node(id)
		return id == node[".name"] and node or get_chain_section(id)
	end
	local ok, err, ids = chain.check(node[".name"], get_node, {
		front = front,
		members = function(section)
			-- 会绕回来的节点不会被批量添加（见 get_batch_nodes），因此批量成员不会造成循环，不必逐个查找
			return get_alternatives(section, function() return {} end)
		end,
		-- 是否有后备节点可用则要看实际添加的
		backups = function(section) return get_alternatives(section, get_batch_of(section)) end
	})
	if ok then return true, nil, chain.path(node[".name"], get_node, front) end
	return false, err, ids
end

-- 把路径转成可读文字，例如 "A -> B -> C"
function get_chain_text(ids)
	local names = {}
	for i, id in ipairs(ids) do
		local node = get_chain_section(id)
		if not node then
			names[i] = "?" .. (id == "" and i18n.translate("Not Set") or get_lost_remarks(id))
		elseif node[".type"] == "socks" then
			names[i] = "Socks:" .. (node.port or "")
		else
			names[i] = node.remarks or id
		end
	end
	return table.concat(names, " -> ")
end

-- Xray 识别名称时不区分大小写，还会把 ſ、K（开尔文符号）、İ 当作 s、k、i
local function fold_name(name)
	return (name:gsub("\197\191", "s"):gsub("\226\132\170", "k"):gsub("\196\176", "i"):lower())
end

-- 把表中指定键的其他写法改为标准写法；两种写法都有时以标准写法为准
local function normalize_keys(t, ...)
	local variants = {}
	for key in pairs(t) do
		for _, name in ipairs({...}) do
			if type(key) == "string" and key ~= name and fold_name(key) == name:lower() then variants[key] = name end
		end
	end
	for key, name in pairs(variants) do
		if t[name] == nil then t[name] = t[key] end
		t[key] = nil
	end
	return t
end

local function parse_base64_json(text)
	if not text or text == "" then return nil end
	local ok, result = pcall(jsonc.parse, base64Decode(text))
	return ok and type(result) == "table" and result or nil
end

-- 解析 Xray 节点的 XHTTP Extra，没有或无效时返回空表。
-- 下行可以单独连接另一个地址，决定它如何连接的键统一为标准写法，后续处理才不会漏掉
function parse_xhttp_extra(node)
	local extra = parse_base64_json(node.xhttp_extra) or {}
	extra = extra.extra or extra.Extra or extra
	if type(extra) ~= "table" then return {} end
	local download = normalize_keys(extra, "downloadSettings").downloadSettings
	if type(download) == "table" then
		normalize_keys(download, "address", "sockopt")
		if type(download.sockopt) ~= "table" then download.sockopt = {} end
		normalize_keys(download.sockopt, "mark", "domainStrategy", "dialerProxy", "happyEyeballs")
	end
	return extra
end

local function has_string(t, text)
	for _, v in pairs(type(t) == "table" and t or {}) do
		if type(v) == "string" and fold_name(v) == text or has_string(v, text) then return true end
	end
	return false
end

-- 节点要接在上一跳之后，但它自带的设置会绕开上一跳，或缺少连接所需的信息时，返回原因。
-- relayed：经本地转发口连接，转发口只能承接节点的一个地址
local function get_hop_blocked(node, relayed)
	local is_xray = node.type == "Xray"
	local extra = is_xray and node.transport == "xhttp" and parse_xhttp_extra(node) or {}
	local reason
	if is_xray and (has_string(parse_base64_json(node.finalmask), "xicmp") or has_string(extra, "xicmp")) then
		reason = i18n.translate("the core sends and receives ICMP directly for xicmp in FinalMask")
	elseif (relayed or is_xray) and node.hysteria2_realms and (node.type == "Hysteria2" or node.protocol == "hysteria2") then
		reason = i18n.translate("Hysteria2 Realms connects to the realm server on its own, which only nodes of the Sing-Box core support here")
	elseif relayed and type(extra.downloadSettings) == "table" then
		reason = i18n.translate("XHTTP uses a separate address for downloads")
	elseif relayed and not (node.address and chain.relay_port(node)) then
		reason = i18n.translate("the server address or port is missing or invalid")
	end
	return reason and i18n.translatef("Node [%s] cannot be used after other nodes and is blocked: %s", node.remarks or node[".name"], reason) or nil
end

-- 生成配置时使用：被阻断时写日志并返回 true
function is_hop_blocked(node, relayed)
	local reason = get_hop_blocked(node, relayed)
	if reason then log(2, reason) end
	return reason ~= nil
end

local normal_nodes = {}

-- 按分组和备注规则匹配普通节点
local function match_normal_nodes(node_group, match_rule)
	local matched = {}
	for g in (node_group or ""):gmatch("%S+") do
		g = UrlDecode(g)
		for _, v in ipairs(normal_nodes) do
			local gn = (v.group and v.group ~= "") and v.group or "default"
			if gn:lower() == g:lower() and match_node_rule(v.remarks, match_rule) then
				matched[#matched + 1] = v
			end
		end
	end
	return matched
end

-- 返回分组或 Socks 服务按组批量添加的节点，以及匹配到但因链式设置不能加入的节点数量。
-- 设为落地节点、出口网卡的节点不加入；带前置的节点照常加入，
-- 但前置会绕回 node 自身的除外，否则流量原地打转。途经的其他批量分组按全部候选计算，结果与查询顺序无关
function get_batch_nodes(node)
	if #normal_nodes == 0 then
		for k, e in ipairs(get_valid_nodes()) do
			if e.node_type == "normal" then
				local entry = {
					id = e[".name"],
					remarks = e["remarks"],
					group = e["group"],
					front = chain.front_id(e)
				}
				entry.excluded = not entry.front and (e.chain_proxy or "") ~= ""
				normal_nodes[#normal_nodes + 1] = entry
				normal_nodes[entry.id] = entry
			end
		end
	end

	-- 没有前置的节点不会再去往别处，查找循环时只需列出带前置的
	local function get_fronted(matched)
		local ids = {}
		for _, v in ipairs(matched) do
			if v.front then ids[#ids + 1] = v.id end
		end
		return ids
	end
	local matched = match_normal_nodes(node.node_group, node.node_match_rule)
	local fronted, loops = get_fronted(matched), {}
	if #fronted > 0 then
		loops = chain.find_loops(node[".name"], fronted, function(id)
			if normal_nodes[id] then return { normal_nodes[id].front } end
			local section = get_chain_section(id)
			return section and chain.next_ids(section, function(s)
				return get_alternatives(s, function(...) return get_fronted(match_normal_nodes(...)) end)
			end) or {}
		end)
	end

	local nodes, skipped = {}, 0
	for _, v in ipairs(matched) do
		if v.excluded or loops[v.id] then
			skipped = skipped + 1
		else
			nodes[#nodes + 1] = v.id
		end
	end
	return nodes, skipped
end

-- 供页面显示流量会被阻断的原因。这里不生成配置，也不写日志；判断的顺序和文字与两种核心的 gen_outbound_get_tag 一致，
-- tests/combination_test.lua 用真实的生成器逐一核对
local NO_MEMBER = {
	_balancing = "Load balancing node [%s] is blocked: it has no available child nodes.",
	_urltest = "URLTest node [%s] is blocked: it has no available child nodes."
}
local check_node

-- 接在其他节点之后的节点：core 实际使用的设置，以及是否要经本地转发口交给另一个进程
local function get_hop(node, core)
	node = clone(node)
	return node, not chain.is_native(node, core)
end

-- 核心不接受的设置。经转发口连接时由另一个进程检查，它看到的是本机的地址和一个端口
local function check_settings(node, relayed)
	if node.type ~= "Xray" and node.type ~= "sing-box" and node.type ~= "Socks" then return nil end
	if relayed then
		node = clone(node)
		node.address, node.port, node.hysteria_hop, node.hysteria2_hop = "127.0.0.1", tostring(chain.relay_port(node)), nil, nil
	end
	local _, invalid = pcall(require("luci.passwall.node_check").get_invalid, node, node.type)
	if not invalid then return nil end
	return i18n.translatef("Node [%s] is blocked: its settings are incomplete or invalid: %s", node.remarks or node[".name"], tostring(invalid)), relayed
end

local function check_front(front_id, core, root)
	local front = get_chain_section(front_id)
	if front.protocol ~= "_shunt" then
		local reason, nested = check_node(front_id, core, nil, true, root)
		-- 同一核心的分组没有可用的成员时，由使用它的一方说明
		if not reason or nested or not NO_MEMBER[front.protocol or ""] or front.type ~= core then return reason, nested end
	end
	return i18n.translatef("Preproxy node [%s] is blocked: it has no available outbound.", front.remarks or front_id)
end

local function check_landing(node, core)
	local to_node, message = get_chain_section(node.to_node), nil
	if not to_node then
		message = "Node [%s] is blocked: its landing node [%s] no longer exists."
	elseif to_node[".type"] == "socks" then
		message = "Node [%s] is blocked: its landing node [%s] is a Socks service."
	elseif (to_node.protocol or ""):find("^_") then
		message = "Node [%s] is blocked: its landing node [%s] is a group or network interface node."
	end
	if message then
		to_node = to_node or get_lost_node(node, "to_node") or {}
		local name = to_node[".type"] == "socks" and "socks[" .. (to_node.port or "") .. "]" or to_node.remarks or node.to_node
		return i18n.translatef(message, node.remarks or node[".name"], name)
	end
	local relayed
	to_node, relayed = get_hop(to_node, core)
	local reason = get_hop_blocked(to_node, relayed)
	if reason then return reason end
	return check_settings(to_node, relayed)
end

-- option 引用的节点或 Socks 服务整个不能用时的原因。分流节点的各条规则分别检查，不算在内
local function check_reference(section, option)
	local id = section[option]
	local node = get_chain_section(id)
	if node then return node.protocol ~= "_shunt" and check_node(id, nil, nil, nil, id) or nil end
	local lost = get_lost_node(section, option)
	return lost and i18n.translatef("Node [%s] is blocked: it no longer exists.", lost.remarks or id) or nil
end

-- Socks 服务由单独的进程运行，它的节点不能用时，流量到了服务那里才会断开。返回这时的原因；自动切换的服务有一个后备节点能用就不算
local function check_service(section)
	local id = section.node or ""
	local reason = check_reference(section, "node")
	-- 节点已不存在的服务不会启动
	if not reason and id ~= "" and not get_chain_section(id) then reason = i18n.translatef("Node [%s] is blocked: it no longer exists.", get_lost_remarks(id)) end
	if not reason then return nil end
	for _, backup_id in ipairs(get_alternatives(section, get_batch_of(section))) do
		if get_chain_section(backup_id) and not check_node(backup_id, nil, nil, nil, backup_id) then return nil end
	end
	return reason
end

local function find_reason(id, core, front_id, as_front, root, no_direct)
	local node = get_chain_section(id)
	if not node then return nil end -- 页面上的名称已经说明它不存在
	if node[".type"] == "socks" then
		-- 服务的流量不会绕回它自己时，结果与 root 无关
		if next((chain.find_loops(id, get_next_ids(id), get_next_ids))) then checking.by_root = true end
		local reason = get_socks_blocked(id, root)
		if reason then return reason end
		reason = check_service(node)
		return reason, reason ~= nil
	end

	local name, protocol, in_other = node.remarks or id, node.protocol or "", false
	if node.type == "Xray" or node.type == "sing-box" then
		-- 没有规则级前置时，节点的全部设置都由它自己的核心处理；网卡节点不另起进程
		if not core or node.type ~= core and not front_id and protocol ~= "_iface" then in_other, core, root = core ~= nil, node.type, id end
	elseif not core then
		-- 由自己的程序直接运行；带前置时由核心串联，与 utils.sh 的 get_chain_core 一致
		if not chain.front_id(node) then return nil end
		checking.core = checking.core or finded_com("sing-box") and "sing-box" or "Xray"
		core = checking.core
	end

	-- 当前核心就能发现的原因优先，只有另起的进程才会发现的先记下
	local reason, later
	local function pick(found, nested)
		if not nested then return found end
		later = later or found
	end

	if NO_MEMBER[protocol] then
		local ids = node.node_add_mode == "batch" and get_batch_nodes(node) or node[protocol == "_balancing" and "balancing_node" or "urltest_node"]
		local is_usable, member_reason = false, nil
		for _, member_id in ipairs(type(ids) == "table" and ids or {}) do
			local found, nested = check_node(member_id, core, nil, nil, root)
			if not found and get_chain_section(member_id) then
				is_usable = true
				break
			end
			if nested then member_reason = member_reason or found end
		end
		if not is_usable then
			if not member_reason then return i18n.translatef(NO_MEMBER[protocol], name), in_other end
			-- 成员都连接失败时改用后备；后面还要接其他节点时不使用直连后备，包括后备自己的
			local fallback = node.fallback_node or ""
			no_direct = no_direct or as_front or has_landing(node)
			if fallback == "_direct" then is_usable = not no_direct end
			if get_chain_section(fallback) then is_usable = not check_node(fallback, core, nil, nil, root, no_direct) end
			if not is_usable then later = member_reason end
		end
	elseif protocol == "_iface" then
		if (node.iface or "") == "" then reason = i18n.translatef("Node [%s] is blocked: no network interface is set.", name) end
	elseif protocol:find("^_") then
		-- 分流节点只有单独的进程才能使用
		if not in_other then reason = i18n.translatef("Node [%s] is blocked: it has no available outbound.", name) end
	else
		local front, relayed = front_id or chain.front_id(node), false
		if front then
			-- 前置的缺失和循环由使用它的核心查出，即使节点由另一个进程运行
			local ok, err, ids = check_chain(node, front_id)
			if not ok then
				return i18n.translatef(err == "loop" and "Node [%s] is blocked: its proxy chain forms a loop: %s" or "Node [%s] is blocked: its proxy chain lacks a preproxy node: %s",
					name, get_chain_text(ids))
			end
			if front_id then node, relayed = get_hop(node, core) else relayed = chain.is_external(node) end
			reason = get_hop_blocked(node, relayed) or pick(check_front(front, core, root))
		end
		reason = reason or pick(check_settings(node, relayed))
	end
	if not reason and not as_front and has_landing(node) then reason = pick(check_landing(node, core)) end
	return reason or later, in_other or not reason and later ~= nil
end

-- 返回节点 id 会被阻断的原因。第二个返回值表示只有另起的进程才会发现，当前核心仍会使用这个节点。
-- core：使用它的核心，直接使用时为空；front_id：规则级前置；as_front：后面还要接其他节点；root：当前进程使用的节点；no_direct：不能使用直连后备
function check_node(id, core, front_id, as_front, root, no_direct)
	local reasons = checking.reasons
	local key = table.concat({ id, core or "", front_id or "", as_front and "1" or "", no_direct and "1" or "" }, "|")
	local result = reasons[key] or reasons[key .. "|" .. root]
	if not result then
		-- 分组的成员都不可用才会检查后备，后备又指回它时同样不可用
		reasons[key] = { "" }
		local by_root = checking.by_root
		checking.by_root = false
		local reason, nested = find_reason(id, core, front_id, as_front, root, no_direct)
		result = { reason, nested, checking.by_root }
		reasons[key] = nil
		reasons[checking.by_root and key .. "|" .. root or key] = result
		checking.by_root = by_root
	end
	checking.by_root = checking.by_root or result[3]
	return result[1], result[2]
end

-- 分流规则的流量会被阻断的原因。option：规则名或 default_node
local function check_rule(node, option)
	local id, reason = node[option], get_rule_blocked(node, option)
	-- 默认节点已不存在，又没有用到链式节点时照官方行为处理
	if not reason and option == "default_node" and id and not id:find("^_") and not get_chain_section(id) and has_chain({ { node = node[".name"] } }) then
		reason = i18n.translate("the target node no longer exists, while other rules use proxy chains")
	end
	if reason then
		return i18n.translatef("Shunt rule [%s] is blocked: %s", get_rule_remarks(option), reason)
	end
	if not id or id:find("^_") then return nil end
	return (check_node(id, node.type, get_rule_front(node, option), nil, node[".name"]))
end

local function list_reasons(section, option)
	local reasons, seen = {}, {}
	local function add(reason)
		if reason and not seen[reason] then seen[reason], reasons[#reasons + 1] = true, reason end
	end
	if section.protocol == "_shunt" then
		local options = option and { option } or get_shunt_rules(section)
		if not option then options[#options + 1] = "default_node" end
		for _, name in ipairs(options) do add(check_rule(section, name)) end
	elseif option then
		local node = get_chain_section(section[option])
		add(check_reference(section, option))
		-- 分流节点，以及使用分流节点的 Socks 服务，列出各条规则的原因
		if not reasons[1] and node and (node.protocol == "_shunt" or node[".type"] == "socks") then return list_reasons(node) end
	elseif section[".type"] == "socks" then
		add(get_socks_blocked(section[".name"]))
		-- 会自动切换的服务不只使用选定的节点
		if not reasons[1] and (section.enable_autoswitch ~= "1" or check_service(section)) then return list_reasons(section, "node") end
	else
		add((check_node(section[".name"], nil, nil, nil, section[".name"])))
	end
	return reasons
end

-- 返回查找函数 check(section, option)，列出流量会被阻断的原因，没有时是空表。
-- section：节点或 Socks 服务，分流节点列出正在使用的全部规则；提供 option 时只看这个选项引用的节点，例如 node、分流规则名、default_node。
-- 每读取一次配置就是一次 ubus 调用，节点多时很慢，因此第一次查找时读出全部节点和 Socks 服务，之后都从中取用。
-- nodes：全部节点的列表，调用方已经读出时传入
function get_blocked_checker(nodes)
	local state
	return function(section, option)
		if not state then
			state = { sections = {}, reasons = {}, saved = {} }
			local function add(s) state.sections[s[".name"]] = s end
			if nodes then for _, s in ipairs(nodes) do add(s) end else uci_foreach_c("nodes", add) end
			uci_foreach_c("socks", add)
		end
		checking = state
		local ok, result = pcall(list_reasons, section, option)
		checking = nil
		-- 这里只是提示，出错时显示错误，不能让整个页面打不开
		return ok and result or { tostring(result) }
	end
end

-- 在界面上删除 selected（以 id 为键的集合）中的节点会带来的结果，要在改动之前调用。返回：
-- 1. 会因此被阻断的设置，供删除前提示，原来就被阻断的不算。分别检查删除前后，与页面显示的阻断原因用同一套判断；
-- 2. is_kept(section, option)：引用被删节点的设置是否保留。清掉会让流量直连或链路悄悄变短，保留则由生成配置时阻断；
-- 3. 删除后不能使用的节点 id 列表，Socks 服务的节点被删除时不换成这些
function get_blocked_by(selected)
	local before, after, ids, referrers = {}, {}, {}, {}
	for _, section_type in ipairs({ "nodes", "socks", "global", "acl_rule" }) do
		uci_foreach_c(section_type, function(s)
			referrers[#referrers + 1] = s
			if section_type == "nodes" or section_type == "socks" then before[s[".name"]], ids[#ids + 1] = s, s[".name"] end
		end)
	end
	local saved = {}
	local state_before, state_after = { sections = before, reasons = {}, saved = saved }, { sections = after, reasons = {}, saved = saved }
	checking = state_before

	-- 没有用到链式代理的节点被删除后，照官方行为清掉引用或换成别的节点；引用者是链路中的一跳时例外
	local hops, chained = get_hops(), {}
	for _, s in ipairs(referrers) do
		for option, id in pairs(s) do
			if selected[id] and chained[id] == nil and option ~= ".name" then chained[id] = has_chain({ { node = id } }) end
		end
	end
	local function is_kept(section, option)
		return option == "preproxy_node" or option == "to_node" or option:find("_proxy_tag$") ~= nil or get_rule_front(section, option) ~= nil
			or chained[section[option]] or hops[section[".name"]] or false
	end

	-- 删除后的设置。节点的各个选项都可能引用别的节点，例如分流规则；其他设置只有 node。
	-- 列表和后备里已不存在的节点本来就会跳过，不必移除
	local function remove(s)
		local rest
		for option, id in pairs(s) do
			if selected[id] and before[id] and (option == "node" or s[".type"] == "nodes" and option ~= ".name" and option ~= "fallback_node") then
				rest = rest or clone(s)
				if is_kept(s, option) then
					save_lost_node(nil, option, before[id], function(_, key, value) rest[key] = value end)
				elseif s[".type"] ~= "nodes" then
					rest[option] = nil
				end
			end
		end
		return rest or s
	end
	for _, id in ipairs(ids) do
		if not selected[id] then after[id] = remove(before[id]) end
	end

	-- 删除前能用、删除后不能用。find(section, option)：返回不能用的原因
	local function is_lost(find, section, option)
		checking = state_after
		local reason = find(after[section[".name"]] or remove(section), option)
		checking = state_before
		return reason ~= nil and find(section, option) == nil
	end
	local function check_self(section) return (check_node(section[".name"], nil, nil, nil, section[".name"])) end

	local unusable, replacement = {}, nil
	checking = state_after
	for _, id in ipairs(ids) do
		if selected[id] or before[id][".type"] == "nodes" and before[id].protocol ~= "_shunt" and check_self(after[id]) then unusable[#unusable + 1] = id end
	end
	checking = state_before
	-- 没有保留引用的 Socks 服务会换成另一个节点，没有可以使用的就关闭
	for _, id in ipairs(ids) do
		local s = after[id]
		if s and s[".type"] == "socks" and selected[before[id].node] and not s.node then
			replacement = replacement or get_random_normal_node(unusable) or {}
			s.node = replacement[".name"]
			if not s.node then s.enabled = "0" end
		end
	end

	local names = {}
	local function add(label, name) names[#names + 1] = i18n.translate(label) .. (name and ": " .. name or "") end
	for _, s in ipairs(referrers) do
		if s[".type"] == "global" and is_lost(check_reference, s, "node") then add("Proxy Node") end
	end
	for _, s in ipairs(referrers) do
		if s[".type"] == "acl_rule" and is_acl_active(s) and is_lost(check_reference, s, "node") then add("ACLs", s.remarks or s[".name"]) end
	end
	uci_foreach_c("subscribe_list", function(s)
		-- 以后订阅到的节点会带上这些设置，用一个这样的节点检查
		local id = s[".name"]
		before[id] = { [".name"] = id, [".type"] = "nodes", type = "Xray", protocol = "socks", address = "192.0.2.1", port = "1080", chain_proxy = s.chain_proxy, preproxy_node = s.preproxy_node, to_node = s.to_node }
		after[id] = remove(before[id])
		if is_lost(check_self, before[id]) then add("Node Subscribe", s.remark) end
	end)
	uci_foreach_s("server", function(s)
		if s.enable == "1" and selected[s.outbound_node] and not get_server_blocked(s) then add("Server", s.remarks or s[".name"]) end
	end)
	for _, id in ipairs(ids) do
		local s = before[id]
		if s[".type"] == "socks" and s.enabled == "1" then
			if is_lost(function(section) return get_socks_blocked(id) or check_service(section) end, s) then
				names[#names + 1] = i18n.translate("Socks Config") .. " [" .. tostring(s.port) .. "]"
			end
		elseif s.protocol == "_shunt" and not selected[id] then
			local options = get_shunt_rules(s)
			options[#options + 1] = "default_node"
			for _, option in ipairs(options) do
				if is_lost(check_rule, s, option) then
					names[#names + 1] = i18n.translate("Shunt Rule") .. " [" .. (s.remarks or id) .. "]: " .. get_rule_remarks(option)
				end
			end
		end
	end
	for _, id in ipairs(ids) do
		local s = before[id]
		if s[".type"] == "nodes" and s.protocol ~= "_shunt" and not selected[id] and is_lost(check_self, s) then names[#names + 1] = s.remarks or id end
	end
	checking = nil
	return names, is_kept, unusable
end

function get_socks_backup_nodes(id)
	id = trim(id)
	if id == "" then return "" end
	local socks = uci_get_c(id)
	local nodes
	if socks.backup_node_add_mode and socks.backup_node_add_mode == "batch" then
		local node = { [".name"] = id }
		node.node_group = socks.backup_node_group
		node.node_match_rule = socks.backup_node_match_rule
		nodes = get_batch_nodes(node)
	else
		nodes = socks.autoswitch_backup_node
	end
	return table.concat(get_backup_nodes(socks, nodes), " ")
end

function get_core(field, candidates)
	local v = uci_get_c("@global_subscribe[0]", field)
	if v and v ~= "" then
		for _, c in ipairs(candidates) do
			if c[2] == v and c[1] then
				return v
			end
		end
	end
	for _, c in ipairs(candidates) do
		if c[1] then return c[2] end
	end
	return nil
end

function cleanEmptyTables(t)
	if type(t) ~= "table" then return nil end
	for k, v in pairs(t) do
		if type(v) == "table" then
			t[k] = cleanEmptyTables(v)
		end
	end
	return next(t) and t or nil
end

function fetch_cert_sha256(host, port, sni, timeout, http3)
	if not host then return "" end
	port = tonumber(port) or 443
	sni = sni or host
	timeout = tonumber(timeout) or 5
	local server = (is_ipv6(host) and get_ipv6_full(host) or host) .. ":" .. port
	local cmd
	if http3 then
		cmd = string.format(
			"timeout %d curl --http3 -k -w '%%{certs}' -o /dev/null %s 2>/dev/null " ..
			"| awk 'BEGIN{c=0}/BEGIN CERT/{c++} c==1{print} /END CERT/{if(c==1)exit}' " ..
			"| openssl x509 -outform der 2>/dev/null " ..
			"| sha256sum 2>/dev/null",
			timeout, util.shellquote("https://" .. server)
		)
	else
		cmd = string.format(
			"timeout %d openssl s_client -connect %s -servername %s -showcerts </dev/null 2>/dev/null " ..
			"| awk 'BEGIN{c=0}/BEGIN CERT/{c++} c==1{print} /END CERT/{if(c==1)exit}' " ..
			"| openssl x509 -outform der 2>/dev/null " ..
			"| sha256sum 2>/dev/null",
			timeout, util.shellquote(server), util.shellquote(sni)
		)
	end
	local _, result = exec_call_as_direct(cmd)
	local out = trim(result or "")
	local fp = out:match("^([0-9a-fA-F]+)")
	if not fp or fp:lower():match("^e3b0c44298fc1c149afbf4c8996fb924") then
		return ""
	end
	return fp:upper()
end

function sha256_xray_sb(str)
	local decoded = base64Decode(str, true)
	if decoded ~= str and #decoded == 32 then return str end
	local hex = str:gsub(":", "")
	if #hex ~= 64 or not hex:match("^[A-Fa-f0-9]+$") then return str end
	local binary = hex:gsub("%x%x", function(byte)
		return string.char(tonumber(byte, 16))
	end)
	return base64Encode(binary)
end

function sha256_sb_xray(str)
	local binary = base64Decode(str, true)
	if binary == str or #binary ~= 32 then return str end
	return (binary:gsub(".", function(byte)
		return string.format("%02X", string.byte(byte))
	end))
end

function vps_domain_exclude(domain)
	domain = trim(domain)
	if domain == "" then return true end
	local map = {
		["engage.cloudflareclient.com"] = 1, ["google.com"] = 1, ["youtube.com"] = 1,
		["github.com"] = 1, ["telegram.org"] = 1, ["cloudflare.com"] = 1,
		["bing.com"] = 1, ["x.com"] = 1, ["dns.google"] = 1, ["opendns.com"] = 1,
		["cloudflare-dns.com"] = 1, ["one.one.one.one"] = 1, ["quad9.net"] = 1,
		["adguard-dns.com"] = 1, ["nextdns.io"] = 1, ["libredns.gr"] = 1
	}
	while true do
		if map[domain] then return true end
		local p = domain:find("%.")
		if not p then break end
		domain = domain:sub(p + 1)
	end
	return false
end

function parse_realm_uri(uri)
	uri = trim(uri)
	if uri == "" then return nil end
	-- realm[+http]://token@server/realm_id?query
	local scheme = (uri:match("^realm%+http://") and "realm+http") or (uri:match("^realm://") and "realm")
	if not scheme then return nil end
	uri = uri:gsub("^realm%+http://", ""):gsub("^realm://", "")
	local token, server_url, realm_id, query = uri:match("^([^@]+)@([^/]+)/([^?]*)%??(.*)$")
	if not token or not server_url or not realm_id then return nil end
	realm_id = realm_id:gsub("/+$", "")
	local address, port = server_url:match("^%[([^%]]+)%]:(%d+)$") --ipv6:port
	if not address then
		address, port = server_url:match("^([^:]+):(%d+)$") --ipv4[domain]:port
	end
	address = address or server_url:match("^%[([^%]]+)%]$") or server_url
	port = tonumber(port) or (scheme == "realm+http" and 80 or 443)
	local realm = {
		scheme = scheme,
		token = token,
		server_url = server_url,
		address = address,
		port = port,
		realm_id = realm_id
	}
	-- 解析 query 中的 stun=
	local stun_servers
	for v in (query or ""):gmatch("[Ss][Tt][Uu][Nn]=([^&]+)") do
		stun_servers = stun_servers or {}
		stun_servers[#stun_servers + 1] = v
	end
	realm.stun_servers = stun_servers
	return realm
end

function get_network_devices()
	local _sysnet = "/sys/class/net/"
	-- Map UCI interface names to their device names and vice versa
	local _iface_to_dev = {}
	local _dev_to_ifaces = {}
	local _iface_proto = {}
	uci:foreach("network", "interface", function(sec)
		local name = sec[".name"]
		if name ~= "loopback" then
			_iface_proto[name] = sec.proto
			if sec.device then
				_iface_to_dev[name] = sec.device
				_dev_to_ifaces[sec.device] = _dev_to_ifaces[sec.device] or {}
				table.insert(_dev_to_ifaces[sec.device], name)
			end
		end
	end)
	-- Classify device type using sysfs attributes
	local function classify_sysfs(dev)
		if fs.stat(_sysnet .. dev .. "/bridge", "type") == "dir" then
			return i18n.translate("Bridge")
		elseif fs.stat(_sysnet .. dev .. "/wireless", "type") == "dir" then
			return i18n.translate("Wireless Adapter")
		elseif dev:match("^tun") or dev:match("^tap") or dev:match("^wg") or dev:match("^ppp") then
			return i18n.translate("Tunnel Interface")
		else
			return i18n.translate("Ethernet Adapter")
		end
	end
	-- Classify offline UCI interfaces by config hints
	local function classify_uci(dev_name, proto)
		if dev_name and dev_name:match("^br%-") then
			return i18n.translate("Bridge")
		elseif proto == "wireguard" or proto == "pppoe" or proto == "pptp" or proto == "l2tp" then
			return i18n.translate("Tunnel Interface")
		else
			return i18n.translate("Interface")
		end
	end

	local _seen = {}
	local _devices = {}
	-- Active kernel devices from /sys/class/net/
	-- Skip bridge member ports (/master) and DSA master devices (/dsa)
	local _iter = fs.dir(_sysnet)
	if _iter then
		for dev in _iter do
			if dev ~= "lo"
				and not dev:match("^veth")
				and not dev:match("^ifb")
				and not dev:match("^gre")
				and not dev:match("^sit")
				and not dev:match("^ip6tnl")
				and not dev:match("^erspan")
				and not fs.stat(_sysnet .. dev .. "/master", "type")
				and not fs.stat(_sysnet .. dev .. "/dsa", "type")
			then
				local dtype = classify_sysfs(dev)
				local label = dtype .. ': "' .. dev .. '"'
				if _dev_to_ifaces[dev] then
					label = label .. " (" .. table.concat(_dev_to_ifaces[dev], ", ") .. ")"
				end
				_devices[#_devices + 1] = { name = dev, label = label, sort = dtype .. ":" .. dev }
				_seen[dev] = true
			end
		end
	end
	-- UCI interfaces whose device does not currently exist
	for iface, dev in pairs(_iface_to_dev) do
		if not _seen[dev] then
			local dtype = classify_uci(dev, _iface_proto[iface])
			local label = dtype .. ': "' .. iface .. '"'
			_devices[#_devices + 1] = { name = iface, label = label, sort = "zzz:" .. iface }
			_seen[dev] = true
		end
	end
	table.sort(_devices, function(a, b) return a.sort < b.sort end)
	return _devices
end


function table_remove_duplicates(t)
	if not t or #t == 0 then return nil end
	local t_lookup = {}
	local new_t = {}
	local x
	for _, x in ipairs(t) do
		if x and #x > 0 then
			if not t_lookup[x] then
				t_lookup[x] = x
				new_t[#new_t+1] = x
			end
		end
	end
	return new_t
end

function gen_wireguard_key()
	if sys.call("command -v wg >/dev/null") == 0 then
		local private_key = sys.exec('echo -n $(wg genkey)')
		local public_key = sys.exec("echo -n $(echo " .. util.shellquote(private_key) .. " | wg pubkey)")
		return {
			private_key = private_key,
			public_key = public_key
		}
	end
	local xray = finded_com("xray")
	if xray then
		local result = sys.exec(util.shellquote(xray) .. " wg | awk -F ': ' '{print $2}'")
		local s = split(result, "\n")
		local private_key = s[1]
		local public_key = s[2]
		return {
			private_key = private_key,
			public_key = public_key
		}
	end
	local sb = finded_com("sing-box")
	if sb then
		local result = sys.exec(util.shellquote(sb) .. " generate wg-keypair | awk '{print $2}'")
		local s = split(result, "\n")
		local private_key = s[1]
		local public_key = s[2]
		return {
			private_key = private_key,
			public_key = public_key
		}
	end
end

function get_socks_port_by_cache(node_id)
	return get_cache_var("node_%s_socks_port" % { node_id })
end

function set_socks_port_to_cache(node_id, v)
	set_cache_var("node_%s_socks_port" % { node_id }, v)
end
