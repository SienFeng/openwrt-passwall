-- Copyright (C) 2018-2020 L-WRT Team
-- Copyright (C) 2021-2025 xiaorouji
-- Copyright (C) 2026 Openwrt-Passwall Organization

module("luci.controller.passwall", package.seeall)
local api = require "luci.passwall.api"
local appname = api.appname		-- not available
local c_config = api.c_config	-- not available
local uci, uci_get, uci_set, uci_del, uci_foreach, uci_save = api.uci, api.uci_get_c, api.uci_set_c, api.uci_del_c, api.uci_foreach_c, api.uci_save_c
local fs = api.fs
local http = require "luci.http"
local util = require "luci.util"
local i18n = require "luci.i18n"
local jsonStringify = luci.jsonc.stringify
local jsonParse = luci.jsonc.parse

function index()
	if not nixio.fs.access("/etc/config/passwall") then
		if nixio.fs.access("/usr/share/passwall/0_default_config") then
			luci.sys.call('cp -f /usr/share/passwall/0_default_config /etc/config/passwall')
		else return end
	end
	luci.sys.call("mkdir -p /etc/passwall/rules")
	local api = require "luci.passwall.api"
	local appname = api.appname		-- global definitions not available
	local fs = api.fs
	entry({"admin", "services", appname}).dependent = true
	entry({"admin", "services", appname, "show"}, call("show_menu")).leaf = true
	entry({"admin", "services", appname, "hide"}, call("hide_menu")).leaf = true
	local e
	if api.uci_get_c("@global[0]", "hide_from_luci") ~= "1" then
		e = entry({"admin", "services", appname}, alias("admin", "services", appname, "settings"), _("Pass Wall"), -1)
	else
		e = entry({"admin", "services", appname}, alias("admin", "services", appname, "settings"), nil, -1)
	end
	e.dependent = true
	e.acl_depends = { "luci-app-passwall" }
	--[[ Client ]]
	entry({"admin", "services", appname, "settings"}, cbi(appname .. "/client/global"), _("Basic Settings"), 1).dependent = true
	entry({"admin", "services", appname, "node_list"}, cbi(appname .. "/client/node_list"), _("Node List"), 2).dependent = true
	entry({"admin", "services", appname, "node_subscribe"}, cbi(appname .. "/client/node_subscribe"), _("Node Subscribe"), 3).dependent = true
	entry({"admin", "services", appname, "other"}, cbi(appname .. "/client/other"), _("Other Settings"), 92).leaf = true
	if api.is_finded("haproxy") then
		entry({"admin", "services", appname, "haproxy"}, cbi(appname .. "/client/haproxy"), _("Load Balancing"), 93).leaf = true
	end
	entry({"admin", "services", appname, "app_update"}, cbi(appname .. "/client/app_update"), _("App Update"), 95).leaf = true
	entry({"admin", "services", appname, "rule"}, cbi(appname .. "/client/rule"), _("Rule Manage"), 96).leaf = true
	entry({"admin", "services", appname, "rule_list"}, cbi(appname .. "/client/rule_list", {autoapply = true}), _("Rule List"), 97).leaf = true
	entry({"admin", "services", appname, "node_subscribe_config"}, cbi(appname .. "/client/node_subscribe_config")).leaf = true
	entry({"admin", "services", appname, "node_config"}, cbi(appname .. "/client/node_config")).leaf = true
	entry({"admin", "services", appname, "shunt_rules"}, cbi(appname .. "/client/shunt_rules")).leaf = true
	entry({"admin", "services", appname, "socks_config"}, cbi(appname .. "/client/socks_config")).leaf = true
	entry({"admin", "services", appname, "acl"}, cbi(appname .. "/client/acl"), _("Access control"), 98).leaf = true
	entry({"admin", "services", appname, "acl_config"}, cbi(appname .. "/client/acl_config")).leaf = true
	entry({"admin", "services", appname, "log"}, template(appname .. "/log/log"), _("Runtime Logs"), 999).leaf = true

	--[[ Server ]]
	entry({"admin", "services", appname, "server"}, cbi(appname .. "/server/index"), _("Server-Side"), 99).leaf = true
	entry({"admin", "services", appname, "server_config"}, cbi(appname .. "/server/server_config")).leaf = true
	entry({"admin", "services", appname, "server_user_config"}, cbi(appname .. "/server/user_config")).leaf = true

	--[[ API ]]
	entry({"admin", "services", appname, "server_update_config"}, call("server_update_config")).leaf = true
	entry({"admin", "services", appname, "server_status"}, call("server_status")).leaf = true
	entry({"admin", "services", appname, "server_log"}, call("server_log")).leaf = true
	entry({"admin", "services", appname, "server_get_log"}, call("server_get_log")).leaf = true
	entry({"admin", "services", appname, "server_clear_log"}, call("server_clear_log")).leaf = true
	entry({"admin", "services", appname, "link_add_node"}, call("link_add_node")).leaf = true
	entry({"admin", "services", appname, "socks_autoswitch_add_node"}, call("socks_autoswitch_add_node")).leaf = true
	entry({"admin", "services", appname, "socks_autoswitch_remove_node"}, call("socks_autoswitch_remove_node")).leaf = true
	entry({"admin", "services", appname, "gen_client_config"}, call("gen_client_config")).leaf = true
	entry({"admin", "services", appname, "get_now_use_node"}, call("get_now_use_node")).leaf = true
	entry({"admin", "services", appname, "get_redir_log"}, call("get_redir_log")).leaf = true
	entry({"admin", "services", appname, "get_socks_log"}, call("get_socks_log")).leaf = true
	entry({"admin", "services", appname, "get_chinadns_log"}, call("get_chinadns_log")).leaf = true
	entry({"admin", "services", appname, "get_smartdns_log"}, call("get_smartdns_log")).leaf = true
	entry({"admin", "services", appname, "get_log"}, call("get_log")).leaf = true
	entry({"admin", "services", appname, "clear_log"}, call("clear_log")).leaf = true
	entry({"admin", "services", appname, "index_status"}, call("index_status")).leaf = true
	entry({"admin", "services", appname, "haproxy_status"}, call("haproxy_status")).leaf = true
	entry({"admin", "services", appname, "socks_status"}, call("socks_status")).leaf = true
	entry({"admin", "services", appname, "connect_status"}, call("connect_status")).leaf = true
	entry({"admin", "services", appname, "ping_node"}, call("ping_node")).leaf = true
	entry({"admin", "services", appname, "urltest_node"}, call("urltest_node")).leaf = true
	entry({"admin", "services", appname, "update_config"}, call("update_config")).leaf = true
	entry({"admin", "services", appname, "add_node"}, call("add_node")).leaf = true
	entry({"admin", "services", appname, "set_node"}, call("set_node")).leaf = true
	entry({"admin", "services", appname, "copy_node"}, call("copy_node")).leaf = true
	entry({"admin", "services", appname, "clear_all_nodes"}, call("clear_all_nodes")).leaf = true
	entry({"admin", "services", appname, "chain_dependents"}, call("chain_dependents")).leaf = true
	entry({"admin", "services", appname, "delete_select_nodes"}, call("delete_select_nodes")).leaf = true
	entry({"admin", "services", appname, "reassign_group"}, call("reassign_group")).leaf = true
	entry({"admin", "services", appname, "get_node"}, call("get_node")).leaf = true
	entry({"admin", "services", appname, "save_node_list_opt"}, call("save_node_list_opt")).leaf = true
	entry({"admin", "services", appname, "update_rules"}, call("update_rules")).leaf = true
	entry({"admin", "services", appname, "rollback_rules"}, call("rollback_rules")).leaf = true
	entry({"admin", "services", appname, "subscribe_del_node"}, call("subscribe_del_node")).leaf = true
	entry({"admin", "services", appname, "subscribe_del_all"}, call("subscribe_del_all")).leaf = true
	entry({"admin", "services", appname, "subscribe_manual"}, call("subscribe_manual")).leaf = true
	entry({"admin", "services", appname, "subscribe_manual_all"}, call("subscribe_manual_all")).leaf = true
	entry({"admin", "services", appname, "flush_set"}, call("flush_set")).leaf = true
	entry({"admin", "services", appname, "get_shunt_rules"}, call("get_shunt_rules")).leaf = true
	entry({"admin", "services", appname, "add_shunt_rule"}, call("add_shunt_rule")).leaf = true
	entry({"admin", "services", appname, "delete_select_shunt_rules"}, call("delete_select_shunt_rules")).leaf = true

	--[[rule_list]]
	entry({"admin", "services", appname, "read_rulelist"}, call("read_rulelist")).leaf = true

	--[[Components update]]
	entry({"admin", "services", appname, "check_" .. appname}, call("app_check")).leaf = true
	entry({"admin", "services", appname, "update_" .. appname}, call("app_update")).leaf = true
	entry({"admin", "services", appname, "version_" .. appname}, call("app_version")).leaf = true
	local coms = require "luci.passwall.com"
	local com
	for _, com in ipairs(coms.order) do
		entry({"admin", "services", appname, "check_" .. com}, call("com_check", com)).leaf = true
		entry({"admin", "services", appname, "update_" .. com}, call("com_update", com)).leaf = true
		entry({"admin", "services", appname, "version_" .. com}, call("com_version", com)).leaf = true
	end

	--[[Backup]]
	entry({"admin", "services", appname, "create_backup"}, call("create_backup")).leaf = true
	entry({"admin", "services", appname, "restore_backup"}, call("restore_backup")).leaf = true
	entry({"admin", "services", appname, "reset_config"}, call("reset_config")).leaf = true

	--[[geoview]]
	entry({"admin", "services", appname, "geo_view"}, call("geo_view")).leaf = true

	entry({"admin", "services", appname, "fetch_certsha256"}, call("fetch_certsha256")).leaf = true
	entry({"admin", "services", appname, "gen_wireguard_key"}, call("gen_wireguard_key")).leaf = true
end

local function http_write_json(content)
	http.prepare_content("application/json")
	http.write(jsonStringify(content or {code = 1}))
end

local function http_write_json_ok(data)
	http.prepare_content("application/json")
	http.write(jsonStringify({code = 1, data = data}))
end

local function http_write_json_error(data)
	http.prepare_content("application/json")
	http.write(jsonStringify({code = 0, data = data}))
end

-- 名称只能含有这些字符，与 uci 对节名和选项名的要求一致
local function is_name(value)
	return type(value) == "string" and value:match("^[%w_]+$") ~= nil
end

-- 取指定类型的节；名称不合法、不存在或类型不符时返回 nil
local function get_section(id, section_type)
	local section = is_name(id) and uci_get(id)
	return section and section[".type"] == section_type and section or nil
end

local function alert_and_close(text)
	http.prepare_content("text/html; charset=utf-8")
	http.write(string.format("<script>alert('%s');window.close();</script>", i18n.translate(text)))
end

local function write_log_file(path)
	if path and fs.access(path) then
		http.prepare_content("text/plain; charset=utf-8")
		http.write(luci.sys.exec("tail -n 5000 " .. util.shellquote(path)))
	else
		alert_and_close("Not enabled log")
	end
end

-- 会改动设置、删除文件或执行动作的接口都要先通过 test_post_security()：只接受带 token 的 POST，
-- 否则其他网页可以借用已登录的浏览器来调用
function show_menu()
	-- 这个地址由用户直接打开，先显示确认按钮，点击后再提交
	if http.getenv("REQUEST_METHOD") ~= "POST" then
		luci.template.render(appname .. "/global/show_menu")
		return
	end
	if not luci.dispatcher.test_post_security() then return end
	api.sh_uci_del(c_config, "@global[0]", "hide_from_luci", true)
	api.remove("/tmp/luci-*")
	luci.sys.call("/etc/init.d/rpcd restart >/dev/null")
	http.redirect(api.url())
end

function hide_menu()
	if not luci.dispatcher.test_post_security() then return end
	api.sh_uci_set(c_config, "@global[0]", "hide_from_luci", "1", true)
	api.remove("/tmp/luci-*")
	luci.sys.call("/etc/init.d/rpcd restart >/dev/null")
	http.redirect(luci.dispatcher.build_url("admin", "status", "overview"))
end

function link_add_node()
	if not luci.dispatcher.test_post_security() then return end
	-- 分片接收以突破uhttpd的限制
	local tmp_file = "/tmp/links.conf"
	local chunk = http.formvalue("chunk")
	local chunk_index = tonumber(http.formvalue("chunk_index"))
	local total_chunks = tonumber(http.formvalue("total_chunks"))
	local group = http.formvalue("group") or "default"

	if chunk and chunk_index ~= nil and total_chunks ~= nil then
		-- 按顺序拼接到文件
		local mode = "a"
		if chunk_index == 0 then
			mode = "w"
		end
		local f = io.open(tmp_file, mode)
		local written = f and f:write(chunk)
		if not (f and f:close() and written) then
			http.status(500, "Write failed")
			return
		end
		-- 如果是最后一片，才执行
		if chunk_index + 1 == total_chunks then
			luci.sys.call("lua /usr/share/passwall/subscribe.lua add " .. util.shellquote(group))
		end
	end
end

function socks_autoswitch_add_node()
	if not luci.dispatcher.test_post_security() then return end
	local id = http.formvalue("id")
	local key = http.formvalue("key")
	if get_section(id, "socks") and key and key ~= "" then
		uci_set(id, "enable_autoswitch", "1")
		local new_list = uci_get(id, "autoswitch_backup_node") or {}
		for i = #new_list, 1, -1 do
			if (uci_get(new_list[i], "remarks") or ""):find(key, 1, true) then
				table.remove(new_list, i)
			end
		end
		for k, e in ipairs(api.get_valid_nodes()) do
			if e.node_type == "normal" and e["remark"]:find(key, 1, true) then
				table.insert(new_list, e.id)
			end
		end
		uci_set(id, "autoswitch_backup_node", new_list)
		uci_save()
	end
	http.redirect(api.url("socks_config", id))
end

function socks_autoswitch_remove_node()
	if not luci.dispatcher.test_post_security() then return end
	local id = http.formvalue("id")
	local key = http.formvalue("key")
	if get_section(id, "socks") and key and key ~= "" then
		uci_set(id, "enable_autoswitch", "1")
		local new_list = uci_get(id, "autoswitch_backup_node") or {}
		for i = #new_list, 1, -1 do
			if (uci_get(new_list[i], "remarks") or ""):find(key, 1, true) then
				table.remove(new_list, i)
			end
		end
		uci_set(id, "autoswitch_backup_node", new_list)
		uci_save()
	end
	http.redirect(api.url("socks_config", id))
end


function gen_client_config()
	local id = http.formvalue("id")
	if not get_section(id, "nodes") then
		http.redirect(api.url("node_list"))
		return
	end
	local config_file = api.TMP_PATH .. "/config_" .. id
	luci.sys.call(string.format("/usr/share/passwall/app.sh run_socks flag=config_%s node=%s bind=127.0.0.1 socks_port=1080 config_file=%s no_run=1", id, id, config_file))
	if nixio.fs.access(config_file) then
		http.prepare_content("application/json")
		http.write(fs.readfile(config_file) or "")
		api.remove(config_file)
	else
		http.redirect(api.url("node_list"))
	end
end

function get_now_use_node()
	local path = api.TMP_PATH .. "/acl/default"
	local e = {}
	local node = api.get_cache_var("ACL_GLOBAL_node")
	if node then
		e["global"] = node
	end
	http_write_json(e)
end

function get_redir_log()
	local id = http.formvalue("id")
	if not is_name(id) then
		alert_and_close("Not enabled log")
		return
	end
	local path = api.TMP_PATH .. "/acl/" .. id
	local name = "global"
	if id ~= "default" then
		local acl_node = uci_get(id, "node") or "nil"
		local use_global_config = uci_get(id, "use_global_config") == "1"
		local global_enabled = uci_get("@global[0]", "enabled") == "1"
		if (use_global_config or acl_node == "default") and global_enabled then
			path = api.TMP_PATH .. "/acl/default"
			if uci_get("@global[0]", "log_node") ~= "1" then
				alert_and_close("The access control node is the same as the global node. Please enable global logging.")
				return
			end
		else
			name = "node"
		end
	end
	write_log_file(path .. "/" .. name .. ".log")
end

function get_socks_log()
	local name = http.formvalue("name")
	write_log_file(is_name(name) and api.TMP_PATH .. "/" .. name .. ".log")
end

function get_chinadns_log()
	local flag = http.formvalue("flag")
	if not is_name(flag) then
		alert_and_close("Not enabled log")
		return
	end
	local path = api.TMP_PATH .. "/acl/" .. flag .. "/chinadns_ng.log"
	if flag ~= "default" then
		local acl_node = uci_get(flag, "node") or "nil"
		local use_global_config = uci_get(flag, "use_global_config") == "1"
		if (use_global_config or acl_node == "default") and uci_get("@global[0]", "enabled") == "1" then
			path = api.TMP_PATH .. "/acl/default/chinadns_ng.log"
			if uci_get("@global[0]", "log_chinadns_ng") ~= "1" then
				alert_and_close("The access control node is the same as the global node. Please enable global logging.")
				return
			end
		end
	end
	write_log_file(path)
end

function get_smartdns_log()
	write_log_file(api.TMP_PATH .. "/acl/default/smartdns.log")
end

function get_log()
	-- luci.sys.exec("[ -f /tmp/log/passwall.log ] && sed '1!G;h;$!d' /tmp/log/passwall.log > /tmp/log/passwall_show.log")
	-- 日志里有节点名称，不能当作网页显示
	http.prepare_content("text/plain; charset=utf-8")
	http.write(luci.sys.exec("[ -f '/tmp/log/passwall.log' ] && cat /tmp/log/passwall.log"))
end

function clear_log()
	if not luci.dispatcher.test_post_security() then return end
	luci.sys.call("echo '' > /tmp/log/passwall.log")
end

local function read_resource_sample()
	local processes = fs.dir("/proc")
	if not processes then
		return
	end

	local sample = {rss_kib = 0, process_ticks = {}}
	for pid in processes do
		if pid:match("^%d+$") then
			local path = "/proc/" .. pid
			local cmdline = fs.readfile(path .. "/cmdline")
			if cmdline and cmdline:find(appname .. "/", 1, true) then
				local stat = fs.readfile(path .. "/stat") or ""
				local fields = {}
				-- comm 字段位于括号中，其中可能包含空格和右括号。
				for field in (stat:match("^%d+ %(.+%) (.+)") or ""):gmatch("%S+") do
					fields[#fields + 1] = field
				end
				-- 去掉 PID 和 comm 后，utime、stime、starttime 分别是第 12、13、20 项。
				local utime, stime, starttime = tonumber(fields[12]), tonumber(fields[13]), fields[20]
				if utime and stime and starttime then
					sample.process_ticks[pid .. ":" .. starttime] = utime + stime
					local status = fs.readfile(path .. "/status") or ""
					sample.rss_kib = sample.rss_kib + (tonumber(status:match("\nVmRSS:[ \t]+(%d+)")) or 0)
				end
			end
		end
	end

	local stat = fs.readfile("/proc/stat") or ""
	local cpu = stat:match("^cpu[ \t]+([^\n]+)")
	if cpu then
		local total, count = 0, 0
		for ticks in cpu:gmatch("%d+") do
			-- guest 计数已包含在 user 和 nice 中，不重复累加。
			if count == 8 then break end
			total = total + tonumber(ticks)
			count = count + 1
		end
		sample.cpu_ticks = total
	end
	return sample
end

function index_status()
	local e = {}
	local dns_shunt = uci_get("@global[0]", "dns_shunt") or "dnsmasq"
	if dns_shunt == "smartdns" then
		local config_file = api.TMP_PATH .. "/acl/default/smartdns.conf"
		e.dns_mode_status = luci.sys.call("/bin/busybox top -bn1 | grep -v 'grep' | grep -F %s | grep 'smartdns' >/dev/null" % util.shellquote(config_file)) == 0
	elseif dns_shunt == "chinadns-ng" then
		e.dns_mode_status = luci.sys.call("/bin/busybox top -bn1 | grep -v 'grep' | grep '%s/bin/' | grep 'default' | grep 'chinadns_ng' >/dev/null" % api.TMP_PATH) == 0
	else
		e.dns_mode_status = luci.sys.call("netstat -apn | grep ':15353 ' >/dev/null") == 0
	end

	e.haproxy_status = "-1"
	if api.is_finded("haproxy") then
		e.haproxy_status = (luci.sys.call("/bin/busybox top -bn1 | grep -v 'grep' | grep '%s/bin/' | grep haproxy >/dev/null" % appname) == 0) and "0" or "1"
	end

	if api.get_cache_var("ENABLED_DEFAULT_ACL") == "1" then
		e["core_status"] = luci.sys.call("/bin/busybox top -bn1 | grep -v 'grep' | grep '%s/bin/' | grep 'default' | grep 'global' >/dev/null" % api.TMP_PATH) == 0
	end
	e.resource_sample = read_resource_sample()
	http_write_json(e)
end

function haproxy_status()
	local e = {}
	e["status"] = luci.sys.call("/bin/busybox top -bn1 | grep -v 'grep' | grep '%s/bin/' | grep haproxy >/dev/null" % appname) == 0
	http_write_json(e)
end

function socks_status()
	local e = {}
	local index = http.formvalue("index")
	local id = http.formvalue("id")
	e.index = index
	if not is_name(id) then
		http_write_json(e)
		return
	end
	e.socks_status = luci.sys.call(string.format("/bin/busybox top -bn1 | grep -v -E 'grep|acl/|acl_' | grep '%s/bin/' | grep '/%s' > /dev/null", appname, id)) == 0
	local use_http = uci_get(id, "http_port") or 0
	e.use_http = 0
	e.http_status = false
	if tonumber(use_http) > 0 then
		e.use_http = 1
		e.http_status = luci.sys.call(string.format("/bin/busybox top -bn1 | grep -v -E 'grep|acl/|acl_' | grep '%s/bin/' | grep '/%s' | grep -E '\\+http|_http' > /dev/null", appname, id)) == 0
	end
	http_write_json(e)
end

function connect_status()
	local e = {}
	e.use_time = ""
	local url = http.formvalue("url")
	if not url or not url:match("^https?://") then
		http_write_json(e)
		return
	end
	local aliyun = string.find(url, "aliyun")
	local chn_list = uci_get("@global[0]", "chn_list") or "direct"
	local gfw_list = uci_get("@global[0]", "use_gfw_list") or "1"
	local proxy_mode = uci_get("@global[0]", "tcp_proxy_mode") or "proxy"
	local localhost_proxy = uci_get("@global[0]", "localhost_proxy") or "1"
	local socks_server = (localhost_proxy == "0") and api.get_cache_var("GLOBAL_SOCKS_server") or ""
	local curl_args = "-A 'Mozilla/5.0' -w '%{http_code}:%{time_pretransfer}:%{time_starttransfer}' " .. util.shellquote(url)
	if socks_server and socks_server ~= "" then
		if (chn_list == "proxy" and gfw_list == "0" and proxy_mode ~= "proxy" and aliyun ~= nil) or (chn_list == "0" and gfw_list == "0" and proxy_mode == "proxy") then
		-- 中国列表+阿里 or 全局
			curl_args = "-x " .. util.shellquote("socks5h://" .. socks_server) .. " " .. curl_args
		elseif aliyun == nil then
		-- 其他代理模式+阿里以外网站
			curl_args = "-x " .. util.shellquote("socks5h://" .. socks_server) .. " " .. curl_args
		end
	end
	local result = luci.sys.exec('curl_result=$(/usr/bin/curl --connect-timeout 3 --max-time 5 -o /dev/null -I -sk ' .. curl_args .. '); [ $? -eq 0 ] && printf "%s" "$curl_result"')
	local code, pretransfer, starttransfer = result:match("^%s*(%d+):([%d%.]+):([%d%.]+)%s*$")
	code, pretransfer, starttransfer = tonumber(code), tonumber(pretransfer), tonumber(starttransfer)
	if code and code > 0 then e.http_code = code end
	-- A completed HTTP response, including 4xx/5xx, confirms homepage connectivity.
	if code and code >= 200 and code < 600 and pretransfer and pretransfer >= 0 and starttransfer and starttransfer > 0 and starttransfer >= pretransfer then
		-- HTTP request latency excludes connection and TLS handshakes.
		e.use_time = string.format("%.2f", (starttransfer - pretransfer) * 1000)
		e.handshake_time = string.format("%.2f", pretransfer * 1000)
		e.ping_type = "curl"
	end
	http_write_json(e)
end

function ping_node()
	local index = http.formvalue("index")
	local address = http.formvalue("address") or ""
	local port = http.formvalue("port")
	local type = http.formvalue("type") or "icmp"
	-- 以 - 开头的内容会被当成命令的选项，也不可能是地址
	if address:sub(1, 1) == "-" then address = "" end
	local e = {}
	e.index = index
	if type == "tcping" and luci.sys.exec("echo -n $(command -v tcping)") ~= "" then
		if api.is_ipv6(address) then
			address = api.get_ipv6_only(address)
		end
		local _, result = api.exec_call_as_direct(string.format("tcping -q -c 1 -i 1 -t 2 -p %s %s 2>&1 | grep -o 'time=[0-9]*' | awk -F '=' '{print $2}' 2>/dev/null", util.shellquote(port or ""), util.shellquote(address)))
		e.ping = result
	else
		local _, result = api.exec_call_as_direct("ping -c 1 -W 1 " .. util.shellquote(address) .. " 2>&1 | grep -o 'time=[0-9]*' | awk -F '=' '{print $2}' 2>/dev/null")
		e.ping = result
	end
	http_write_json(e)
end

function urltest_node()
	local index = http.formvalue("index")
	local id = http.formvalue("id")
	local e = {}
	e.index = index
	local result = get_section(id, "nodes") and luci.sys.exec("/usr/share/passwall/test.sh url_test_node " .. id) or ""
	local code, pretransfer, starttransfer = result:match("^%s*(%d+):([%d%.]+):([%d%.]+)%s*$")
	code, pretransfer, starttransfer = tonumber(code), tonumber(pretransfer), tonumber(starttransfer)
	if code and code > 0 then e.http_code = code end
	if code and code >= 200 and code < 600 and pretransfer and pretransfer >= 0 and starttransfer and starttransfer > 0 and starttransfer >= pretransfer then
		-- Keep node test parsing independent from the homepage test.
		e.use_time = string.format("%.2f", (starttransfer - pretransfer) * 1000)
		e.handshake_time = string.format("%.2f", pretransfer * 1000)
	end
	http_write_json(e)
end

-- data 是 JSON，值只能是字符串、数字或它们的列表；有一项不合法就全部不保存
local function update_options(get, set, save)
	local id = http.formvalue("id") or "" -- Node id
	local data_t = jsonParse(http.formvalue("data") or "") -- json new Data
	local valid = (is_name(id) or id:match("^@[%w_]+%[%d+%]$")) and get(id) and type(data_t) == "table" and next(data_t) ~= nil
	if valid then
		for k, v in pairs(data_t) do
			valid = valid and is_name(k) and v ~= false
			for _, item in ipairs(type(v) == "table" and v or { v }) do
				valid = valid and (type(item) == "string" or type(item) == "number")
			end
		end
	end
	if not valid then
		http_write_json_error()
		return
	end
	for k, v in pairs(data_t) do
		set(id, k, v)
	end
	save()
	http_write_json_ok()
end

function update_config()
	if not luci.dispatcher.test_post_security() then return end
	update_options(uci_get, uci_set, uci_save)
end

function add_node()
	if not luci.dispatcher.test_post_security() then return end
	local uid = api.gen_random_char()
	local group = http.formvalue("group")
	uci:section(c_config, "nodes", uid)
	if group and group ~= "default" then
		uci_set(uid, "group", group)
	end

	-- 页面添加时只创建节点并保留分组，类型由编辑页保存时写入。
	if http.formvalue("redirect") == "1" then
		uci_save()
		return http.redirect(api.url("node_config", uid))
	end

	if api.is_finded("ipt2socks") then
		uci_set(uid, "type", "Socks")
	elseif api.finded_com("sing-box") then
		uci_set(uid, "type", "sing-box")
	elseif api.finded_com("xray") then
		uci_set(uid, "type", "Xray")
	elseif api.is_finded("sslocal") then
		uci_set(uid, "type", "SS-Rust")
	elseif api.is_finded("ssr-local") then
		uci_set(uid, "type", "SSR")
	elseif api.finded_com("hysteria") then
		uci_set(uid, "type", "Hysteria2")
	elseif api.is_finded("naive") then
		uci_set(uid, "type", "Naiveproxy")
	end

	uci_save(true, true)
	http_write_json({result = uid})
end

-- 把节点设为主节点，或设为分流节点中某条规则的目标
function set_node()
	if not luci.dispatcher.test_post_security() then return end
	local type = http.formvalue("type")
	local config = http.formvalue("config")
	local section = http.formvalue("section")
	local shunt = get_section(type, "nodes")
	local is_rule = shunt and shunt.protocol == "_shunt" and (config == "default_node" or get_section(config, "shunt_rules"))
	if not get_section(section, "nodes") or not (is_rule or type == "@global[0]" and config == "node") then
		http.redirect(api.url("node_list"))
		return
	end
	if type == "@global[0]" then
		local node_protocol = uci_get(section, "protocol")
		if node_protocol == "_shunt" then
			local node_type = uci_get(section, "type")
			local dns_shunt = uci_get(type, "dns_shunt")
			local dns_key = (dns_shunt == "smartdns") and "smartdns_dns_mode" or "dns_mode"
			local dns_mode = uci_get(type, dns_key)
			local new_dns_mode = (node_type == "Xray") and "xray" or "sing-box"
			if dns_mode ~= new_dns_mode then
				uci_set(type, dns_key, new_dns_mode)
				uci_set(type, "v2ray_dns_mode", "tcp")
			end
		end
	end
	uci_set(type, config, section)
	uci_save(true, true)
	http.redirect(api.url("log"))
end

function copy_node()
	if not luci.dispatcher.test_post_security() then return end
	local node = get_section(http.formvalue("section"), "nodes")
	if not node then
		http.redirect(api.url("node_list"))
		return
	end
	local uid = api.gen_random_char()
	uci:section(c_config, "nodes", uid)
	for k, v in pairs(node) do
		if not k:match("^%.") and k ~= "group" then
			if k == "remarks" then v = (v or "") .. "(1)" end
			uci_set(uid, k, v)
		end
	end
	uci_set(uid, "add_mode", 1)
	uci_save()
	http.redirect(api.url("node_config", uid))
end

function clear_all_nodes()
	if not luci.dispatcher.test_post_security() then return end
	local group_names = api.get_group_names()
	-- 用到链式代理的主节点和访问控制保留引用并阻断，否则重新启用后流量会直连；其他的清除。要在删除节点和 Socks 服务之前判断
	for _, section_type in ipairs({ "global", "acl_rule" }) do
		uci_foreach(section_type, function(t)
			local node = t.node and uci_get(t.node)
			if not api.has_chain({ t }) then
				uci_del(t[".name"], "node")
			elseif node then
				api.save_lost_node(t[".name"], "node", node, nil, group_names)
			end
		end)
	end
	uci_foreach("subscribe_list", function(t)
		uci_del(t[".name"], "md5")
		-- 订阅组的链式设置保留：清掉后重新订阅的节点会悄悄少经过一跳，保留则由生成配置时阻断并提示
		for _, option in ipairs({ "preproxy_node", "to_node" }) do
			local node = t[option] and uci_get(t[option])
			if node then api.save_lost_node(t[".name"], option, node, nil, group_names) end
		end
	end)
	api.save_lost_outbounds(function() return true end, group_names)

	uci_set('@global[0]', "enabled", "0")
	uci_set('@global[0]', "socks_enabled", "0")
	uci_set('@global_haproxy[0]', "balancing_enable", "0")
	uci_foreach("socks", function(t)
		uci_del(t[".name"])
		uci_set(t[".name"], "autoswitch_backup_node", {})
	end)
	uci_foreach("haproxy_config", function(t)
		uci_del(t[".name"])
	end)
	uci_foreach("nodes", function(node)
		uci_del(node['.name'])
	end)

	uci_save(true, true)
end

-- 列出删除指定节点后会被阻断的设置，供删除前提示
function chain_dependents()
	local selected = {}
	for id in (http.formvalue("ids") or ""):gmatch("[^,]+") do
		selected[id] = true
	end
	http_write_json(api.get_blocked_by(selected))
end

function delete_select_nodes()
	if not luci.dispatcher.test_post_security() then return end
	local ids = http.formvalue("ids") or ""
	local redirect = http.formvalue("redirect")
	local selected = {}
	for id in ids:gmatch("[^,]+") do
		selected[id] = true
	end
	if not next(selected) then
		if redirect == "1" then
			http.redirect(api.url("node_list"))
		end
		return
	end

	local function remove_selected_from_list(t, option)
		local values = t[option]
		if not values then return end
		if type(values) ~= "table" then values = { values } end
		local remaining = {}
		for _, id in ipairs(values) do
			if not selected[id] then
				remaining[#remaining + 1] = id
			end
		end
		if #remaining < #values then
			uci_set(t[".name"], option, remaining)
		end
	end

	-- 以下要在改动之前取得：各组的备注，链路中的各跳，以及被引用的节点里哪些用到链式代理（包括经分流、分组和 Socks 服务间接用到）
	local group_names, hops, chained = api.get_group_names(), api.get_hops(), {}
	for _, section_type in ipairs({ "global", "socks", "acl_rule", "nodes" }) do
		uci_foreach(section_type, function(t)
			for option, id in pairs(t) do
				if selected[id] and chained[id] == nil and option ~= ".name" then chained[id] = api.has_chain({ { node = id } }) end
			end
		end)
	end

	-- 链路上的引用保留：清掉会让流量直连或链路悄悄变短，保留则由生成配置时阻断并提示；
	-- 另外记下被删的节点，重新订阅后可以找回。返回是否需要保留
	local function keep_reference(t, option)
		local id = t[option]
		if option ~= "preproxy_node" and option ~= "to_node" and not option:find("_proxy_tag$")
			and not api.get_rule_front(t, option) and not chained[id] and not hops[t[".name"]] then return false end
		api.save_lost_node(t[".name"], option, uci_get(id) or {}, nil, group_names)
		return true
	end

	local nodes_to_delete = {}
	local subscription_groups = {}
	uci_foreach("nodes", function(t)
		local id = t[".name"]
		if selected[id] then
			nodes_to_delete[#nodes_to_delete + 1] = id
			if t.add_mode == "2" and t.group and t.group ~= "" then
				subscription_groups[t.group] = true
			end
			return
		end
		for option, value in pairs(t) do
			if type(value) == "string" and selected[value] and option ~= "fallback_node" then
				keep_reference(t, option)
			end
		end
		remove_selected_from_list(t, "urltest_node")
		remove_selected_from_list(t, "balancing_node")
		if selected[t.fallback_node] then
			uci_del(id, "fallback_node")
		end
	end)

	local global = uci_get("@global[0]") or {}
	if selected[global.node] and not keep_reference({ [".name"] = "@global[0]", node = global.node }, "node") then
		uci_del("@global[0]", "node")
	end
	local replacement_node
	uci_foreach("socks", function(t)
		local id = t[".name"]
		remove_selected_from_list(t, "autoswitch_backup_node")
		if selected[t.node] and not keep_reference(t, "node") then
			if replacement_node == nil then
				local node = api.get_random_normal_node(nodes_to_delete)
				replacement_node = node and node[".name"] or false
			end
			if replacement_node then
				uci_set(id, "node", replacement_node)
			else
				uci_set(id, "enabled", "0")
			end
		end
	end)
	local haproxy_to_delete = {}
	uci_foreach("haproxy_config", function(t)
		if selected[t.lbss] then
			haproxy_to_delete[#haproxy_to_delete + 1] = t[".name"]
		end
	end)
	for _, id in ipairs(haproxy_to_delete) do
		uci_del(id)
	end
	uci_foreach("acl_rule", function(t)
		if selected[t.node] and not keep_reference(t, "node") then
			uci_del(t[".name"], "node")
		end
	end)
	uci_foreach("subscribe_list", function(t)
		for _, option in ipairs({ "preproxy_node", "to_node" }) do
			if selected[t[option]] then keep_reference(t, option) end
		end
		if subscription_groups[t.remark] then
			uci_del(t[".name"], "md5")
		end
	end)
	api.save_lost_outbounds(function(id) return selected[id] end, group_names)
	for _, id in ipairs(nodes_to_delete) do
		uci_del(id)
	end

	if redirect == "1" then
		uci_save()
		http.redirect(api.url("node_list"))
	else
		uci_save(true, true)
	end
end

function get_node()
	local id = http.formvalue("id")
	local result = {}
	local show_node_info = uci_get("@global_other[0]", "show_node_info") or "0"

	local function add_is_ipv6_key(o)
		if o and o.address and show_node_info == "1" then
			local f = api.get_ipv6_full(o.address)
			if f ~= "" then
				o.ipv6 = true
				o.full_address = f
			end
		end
	end

	if id then
		result = uci_get(id)
		add_is_ipv6_key(result)
	else
		local default_nodes = {}
		local other_nodes = {}
		uci_foreach("nodes", function(t)
			add_is_ipv6_key(t)
			if not t.group or t.group == "" then
				default_nodes[#default_nodes + 1] = t
			else
				other_nodes[#other_nodes + 1] = t
			end
		end)
		for i = 1, #default_nodes do result[#result + 1] = default_nodes[i] end
		for i = 1, #other_nodes do result[#result + 1] = other_nodes[i] end
		-- 流量会被阻断的原因
		local get_blocked = api.get_blocked_checker(result)
		for _, t in ipairs(result) do
			local reasons = get_blocked(t)
			if #reasons > 0 then t.blocked = reasons end
		end
	end
	http_write_json(result)
end

function reassign_group()
	if not luci.dispatcher.test_post_security() then return end
	local ids = http.formvalue("ids") or ""
	local group = http.formvalue("group") or "default"
	for id in ids:gmatch("([^,]+)") do
		if not get_section(id, "nodes") then
			-- 页面打开后节点已被删除
		elseif group ~="" and group ~= "default" then
			api.sh_uci_set(c_config, id, "group", group)
		else
			api.sh_uci_del(c_config, id, "group")
		end
	end
	api.sh_uci_commit(c_config)
	http_write_json({ status = "ok" })
end

function save_node_list_opt()
	if not luci.dispatcher.test_post_security() then return end
	local option = http.formvalue("option")
	local value = http.formvalue("value") or ""
	if option == "auto_detection_time" or option == "show_node_info" or option == "url_test_url" then
		api.sh_uci_set(c_config, "@global_other[0]", option, value, true)
	end
	http_write_json({ status = "ok" })
end

-- 只保留 rule_update.lua 认得的规则名称
local function get_rule_names(value)
	local names = {}
	for name in (value or ""):gmatch("[^,]+") do
		if api.is_exist({ "gfwlist", "chnroute", "chnroute6", "chnlist", "geoip", "geosite" }, name) then names[#names + 1] = name end
	end
	return table.concat(names, ",")
end

function update_rules()
	if not luci.dispatcher.test_post_security() then return end
	local update = get_rule_names(http.formvalue("update"))
	if update == "" then
		http_write_json_error({ message = "missing update target" })
		return
	end
	luci.sys.call("lua /usr/share/passwall/rule_update.lua log '" .. update .. "' > /dev/null 2>&1 &")
	http_write_json()
end

function rollback_rules()
	if not luci.dispatcher.test_post_security() then return end
	local arg_type = http.formvalue("type")
	local rules = get_rule_names(http.formvalue("rules"))
	if arg_type ~= "geoip" and arg_type ~= "geosite" then
		http_write_json_error()
		return
	end
	local bak_dir = "/tmp/bak_v2ray/"
	local geo_dir = (uci_get("@global_rules[0]", "v2ray_location_asset") or "/usr/share/v2ray/")
	local geo2rule = uci_get("@global_rules[0]", "geo2rule") or "0"
	fs.move(bak_dir .. arg_type .. ".dat", geo_dir .. arg_type .. ".dat")
	fs.rmdir(bak_dir)
	if geo2rule == "1" and rules ~= "" then
		luci.sys.call("lua /usr/share/passwall/rule_update.lua log '" .. rules .. "' rollback > /dev/null")
	end
	uci_set("@global[0]", "flush_set", "1")
	uci_save(true)
	http_write_json_ok()
end

function server_update_config()
	if not luci.dispatcher.test_post_security() then return end
	update_options(api.uci_get_s, api.uci_set_s, api.uci_save_s)
end

function server_status()
	local e = {}
	local id = http.formvalue("id")
	e.index = http.formvalue("index")
	e.status = is_name(id) and luci.sys.call(string.format("/bin/busybox top -bn1 | grep -v 'grep' | grep '%s/bin/' | grep -i '%s' >/dev/null", appname .. "_server", id)) == 0
	http_write_json(e)
end

function server_log()
	local id = http.formvalue("id")
	write_log_file(is_name(id) and api.S_TMP_PATH .. "/" .. id .. ".log")
end

function server_get_log()
	http.prepare_content("text/plain; charset=utf-8")
	http.write(luci.sys.exec("[ -f '/tmp/log/passwall_server.log' ] && cat /tmp/log/passwall_server.log"))
end

function server_clear_log()
	if not luci.dispatcher.test_post_security() then return end
	luci.sys.call("echo '' > /tmp/log/passwall_server.log")
end

function app_check()
	local json = api.to_check_self()
	http_write_json(json)
end

function app_update()
	local id = http.formvalue("id")
	if not id or not id:match("^[%w_-]+$") then http_write_json({code = 1}); return end
	local task = http.formvalue("task")
	local result
	if task == "progress" then
		result = api.to_download_progress(appname, id, http.formvalue("total_size"))
	elseif not luci.dispatcher.test_post_security() then
		return
	elseif task == "install" then
		local packages = jsonParse(http.formvalue("packages") or "[]")
		result = api.to_install_self(id, http.formvalue("force"), packages, http.formvalue("version"))
	else
		local part = http.formvalue("part") or ""
		if not part:match("^[1-9]%d*$") then http_write_json({code = 1}); return end
		result = api.to_download(appname, http.formvalue("url"), http.formvalue("size"), id .. "." .. part, part ~= "1")
	end
	http_write_json(result)
end

function com_check(comname)
	local json = api.to_check("",comname)
	http_write_json(json)
end

function com_update(comname)
	local json = nil
	local task = http.formvalue("task")
	if task == "progress" then
		json = api.to_download_progress(comname, http.formvalue("id"), http.formvalue("total_size"))
	elseif not luci.dispatcher.test_post_security() then
		return
	elseif task == "extract" then
		json = api.to_extract(comname, http.formvalue("file"), http.formvalue("subfix"))
	elseif task == "move" then
		json = api.to_move(comname, http.formvalue("file"))
	else
		json = api.to_download(comname, http.formvalue("url"), http.formvalue("size"), http.formvalue("id"))
	end

	http_write_json(json)
end

function app_version()
	http_write_json_ok(api.get_version())
end

function com_version(comname)
	local version = api.get_app_version(comname)
	http_write_json_ok(version)
end

function read_rulelist()
	local rule_type = http.formvalue("type")
	local rule_path
	if rule_type == "gfw" then
		rule_path = "/usr/share/passwall/rules/gfwlist"
	elseif rule_type == "chn" then
		rule_path = "/usr/share/passwall/rules/chnlist"
	elseif rule_type == "chnroute" then
		rule_path = "/usr/share/passwall/rules/chnroute"
	else
		http.status(400, "Invalid rule type")
		return
	end
	if fs.access(rule_path) then
		http.prepare_content("text/plain")
		http.write(fs.readfile(rule_path))
	end
end

local backup_files = {
	"/etc/config/passwall",
	"/etc/config/passwall_server",
	"/etc/passwall/rules/block_host",
	"/etc/passwall/rules/block_ip",
	"/etc/passwall/rules/direct_host",
	"/etc/passwall/rules/direct_ip",
	"/etc/passwall/rules/proxy_host",
	"/etc/passwall/rules/proxy_ip",
	"/etc/passwall/rules/lanlist_ipv4",
	"/etc/passwall/rules/lanlist_ipv6",
	"/etc/passwall/rules/domains_excluded"
}

function create_backup()
	if not luci.dispatcher.test_post_security() then return end
	local files = {}
	for _, file in ipairs(backup_files) do
		if fs.access(file) then files[#files + 1] = file end
	end
	local dir = luci.sys.exec("mktemp -d /tmp/passwall_backup.XXXXXX"):match("%S+")
	if not dir or #files == 0 then http.status(500, "Backup failed") return end
	local tar_file = dir .. "/backup.tar.gz"
	fs.writefile(dir .. "/passwall-version", (api.get_version():match("^([^-]+)") or "unknown") .. "\n")
	local cmd = "tar -czf " .. tar_file .. " -C " .. dir .. " " .. table.concat(files, " ") .. " passwall-version 2>/dev/null"
	local content = luci.sys.call(cmd) == 0 and fs.readfile(tar_file)
	api.remove(dir)
	if not content then http.status(500, "Backup failed") return end
	local filename = "passwall-" .. os.date("%y%m%d%H%M") .. "-backup.tar.gz"
	http.header("Content-Disposition", "attachment; filename=" .. filename)
	http.header("X-Backup-Filename", filename)
	http.prepare_content("application/octet-stream")
	http.write(content)
end

-- 先写成新文件再替换，空间不足时原来的文件不受影响
local function replace_file(source, target)
	local new = target .. ".new"
	local mode = fs.stat(target, "modedec") or (target:match("^/etc/config/") and 600 or 644)
	if luci.sys.call("cp -f " .. source .. " " .. new .. " 2>/dev/null") == 0 and fs.chmod(new, mode) and fs.rename(new, target) then
		return true
	end
	api.remove(new)
end

local function restore_archive(tar_file, temp_dir, type)
	luci.sys.call("mkdir -p " .. temp_dir)
	if luci.sys.call("tar -xzf " .. tar_file .. " -C " .. temp_dir .. " 2>/dev/null") ~= 0 then
		return i18n.translate("The backup file is damaged.")
	end
	local version = (fs.readfile(temp_dir .. "/passwall-version") or ""):match("^%s*([%w._-]+)")
	if version then
		api.log(0, i18n.translatef("Backup created by PassWall %s.", version))
	end
	local restored = 0
	for _, backup_file in ipairs(backup_files) do
		local is_server_config = backup_file == "/etc/config/passwall_server"
		if type == "all" or (type == "server") == is_server_config then
			local temp_file = temp_dir .. backup_file
			if not fs.access(temp_file) then
				-- 26.9.26 及更早的版本，列表在这个位置
				temp_file = temp_dir .. backup_file:gsub("^/etc/passwall/rules/", "/usr/share/passwall/rules/")
			end
			if fs.access(temp_file) then
				if not replace_file(temp_file, backup_file) then
					return i18n.translatef("Can't write %s.", backup_file)
				end
				restored = restored + 1
			end
		end
	end
	if restored == 0 then
		return i18n.translate("The backup file does not contain the selected settings.")
	end
	-- 旧版本的备份要改成现在的写法
	if luci.sys.call("lua /usr/share/passwall/migrate.lua >>/tmp/log/passwall.log 2>&1") ~= 0 then
		api.log(0, i18n.translate("Failed to convert the settings of the older version. Please check the restored settings."))
	end
end

-- 页面把文件分片依次上传：offset 是这一片的位置，size 是整个文件的大小
function restore_backup()
	if not luci.dispatcher.test_post_security() then return end
	local type, id, chunk = http.formvalue("type"), http.formvalue("id") or "", http.formvalue("chunk")
	local offset, size = tonumber(http.formvalue("offset")), tonumber(http.formvalue("size"))
	local result = { status = "error", message = "unknown error" }
	local ok, err = pcall(function()
		if not (type == "all" or type == "client" or type == "server") or not id:match("^[%w_-]+$") or
			not chunk or not offset or not size or size > 10 * 1024 * 1024 then
			result.message = "Invalid request"
			return
		end
		local decoded = nixio.bin.b64decode(chunk)
		if not decoded then
			result.message = "Base64 decode failed"
			return
		end
		local file_path = "/tmp/passwall_restore." .. id
		-- 第一片：清理以前中断的上传。之后的每一片必须接在上一片后面
		if offset == 0 then api.remove("/tmp/passwall_restore.*") end
		if (fs.stat(file_path, "size") or 0) ~= offset or offset + #decoded > size then
			result.message = i18n.translate("The upload was interrupted. Please try again.")
			return
		end
		local fp = io.open(file_path, "a")
		local written = fp and fp:write(decoded)
		if not (fp and fp:close() and written) then
			api.remove(file_path)
			result.message = i18n.translatef("%s not enough space.", "/tmp")
			return
		end
		if offset + #decoded < size then
			result = { status = "success", message = "Chunk received" }
			return
		end

		uci:revert(c_config)
		uci:revert(api.s_config)
		luci.sys.call("mkdir -p /tmp/log; echo '' > /tmp/log/passwall.log")
		api.log(0, "PassWall " .. i18n.translate("Configuration file uploaded successfully…"))
		local temp_dir = file_path .. ".d"
		local message = restore_archive(file_path, temp_dir, type)
		api.remove(temp_dir, file_path)
		if message then
			api.log(0, i18n.translate("Restore failed") .. ": " .. message)
			result.message = message
			return
		end
		if type ~= "server" then
			api.log(0, "PassWall " .. i18n.translate("Configuration restored successfully…"))
			api.log(0, "PassWall " .. i18n.translate("Service restarting…") .. "\n")
			api.sh_uci_set(c_config, "@global[0]", "flush_set", "1", true)
			luci.sys.call('/etc/init.d/passwall restart > /dev/null 2>&1 &')
		end
		if type ~= "client" then
			luci.sys.call('/etc/init.d/passwall_server restart > /dev/null 2>&1 &')
		end
		result = { status = "success", message = "Upload completed" }
	end)
	if not ok then
		result = { status = "error", message = tostring(err) }
	end
	http_write_json(result)
end

function reset_config()
	if not luci.dispatcher.test_post_security() then return end
	local type = http.formvalue("type")
	if type == "client" then
		uci:revert(c_config)
		luci.sys.call("echo '' > /tmp/log/passwall.log")
		luci.sys.call('/etc/init.d/passwall stop')
		if luci.sys.call('[ -s "/usr/share/passwall/0_default_config" ]') == 0 then
			luci.sys.call('cp -f /usr/share/passwall/0_default_config /etc/config/passwall')
			local files = {
				"direct_host", "direct_ip", "proxy_host", "proxy_ip", "block_host", "block_ip",
				"lanlist_ipv4", "lanlist_ipv6", "domains_excluded"
			}
			for _, f in ipairs(files) do
				luci.sys.call("cp -f /usr/share/passwall/rules/" .. f .. " /etc/passwall/rules/" .. f)
			end
			api.log(0, api.i18n.translate("Restored the default configuration."))
		else
			api.log(0, api.i18n.translate("Default configuration file not found. Reset failed."))
		end
	elseif type == "server" then
		uci:revert(api.s_config)
		luci.sys.call("echo '' > /tmp/log/passwall_server.log")
		luci.sys.call('/etc/init.d/passwall_server stop')
		luci.sys.call("echo \"config global 'global'\" > /etc/config/passwall_server")
	end
end

function geo_view()
	local action = http.formvalue("action")
	local value = http.formvalue("value")
	if not value or value == "" then
		http.prepare_content("text/plain")
		http.write(i18n.translate("Please enter query content!"))
		return
	end
	local function get_rules(str, type)
		local rules = {}
		uci_foreach("shunt_rules", function(s)
			local list
			if type == "geoip" then list = s.ip_list else list = s.domain_list end
			for line in string.gmatch((list or ""), "[^\r\n]+") do
				if line ~= "" and not line:find("#") then
					local prefix, main = line:match("^(.-):(.*)")
					if not main then main = line end
					if type == "geoip" and (api.datatypes.ipaddr(str) or api.datatypes.ip6addr(str)) then
						if main:find(str, 1, true) then
							table.insert(rules, {id = s[".name"], group = s.group or i18n.translate("default")})
						end
					else
						if main == str then
							table.insert(rules, {id = s[".name"], group = s.group or i18n.translate("default")})
						end
					end
				end
			end
		end)
		return rules
	end
	local geo_dir = (uci_get("@global_rules[0]", "v2ray_location_asset") or "/usr/share/v2ray/"):match("^(.*)/")
	local geosite_path = geo_dir .. "/geosite.dat"
	local geoip_path = geo_dir .. "/geoip.dat"
	local geo_type, file_path
	local geo_string = ""
	local bin = api.finded_com("geoview")
	local function run(geo_action, option, text)
		if not bin then return "" end
		return luci.sys.exec(string.format("%s -type %s -action %s -input %s -%s %s -lowmem=true",
			util.shellquote(bin), geo_type, geo_action, util.shellquote(file_path), option, util.shellquote(text)))
	end
	if action == "lookup" then
		if api.datatypes.ipaddr(value) or api.datatypes.ip6addr(value) then
			geo_type, file_path = "geoip", geoip_path
		else
			geo_type, file_path = "geosite", geosite_path
		end
		geo_string = run("lookup", "value", value):lower()
		if geo_string ~= "" then
			local lines, rules, seen = {}, {}, {}
			for line in geo_string:gmatch("([^\n]+)") do
				lines[#lines + 1] = geo_type .. ":" .. line
				for _, r in ipairs(get_rules(line, geo_type) or {}) do
					if not seen[r.id] then
						seen[r.id] = true
						rules[#rules + 1] = string.format("[%s]%s", r.group, r.id)
					end
				end
			end
			for _, r in ipairs(get_rules(value, geo_type) or {}) do
				if not seen[r.id] then
					seen[r.id] = true
					rules[#rules + 1] = string.format("[%s]%s", r.group, r.id)
				end
			end
			geo_string = table.concat(lines, "\n")
			if #rules > 0 then
				geo_string = geo_string .. "\n--------------------\n"
				geo_string = geo_string .. i18n.translate("Rules containing this value:") .. "\n"
				geo_string = geo_string .. table.concat(rules, "\n")
			end
		end
	elseif action == "extract" then
		local prefix, list = value:match("^(geoip:)(.*)$")
		if not prefix then
			prefix, list = value:match("^(geosite:)(.*)$")
		end
		if prefix and list and list ~= "" then
			geo_type = prefix:sub(1, -2)
			file_path = (geo_type == "geoip") and geoip_path or geosite_path
			geo_string = run("extract", "list", list)
		end
	end
	http.prepare_content("text/plain")
	if geo_string and geo_string ~="" then
		http.write(geo_string)
	else
		http.write(i18n.translate("No results were found!"))
	end
end

function subscribe_del_node()
	if not luci.dispatcher.test_post_security() then return end
	local remark = http.formvalue("remark")
	if remark and remark ~= "" then
		luci.sys.call("lua /usr/share/" .. appname .. "/subscribe.lua truncate " .. luci.util.shellquote(remark) .. " > /dev/null 2>&1")
	end
	http.status(200, "OK")
end

function subscribe_del_all()
	if not luci.dispatcher.test_post_security() then return end
	luci.sys.call("lua /usr/share/" .. appname .. "/subscribe.lua truncate > /dev/null 2>&1")
	http.status(200, "OK")
end

function subscribe_manual()
	if not luci.dispatcher.test_post_security() then return end
	local section = http.formvalue("section")
	local current_url = http.formvalue("url") or ""
	if not is_name(section) or current_url == "" then
		http_write_json({ success = false, msg = i18n.translate("Missing section or URL, skip.") })
		return
	end
	local uci_url = api.sh_uci_get(c_config, section, "url")
	if not uci_url or uci_url == "" then
		http_write_json({ success = false, msg = i18n.translate("Please save and apply before manually subscribing.") })
		return
	end
	if uci_url ~= current_url then
		api.sh_uci_set(c_config, section, "url", current_url, true)
	end
	luci.sys.call("lua /usr/share/" .. appname .. "/subscribe.lua start " .. section .. " manual >/dev/null 2>&1 &")
	http_write_json({ success = true, msg = "Subscribe triggered." })
end

function subscribe_manual_all()
	if not luci.dispatcher.test_post_security() then return end
	local section_list = {}
	for section in (http.formvalue("sections") or ""):gmatch("[^,]+") do
		if is_name(section) then section_list[#section_list + 1] = section end
	end
	-- 地址里可能有逗号，所以用 JSON 数组传递，与 sections 一一对应
	local url_list = jsonParse(http.formvalue("urls") or "")
	if #section_list == 0 or type(url_list) ~= "table" or #url_list ~= #section_list then
		http_write_json({ success = false, msg = i18n.translate("Missing section or URL, skip.") })
		return
	end
	-- 检查是否存在未保存配置
	for i, section in ipairs(section_list) do
		local uci_url = api.sh_uci_get(c_config, section, "url")
		if not uci_url or uci_url == "" then
			http_write_json({ success = false, msg = i18n.translate("Please save and apply before manually subscribing.") })
			return
		end
	end
	-- 保存有变动的url
	for i, section in ipairs(section_list) do
		local current_url = url_list[i] or ""
		local uci_url = api.sh_uci_get(c_config, section, "url")
		if current_url ~= "" and uci_url ~= current_url then
			api.sh_uci_set(c_config, section, "url", current_url, true)
		end
	end
	luci.sys.call("lua /usr/share/" .. appname .. "/subscribe.lua start all manual >/dev/null 2>&1 &")
	http_write_json({ success = true, msg = "Subscribe triggered." })
end

function flush_set()
	if not luci.dispatcher.test_post_security() then return end
	local redirect = http.formvalue("redirect") or "0"
	local reload = http.formvalue("reload") or "0"
	if reload == "1" then
		uci_set('@global[0]', "flush_set", "1")
		uci_save(true, true)
	else
		api.sh_uci_set(c_config, "@global[0]", "flush_set", "1", true)
	end
	if redirect == "1" then
		http.redirect(api.url("log"))
	end
end

function fetch_certsha256()
	local id = get_section(http.formvalue("id"), "nodes") and http.formvalue("id") or ""
	local address = (id ~= "") and uci_get(id, "address") or ""
	local port = (id ~= "") and uci_get(id, "port") or 0
	local sni = (id ~= "") and uci_get(id, "tls_serverName") or ""
	sni = (sni ~= "") and sni or address
	local protocol = (id ~= "") and uci_get(id, "protocol")
	local h3, timeout = false, 10
	if protocol == "hysteria2" then
		h3 = true
		timeout = 60
		if port == 0 then
			local hop = uci_get(id, "hysteria2_hop") or "0"
			port = tonumber(hop:match("^%s*(%d+)"))
		end
	end
	if address == "" or port == 0 then
		http_write_json_error()
		return
	end
	local data = api.fetch_cert_sha256(address, port, sni, timeout, h3)
	http_write_json(data ~= "" and { code = 1, data = data } or { code = 0 })
end

function get_shunt_rules()
	local id = http.formvalue("id")
	local result = {}

	if id then
		result = uci_get(id)
	else
		local default_items = {}
		local other_items = {}
		uci_foreach("shunt_rules", function(t)
			if not t.group or t.group == "" then
				default_items[#default_items + 1] = t
			else
				other_items[#other_items + 1] = t
			end
		end)
		for i = 1, #default_items do result[#result + 1] = default_items[i] end
		for i = 1, #other_items do result[#result + 1] = other_items[i] end
	end
	http_write_json(result)
end

-- 规则在每个分流节点里的设置：目标、前置、FakeDNS，以及已删除节点的记录
local function del_rule_options(id)
	uci_foreach("nodes", function(s)
		if s["protocol"] ~= "_shunt" then return end
		for _, option in ipairs({ id, id .. "_lost", id .. "_proxy_tag", id .. "_proxy_tag_lost", id .. "_fakedns" }) do
			if s[option] ~= nil then uci_del(s[".name"], option) end
		end
	end)
end

function add_shunt_rule()
	if not luci.dispatcher.test_post_security() then return end
	local add_name = http.formvalue("add_name") or ""
	local redirect = http.formvalue("redirect")

	-- 规则编号也是分流节点里的选项名。输入的名称不能作编号时（含中文、空格，或与节点已有的选项重名），
	-- 编号随机生成，名称写进备注
	local uid = is_name(add_name) and add_name ~= "default" and add_name
	if uid then
		if uci_get(uid) then
			http_write_json_error({ message = i18n.translate("This ID already exists.") })
			return
		end
		uci_foreach("nodes", function(s)
			if s["protocol"] == "_shunt" and s[add_name] ~= nil then uid = nil end
		end)
	end
	if uid then
		-- 以前删除同名规则时留下的设置，不能带到新规则上
		del_rule_options(uid)
	else
		uid = api.gen_random_char()
	end
	uci:section(c_config, "shunt_rules", uid)
	if uid ~= add_name and add_name ~= "" then
		uci_set(uid, "remarks", add_name)
	end

	local group = http.formvalue("group")
	if group and group ~= "default" then
		uci_set(uid, "group", group)
	end

	if redirect == "1" then
		uci_save()
		http.redirect(api.url("shunt_rules", uid))
	else
		uci_save()
		http_write_json_ok({uid = uid, redirect_url = api.url("shunt_rules", uid)})
	end
end

function delete_select_shunt_rules()
	if not luci.dispatcher.test_post_security() then return end
	local ids = http.formvalue("ids") or ""
	local redirect = http.formvalue("redirect")
	for id in ids:gmatch("[^,]+") do
		if get_section(id, "shunt_rules") then
			del_rule_options(id)
			uci_del(id)
		end
	end
	if redirect == "1" then
		uci_save()
		http.redirect(api.url("rule"))
	else
		uci_save(true, true)
	end
end

function gen_wireguard_key()
	local key = api.gen_wireguard_key()
	if key then
		http_write_json_ok(key)
	else
		http_write_json_error()
	end
end
