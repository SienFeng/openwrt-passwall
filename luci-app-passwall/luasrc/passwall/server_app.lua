#!/usr/bin/lua

local action = arg[1]
local api = require "luci.passwall.api"
local sys = api.sys
local uci = api.uci
local jsonc = api.jsonc

local CONFIG = api.s_config
local CONFIG_PATH = api.S_TMP_PATH
local LOG_APP_FILE = "/tmp/log/" .. CONFIG .. ".log"
local TMP_BIN_PATH = CONFIG_PATH .. "/bin"
local require_dir = "luci.passwall."

local function log(...)
	local f, err = io.open(LOG_APP_FILE, "a")
	if f and err == nil then
		local str = os.date("%Y-%m-%d %H:%M:%S: ") .. api.format_log(...)
		f:write(str .. "\n")
		f:close()
	end
end

local function cmd(cmd)
	sys.call(cmd)
end

local function ln_run(s, d, command, output)
	if not output then
		output = "/dev/null"
	end
	d = TMP_BIN_PATH .. "/" .. d
	cmd(string.format('[ ! -f "%s" ] && ln -s %s %s 2>/dev/null', d, s, d))
	return string.format("%s >%s 2>&1 &", d .. " " .. command, output)
end

local function remove_firewall_rules(defer_commit)
	local to_delete = {}
	uci:foreach("firewall", "rule", function(rule)
		local name = rule[".name"]
		if name and name:find(CONFIG, 1, true) == 1 then
			table.insert(to_delete, name)
		end
	end)
	if #to_delete > 0 then
		for _, name in ipairs(to_delete) do
			uci:delete("firewall", name)
		end
		if not defer_commit then
			api.uci_save(uci, "firewall", true, true)
		end
		return true
	end
	return false
end

-- 安装包更新后不一定先停止服务，启动前也要清理，否则会留下重复的进程
local function stop_processes()
	cmd(string.format("/bin/busybox pgrep -f '^%s/' | xargs -r kill -9 >/dev/null 2>&1", TMP_BIN_PATH))
end

local function start()
	stop_processes()
	local USER_MISSING = api.i18n.translate("the selected user no longer exists or has no username or password")
	local enabled = tonumber(api.uci_get_s("global", "enable") or api.uci_get_s("@global[0]", "enable") or 0)
	if enabled == nil or enabled == 0 then
		return
	end

	-- 启动前清理所有旧防火墙规则
	local fw_changed = remove_firewall_rules(true)

	cmd(string.format("mkdir -p %s %s", CONFIG_PATH, TMP_BIN_PATH))
	cmd(string.format("touch %s", LOG_APP_FILE))
	local firewall_num = 0
	local function start_server(server)
		local id = server[".name"]
		local enable = server.enable
		if enable and tonumber(enable) == 1 then
			local enable_log = server.log
			local log_path = nil
			if enable_log and enable_log == "1" then
				log_path = CONFIG_PATH .. "/" .. id .. ".log"
			else
				log_path = nil
			end
			local remarks = server.remarks or id
			local port = tonumber(server.port)
			local bin
			local config = {}
			local config_file = CONFIG_PATH .. "/" .. id .. ".json"
			local udp_forward = 1
			local type = server.type or ""
			-- 选用的用户都不存在时不能启动，否则有些协议会变成不需要密码
			if server.custom ~= "1" and #(server.users or {}) > 0 then
				local found = false
				for _, user in ipairs(server.users) do found = found or api.uci_get_s(user) ~= nil end
				if not found then error(USER_MISSING, 0) end
			end
			if type == "Socks" then
				local auth = ""
				if server.auth and server.auth == "1" then
					local user = nil
					if server.user then
						user = api.uci_get_s(server.user)
					end
					local username = user and user.username or ""
					local password = user and user.password or ""
					if username == "" or password == "" then error(USER_MISSING, 0) end
					auth = string.format("-u %s -P %s", api.util.shellquote(username), api.util.shellquote(password))
				end
				bin = ln_run("/usr/bin/microsocks", "microsocks_" .. id, string.format("-i :: -p %d %s", port, auth), log_path)
			elseif type == "SSR" then
				if server.custom == "1" and server.config_str then
					config = jsonc.parse(api.base64Decode(server.config_str))
				else
					config = require(require_dir .. "util_shadowsocks").gen_config_server(server)
				end
				local udp_param = ""
				udp_forward = tonumber(server.udp_forward) or 1
				if udp_forward == 1 then
					udp_param = "-u"
				end
				type = type:lower()
				bin = ln_run("/usr/bin/" .. type .. "-server", type .. "-server", "-c " .. config_file .. " " .. udp_param, log_path)
			elseif type == "SS-Rust" then
				if server.custom == "1" and server.config_str then
					config = jsonc.parse(api.base64Decode(server.config_str))
				else
					config = require(require_dir .. "util_shadowsocks").gen_config_server(server)
				end
				bin = ln_run("/usr/bin/ssserver", "ssserver", "-c " .. config_file, log_path)
			elseif type == "Xray" then
				if server.custom == "1" and server.config_str then
					config = jsonc.parse(api.base64Decode(server.config_str))
					if log_path then
						if not config.log then
							config.log = {}
						end
						config.log.loglevel = server.loglevel
					end
				else
					config = require(require_dir .. "util_xray").gen_config_server(server)
				end
				bin = ln_run(api.get_app_path("xray"), "xray", "run -c " .. config_file, log_path)
			elseif type == "sing-box" then
				if server.custom == "1" and server.config_str then
					config = jsonc.parse(api.base64Decode(server.config_str))
					if log_path then
						if not config.log then
							config.log = {}
						end
						config.log.timestamp = true
						config.log.disabled = false
						config.log.level = server.loglevel
						config.log.output = log_path
					end
				else
					config = require(require_dir .. "util_sing-box").gen_config_server(server)
				end
				bin = ln_run(api.get_app_path("sing-box"), "sing-box", "run -c " .. config_file, log_path)
			elseif type == "Hysteria2" then
				if server.custom == "1" and server.config_str then
					config = jsonc.parse(api.base64Decode(server.config_str))
				else
					config = require(require_dir .. "util_hysteria2").gen_config_server(server)
				end
				bin = ln_run(api.get_app_path("hysteria"), "hysteria", "-c " .. config_file .. " server", log_path)
			end

			if not config then error(api.i18n.translate("Must be JSON text!"), 0) end
			if next(config) then
				local f, err = io.open(config_file, "w")
				if f and err == nil then
					f:write(jsonc.stringify(config, 1))
					f:close()
				end
				log(0, remarks .. " " .. api.i18n.translate("Generate configuration file and run") .. " - " .. config_file)
				local blocked = (type == "Xray" or type == "sing-box") and server.custom ~= "1" and api.get_server_blocked(server)
				if blocked then log(1, api.i18n.translatef("Server [%s] is blocked: %s", remarks, blocked)) end
			end

			if bin then
				cmd(bin)
			end

			local firewall_allow = server.firewall_allow
			if firewall_allow == "1" then
				firewall_num = firewall_num + 1
				local uid = CONFIG .. "_" .. id
				uci:section("firewall", "rule", uid)
				uci:set("firewall", uid, "name", uid)
				uci:set("firewall", uid, "src", server.firewall_allow_src or "wan")
				uci:set("firewall", uid, "dest_port", port)
				uci:set("firewall", uid, "target", "ACCEPT")
			end
		end
	end
	-- 一个服务端的设置有误时只有它不能启动，不影响其他服务端
	api.uci_foreach_s("server", function(server)
		local ok, reason = pcall(start_server, server)
		if not ok then log(0, api.i18n.translatef("Server [%s] is not started: %s", server.remarks or server[".name"], tostring(reason))) end
	end)
	if firewall_num > 0 or fw_changed then
		api.uci_save(uci, "firewall", true, true)
	end
end

local function stop()
	stop_processes()
	remove_firewall_rules()
	api.remove(CONFIG_PATH, LOG_APP_FILE)
end

if action then
	if action == "start" then
		start()
	elseif action == "stop" then
		stop()
	end
end
