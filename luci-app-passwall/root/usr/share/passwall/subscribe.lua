#!/usr/bin/lua

------------------------------------------------
-- @author William Chan <root@williamchan.me>
------------------------------------------------
require 'luci.util'
require 'luci.jsonc'
require 'luci.sys'
local api = require "luci.passwall.api"
local c_config = api.c_config
local datatypes = api.datatypes

loadfile("/usr/share/passwall/clash_subconverter.lua")()

local split = api.split
local base64Decode = api.base64Decode
local jsonParse, jsonStringify = api.jsonc.parse, api.jsonc.stringify
local UrlEncode, UrlDecode = api.UrlEncode, api.UrlDecode
local fs = api.fs
local uci, uci_get, uci_del, uci_foreach, uci_save = api.uci, api.uci_get_c, api.uci_del_c, api.uci_foreach_c, api.uci_save_c
-- 有一项写不进去就报错，由最外层撤销全部改动，不能只保存一半。写入空值等于删除，原来就没有这一项时也返回 false
local function checked(set)
	return function(id, option, value)
		if set(id, option, value) == false and (type(value) == "number" or #value > 0) then
			error("uci set " .. id .. "." .. option)
		end
	end
end
local uci_set, uci_set_s = checked(api.uci_set_c), checked(api.uci_set_s)

-- these global functions are accessed all the time by the event handler
-- so caching them is worth the effort
local tinsert = table.insert
local ssub, slen, schar, sbyte, sformat, sgsub = string.sub, string.len, string.char, string.byte, string.format, string.gsub

-- [[ 逻辑锁 Start ]] --
if not arg[1] then os.exit(0) end
-- Both update scripts use the same lockf lock; the kernel releases it on exit.
local update_lock = api.nixio.open(api.LOCK_PREFIX .. "_sub_rule.lock", api.nixio.open_flags("rdwr", "creat"))
if not update_lock then
	api.log(0, api.i18n.translate("Unable to open the subscription/rule update lock. Exiting."))
	os.exit(1)
end
-- Scheduled updates wait for the lock; manual requests may skip a busy lock.
if not update_lock:lock("tlock") then
	if arg[3] ~= "cron" then
		api.log(0, api.i18n.translate("A subscription or rule update is already running. Skipping this request."))
		os.exit(0)
	end
	local running = ({s = api.i18n.translate("Subscription"), r = api.i18n.translate("Rule Update")})[update_lock:read(1)] or api.i18n.translate("Subscription/Rule Update")
	update_lock:seek(0)
	api.log(0, api.i18n.translatef("[%s] is running; [%s] is queued and waiting...", running, api.i18n.translate("Subscription")))
	if not update_lock:lock("lock") then
		api.log(0, api.i18n.translate("Unable to acquire the update lock. Scheduled task failed."))
		os.exit(1)
	end
end
-- Record the running task in the same file: s = subscription, r = rule update.
update_lock:write("s")
update_lock:seek(0)
api.uci:revert(c_config)
math.randomseed(os.time() + math.floor(os.clock() * 1000))
local restart_required = false
-- [[ 逻辑锁 End ]] --

local has_ss_rust = api.is_finded("sslocal")
local has_ssr = api.is_finded("ssr-local") and api.is_finded("ssr-redir")
local has_singbox = api.finded_com("sing-box")
local has_xray = api.finded_com("xray")
local has_hysteria2 = api.finded_com("hysteria")
local DEFAULT_ALLOWINSECURE = true
-- 展开 DynamicList 每行中的关键字，保留原有空格并忽略空项和重复项。
local function split_filter_keywords(list)
	local keywords, seen = {}, {}
	if type(list) == "string" then list = {list} end
	for _, row in ipairs(list or {}) do
		for keyword in row:gmatch("[^|]+") do
			if not seen[keyword] then
				seen[keyword] = true
				keywords[#keywords + 1] = keyword
			end
		end
	end
	return keywords
end

local DEFAULT_FILTER_KEYWORD = {
	mode = uci_get("@global_subscribe[0]", "filter_keyword_mode") or "0",
	discard_list = split_filter_keywords(uci_get("@global_subscribe[0]", "filter_discard_list")),
	keep_list = split_filter_keywords(uci_get("@global_subscribe[0]", "filter_keep_list"))
}
-- 取节点使用core类型（节点订阅页面未设置时，自动取默认）
local DEFAULT_SS_TYPE = api.get_core("ss_type", {{has_ss_rust,"shadowsocks-rust"},{has_singbox,"sing-box"},{has_xray,"xray"}})
local DEFAULT_TROJAN_TYPE =  api.get_core("trojan_type", {{has_singbox,"sing-box"},{has_xray,"xray"}})
local DEFAULT_VMESS_TYPE = api.get_core("vmess_type", {{has_xray,"xray"},{has_singbox,"sing-box"}})
local DEFAULT_VLESS_TYPE = api.get_core("vless_type", {{has_xray,"xray"},{has_singbox,"sing-box"}})
local DEFAULT_HYSTERIA2_TYPE = api.get_core("hysteria2_type", {{has_hysteria2,"hysteria2"},{has_singbox,"sing-box"},{has_xray,"xray"}})
local DEFAULT_OTHER_TYPE = api.get_core("other_type", {{has_singbox,"sing-box"},{has_xray,"xray"}})
local core_has = {
	["xray"] = has_xray,
	["sing-box"] = has_singbox,
	["shadowsocks-rust"] = has_ss_rust,
	["hysteria2"] = has_hysteria2
}
-- 每个订阅只准备一次过滤配置，5 / 未设置时继承全局。
local function prepare_keyword_filter(sub_cfg)
	local mode = sub_cfg and sub_cfg.filter_keyword_mode
	if mode == "0" or mode == "1" or mode == "2" or mode == "3" or mode == "4" then
		return {
			mode = mode,
			discard_list = split_filter_keywords(sub_cfg.filter_discard_list),
			keep_list = split_filter_keywords(sub_cfg.filter_keep_list)
		}
	end
	return DEFAULT_FILTER_KEYWORD
end

local function match_filter_keywords(value, keywords)
	for _, keyword in ipairs(keywords) do
		if value:find(keyword, 1, true) then
			return true
		end
	end
	return false
end

-- 节点解析出备注后，再按当前订阅的配置判断是否丢弃。
local function is_filter_keyword(filter, value)
	if filter.mode == "1" then
		return match_filter_keywords(value, filter.discard_list)
	elseif filter.mode == "2" then
		return not match_filter_keywords(value, filter.keep_list)
	elseif filter.mode == "3" then
		return match_filter_keywords(value, filter.discard_list) and not match_filter_keywords(value, filter.keep_list)
	elseif filter.mode == "4" then
		return match_filter_keywords(value, filter.discard_list) or not match_filter_keywords(value, filter.keep_list)
	end
	return false
end

local nodeResult = {} -- update result
local isDebug = false
local log_buffer = nil

local log = function(...)
	if log_buffer then
		tinsert(log_buffer, api.format_log(...))
	elseif isDebug == true then
		local result = os.date("%Y-%m-%d %H:%M:%S: ") .. api.format_log(...)
		print(result)
	else
		api.log(...)
	end
end

local function flush_log_buffer()
	local buffered = log_buffer
	log_buffer = nil
	for _, msg in ipairs(buffered or {}) do
		log(0, msg)
	end
end

local nodes_table = {}
local function load_nodes_table()
	for i = #nodes_table, 1, -1 do nodes_table[i] = nil end
	for k, e in ipairs(api.get_valid_nodes()) do
		if e.node_type == "normal" then
			nodes_table[#nodes_table + 1] = e
		end
	end
end
load_nodes_table()

-- 更新订阅会重新创建节点，能确定是同一节点时记下 原节点 id → 新节点 id；holders 只含链式设置也带过去的
local renamed, holders = {}, {}
local server_changed = false
-- group_names：删除节点之前各组的备注，用来判断重新订阅到的是不是同一个节点。
-- hops：链路中的各跳。其中的 Socks 服务、分流和分组所用的节点也在链路上，只能换成能确定是同一个的节点
local group_names, hops
-- 这次更新的订阅组，键为小写的组名。值先为 true，用到时换成更新后各节点的账户等的校验值
local updated = {}
-- 更新后的订阅里没有 node，却有账户等与它相同的节点：以后占用它的地址和端口的可能是另一个节点
local function is_replaceable(node)
	local key = (node.group or ""):lower()
	if updated[key] == true then
		updated[key] = {}
		for _, e in ipairs(nodes_table) do
			if (e.group or ""):lower() == key then updated[key][api.get_node_digest(e)] = true end
		end
	end
	return updated[key] and updated[key][node.is_record and node.digest or api.get_node_digest(node)]
end

-- 获取各项动态配置的当前服务器，可以用 get 和 set， get必须要获取到节点表
local CONFIG = {}
-- 到改动节点之前才读取：下载需要一些时间，用开始时的设置会把用户这期间改过的选择换回去
local function load_references()
	group_names, hops = api.get_group_names(), api.get_hops()
	-- 已删除的订阅节点仍按原来的记录参与匹配；手动添加的节点删除后不自动换成别的
	local function get_subscribed_lost_node(section, option)
		local record = api.get_lost_node(section, option)
		return record and record.add_mode == "2" and record or nil
	end

	-- keep：前置节点、落地节点、设了前置的目标节点、链路中的 Socks 服务和分流所用的节点，以及原来带有链式设置、已经丢失的节点。
	-- 找不到替代时保留引用，由生成配置时阻断，避免流量直连、链路悄悄变短或换成别的节点。
	-- is_hop：链路中的分组的成员、后备，以及 Socks 服务自动切换的后备，找不到时移除
	local function save_lost_node(config, id, option, set)
		local node = config.currentNode
		api.save_lost_node(id, option, node, set or uci_set, group_names, is_replaceable(node))
		log(1, api.i18n.translatef("[%s] The original node no longer exists. The setting is kept and chains using it are blocked. It is restored automatically once a subscription contains the original node again, or you can select another node.", config.remarks))
	end

	local function set_node(id, option, server)
		uci_set(id, option, server)
		if uci_get(id, option .. "_lost") then uci_del(id, option .. "_lost") end
	end

	if true then
		local szType = "@global[0]"
		local option = "node"
		local node_id = uci_get(szType, option)
		local lost_node = get_subscribed_lost_node(uci_get(szType) or {}, option)
		CONFIG[#CONFIG + 1] = {
			log = true,
			remarks = api.i18n.translate("Node"),
			currentNode = (function(id)
				local section = id and uci_get(id) or lost_node
				if not section then return nil end
				if section[".type"] == "socks" then
					return { Socks = id }
				end
				return section
			end)(node_id),
			keep = lost_node ~= nil,
			lost = function(o)
				save_lost_node(o, szType, option)
			end,
			set = function(o, server)
				set_node(szType, option, server)
				o.newNodeId = server
			end
		}
	end

	if true then
		local i = 0
		local option = "node"
		uci_foreach("socks", function(t)
			i = i + 1
			local id = t[".name"]
			local node_id = t[option]
			local lost_node = get_subscribed_lost_node(t, option)
			CONFIG[#CONFIG + 1] = {
				log = true,
				id = id,
				remarks = api.i18n.translatef("Socks node list [%s]", i),
				currentNode = node_id and uci_get(node_id) or lost_node,
				keep = lost_node ~= nil or hops[id],
				lost = function(o)
					save_lost_node(o, id, option)
				end,
				set = function(o, server)
					if not server or server == "" then
						if #nodes_table > 0 then
							server = nodes_table[1][".name"]
						end
					end
					set_node(id, option, server)
					o.newNodeId = server
				end
			}
			if t.autoswitch_backup_node and #t.autoswitch_backup_node > 0 then
				local flag = api.i18n.translatef("Socks node list [%s]", i) .. " " .. api.i18n.translate("Backup node list")
				local currentNodes = {}
				local newNodes = {}
				for k, asb_node_id in ipairs(t.autoswitch_backup_node) do
					if asb_node_id then
						local currentNode = uci_get(asb_node_id) or {}
						if currentNode[".type"] == "nodes" then
							currentNodes[#currentNodes + 1] = {
								log = true,
								is_hop = hops[id],
								remarks = flag .. "[" .. k .. "]",
								currentNode = currentNode,
								set = function(o, server)
									if server and server ~= "nil" then
										table.insert(o.newNodes, server)
									end
								end
							}
						end
					end
				end
				CONFIG[#CONFIG + 1] = {
					remarks = flag,
					currentNodes = currentNodes,
					newNodes = newNodes,
					set = function(o, newNodes)
						if o then
							if not newNodes then newNodes = o.newNodes end
							uci_set(id, "autoswitch_backup_node", newNodes or {})
						end
					end
				}
			end
		end)
	end

	if true then
		local i = 0
		local option = "lbss"
		local usedNodes = {}
		local function is_ip_port(str)
			if type(str) ~= "string" then return false end
			local ip, port = str:match("^([%d%.]+):(%d+)$")
			return ip and datatypes.ipaddr(ip) and tonumber(port) and tonumber(port) <= 65535
		end
		uci_foreach("haproxy_config", function(t)
			i = i + 1
			local node_id = t[option]
			-- 同一监听端口共用已选节点记录，避免多个后端替换成同一节点。
			local port = t.haproxy_port or ""
			usedNodes[port] = usedNodes[port] or {}
			CONFIG[#CONFIG + 1] = {
				log = true,
				id = t[".name"],
				usedNodes = usedNodes[port],
				remarks = api.i18n.translatef("HAProxy node list [%s]", i),
				currentNode = node_id and uci_get(node_id) or nil,
				set = function(o, server)
					-- 如果当前 lbss 值不是 ip:port 格式，才进行修改
					if not is_ip_port(t[option]) then
						uci_set(t[".name"], option, server)
						o.newNodeId = server
					end
				end,
				delete = function(o)
					-- 如果当前 lbss 值不是 ip:port 格式，才进行删除
					if not is_ip_port(t[option]) then
						uci_del(t[".name"])
					end
				end
			}
		end)
	end

	if true then
		local i = 0
		uci_foreach("acl_rule", function(t)
			i = i + 1
			local option = "node"
			local node_id = t[option]
			local lost_node = get_subscribed_lost_node(t, option)
			CONFIG[#CONFIG + 1] = {
				log = true,
				id = t[".name"],
				remarks = api.i18n.translatef("ACL list [%s]", i),
				currentNode = (function(id)
					local section = id and uci_get(id) or lost_node
					if not section then return nil end
					if section[".type"] == "socks" then
						return { Socks = id }
					end
					return section
				end)(node_id),
				keep = lost_node ~= nil,
				lost = function(o)
					save_lost_node(o, t[".name"], option)
				end,
				set = function(o, server)
					set_node(t[".name"], option, server)
					o.newNodeId = server
				end
			}
		end)
	end

	-- 服务端选用的出口节点记在另一个配置文件里，编号变了要跟着改
	api.uci_foreach_s("server", function(t)
		local id, option = t[".name"], "outbound_node"
		local section = t[option] and (uci_get(t[option]) or get_subscribed_lost_node(t, option)) or {}
		if section[".type"] == "nodes" then
			CONFIG[#CONFIG + 1] = {
				log = true,
				remarks = api.i18n.translatef("Outbound node of server [%s]", t.remarks or id),
				keep = true,
				currentNode = section,
				lost = function(o)
					server_changed = true
					save_lost_node(o, id, option, uci_set_s)
				end,
				set = function(o, server)
					-- 只能使用同一核心的节点
					if uci_get(server, "type") ~= section.type then return o.lost(o) end
					if server == t[option] and not t[option .. "_lost"] then return end
					server_changed = true
					uci_set_s(id, option, server)
					if t[option .. "_lost"] then api.uci_del_s(id, option .. "_lost") end
				end
			}
		end
	end)

	uci_foreach("nodes", function(node)
		local node_id = node[".name"]
		if node.protocol and node.protocol == '_shunt' then
			local rules = {}
			uci_foreach("shunt_rules", function(e)
				if e[".name"] and e.remarks then
					table.insert(rules, e)
					table.insert(rules, {
						[".name"] = e[".name"] .. "_proxy_tag",
						remarks = e.remarks .. " " .. api.i18n.translate("Preproxy")
					})
				end
			end)
			table.insert(rules, {
				[".name"] = "default_node",
				remarks = api.i18n.translate("Default")
			})
			table.insert(rules, {
				[".name"] = "default_proxy_tag",
				remarks = api.i18n.translate("Default") .. " " .. api.i18n.translate("Preproxy")
			})

			for k, e in pairs(rules) do
				local _node_id = node[e[".name"]] or nil
				if _node_id then
					local lost_node = get_subscribed_lost_node(node, e[".name"])
					local section = uci_get(_node_id) or lost_node or {}
					if section[".type"] == "nodes" then
						local is_front, has_front = e[".name"]:find("_proxy_tag$"), api.get_rule_front(node, e[".name"])
						CONFIG[#CONFIG + 1] = {
							log = false,
							currentNode = section,
							remarks = api.i18n.translatef("Shunt [%s] node", e.remarks),
							keep = e[".name"]:find("_proxy_tag$") ~= nil or has_front ~= nil or lost_node ~= nil or hops[node_id],
							-- 作前置时只用到它自己的前置；目标设了规则级前置时只用到它自己的落地
							chain_check = is_front and api.chain.front_id or has_front and api.has_landing or api.is_chained,
							lost = function(o)
								save_lost_node(o, node_id, e[".name"])
							end,
							set = function(o, server)
								if not server then server = "" end
								set_node(node_id, e[".name"], server)
								o.newNodeId = server
							end
						}
					end
				end
			end
		elseif node.protocol and node.protocol == '_balancing' then
			local flag = api.i18n.translatef("Xray Load Balancing node [%s] list", node_id)
			local currentNodes = {}
			local newNodes = {}
			if node.balancing_node then
				for k, b_node_id in pairs(node.balancing_node) do
					currentNodes[#currentNodes + 1] = {
						log = true,
						is_hop = hops[node_id],
						node = b_node_id,
						currentNode = (function()
							local section = uci_get(b_node_id) or {}
							if section[".type"] == "socks" then
								return { Socks = b_node_id }
							end
							return section
						end)(),
						remarks = b_node_id,
						set = function(o, server)
							if o and server and server ~= "nil" then
								table.insert(o.newNodes, server)
							end
						end
					}
				end
			end
			CONFIG[#CONFIG + 1] = {
				remarks = flag,
				currentNodes = currentNodes,
				newNodes = newNodes,
				set = function(o, newNodes)
					if o then
						if not newNodes then newNodes = o.newNodes end
						uci_set(node_id, "balancing_node", newNodes or {})
					end
				end
			}

			--后备节点
			local currentNode = uci_get(node_id) or nil
			if currentNode and currentNode.fallback_node then
				local section = uci_get(currentNode.fallback_node) or {}
				if section[".type"] == "nodes" then
					CONFIG[#CONFIG + 1] = {
						log = true,
						id = node_id,
						is_hop = hops[node_id],
						remarks = api.i18n.translatef("Xray Load Balancing node [%s] backup node", node_id),
						currentNode = section,
						set = function(o, server)
							uci_set(node_id, "fallback_node", server)
							o.newNodeId = server
						end,
						delete = function(o)
							uci_del(node_id, "fallback_node")
						end
					}
				end
			end
		elseif node.protocol and node.protocol == '_urltest' then
			local flag = api.i18n.translatef("Sing-Box URLTest node [%s] list", node_id)
			local currentNodes = {}
			local newNodes = {}
			if node.urltest_node then
				for k, u_node_id in pairs(node.urltest_node) do
					currentNodes[#currentNodes + 1] = {
						log = true,
						is_hop = hops[node_id],
						node = u_node_id,
						currentNode = (function()
							local section = uci_get(u_node_id) or {}
							if section[".type"] == "socks" then
								return { Socks = u_node_id }
							end
							return section
						end)(),
						remarks = u_node_id,
						set = function(o, server)
							if o and server and server ~= "nil" then
								table.insert(o.newNodes, server)
							end
						end
					}
				end
			end
			CONFIG[#CONFIG + 1] = {
				remarks = flag,
				currentNodes = currentNodes,
				newNodes = newNodes,
				set = function(o, newNodes)
					if o then
						if not newNodes then newNodes = o.newNodes end
						uci_set(node_id, "urltest_node", newNodes or {})
					end
				end
			}
		else
			--前置代理节点
			local currentNode = uci_get(node_id) or nil
			if currentNode and currentNode.preproxy_node then
				local section = uci_get(currentNode.preproxy_node) or get_subscribed_lost_node(node, "preproxy_node") or {}
				if section[".type"] == "nodes" then
					CONFIG[#CONFIG + 1] = {
						log = true,
						id = node_id,
						remarks = api.i18n.translatef("Node [%s] preproxy node", node_id),
						keep = true,
						chain_check = api.chain.front_id,
						currentNode = section,
						lost = function(o)
							save_lost_node(o, holders[node_id] or node_id, "preproxy_node")
						end,
						set = function(o, server)
							set_node(holders[node_id] or node_id, "preproxy_node", server)
							o.newNodeId = server
						end
					}
				end
			end
			--落地节点
			local currentNode = uci_get(node_id) or nil
			if currentNode and currentNode.to_node then
				local section = uci_get(currentNode.to_node) or get_subscribed_lost_node(node, "to_node") or {}
				if section[".type"] == "nodes" then
					CONFIG[#CONFIG + 1] = {
						log = true,
						id = node_id,
						remarks = api.i18n.translatef("Node [%s] landing node", node_id),
						keep = true,
						-- 作落地节点时用不到它自己的链式设置
						chain_check = function() return nil end,
						currentNode = section,
						lost = function(o)
							save_lost_node(o, holders[node_id] or node_id, "to_node")
						end,
						set = function(o, server)
							set_node(holders[node_id] or node_id, "to_node", server)
							o.newNodeId = server
						end
					}
				end
			end
		end
	end)

	for k, v in pairs(CONFIG) do
		if v.currentNodes and type(v.currentNodes) == "table" then
			for kk, vv in pairs(v.currentNodes) do
				if vv.currentNode == nil then
					CONFIG[k].currentNodes[kk] = nil
				end
			end
		else
			if v.currentNode == nil then
				if v.delete then
					v.delete()
				end
				CONFIG[k] = nil
			end
		end
	end
end

-- 取机场信息（剩余流量、到期时间）
local subscribe_info = {}
local function get_subscribe_info(cfgid, value)
	if type(cfgid) ~= "string" or cfgid == "" or type(value) ~= "string" then
		return
	end
	local info = subscribe_info[cfgid]
	if info and info.expired_date and info.expired_date ~= "" and info.rem_traffic and info.rem_traffic ~= "" then
		return
	end
	value = value:gsub("%s+", "")
	local date_patterns = {"套餐到期：(.+)", "过期时间：(.+)", "有效期至：(.+)", "到期时间：(.+)", "截止日期：(.+)"}
	local expired_date
	for _, p in ipairs(date_patterns) do expired_date = value:match(p) or expired_date end
	local rem_patterns = {"剩余流量：(.+)", "流量剩余：(.+)", "可用流量：(.+)", "套餐剩余：(.+)"}
	local rem_traffic
	for _, p in ipairs(rem_patterns) do rem_traffic = value:match(p) or rem_traffic end
	subscribe_info[cfgid] = subscribe_info[cfgid] or {expired_date = "", rem_traffic = ""}
	if expired_date then
		local function formatDate(str)
			local y, m, d = str:match("(%d%d%d%d)[-/]?(%d%d?)[-/]?(%d%d?)")
			if y and m and d then
				return y .. "." .. m .. "." .. d
			end
			return str
		end
		subscribe_info[cfgid]["expired_date"] = formatDate(expired_date)
	end
	if rem_traffic then
		subscribe_info[cfgid]["rem_traffic"] = rem_traffic
	end
end

-- 设置 ss 协议实现类型
local function set_ss_implementation(ss_type, result)
	if ss_type == "shadowsocks-rust" and has_ss_rust then
		result.type = 'SS-Rust'
	elseif ss_type == "xray" and has_xray then
		result.type = 'Xray'
		result.protocol = 'shadowsocks'
		result.transport = 'raw'
	elseif ss_type == "sing-box" and has_singbox then
		result.type = 'sing-box'
		result.protocol = 'shadowsocks'
	else
		log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "SS", "SS"))
		return nil
	end
	return result
end

local function parse_node_url(content, legacy_auth)
	local input = "node://" .. content
	local url = api.parseURL(input)
	if legacy_auth then
		local auth, endpoint = content:match("^([^@#]*)@(.*)$")
		-- 旧链接先按 @ 拆分，再处理查询串，因此认证信息里可以有未转义的 /。
		if auth then
			-- 认证信息里也可能有未转义的 @，以地址前最后一个为准；路径和参数里的 @ 保持不变。
			local rest = endpoint:match("^([^/?#]*)@")
			if rest then
				auth = auth .. "@" .. rest
				endpoint = endpoint:sub(#rest + 2)
			end
			input = "node://" .. endpoint
			url = api.parseURL(input) or api.parseURL(input, true)
			url.userinfo = auth
		end
	end
	url = url or api.parseURL(input, true)
	if url.userinfo then
		-- 认证信息里的 + 是普通字符，先转义，避免 UrlDecode 把它变成空格。
		url.userinfo = url.userinfo:gsub("%+", "%%2B")
	end
	return url
end

local function node_address(url, default_port)
	local host = url.host or ""
	if url.port then
		-- 订阅结果保留原始端口字符串，包括前导零。
		return url.hostname, host:match(":(%d+)$")
	end
	-- 沿用旧代码对空端口和非数字端口的处理。
	local address, port = host:match("^%[([^%]]+)%]:(.*)$")
	if not address and url.hostname == host then
		address, port = host:match("^([^:]+):(.*)$")
	end
	return address or url.hostname or host, (port and port ~= "") and port or default_port
end

-- 端口写成 443,5000-6000 或 5000-6000 时，取第一个作为节点的端口，其余的用于端口跳跃
local function split_ports(ports, hop)
	local first = ports:match("^(%d+)%s*[,:-]")
	if not first then return ports, hop end
	ports = ports:match("^%d+%s*,(.*)$") or ports
	return first, hop and hop ~= "" and ports .. "," .. hop or ports
end

local function parse_host_port(host_port, default_port)
	local host = (host_port or ""):match("^[^/]*")
	if host:find("[@?#]") then
		-- 旧格式解码时已拆出地址，此处将这些字符视为地址的一部分。
		return node_address({ host = host, hostname = host }, default_port)
	end
	return node_address(parse_node_url(host), default_port)
end

local function parse_query(search, mode)
	-- mode 参数 decode 和 plus 都先解码键名再转小写，plus 还保留参数值里的 +。
	-- ech 的值是 Base64 或“域名+DNS”格式，始终保留 +。
	-- 参数值里可能有未编码的 ?，例如 path=/?ed=2560，因此只按 & 拆分。
	local params = {}
	local decode_key = mode == "decode" or mode == "plus"
	for _, item in pairs(split(search, "&")) do
		local pos = item:find("=", 1, true)
		if pos and pos > 1 then
			local key, value = item:sub(1, pos - 1), item:sub(pos + 1)
			if decode_key then
				key = UrlDecode(key)
			end
			if mode == "lower" or decode_key then
				key = key:lower()
			end
			if mode == "plus" or (key == "ech" and mode ~= "raw") then
				value = UrlDecode(value:gsub("%+", "%%2B"))
			elseif mode ~= "raw" then
				value = UrlDecode(value)
			end
			params[key] = value
		end
	end
	return params
end

local function parse_raw_http_list(value)
	if not value or value == "" then return nil end
	-- v2rayN shares RAW HTTP Host and Path lists as comma-separated strings.
	local items = type(value) == "string" and split(value, ",") or value
	if type(items) ~= "table" then return nil end
	local values = {}
	for _, item in ipairs(items) do
		item = api.trim(item)
		if item ~= "" then values[#values + 1] = item end
	end
	return #values > 0 and values or nil
end

-- 处理数据
local function processData(szType, content, add_mode, group, sub_cfg)
	--log(2, content, add_mode, group)
	local sub_allowinsecure = DEFAULT_ALLOWINSECURE
	local sub_ss_type = DEFAULT_SS_TYPE
	local sub_trojan_type = DEFAULT_TROJAN_TYPE
	local sub_vmess_type = DEFAULT_VMESS_TYPE
	local sub_vless_type = DEFAULT_VLESS_TYPE
	local sub_hysteria2_type = DEFAULT_HYSTERIA2_TYPE
	local sub_other_type = DEFAULT_OTHER_TYPE
	local sub_hy_up_mbps, sub_hy_down_mbps = 1000, 1000
	if sub_cfg then
		if sub_cfg.allowInsecure and sub_cfg.allowInsecure ~= "1" then
			sub_allowinsecure = nil
		end
		local ss_type = sub_cfg.ss_type or "global"
		if ss_type ~= "global" and core_has[ss_type] then
			sub_ss_type = ss_type
		end
		local trojan_type = sub_cfg.trojan_type or "global"
		if trojan_type ~= "global" and core_has[trojan_type] then
			sub_trojan_type = trojan_type
		end
		local vmess_type = sub_cfg.vmess_type or "global"
		if vmess_type ~= "global" and core_has[vmess_type] then
			sub_vmess_type = vmess_type
		end
		local vless_type = sub_cfg.vless_type or "global"
		if vless_type ~= "global" and core_has[vless_type] then
			sub_vless_type = vless_type
		end
		local hysteria2_type = sub_cfg.hysteria2_type or "global"
		if hysteria2_type ~= "global" and core_has[hysteria2_type] then
			sub_hysteria2_type = hysteria2_type
		end
		local other_type = sub_cfg.other_type or "global"
		if other_type ~= "global" and core_has[other_type] then
			sub_other_type = other_type
		end
		sub_hy_up_mbps = sub_cfg.hysteria_up_mbps
		sub_hy_down_mbps = sub_cfg.hysteria_down_mbps
	end
	local result = {
		timeout = 60,
		add_mode = add_mode, --0为手动配置,1为导入,2为订阅
		group = group
	}
	--ssr://base64(host:port:protocol:method:obfs:base64pass/?obfsparam=base64param&protoparam=base64param&remarks=base64remarks&group=base64group&udpport=0&uot=0)
	if szType == 'ssr' then
		if not has_ssr then
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "SSR", "shadowsocksr-libev"))
			return nil
		end
		result.type = "SSR"

		local dat = split(content:gsub("/%?", "?"), "%?")
		local hostInfo = split(dat[1], ':')
		if dat[1]:match('%[(.*)%]') then
			result.address = dat[1]:match('%[(.*)%]')
		else
			result.address = hostInfo[#hostInfo-5]
		end
		result.port = hostInfo[#hostInfo-4]
		result.protocol = hostInfo[#hostInfo-3]
		result.method = hostInfo[#hostInfo-2]
		result.obfs = hostInfo[#hostInfo-1]
		result.password = base64Decode(hostInfo[#hostInfo])
		local params = parse_query(dat[2], "raw")
		result.obfs_param = base64Decode(params.obfsparam)
		result.protocol_param = base64Decode(params.protoparam)
		-- local ssr_group = base64Decode(params.group)
		-- if ssr_group then result.ssr_group = ssr_group end
		result.remarks = base64Decode(params.remarks)
	elseif szType == 'vmess' then
		if sub_vmess_type == "sing-box" and has_singbox then
			result.type = 'sing-box'
		elseif sub_vmess_type == "xray" and has_xray then
			result.type = "Xray"
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "VMess", "VMess"))
			return nil
		end
		-- vmess://base64(json)
		-- 内容以数字开头时，jsonParse 返回的是数字
		local info = jsonParse(content)
		if type(info) ~= "table" then
			-- vmess://base64(auto:uuid@host:port)?tfo=1&remark=xxx&&alterId=0&obfs=websocket&path=%2F&obfsParam=host (obfs ~= ws obfsParam={})
			-- 只在第一个 ? 处拆分：参数里也可能有未编码的 ?，例如 path=/?ed=2560
			local auth, search = content:match("^(.-)/?%?(.*)$")
			local sp, params = split(base64Decode(auth), "@"), parse_query(search)
			-- 传输方式和加密写在 type、network、security 里的是别的格式，按这种格式读取会丢掉这些设置
			local is_other = not params.obfs and not params.obfsParam and (params.type or params.network or params.security)
			if sp[2] and not is_other then
				info = {}
				local id_info = split(sp[1], ":")
				info.security = (#id_info > 1 and id_info[1] ~= "") and id_info[1] or "auto"
				info.id = id_info[#id_info]

				info.add, info.port = parse_host_port(sp[2], "443")

				info.ps = params.remark or params.remarks
				info.net = (params.obfs == "websocket") and "ws" or params.obfs
				info.path = params.path
				info.aid = params.alterId or "0"
				info.tls = params.tls
				info.sni = params.peer
				info.tfo = params.tfo
				local op_info = params.obfsParam and jsonParse(params.obfsParam)
				if type(op_info) == "table" then
					if op_info.header then info.type = op_info.header end
					if op_info.Host then info.host = op_info.Host end
				else
					info.host = params.obfsParam
				end
				info.allowinsecure = params.allowInsecure
			else
				log(2, api.i18n.translatef("Skipping %s node. This node URI format cannot be parsed.", "VMess"))
				return nil
			end
		end

		result.alter_id = info.aid
		result.address = info.add
		result.port = info.port
		result.protocol = 'vmess'
		result.uuid = info.id
		result.remarks = info.ps
		-- result.mux = 1
		-- result.mux_concurrency = 8

		info.path = (info.path and info.path ~= "") and UrlDecode(info.path) or nil

		info.net = string.lower(info.net or "")
		if info.net == "" or info.net == "none" then info.net = "tcp" end
		if result.type == "sing-box" and info.net == "raw" then
			info.net = "tcp"
		elseif result.type == "Xray" and info.net == "tcp" then
			info.net = "raw"
		end
		-- Clash 'network: http' = TCP + HTTP/1.1 header obfuscation (no TLS),
		-- i.e. Xray raw transport with tcp header type "http" -- NOT xhttp
		-- (splithttp). Normalize to 'raw' + guise 'http' so the tcp_guise
		-- block below handles it; the server otherwise replies HTTP 400.
		-- 'h2' still maps to xhttp (Xray dropped the standalone h2 transport).
		if info.net == 'http' and result.type == "Xray" then
			info.net = "raw"
			info.type = "http"
			result.transport = "raw"
		elseif info.net == 'h2' or info.net == 'http' then
			info.net = "http"
			result.transport = (result.type == "Xray") and "xhttp" or "http"
		else
			result.transport = info.net
		end
		if info.net == 'ws' then
			result.ws_host = info.host
			result.ws_path = info.path
		end
		if info.net == "http" then
			if result.type == "Xray" then
				result.xhttp_mode = "stream-one"
				result.xhttp_host = info.host
				result.xhttp_path = info.path
			else
				result.http_host = (info.host and info.host ~= "") and { info.host } or nil
				result.http_path = info.path
			end
		end
		if info.net == 'raw' or info.net == 'tcp' then
			if info.type and info.type ~= "http" then
				info.type = "none"
			end
			result.tcp_guise = info.type
			if result.tcp_guise == "http" then
				result.tcp_guise_http_host = parse_raw_http_list(info.host)
				result.tcp_guise_http_path = parse_raw_http_list(info.path)
			end
		end
		if info.net == 'kcp' or info.net == 'mkcp' then
			result.transport = "mkcp"
			result.mkcp_guise = info.type
			result.mkcp_seed = info.seed
		end
		if info.net == 'quic' then
			result.quic_guise = info.type
			result.quic_key = info.key
			result.quic_security = info.securty
		end
		if info.net == 'grpc' then
			result.grpc_serviceName = info.path
		end
		if info.net == 'xhttp' then
			result.xhttp_host = info.host
			result.xhttp_path = info.path
		end
		if info.net == 'httpupgrade' then
			result.httpupgrade_host = info.host
			result.httpupgrade_path = info.path
		end
		result.security = info.security or info.scy or "auto"
		if info.tls == "tls" or info.tls == "1" then
			result.tls = "1"
			result.alpn = info.alpn
			if info.fp and info.fp ~= "" then
				result.utls = "1"
				result.fingerprint = info.fp
			end
			result.tls_serverName = (info.sni and info.sni ~= "") and info.sni or info.host
			result.tls_pinSHA256 = info.pcs
			result.tls_CertByName = info.vcn
			local insecure = info.allowinsecure or info.allowInsecure or info.insecure
			result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
		else
			result.tls = "0"
		end

		if info.ech and info.ech ~= "" then
			result.ech = "1"
			result.ech_config = info.ech
		end

		result.tcp_fast_open = info.tfo

		info.fm = (info.fm and info.fm ~= "") and UrlDecode(info.fm) or nil
		result.use_finalmask = (info.fm and info.fm ~= "") and "1" or nil
		result.finalmask = (info.fm and info.fm ~= "") and api.base64Encode(info.fm) or nil

		if result.type == "sing-box" and (result.transport == "mkcp" or result.transport == "xhttp") then
			log(2, api.i18n.translatef("Skip node: %s. Because Sing-Box does not support the %s protocol's %s transmission method, Xray needs to be used instead.", result.remarks, szType, result.transport))
			return nil
		end
	elseif szType == "ss" then
		result = set_ss_implementation(sub_ss_type, result)
		if not result then return nil end

		--SS-URI = "ss://" userinfo "@" hostname ":" port [ "/" ] [ "?" plugin ] [ "#" tag ]
		--userinfo = websafe-base64-encode-utf8(method  ":" password)
		--ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888#Example1
		--ss://cmM0LW1kNTpwYXNzd2Q@192.168.100.1:8888/?plugin=obfs-local%3Bobfs%3Dhttp#Example2
		--ss://2022-blake3-aes-256-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@192.168.100.1:8888#Example3
		--ss://2022-blake3-aes-256-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@192.168.100.1:8888/?plugin=v2ray-plugin%3Bserver#Example3
		--ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTp0ZXN0@xxxxxx.com:443?type=ws&path=%2Ftestpath&host=xxxxxx.com&security=tls&fp=&alpn=h3%2Ch2%2Chttp%2F1.1&sni=xxxxxx.com#test-1%40ss
		--ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTp4eHh4eHhAeHh4eC54eHh4eC5jb206NTYwMDE#Hong%20Kong-01

		local url = api.parseURL("ss://" .. content, true)
		result.remarks = UrlDecode(url.hash)
		local info = url.payload
		local params = parse_query(url.search)
		if url.search then
			if params.plugin then
				local plugin_info = params.plugin
				local idx_pn = plugin_info:find(";")
				if idx_pn then
					result.plugin = plugin_info:sub(1, idx_pn - 1)
					result.plugin_opts = plugin_info:sub(idx_pn + 1, #plugin_info)
					-- 部分订阅 ShadowTLS 采用 SIP003
					result.plugin_opts = result.plugin_opts:gsub("^password=", "passwd=")
					result.plugin_opts = result.plugin_opts:gsub(";password=", ";passwd=")
					result.plugin_opts = result.plugin_opts:gsub("^version=([123])", "v%1=1")
					result.plugin_opts = result.plugin_opts:gsub(";version=([123])", ";v%1=1")
				else
					result.plugin = plugin_info
				end
			end
			if result.plugin and result.plugin == "simple-obfs" then
				result.plugin = "obfs-local"
			end
			info = info:gsub("/$", "")
		end

		local hostInfo = split(base64Decode(UrlDecode(info:gsub("%+", "%%2B"))), "@")
		if hostInfo and #hostInfo > 0 then
			local host_port = hostInfo[#hostInfo]
			-- SIP002 要求显式端口，不设置缺省值。
			result.address, result.port = parse_host_port(host_port)

			local userinfo = nil
			if #hostInfo > 2 then
				userinfo = {}
				for i = 1, #hostInfo - 1 do
					tinsert(userinfo, hostInfo[i])
				end
				userinfo = table.concat(userinfo, '@')
			else
				userinfo = base64Decode(hostInfo[1])
			end
			local method, password
			if userinfo:find(":") then
				method = userinfo:sub(1, userinfo:find(":") - 1)
				password = userinfo:sub(userinfo:find(":") + 1, #userinfo)
			else
				password = hostInfo[1]  --一些链接用明文uuid做密码
			end

			local _method = (method or "none"):lower()
			method = (_method == "chacha20-poly1305" and "chacha20-ietf-poly1305") or
				(_method == "xchacha20-poly1305" and "xchacha20-ietf-poly1305") or _method

			result.method = method
			result.ss_method = method
			result.password = password
			result.uot = params.uot
			result.tcp_fast_open = params.tfo
			result.use_finalmask = (params.fm and params.fm ~= "") and "1" or nil
			result.finalmask = (params.fm and params.fm ~= "") and api.base64Encode(params.fm) or nil

			local need_upgrade = (result.type ~= "Xray" and result.type ~= "sing-box")
				and (params.type and params.type ~= "tcp")
				and (params.headerType and params.headerType ~= "none")
			if has_xray and (need_upgrade or ({ xhttp=true, kcp=true, mkcp=true })[params.type]) then
				result.type = "Xray"
				result.protocol = "shadowsocks"
			elseif has_singbox and need_upgrade then
				result.type = "sing-box"
				result.protocol = "shadowsocks"
			end

			if result.plugin then
				if result.type == 'Xray' then
					-- obfs-local插件转换成xray支持的格式
					if result.plugin ~= "obfs-local" then
						result.error_msg = api.i18n.translatef("%s unsupport SS %s plugin.", "Xray", result.plugin)
					else
						local obfs = result.plugin_opts:match("obfs=([^;]+)") or ""
						local obfs_host = result.plugin_opts:match("obfs%-host=([^;]+)") or ""
						if obfs == "" or obfs_host == "" then
							result.error_msg = "SS " .. result.plugin .. " " .. api.i18n.translate("Plugin options Incomplete.")
						end
						if obfs == "http" then
							result.transport = "raw"
							result.tcp_guise = "http"
							result.tcp_guise_http_host = (obfs_host and obfs_host ~= "") and { obfs_host } or nil
							result.tcp_guise_http_path = { "/" }
						elseif obfs == "tls" then
							result.tls = "1"
							result.tls_serverName = obfs_host
							result.tls_allowInsecure = "1"
						end
						result.plugin = nil
						result.plugin_opts = nil
					end
				elseif result.type == 'sing-box' then
					if result.plugin ~= "obfs-local" and result.plugin ~= "v2ray-plugin" and result.plugin ~= "shadow-tls" then
						result.error_msg = api.i18n.translatef("%s unsupport SS %s plugin.", "Sing-Box", result.plugin)
					else
						result.plugin_enabled = "1"
						-- 部分订阅 ShadowTLS 采用 SIP003
						if result.plugin == "shadow-tls" then
							for item in result.plugin_opts:gmatch("[^;]+") do
								local key, value = item:match("^([^=]+)=(.*)$")
								if key == "host" then result.shadowtls_serverName = value end
								if key == "passwd" then result.shadowtls_password = value end
								if key:match("^v[123]$") then result.shadowtls_version = key:sub(2) end
							end
							result.shadowtls = "1"
							result.plugin_opts = nil
							result.plugin_enabled = nil
						end
					end
				else
					result.plugin_enabled = "1"
				end
			end

			if params.type then
				params.type = string.lower(params.type)
				if result.type == "sing-box" and params.type == "raw" then
					params.type = "tcp"
				elseif result.type == "Xray" and params.type == "tcp" then
					params.type = "raw"
				end
				if params.type == "h2" or params.type == "http" then
					params.type = "http"
					result.transport = (result.type == "Xray") and "xhttp" or "http"
				else
					result.transport = params.type
				end
				if result.type ~= "SS-Rust" then
					if params.type == 'ws' then
						result.ws_host = params.host
						result.ws_path = params.path
					end
					if params.type == "http" then
						if result.type == "sing-box" then
							result.transport = "http"
							result.http_host = (params.host and params.host ~= "") and { params.host } or nil
							result.http_path = params.path
						elseif result.type == "Xray" then
							result.transport = "xhttp"
							result.xhttp_mode = "stream-one"
							result.xhttp_host = params.host
							result.xhttp_path = params.path
						end
					end
					if params.type == 'raw' or params.type == 'tcp' then
						result.tcp_guise = params.headerType or "none"
						if result.tcp_guise == "http" then
							result.tcp_guise_http_host = parse_raw_http_list(params.host)
							result.tcp_guise_http_path = parse_raw_http_list(params.path)
						end
					end
					if params.type == 'kcp' or params.type == 'mkcp' then
						if result.type ~= "Xray" then
							result.error_msg = api.i18n.translatef("Please replace %s to support %s transmission method.", "Xray", "mkcp")
						end
						result.transport = "mkcp"
						result.mkcp_guise = params.headerType or "none"
						result.mkcp_seed = params.seed
					end
					if params.type == 'quic' then
						result.quic_guise = params.headerType or "none"
						result.quic_key = params.key
						result.quic_security = params.quicSecurity or "none"
					end
					if params.type == 'grpc' then
						if params.path then result.grpc_serviceName = params.path end
						if params.serviceName then result.grpc_serviceName = params.serviceName end
						result.grpc_mode = params.mode or "gun"
					end
					if params.type == 'httpupgrade' then
						result.httpupgrade_host = params.host
						result.httpupgrade_path = params.path
					end
					if params.type == 'xhttp' then
						if result.type ~= "Xray" then
							result.error_msg = api.i18n.translatef("Please replace %s to support %s transmission method.", "Xray", "xhttp")
						end
						result.xhttp_host = params.host
						result.xhttp_path = params.path
						result.xhttp_mode = params.mode or "auto"
						result.use_xhttp_extra = (params.extra and params.extra ~= "") and "1" or nil
						result.xhttp_extra = (params.extra and params.extra ~= "") and api.base64Encode(params.extra) or nil
						local success, Data = pcall(jsonParse, params.extra)
						if success and Data then
							local address = (Data.extra and Data.extra.downloadSettings and Data.extra.downloadSettings.address)
									or (Data.downloadSettings and Data.downloadSettings.address)
							result.download_address = (address and address ~= "") and address:gsub("^%[", ""):gsub("%]$", "") or nil
						end
					end
					result.tls = "0"
					if params.security == "tls" or params.security == "reality" then
						result.tls = "1"
						result.tls_serverName = (params.sni and params.sni ~= "") and params.sni or params.host
						result.alpn = params.alpn
						if params.fp and params.fp ~= "" then
							result.utls = "1"
							result.fingerprint = params.fp
						end
						if params.ech and params.ech ~= "" then
							result.ech = "1"
							result.ech_config = params.ech
						end
						result.tls_pinSHA256 = params.pcs
						result.tls_CertByName = params.vcn
						if params.security == "reality" then
							result.reality = "1"
							result.reality_publicKey = params.pbk or nil
							result.reality_shortId = params.sid or nil
							result.reality_spiderX = params.spx or nil
							result.use_mldsa65Verify = (params.pqv and params.pqv ~= "") and "1" or nil
							result.reality_mldsa65Verify = params.pqv or nil
						end
					end
					local insecure = params.allowinsecure or params.allowInsecure or params.insecure
					result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
					result.uot = params.uot or params.udp
				else
					result.error_msg = api.i18n.translate("Please replace Xray or Sing-Box to support more transmission methods in Shadowsocks.")
				end
			end

			if params["shadow-tls"] then
				if result.type ~= "sing-box" and result.type ~= "SS-Rust" then
					result.error_msg =  sub_ss_type .. " " .. api.i18n.translatef("unsupport %s plugin.", "shadow-tls")
				else
					-- 解析SS Shadow-TLS 专用参数
					local function parseShadowTLSParams(b64str, out)
						local ok, data = pcall(jsonParse, base64Decode(b64str))
						if not ok or type(data) ~= "table" then return "" end
						if type(out) == "table" then
							for k, v in pairs(data) do out[k] = v end
						end
						local t = {}
						if data.version then t[#t+1] = "v" .. data.version .. "=1" end
						if data.password then t[#t+1] = "passwd=" .. data.password end
						for k, v in pairs(data) do
							if k ~= "version" and k ~= "password" then
								t[#t+1] = k .. "=" .. tostring(v)
							end
						end
						return table.concat(t, ";")
					end

					if result.type == "SS-Rust" then
						result.plugin_enabled = "1"
						result.plugin = "shadow-tls"
						result.plugin_opts = parseShadowTLSParams(params["shadow-tls"])
					elseif result.type == "sing-box" then
						local shadowtlsOpt = {}
						parseShadowTLSParams(params["shadow-tls"], shadowtlsOpt)
						if next(shadowtlsOpt) then
							result.shadowtls = "1"
							result.shadowtls_version = shadowtlsOpt.version or "1"
							result.shadowtls_password = shadowtlsOpt.password
							result.shadowtls_serverName = shadowtlsOpt.host
							if shadowtlsOpt.fingerprint then
								result.shadowtls_utls = "1"
								result.shadowtls_fingerprint = shadowtlsOpt.fingerprint or "chrome"
							end
						end
					end
				end
			end
		end
	elseif szType == "trojan" then
		if sub_trojan_type == "sing-box" and has_singbox then
			result.type = 'sing-box'
			result.protocol = 'trojan'
		elseif sub_trojan_type == "xray" and has_xray then
			result.type = 'Xray'
			result.protocol = 'trojan'
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "Trojan", "Trojan"))
			return nil
		end

		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			result.password = UrlDecode(url.userinfo)
			local params = parse_query(url.search)
			result.address, result.port = node_address(url, "443")

			params.security = params.security or "tls"
			if params.security == "tls" or params.security == "reality" then
				result.tls = '1'
				result.tls_serverName = params.peer or params.sni or ""
				result.alpn = params.alpn
				if params.fp and params.fp ~= "" then
					result.utls = "1"
					result.fingerprint = params.fp
				end
				if params.security == "reality" then
					result.reality = "1"
					result.reality_publicKey = params.pbk or nil
					result.reality_shortId = params.sid or nil
				end
				if params.ech and params.ech ~= "" then
					result.ech = "1"
					result.ech_config = params.ech
				end
				result.tls_pinSHA256 = params.pcs
				result.tls_CertByName = params.vcn
				local insecure = params.allowinsecure or params.allowInsecure or params.insecure
				result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
			end

			if not params.type then params.type = "tcp" end
			params.type = string.lower(params.type)
			if result.type == "sing-box" and params.type == "raw" then
				params.type = "tcp"
			elseif result.type == "Xray" and params.type == "tcp" then
				params.type = "raw"
			end
			if params.type == "h2" or params.type == "http" then
				params.type = "http"
				result.transport = (result.type == "Xray") and "xhttp" or "http"
			else
				result.transport = params.type
			end
			if params.type == 'ws' then
				result.ws_host = params.host
				result.ws_path = params.path
			end
			if params.type == "http" then
				if result.type == "sing-box" then
					result.transport = "http"
					result.http_host = (params.host and params.host ~= "") and { params.host } or nil
					result.http_path = params.path
				elseif result.type == "Xray" then
					result.transport = "xhttp"
					result.xhttp_mode = "stream-one"
					result.xhttp_host = params.host
					result.xhttp_path = params.path
				end
			end
			if params.type == 'raw' or params.type == 'tcp' then
				result.tcp_guise = params.headerType or "none"
				if result.tcp_guise == "http" then
					result.tcp_guise_http_host = parse_raw_http_list(params.host)
					result.tcp_guise_http_path = parse_raw_http_list(params.path)
				end
			end
			if params.type == 'kcp' or params.type == 'mkcp' then
				result.transport = "mkcp"
				result.mkcp_guise = params.headerType or "none"
				result.mkcp_seed = params.seed
			end
			if params.type == 'quic' then
				result.quic_guise = params.headerType or "none"
				result.quic_key = params.key
				result.quic_security = params.quicSecurity or "none"
			end
			if params.type == 'grpc' then
				result.grpc_serviceName = params.serviceName or params.path
				result.grpc_mode = params.mode or "gun"
			end
			if params.type == 'xhttp' then
				result.xhttp_host = params.host
				result.xhttp_path = params.path
			end
			if params.type == 'httpupgrade' then
				result.httpupgrade_host = params.host
				result.httpupgrade_path = params.path
			end

			result.tcp_fast_open = params.tfo
			result.use_finalmask = (params.fm and params.fm ~= "") and "1" or nil
			result.finalmask = (params.fm and params.fm ~= "") and api.base64Encode(params.fm) or nil

			if result.type == "sing-box" and (result.transport == "mkcp" or result.transport == "xhttp") then
				log(2, api.i18n.translatef("Skip node: %s. Because Sing-Box does not support the %s protocol's %s transmission method, Xray needs to be used instead.", result.remarks, szType, result.transport))
				return nil
			end
		end

	elseif szType == "vless" then
		if sub_vless_type == "sing-box" and has_singbox then
			result.type = 'sing-box'
		elseif sub_vless_type == "xray" and has_xray then
			result.type = "Xray"
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "VLESS", "VLESS"))
			return nil
		end
		result.protocol = "vless"
		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			result.uuid = UrlDecode(url.userinfo)
			local params = parse_query(url.search)
			result.address, result.port = node_address(url, "443")

			if not params.type then params.type = "tcp" end
			params.type = string.lower(params.type)
			if ({ xhttp=true, kcp=true, mkcp=true })[params.type] and result.type ~= "Xray" and has_xray then
				result.type = "Xray"
			end
			if result.type == "sing-box" and params.type == "raw" then
				params.type = "tcp"
			elseif result.type == "Xray" and params.type == "tcp" then
				params.type = "raw"
			end
			if params.type == "h2" or params.type == "http" then
				params.type = "http"
				result.transport = (result.type == "Xray") and "xhttp" or "http"
			else
				result.transport = params.type
			end
			if params.type == 'ws' then
				result.ws_host = params.host
				result.ws_path = params.path
			end
			if params.type == "http" then
				if result.type == "sing-box" then
					result.transport = "http"
					result.http_host = (params.host and params.host ~= "") and { params.host } or nil
					result.http_path = params.path
				elseif result.type == "Xray" then
					result.transport = "xhttp"
					result.xhttp_mode = "stream-one"
					result.xhttp_host = params.host
					result.xhttp_path = params.path
				end
			end
			if params.type == 'raw' or params.type == 'tcp' then
				result.tcp_guise = params.headerType or "none"
				if result.tcp_guise == "http" then
					result.tcp_guise_http_host = parse_raw_http_list(params.host)
					result.tcp_guise_http_path = parse_raw_http_list(params.path)
				end
			end
			if params.type == 'kcp' or params.type == 'mkcp' then
				result.transport = "mkcp"
				result.mkcp_guise = params.headerType or "none"
				result.mkcp_seed = params.seed
			end
			if params.type == 'quic' then
				result.quic_guise = params.headerType or "none"
				result.quic_key = params.key
				result.quic_security = params.quicSecurity or "none"
			end
			if params.type == 'grpc' then
				if params.path then result.grpc_serviceName = params.path end
				if params.serviceName then result.grpc_serviceName = params.serviceName end
				result.grpc_mode = params.mode or "gun"
			end
			if params.type == 'xhttp' then
				result.xhttp_host = params.host
				result.xhttp_path = params.path
				result.xhttp_mode = params.mode or "auto"
				result.use_xhttp_extra = (params.extra and params.extra ~= "") and "1" or nil
				result.xhttp_extra = (params.extra and params.extra ~= "") and api.base64Encode(params.extra) or nil
				local success, Data = pcall(jsonParse, params.extra)
				if success and Data then
					local address = (Data.extra and Data.extra.downloadSettings and Data.extra.downloadSettings.address)
							or (Data.downloadSettings and Data.downloadSettings.address)
					result.download_address = (address and address ~= "") and address:gsub("^%[", ""):gsub("%]$", "") or nil
				end
			end
			if params.type == 'httpupgrade' then
				result.httpupgrade_host = params.host
				result.httpupgrade_path = params.path
			end
			result.encryption = params.encryption or "none"
			result.flow = params.flow

			if (not params.security or params.security == "") and params.flow then
				params.security = "tls"
			end

			result.tls = "0"
			if params.security == "tls" or params.security == "reality" then
				result.tls = "1"
				result.tls_serverName = (params.sni and params.sni ~= "") and params.sni or params.host
				result.alpn = params.alpn
				if params.fp and params.fp ~= "" then
					result.utls = "1"
					result.fingerprint = params.fp
				end
				if params.ech and params.ech ~= "" then
					result.ech = "1"
					result.ech_config = params.ech
				end
				result.tls_pinSHA256 = params.pcs
				result.tls_CertByName = params.vcn
				if params.security == "reality" then
					result.reality = "1"
					result.reality_publicKey = params.pbk or nil
					result.reality_shortId = params.sid or nil
					result.reality_spiderX = params.spx or nil
					result.use_mldsa65Verify = (params.pqv and params.pqv ~= "") and "1" or nil
					result.reality_mldsa65Verify = params.pqv or nil
				end
				local insecure = params.allowinsecure or params.allowInsecure or params.insecure
				result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
			end

			result.tcp_fast_open = params.tfo
			result.use_finalmask = (params.fm and params.fm ~= "") and "1" or nil
			result.finalmask = (params.fm and params.fm ~= "") and api.base64Encode(params.fm) or nil

			if result.type == "sing-box" and (result.transport == "mkcp" or result.transport == "xhttp") then
				log(2, api.i18n.translatef("Skip node: %s. Because Sing-Box does not support the %s protocol's %s transmission method, Xray needs to be used instead.", result.remarks, szType, result.transport))
				return nil
			end
		end
	elseif szType == 'hysteria' then
		if has_singbox then
			result.type = 'sing-box'
			result.protocol = "hysteria"
		else
			log(2, api.i18n.translatef("Skip the %s node because the %s core program is not installed.", "Hysteria", "Sing-Box"))
			return nil
		end

		local url = parse_node_url(content)
		result.remarks = UrlDecode(url.hash)
		local params = parse_query(url.search)
		if url.userinfo then
			result.address, result.port = parse_host_port(url.userinfo .. "@" .. url.host, "443")
		else
			result.address, result.port = node_address(url, "443")
		end
		result.hysteria_obfs = params.obfsParam
		result.hysteria_auth_type = "string"
		result.hysteria_auth_password = params.auth
		result.tls_serverName = params.peer or params.sni or ""
		result.tls_pinSHA256 = params.pcs or params.pinSHA256
		local insecure = params.allowinsecure or params.allowInsecure or params.insecure
		result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
		result.alpn = params.alpn
		result.hysteria_up_mbps = params.upmbps or sub_hy_up_mbps
		result.hysteria_down_mbps = params.downmbps or sub_hy_down_mbps
		result.port, result.hysteria_hop = split_ports(result.port, params.mport)
		result.tls_CertByName = params.vcn
		if params.ech and params.ech ~= "" then
			result.ech = "1"
			result.ech_config = params.ech
		end

	elseif szType == 'hysteria2' or szType == 'hy2' then
		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			result.hysteria2_auth_password = UrlDecode(url.userinfo)
		end
		local params = parse_query(url.search, "lower")
		result.address, result.port = node_address(url, "443")
		result.tls_serverName = params.sni
		result.tls_pinSHA256 = params.pcs or params.pinsha256
		result.tls_CertByName = params.vcn
		result.hysteria2_up_mbps = params.upmbps or (sub_cfg and sub_hy_up_mbps or nil)
		result.hysteria2_down_mbps = params.downmbps or (sub_cfg and sub_hy_down_mbps or nil)
		result.port, result.hysteria2_hop = split_ports(result.port, params.mport)
		result.hysteria2_hop_interval = params.hopinterval or params["hop-interval"]
		if params.ech and params.ech ~= "" then
			result.ech = "1"
			result.ech_config = params.ech
		end
		if params["obfs-password"] or params["obfs_password"] then
			result.hysteria2_obfs_type = params.obfs or "salamander"
			result.hysteria2_obfs_password = params["obfs-password"] or params["obfs_password"]
		end
		if params.obfs == "gecko" then
			result.hysteria2_obfs_MinPacketSize = params.minpacketsize or "512"
			result.hysteria2_obfs_MaxPacketSize = params.maxpacketsize or "1200"
		end
		if (sub_hysteria2_type == "sing-box" and has_singbox) or (sub_hysteria2_type == "xray" and has_xray) then
			local is_singbox = sub_hysteria2_type == "sing-box" and has_singbox
			result.type = is_singbox and 'sing-box' or 'Xray'
			result.protocol = "hysteria2"
			result.use_finalmask = (params.fm and params.fm ~= "") and "1" or nil
			result.finalmask = (params.fm and params.fm ~= "") and api.base64Encode(params.fm) or nil
		elseif has_hysteria2 then
			result.type = "Hysteria2"
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "Hysteria2", "Hysteria2"))
			return nil
		end
		local insecure = params.allowinsecure or params.insecure
		result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
	elseif szType == 'tuic' then
		if has_singbox then
			result.type = 'sing-box'
			result.protocol = "tuic"
		else
			log(2, api.i18n.translatef("Skip the %s node because the %s core program is not installed.", "Tuic", "Sing-Box"))
			return nil
		end

		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			local auth = url.userinfo
			local idx = auth:find(":", 1, true)
			if idx then
				result.uuid = UrlDecode(auth:sub(1, idx - 1))
				result.password = UrlDecode(auth:sub(idx + 1))
			else --修正某些链接会把uuid和password之间的:进行编码
				auth = UrlDecode(auth)
				idx = auth:find(":", 1, true)
				if idx then
					result.uuid = auth:sub(1, idx - 1)
					result.password = auth:sub(idx + 1)
				end
			end
		end
		local params = parse_query(url.search, "lower")
		result.address, result.port = node_address(url, "443")
		result.tls_serverName = params.sni
		result.tls_disable_sni = params.disable_sni
		result.tls_CertByName = params.vcn
		result.tls_pinSHA256 = params.pcs or params.pinsha256
		if params.ech and params.ech ~= "" then
			result.ech = "1"
			result.ech_config = params.ech
		end
		result.tuic_alpn = params.alpn or "h3"
		result.tuic_congestion_control = params.congestion_control or "cubic"
		result.tuic_udp_relay_mode = params.udp_relay_mode or "native"
		local insecure = params.allowinsecure or params.insecure or params.allow_insecure
		result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
	elseif szType == "anytls" then
		if has_singbox then
			result.type = 'sing-box'
			result.protocol = "anytls"
		else
			log(2, api.i18n.translatef("Skip the %s node because the %s core program is not installed.", "AnyTLS", "Sing-Box 1.12"))
			return nil
		end

		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			result.password = UrlDecode(url.userinfo)
			local params = parse_query(url.search, "lower")
			result.address, result.port = node_address(url, "443")
			result.tls = "0"
			if not params.security or params.security == "" then
				params.security = "tls"
			end
			if params.security == "tls" or params.security == "reality" then
				result.tls = "1"
				result.tls_serverName = params.sni or params.peer
				result.tls_pinSHA256 = params.pcs or params.pinsha256
				result.alpn = params.alpn
				if params.fp and params.fp ~= "" then
					result.utls = "1"
					result.fingerprint = params.fp
				end
				if params.security == "reality" then
					result.reality = "1"
					result.reality_publicKey = params.pbk or nil
					result.reality_shortId = params.sid or nil
				end
				if params.ech and params.ech ~= "" then
					result.ech = "1"
					result.ech_config = params.ech
				end
			end
			local insecure = params.allowinsecure or params.insecure
			result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
		end
	elseif szType == 'naive+https' or szType == 'naive+quic' then
		if has_singbox then
			result.type = 'sing-box'
			result.protocol = "naive"
		else
			log(2, api.i18n.translatef("Skip the %s node because the %s core program is not installed.", "NaïveProxy", "Sing-Box"))
			return nil
		end

		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			local auth = url.userinfo
			local idx = auth:find(":", 1, true)
			-- 先按明文冒号拆分，再分别解码；没有分隔符时整个 userinfo 是密码。
			if idx then
				result.username = UrlDecode(auth:sub(1, idx - 1))
				result.password = UrlDecode(auth:sub(idx + 1))
			else
				result.username = ""
				result.password = UrlDecode(auth)
			end
		end
		local params = parse_query(url.search)
		result.address, result.port = node_address(url, "443")
		result.tls_serverName = params.sni
		result.uot = params.uot
		result.naive_insecure_concurrency = params["insecure-concurrency"] or "0"
		if params.ech and params.ech ~= "" then
			result.ech = "1"
			result.ech_config = params.ech
		end
		if szType == "naive+quic" then
			result.naive_quic = "1"
			result.naive_congestion_control = params.congestion_control or "bbr"
		end
	elseif szType == "snell" then
		if has_singbox then
			result.type = 'sing-box'
			result.protocol = "snell"
		else
			log(2, api.i18n.translatef("Skip the %s node because the %s core program is not installed.", "Snell", "Sing-Box 1.14"))
			return nil
		end

		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			result.snell_psk = UrlDecode(url.userinfo)
		end
		local params = parse_query(url.search, "decode")
		result.address, result.port = node_address(url, "443")
		result.snell_psk = params.psk or result.snell_psk
		result.password = params.userkey
		result.snell_version = params.version or "4"
		if result.snell_version == "4" then
			result.snell_obfs_mode = params.obfs or "none"
			result.snell_obfs_host = params['obfs-host'] or params.obfs_host
		else
			result.snell_mode = params.mode or "default"
		end
		result.snell_reuse = (params.reuse == "1") and "1" or "0"
	elseif szType == "wireguard" then
		-- wireguard://<客户端私钥>@<服务器>:<端口>?publicKey=<服务器公钥>&address=<客户端地址>&mtu=1420&persistent-keepalive=25#节点名
		if sub_other_type == "sing-box" and has_singbox then
			result.type = "sing-box"
		elseif sub_other_type == "xray" and has_xray then
			result.type = "Xray"
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "WireGuard", "Xray / sing-box"))
			return nil
		end
		result.protocol = "wireguard"

		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if not url.userinfo then return nil end
		result.wireguard_secret_key = UrlDecode(url.userinfo:gsub("%+", "%%2B"))
		local params = parse_query(url.search, "plus")
		result.address, result.port = node_address(url, "51820")
		result.wireguard_public_key = params.publickey
		result.wireguard_preSharedKey = params.presharedkey
		result.wireguard_local_address = {}
		for value in ((params.address or params.ip or "") .. "," .. (params.ipv6 or "")):gmatch("[^,%s]+") do
			result.wireguard_local_address[#result.wireguard_local_address + 1] = value
		end
		result.wireguard_reserved = params.reserved
		result.wireguard_mtu = params.mtu or "1420"
		result.wireguard_keepAlive = params["persistent-keepalive"] or params.keepalive or "0"
		result.use_finalmask = (params.fm and params.fm ~= "") and "1" or nil
		result.finalmask = (params.fm and params.fm ~= "") and api.base64Encode(params.fm) or nil
	elseif szType == "socks" or szType == "socks5" or szType == "socks5h" or szType == "http" or szType == "https" then
		if sub_other_type == "sing-box" and has_singbox then
			result.type = "sing-box"
		elseif sub_other_type == "xray" and has_xray then
			result.type = "Xray"
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", szType, "Xray / sing-box"))
			return nil
		end
		result.protocol = (szType == "http" or szType == "https") and "http" or "socks"

		local url = api.parseURL(szType .. "://" .. content, true)
		result.remarks = UrlDecode(url.hash)
		local Info = url.payload
		local base64_auth = false
		if result.protocol == "socks" and not Info:find("@", 1, true) and not Info:find(":", 1, true) then
			Info = base64Decode(UrlDecode(Info:gsub("%+", "%%2B")))
			base64_auth = true
		end
		local auth, host_port = Info:match("^(.*)@(.*)$")
		host_port = host_port or Info
		auth = auth or ""
		if result.protocol == "socks" and not auth:find(":", 1, true) then
			auth = base64Decode(UrlDecode(auth:gsub("%+", "%%2B")))
			base64_auth = true
		end
		local idx = auth:find(":", 1, true)
		result.username = idx and auth:sub(1, idx - 1) or auth
		result.password = idx and auth:sub(idx + 1) or ""
		if not base64_auth then
			result.username = UrlDecode(result.username:gsub("%+", "%%2B"))
			result.password = UrlDecode(result.password:gsub("%+", "%%2B"))
		end
		local params = parse_query(url.search, "plus")
		local port = result.protocol == "socks" and "1080" or (szType == "https" and "443" or "80")
		result.address, result.port = parse_host_port(host_port, port)
		result.transport = result.type == "Xray" and "raw" or "tcp"
		result.uot = params.uot
		result.tcp_fast_open = params.tfo
		result.tls = szType == "https" and "1" or "0"
		if result.tls == "1" then
			result.tls_serverName = params.sni
			result.alpn = params.alpn
			local insecure = params.allowinsecure or params.insecure or params.allow_insecure
			result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
			result.tls_pinSHA256 = params.pcs
			result.tls_CertByName = params.vcn
			if params.fp and params.fp ~= "" then
				result.utls = "1"
				result.fingerprint = params.fp
			end
			if params.ech and params.ech ~= "" then
				result.ech = "1"
				result.ech_config = params.ech
			end
		end
	elseif szType == "masque" then
		-- masque://<私钥>@<服务器>:<端口>?publickey=<公钥>&address=<地址列表>&alpn=h3&sni=<SNI>#名称
		local url = api.parseURL("masque://" .. content, true)
		result.remarks = UrlDecode(url.hash)
		local auth, host_port = url.payload:match("^(.-)@(.*)$")
		host_port = host_port or url.payload
		auth = auth or ""
		local params = parse_query(url.search, "plus")
		local public_key = params.publickey or params['public-key'] or params.public_key
		local warp = public_key and public_key ~= ""
		local alpn = params.alpn or params.vhttp or params.network or "h3"
		local use_xray = warp or alpn == "h2" or (params.fm and params.fm ~= "") or (params.xmux and params.xmux ~= "")
		if (use_xray or sub_other_type == "xray") and has_xray then
			result.type = "Xray"
		elseif not use_xray and sub_other_type == "sing-box" and has_singbox then
			result.type = "sing-box"
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", szType, "Xray / sing-box"))
			return nil
		end
		result.protocol = "masque"
		result.address, result.port = parse_host_port(host_port, "443")
		local idx = auth:find(":", 1, true)
		result.username = not warp and UrlDecode((idx and auth:sub(1, idx - 1) or auth):gsub("%+", "%%2B")) or nil
		result.password = not warp and idx and UrlDecode(auth:sub(idx + 1):gsub("%+", "%%2B")) or nil
		result.masque_path = params.path
		if result.type == "Xray" then
			result.masque_xmux_connections = params.xmux
		end
		result.tls_serverName = params.sni
		result.tls_pinSHA256 = params.pcs
		if params.ech and params.ech ~= "" then
			result.ech = "1"
			result.ech_config = params.ech
		end
		local headers = params.headers and jsonParse(params.headers) or {}
		local lines = {}
		for key, value in pairs(headers) do
			if key:lower() == "user-agent" then result.user_agent = value
			else lines[#lines + 1] = key .. ": " .. value end
		end
		result.masque_headers = table.concat(lines, "\\n")
		if result.type == "Xray" then
			result.masque_warp = warp and "1" or "0"
			if warp then
				local private_key = params.privatekey or params['private-key'] or params.private_key or UrlDecode(auth:gsub("%+", "%%2B"))
				result.masque_warp_private_key = private_key:gsub("\r\n?", "\n"):gsub("\n", "\\n")
				result.masque_warp_public_key = public_key:gsub("\r\n?", "\n"):gsub("\n", "\\n")
				result.masque_warp_address = {}
				for value in ((params.address or params.ip or "") .. "," .. (params.ipv6 or "")):gmatch("[^,%s]+") do
					result.masque_warp_address[#result.masque_warp_address + 1] = value
				end
			end
			result.alpn = alpn
			result.tls_CertByName = params.vcn
			result.use_finalmask = (params.fm and params.fm ~= "") and "1" or nil
			result.finalmask = (params.fm and params.fm ~= "") and api.base64Encode(params.fm) or nil
		else
			local insecure = params.allowinsecure or params.insecure
			result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
			result.tls_disable_sni = params.disable_sni
		end
	else
		log(2, api.i18n.translatef("%s type node subscriptions are not currently supported, skip this node.", szType))
		return nil
	end
	if not result.remarks or result.remarks == "" then
		if result.address and result.port then
			result.remarks = result.address .. ':' .. result.port
		else
			result.remarks = "NULL"
		end
	end
	return result
end

-- 一个 ssd 链接里有一组 Shadowsocks 节点，逐个换成 SIP002 链接
local function expand_ssd(content)
	local info = jsonParse(base64Decode(content))
	local links = {}
	for _, server in ipairs(info.servers) do
		local function get(key)
			local value = type(server) == "table" and server[key] or info[key]
			return (type(value) == "string" or type(value) == "number") and tostring(value) or ""
		end
		local address, plugin = get("server"), get("plugin")
		if datatypes.ip6addr(address) then address = "[" .. address .. "]" end
		if plugin ~= "" then plugin = "/?plugin=" .. UrlEncode(plugin .. ";" .. get("plugin_options")) end
		local userinfo = api.base64Encode(get("encryption") .. ":" .. get("password")):gsub("%+", "-"):gsub("/", "_"):gsub("=", "")
		links[#links + 1] = "ss://" .. userinfo .. "@" .. address .. ":" .. get("port") .. plugin .. "#" .. UrlEncode(get("remarks"))
	end
	return links
end

local LIST_FIELDS = { http_host = true, tcp_guise_http_host = true, tcp_guise_http_path = true, wireguard_local_address = true, masque_warp_address = true }
local FLAG_FIELDS = { tcp_fast_open = true, uot = true }
-- 常见的 SIP003 插件。sslocal 以 root 运行节点指定的程序，因此不接受其他名称；确实需要时可以在节点页面上手动填写
local SS_PLUGINS = {}
for name in ("obfs-local v2ray-plugin xray-plugin shadow-tls ck-client gq-client gost-plugin kcptun kcptun-client simple-tls qtun-client mtt-client restls"):gmatch("%S+") do
	SS_PLUGINS[name] = true
end
-- Xray 遇到不认识的传输方式会拒绝整个配置，同一进程里的其他节点也无法使用；sing-box 会忽略
local XRAY_TRANSPORTS = {}
for name in ("raw tcp mkcp ws websocket grpc httpupgrade xhttp splithttp"):gmatch("%S+") do
	XRAY_TRANSPORTS[name] = true
end

-- 订阅和链接的内容来自外部，写入配置前统一各字段的类型，并检查会用在命令里的内容。不能使用时返回原因。
-- 脚本按行读取配置，所以任何字段都不能含有换行等控制字符
local function check_node(node)
	local function invalid(key) return api.i18n.translatef("Invalid value of %s.", key) end
	-- 返回可以写入的值，不能使用时返回 nil。首尾的换行多半是生成链接时带上的，去掉即可
	local function clean(value)
		if type(value) == "number" then return value end
		if type(value) ~= "string" then return nil end
		value = value:gsub("^%c+", ""):gsub("%c+$", "")
		if not value:find("%c") then return value end
	end
	if type(node.remarks) == "string" then
		node.remarks = node.remarks:gsub("%c+", " ")
	elseif type(node.remarks) ~= "number" then
		node.remarks = "NULL"
	end
	node.remarks = tostring(node.remarks)
	if type(node.ech_config) == "string" then
		-- PEM 格式有多行，与节点页面一样换行写成 \n
		node.ech_config = api.trim(node.ech_config):gsub("\r\n?", "\n"):gsub("\n", "\\n")
	end
	for key, value in pairs(node) do
		if value == false then
			node[key] = nil
		elseif value == true and FLAG_FIELDS[key] then
			node[key] = "1"
		elseif type(value) == "table" and LIST_FIELDS[key] then
			local list = {}
			for i = 1, #value do
				if value[i] then
					list[#list + 1] = clean(value[i])
					if not clean(value[i]) then return invalid(key) end
				end
			end
			node[key] = list
		else
			node[key] = clean(value)
			if not node[key] then return invalid(key) end
		end
	end
	for _, key in ipairs({ "address", "download_address" }) do
		local value = api.trim(tostring(node[key] or ""))
		if value:find("/") or value ~= "" and not datatypes.hostname(value) and not api.is_ip(value) then return invalid(key) end
		if type(node[key]) == "string" then node[key] = value end
	end
	for _, key in ipairs({ "tls_serverName", "shadowtls_serverName" }) do
		if tostring(node[key] or ""):find("[\"'`$\\;|&<>(){}]") then return invalid(key) end
	end
	if node.plugin and node.plugin ~= "" and not SS_PLUGINS[node.plugin] then
		return api.i18n.translatef("The plugin %s is not in the list of common plugins. Add the node manually if you need it.", node.plugin)
	end
	if node.transport == "none" then node.transport = node.type == "Xray" and "raw" or "tcp" end
	if node.type == "Xray" and (node.transport or "") ~= "" and not XRAY_TRANSPORTS[node.transport] then return invalid("transport=" .. node.transport) end
	local hop_key = node.hysteria2_hop and "hysteria2_hop" or node.hysteria_hop and "hysteria_hop"
	local hop = {}
	for part in tostring(node[hop_key] or ""):gsub("%s+", ""):gmatch("[^,]+") do
		local first, last = part:match("^(%d+)[-:](%d+)$")
		first = first or part:match("^%d+$")
		if not first or tonumber(last or first) > 65535 or tonumber(first) > tonumber(last or first) then return invalid(hop_key) end
		hop[#hop + 1] = part
		hop.has_range = hop.has_range or last ~= nil
	end
	if hop_key then
		-- sing-box 的端口跳跃只能使用范围
		node[hop_key] = table.concat(hop, ","):gsub("%d+", node.type == "sing-box" and not hop.has_range and "%0-%0" or "%0")
	end
	local port = api.trim(tostring(node.port or ""))
	if port ~= "" or #hop == 0 then
		if not port:match("^%d+$") or tonumber(port) < 1 or tonumber(port) > 65535 then return invalid("port") end
		if type(node.port) == "string" then node.port = port end
	end
end

local function curl(url, file, ua, mode)
	if not url or url == "" then return 22, 404 end
	local curl_args = {
		"-fskL",
		"--retry 3 --retry-max-time 300",
		"--connect-timeout 3",
		"--max-time 300",
		"-H 'Accept: */*'",
		"-H 'Accept-Encoding: identity'",
		"--dump-header -",
		"-w '\\n%{http_code}'"
	}

	ua = (ua and ua ~= "") and ua or "passwall"
	if ua == "passwall" then
		local version = api.get_version():match("^([^-]+)")
		ua = version and "passwall/" .. version or ua
	end
	curl_args[#curl_args + 1] = "--user-agent " .. api.util.shellquote(ua)

	local cookie_file = "/tmp/cookie_" .. api.gen_random_char(5)
	curl_args[#curl_args + 1] = '-c "' .. cookie_file .. '" -b "' .. cookie_file .. '"'

	local return_code, result
	if mode == "direct" then
		return_code, result = api.curl_direct(url, file, curl_args)
	elseif mode == "proxy" then
		return_code, result = api.curl_proxy(url, file, curl_args)
	else
		return_code, result = api.curl_auto(url, file, curl_args)
	end

	local body, http_code = (result or ""):match("^(.-)%s*([0-9]+)$")
	local header_str = (body or ""):gsub("\r", "")

	api.remove(cookie_file)

	return return_code, tonumber(http_code) or 0, header_str
end

local function save_server()
	if server_changed then
		api.uci_save_s(true)
		log(1, api.i18n.translate("The outbound node of a server has changed. Restart the server to apply it."))
	end
end

local function truncate_nodes(group)
	load_references()
	uci_foreach("nodes", function(node)
		if node.add_mode == "2" then
			if (not group) or (group:lower() == (node.group or ""):lower()) then
				uci_del(node['.name'])
			end
		end
	end)
	load_nodes_table()
	for _, config in pairs(CONFIG) do
		if config.id and not uci_get(config.id) then
			-- 引用所在的节点也已删除
		elseif config.currentNodes and #config.currentNodes > 0 then
			local newNodes = {}
			local removeNodesSet = {}
			for k, v in pairs(config.currentNodes) do
				if v.currentNode and v.currentNode.add_mode == "2" then
					if (not group) or (group:lower() == (v.currentNode.group or ""):lower()) then
						removeNodesSet[v.currentNode[".name"]] = true
					end
				end
			end
			for _, value in ipairs(config.currentNodes) do
				if not removeNodesSet[value.currentNode[".name"]] then
					newNodes[#newNodes + 1] = value.currentNode[".name"] or value.currentNode.Socks
				end
			end
			if config.set then
				config.set(config, newNodes)
			end
		else
			if config.currentNode and config.currentNode.add_mode == "2" then
				if (not group) or (group:lower() == (config.currentNode.group or ""):lower()) then
					if config.keep or (config.lost and (config.chain_check or api.is_chained)(config.currentNode)) then
						if config.lost then config.lost(config) end
					elseif config.delete then
						config.delete(config)
					elseif config.set then
						config.set(config, "")
					end
				end
			end
		end
	end
	uci_foreach("subscribe_list", function(o)
		if (not group) or (group:lower() == (o.remark or ""):lower()) then
			uci_del(o['.name'], "md5")
		end
	end)
	uci_save(true)
	save_server()
end

local CHAIN_TARGET = { ["1"] = "preproxy_node", ["2"] = "to_node", ["3"] = "outbound_iface" }
-- 带过去链式设置时，几个原节点分不清谁是谁的。它们的编号不能直接换成新节点的
local unsure = {}

-- 节点生效的链式设置；启用了前置但没有选择时会阻断，也算设置
local function get_chain_sign(node)
	local option = CHAIN_TARGET[node.chain_proxy]
	local value = option and node[option] or ""
	return (value ~= "" or node.chain_proxy == "1") and node.chain_proxy .. " " .. value or ""
end

-- 手工设置的链式设置。订阅组写入时另外记在 chain_proxy_sub 里，与它不同就是手工改过的；
-- 旧版本写入的没有记录，无法区分，按手工设置处理：宁可多经过一跳，也不悄悄少一跳
local function get_manual_sign(node)
	local sign = get_chain_sign(node)
	return sign ~= node.chain_proxy_sub and sign or ""
end

-- 订阅组的链式设置中写给这种类型节点的部分；没有设置、没有选择节点或类型不支持时返回 nil。
-- 节点失效时照样写入，由生成配置时阻断
local function get_group_chain(sub_cfg, node_type)
	local option = sub_cfg and CHAIN_TARGET[sub_cfg.chain_proxy]
	local value = option and sub_cfg[option] or ""
	-- 前置适用于所有类型，落地节点和出口网卡只有这两种类型支持
	if value == "" or (option ~= "preproxy_node" and node_type ~= "Xray" and node_type ~= "sing-box") then return nil end
	local chain = { chain_proxy = sub_cfg.chain_proxy, [option] = value, [option .. "_lost"] = sub_cfg[option .. "_lost"] }
	chain.chain_proxy_sub = get_chain_sign(chain)
	return chain
end

-- 各订阅组的设置，键为小写的组名
local sub_cfgs
local function get_sub_cfg(group)
	if not sub_cfgs then
		sub_cfgs = {}
		uci_foreach("subscribe_list", function(o) sub_cfgs[(o.remark or ""):lower()] = o end)
	end
	return sub_cfgs[(group or ""):lower()]
end

-- 原节点带有的前置或落地在换节点时不能悄悄丢掉：返回检查函数，替代的节点也要带有链式设置
local function need_chain(config)
	local current = config.currentNode
	local check = config.chain_check or api.is_chained
	if not check(current) then return nil end
	-- 链式设置以订阅组为准。订阅组改换方式后，节点带有它现在写入的设置就行
	local chain = get_group_chain(get_sub_cfg(current.group), current.type)
	if chain then return function(node) return get_chain_sign(node) == chain.chain_proxy_sub end end
	-- 由订阅组写入、订阅组里已经取消的不再要求；手工设置的要有同样的设置
	if get_manual_sign(current) == "" then return nil end
	return function(node) return node.chain_proxy == current.chain_proxy and check(node) end
end

local function match_priority(old, node)
	if old.group ~= node.group then return end
	local same_remarks = old.remarks and old.remarks == node.remarks
	if old.address and old.address == node.address then
		if old.port and node.port and tostring(old.port) == tostring(node.port) then
			if old.type and old.type == node.type then
				-- 第一匹配：类型 + 备注 + 地址 + 端口 + 分组
				if same_remarks then return 1 end
				-- 第二匹配：类型 + 地址 + 端口 + 分组
				return 2
			end
			-- 第三匹配：地址 + 端口 + 分组
			return 3
		end
		-- 第四匹配：地址 + 分组
		return 4
	end
	-- 第五匹配：备注 + 分组
	if same_remarks then return 5 end
end

-- 节点匹配字段及权重：同级候选仅比较身份、分流和协议特征。
-- 匹配字段的权重累加，关键字段权重应大于所有辅助字段权重之和。
local match_fields = {
	-- 用户及认证信息
	uuid = 3, username = 3, password = 3, hysteria_auth_password = 3, hysteria2_auth_password = 3,
	snell_psk = 3, wireguard_public_key = 3, reality_publicKey = 3, masque_warp_public_key = 3,
	-- 路径及服务名称
	ws_path = 3, http_path = 3, xhttp_path = 3, httpupgrade_path = 3,
	tcp_guise_http_path = 3, grpc_serviceName = 3, masque_path = 3,
	-- 请求域名及 SNI
	ws_host = 3, http_host = 3, xhttp_host = 3, httpupgrade_host = 3,
	tcp_guise_http_host = 3, tls_serverName = 3,
	-- 协议及传输方式，仅作辅助
	protocol = 1, transport = 1
}

local function match_score(old, node)
	local score = 0
	for key, weight in pairs(match_fields) do
		local a, b = old[key], node[key]
		-- UCI 列表按内容比较。
		if type(a) == "table" and type(b) == "table" then
			a, b = table.concat(a, "\0"), table.concat(b, "\0")
		end
		if a and a ~= "" and a == b then score = score + weight end
	end
	return score
end

local function get_name_key(node)
	return table.concat({ (node.group or ""):lower(), node.remarks or "" }, "\n")
end

local function get_place_key(node)
	return table.concat({ (node.group or ""):lower(), node.type or "", (node.address or ""):lower(), node.port or "" }, "\n")
end

-- 更新后的节点分别按备注，按类型、地址和端口归类。各处引用共用，只归类一次
local sorted
local function sort_nodes(nodes)
	if not sorted or sorted.nodes ~= nodes then
		sorted = { nodes = nodes, names = {}, places = {}, place = {}, digests = {} }
		for _, node in ipairs(nodes) do
			local name, place = get_name_key(node), get_place_key(node)
			sorted.place[node] = place
			sorted.names[name], sorted.places[place] = sorted.names[name] or {}, sorted.places[place] or {}
			table.insert(sorted.names[name], node)
			table.insert(sorted.places[place], node)
		end
	end
	return sorted
end

-- 用到链式设置的引用只换成能确定是同一个的节点，不能确定时返回 nil，由调用方保留引用并阻断：
-- 备注没有变、更新前后都没有重名的，就是同一个，地址可以换过；有重名的，类型、地址和端口也要相同。
-- 仍有几个的，以及备注换过的，账户、路径和域名等也要相同；备注是原来就有的，则是另一个节点
local function find_same_node(nodes, current, is_usable)
	local old, list = api.get_lost_record(current, group_names), sort_nodes(nodes)
	local place, found, sure = get_place_key(old), {}, false
	local function is_same(node)
		list.digests[node] = list.digests[node] or api.get_node_digest(node)
		return list.digests[node] == old.digest
	end
	local same_name = list.names[get_name_key(old)]
	if same_name then
		sure = #same_name == 1 and not old.twins
		for _, node in ipairs(same_name) do
			if sure or list.place[node] == place then found[#found + 1] = node end
		end
		sure = sure or #found == 1 and old.twins ~= "node"
	else
		for _, node in ipairs(list.places[place] or {}) do
			if is_same(node) and not api.is_known_name(old, node.remarks, group_names) then found[#found + 1] = node end
		end
	end
	for _, node in ipairs(found) do
		if (sure or is_same(node)) and is_usable(node) then return node end
	end
end

local function select_node(nodes, config, parentConfig)
	local log_level = parentConfig and 2 or 1
	if config.currentNode then
		local server
		if parentConfig and not parentConfig.usedNodes then parentConfig.usedNodes = {} end
		local usedNodes = parentConfig and parentConfig.usedNodes or config.usedNodes
		local all_nodes, check = nodes, need_chain(config)
		local strict = config.keep or config.is_hop or check
		local old_id = config.currentNode[".name"]
		local current_id = not (strict and unsure[old_id]) and renamed[old_id] or old_id or config.currentNode.Socks
		-- 已用于替换其他旧节点的候选节点，不再参与本列表的匹配。
		if usedNodes then
			local available_nodes = {}
			for _, node in pairs(nodes) do
				local used_by = usedNodes[node[".name"]]
				if not used_by or used_by == current_id then
					available_nodes[#available_nodes + 1] = node
				end
			end
			nodes = available_nodes
		end
		-- 全局节点、acl节点、负载均衡、urltest中的 (Socks [端口]) 节点保持原id
		if config.currentNode["Socks"] then
			server = config.currentNode.Socks
		end
		-- 特别优先级 cfgid
		if config.currentNode[".name"] then
			for index, node in pairs(nodes) do
				if node[".name"] == current_id then
					if config.log == nil or config.log == true then
						log(log_level, api.i18n.translatef("Update [%s]", config.remarks) .. " " .. api.i18n.translate("Matching node:") .. " " .. node.remarks)
					end
					server = node[".name"]
					break
				end
			end
		end
		if not server and strict then
			local node = find_same_node(all_nodes, config.currentNode, function(node)
				local used_by = usedNodes and usedNodes[node[".name"]]
				return (not used_by or used_by == current_id) and (not check or check(node))
			end)
			if node then
				if config.log == nil or config.log == true then
					log(log_level, api.i18n.translatef("Update [%s]", config.remarks) .. " " .. api.i18n.translate("Matching node:") .. " " .. node.remarks)
				end
				server = node[".name"]
			end
		end
		-- 优先级越小越优先；仅同级时评分，同分保留先匹配的节点。
		if not server and not strict then
			local old = config.currentNode
			local best, priority, score
			for _, node in ipairs(nodes) do
				local level = match_priority(old, node)
				if level and (not priority or level < priority) then
					best, priority, score = node, level, nil
				elseif level and level == priority then
					score = score or match_score(old, best)
					local candidate_score = match_score(old, node)
					if candidate_score > score then
						best, score = node, candidate_score
					end
				end
			end
			if best then
				if config.log == nil or config.log == true then
					log(log_level, api.i18n.translatef("Update [%s]", config.remarks) .. " " .. api.i18n.translatef("Matching node (priority %d):", priority) .. " " .. best.remarks)
				end
				server = best[".name"]
			end
		end
		if not server and not config.lost and (check or config.is_hop) then
			log(log_level, check and api.i18n.translatef("[%s] The original node used chained proxies and no node with the same settings was found. Removed.", config.remarks)
				or api.i18n.translatef("[%s] The original node is part of a proxy chain and the same node was not found. Removed.", config.remarks))
			if config.delete and not usedNodes then config.delete(config) end
		elseif not parentConfig and not usedNodes then
			if not server and strict then
				if config.lost then config.lost(config) end
			-- 还不行 随便找一个
			elseif not server then
				if #nodes_table > 0 then
					if config.log == nil or config.log == true then
						log(log_level, api.i18n.translatef("Update [%s]", config.remarks) .. " " .. api.i18n.translate("Unable to find the best matching node, now replaced with:") .. " " .. nodes_table[1].remarks)
					end
					server = nodes_table[1][".name"]
				end
			end
		end
		if server then
			if usedNodes then usedNodes[server] = current_id end
			if parentConfig then
				config.set(parentConfig, server)
			else
				config.set(config, server)
			end
		elseif usedNodes and config.delete then
			-- HAProxy 没有剩余匹配节点时，删除失效引用。
			config.delete(config)
		end
	else
		if not parentConfig then
			config.set(config, "")
		end
	end
end

-- 账户信息只在实际变化时写回，由调用方统一提交。
local function update_subscribe_info()
	local changed = {}
	for cfgid, info in pairs(subscribe_info) do
		for key, value in pairs(uci_get(cfgid) and info or {}) do
			value = value and value ~= "" and value or nil
			if uci_get(cfgid, key) ~= value then
				if value then
					uci_set(cfgid, key, value)
				else
					uci_del(cfgid, key)
				end
				changed[cfgid] = true
			end
		end
	end
	return changed
end

-- 更新订阅会重新创建节点。手工设置过链式选项的原节点，能确定是同一节点时才把设置带过去；返回 新节点 → 原节点。
-- 先看类型、备注、地址、端口都相同的，再看除备注外各字段都不冲突的；几个节点都符合又分不清时不带过去，避免张冠李戴
local function match_nodes(old_nodes, new_nodes)
	local matched, done = {}, {}
	local function text(value)
		return type(value) == "table" and table.concat(value, "\n") or tostring(value or "")
	end
	local function same_chain(olds)
		for i = 2, #olds do
			if get_manual_sign(olds[i]) ~= get_manual_sign(olds[1]) then return false end
		end
		return true
	end
	local function pair(olds, news, is_sure)
		for i = 1, math.min(#olds, #news) do
			matched[news[i]], done[olds[i]] = olds[i], true
			if not is_sure then unsure[olds[i][".name"]] = true end
		end
	end
	for _, by_remarks in ipairs({ true, false }) do
		-- 域名解析可能由订阅组改写，不参与比较
		local function is_compared(key)
			return key ~= "group" and not key:find("^domain_") and (by_remarks or key ~= "remarks")
		end
		local function join(node, keys)
			local values = {}
			for i, key in ipairs(keys) do values[i] = text(node[key]) end
			return table.concat(values, "\0")
		end
		-- 备注还在用的原节点不是换了备注；新节点的备注原来就有的，是另一个原节点换了地址
		local old_names, new_names = {}, {}
		if not by_remarks then
			for _, old in ipairs(old_nodes) do
				if not done[old] then old_names[text(old.remarks)] = true end
			end
			for _, new in ipairs(new_nodes) do
				if not matched[new] then new_names[text(new.remarks)] = true end
			end
		end
		local buckets = {}
		local function get_bucket(node)
			local key = table.concat({ text(node.type), text(node.address):lower(), text(node.port), by_remarks and text(node.remarks) or "" }, "\n")
			buckets[key] = buckets[key] or { olds = {}, kinds = {} }
			return buckets[key]
		end
		for _, old in ipairs(old_nodes) do
			if not done[old] and not new_names[text(old.remarks)] then tinsert(get_bucket(old).olds, old) end
		end
		-- 比较的字段完全相同的新节点归为一种
		for _, new in ipairs(new_nodes) do
			if not matched[new] and not old_names[text(new.remarks)] then
				local keys = {}
				for key, value in pairs(new) do
					if is_compared(key) and text(value) ~= "" then keys[#keys + 1] = key end
				end
				table.sort(keys)
				local shape, kinds = table.concat(keys, "\n"), get_bucket(new).kinds
				local id = shape .. "\0" .. join(new, keys)
				if not kinds[id] then
					kinds[id] = { shape = shape, keys = keys, olds = {}, news = {} }
					tinsert(kinds, kinds[id])
				end
				tinsert(kinds[id].news, new)
			end
		end
		for _, bucket in pairs(buckets) do
			-- 在界面保存节点会增减选项，因此只比较双方都有的字段。新节点按有哪些字段分类，每类按双方都有的字段列表查找，
			-- 不逐个比较：几千个节点的地址、端口都相同时也不会太慢
			local shapes = {}
			for _, kind in ipairs(bucket.kinds) do
				shapes[kind.shape] = shapes[kind.shape] or { keys = kind.keys, kinds = {}, indexes = {} }
				tinsert(shapes[kind.shape].kinds, kind)
			end
			local function find_kind(old)
				local count, found = 0, nil
				for _, shape in pairs(shapes) do
					local keys = {}
					for _, key in ipairs(shape.keys) do
						if text(old[key]) ~= "" then keys[#keys + 1] = key end
					end
					local id = table.concat(keys, "\n")
					local index = shape.indexes[id]
					if not index then
						index = {}
						for _, kind in ipairs(shape.kinds) do
							local values = join(kind.news[1], keys)
							index[values] = { kind = kind, count = (index[values] and index[values].count or 0) + 1 }
						end
						shape.indexes[id] = index
					end
					local same = index[join(old, keys)]
					if same then count, found = count + same.count, same.kind end
				end
				return count, found
			end
			local rest_olds, rest_news = {}, {}
			for _, old in ipairs(bucket.olds) do
				local count, kind = find_kind(old)
				if count == 1 then
					tinsert(kind.olds, old)
				elseif count == 0 then
					tinsert(rest_olds, old)
				end
			end
			for _, kind in ipairs(bucket.kinds) do
				if #kind.olds == 0 then
					for _, new in ipairs(kind.news) do tinsert(rest_news, new) end
				elseif same_chain(kind.olds) and #kind.news <= #kind.olds or by_remarks and #kind.news >= #kind.olds then
					local is_sure = true
					for i = 2, #kind.olds do
						is_sure = is_sure and api.get_node_digest(kind.olds[i]) == api.get_node_digest(kind.olds[1])
					end
					pair(kind.olds, kind.news, is_sure)
				end
			end
			-- 类型、备注、地址、端口都相同，只是密码等换过
			if by_remarks and #rest_news <= #rest_olds and same_chain(rest_olds) then pair(rest_olds, rest_news, #rest_olds == 1) end
		end
	end
	return matched
end

local function update_node(manual)
	if next(nodeResult) == nil then
		log(1, api.i18n.translate("No node information updates are available."))
		return false
	end
	load_references()

	local group = {}
	for _, v in ipairs(nodeResult) do
		group[v["remark"]:lower()] = true
	end
	if manual == 0 then updated = group end

	-- 全部新节点先在内存里组装好，再开始改动配置
	local old_nodes, matched, created = {}, {}, {}
	if manual == 0 and next(group) then
		uci_foreach("nodes", function(node)
			-- 如果未发现新节点或手动导入的节点就不要删除了...
			if node.add_mode == "2" and (node.group and group[node.group:lower()] == true) then
				local key = node.group:lower()
				old_nodes[key] = old_nodes[key] or {}
				tinsert(old_nodes[key], node)
				if get_manual_sign(node) ~= "" then old_nodes[key].chained = true end
			end
		end)
		for key, olds in pairs(old_nodes) do
			if olds.chained then
				local news = {}
				for _, v in ipairs(nodeResult) do
					if v["remark"]:lower() == key then
						for _, vv in ipairs(v["list"]) do tinsert(news, vv) end
					end
				end
				matched[key] = match_nodes(olds, news)
			end
		end
	end
	for _, v in ipairs(nodeResult) do
		local remark = v["remark"]
		local list = v["list"]
		local sub_cfg = v["sub_cfg"]
		local domain_resolver, domain_resolver_dns, domain_resolver_dns_https, domain_strategy
		local olds, kept = matched[remark:lower()] or {}, 0
		if sub_cfg then
			domain_resolver = sub_cfg.domain_resolver
			domain_resolver_dns = sub_cfg.domain_resolver_dns
			domain_resolver_dns_https = sub_cfg.domain_resolver_dns_https
			local map = { UseIPv4v6 = 1, UseIPv6v4 = 1, UseIPv4 = 1, UseIPv6 = 1 }
			domain_strategy = (sub_cfg.domain_strategy and map[sub_cfg.domain_strategy]) and sub_cfg.domain_strategy or nil
		end
		for _, vv in ipairs(list) do
			-- 先复制节点字段，再叠加订阅组的 DNS、域名策略和链式代理设置，避免修改解析结果。
			-- 默认分组不写入配置；其余字段在全部组装完成后统一处理数字、空值和列表。
			local values = {}
			for key, value in pairs(vv) do
				if key ~= "group" or value ~= "default" then
					values[key] = value
				end
			end
			local node_type = vv.type
			if node_type == "Xray" or node_type == "sing-box" then
				-- sing-box/xray 节点域名解析
				if domain_resolver and domain_resolver ~= "" and domain_resolver ~= "disable" then
					values.domain_resolver = domain_resolver
					if domain_resolver == "https" and domain_resolver_dns_https then
						values.domain_resolver_dns_https = domain_resolver_dns_https
					elseif (domain_resolver == "udp" or domain_resolver == "tcp") and domain_resolver_dns then
						values.domain_resolver_dns = domain_resolver_dns
					end
				end
				if domain_strategy then
					local ds = domain_strategy
					if node_type == "sing-box" then
						local map = { UseIPv4v6 = "prefer_ipv4", UseIPv6v4 = "prefer_ipv6", UseIPv4 = "ipv4_only", UseIPv6 = "ipv6_only" }
						ds = map[ds] or ""
					end
					values.domain_strategy = ds
				end
			end
			-- 链式代理以订阅组为准；订阅组没有设置时，保留原节点上手工设置的
			local id, old = api.gen_random_char(), olds[vv]
			local chain = get_group_chain(sub_cfg, node_type)
			if old then renamed[old[".name"]] = id end
			if not chain and old and get_manual_sign(old) ~= "" then
				chain, kept, holders[old[".name"]] = {}, kept + 1, id
				for _, option in ipairs({ "chain_proxy", "preproxy_node", "preproxy_node_lost", "to_node", "to_node_lost", "outbound_iface" }) do
					chain[option] = old[option]
				end
			end
			for key, value in pairs(chain or {}) do values[key] = value end
			-- 按 uci_set 的规则把数字转为字符串，省略空字符串和空列表，非空列表保留为 table。
			-- 在覆盖完成后过滤空值，使订阅组的空设置也能清除同名节点字段。
			for key, value in pairs(values) do
				if type(value) == "number" then value = value .. "" end
				values[key] = #value > 0 and value or nil
			end
			created[#created + 1] = { id = id, values = values }
		end
		if kept > 0 then
			log(1, api.i18n.translatef("Subscription: [%s] Kept the chained proxy settings made manually on %d nodes.", remark, kept))
		end
		local dropped = {}
		for _, old in ipairs(old_nodes[remark:lower()] or {}) do
			if get_manual_sign(old) ~= "" and not renamed[old[".name"]] and not get_group_chain(sub_cfg, old.type) then
				dropped[#dropped + 1] = old.remarks or old[".name"]
			end
		end
		if #dropped > 0 then
			local names = table.concat(dropped, ", ", 1, math.min(#dropped, 10))
			if #dropped > 10 then names = api.i18n.translatef("%s and others, %d in total", names, #dropped) end
			log(1, api.i18n.translatef("Subscription: [%s] The chained proxy settings made manually on these nodes were not kept, because the corresponding nodes could not be identified after the update: %s", remark, names))
		end
	end
	for _, olds in pairs(old_nodes) do
		for _, old in ipairs(olds) do uci_del(old[".name"]) end
	end
	for _, node in ipairs(created) do
		-- 整个节点创建时只传一次字段表；ubus UCI 合并为一次请求，原生 UCI 也支持此接口。
		if uci:section(c_config, "nodes", node.id, node.values) == false then error("uci add " .. node.id) end
	end
	load_nodes_table()
	if next(CONFIG) then
		local nodes = {}
		uci_foreach("nodes", function(node)
			nodes[#nodes + 1] = node
		end)

		for _, config in pairs(CONFIG) do
			if config.id and not holders[config.id] and not uci_get(config.id) then
				-- 引用所在的节点已随更新删除，链式设置没有带过去
			elseif config.currentNodes and #config.currentNodes > 0 then
				if config.remarks and config.currentNodes[1].log ~= false then
					log(1, api.i18n.translatef("Update [%s]", config.remarks))
				end
				for kk, vv in pairs(config.currentNodes) do
					select_node(nodes, vv, config)
				end
				config.set(config)
			else
				select_node(nodes, config)
			end
		end
	end

	return true
end

local function parse_link(raw, add_mode, group, sub_cfg)
	if raw and #raw > 0 then
		local cfgid
		if sub_cfg then
			cfgid = sub_cfg[".name"]
		end
		local keyword_filter = add_mode == "2" and prepare_keyword_filter(sub_cfg)
		local node_list = {}
		local text = add_mode == "1" and raw or base64Decode(raw)
		-- 整段内容是一个 ssd 链接时，里面的 Base64 可能分成几行
		if text:find("^%s*ssd://") and not text:find("\n%s*[%w%+%.%-]+://") then
			text = text:gsub("%s+", "")
		end
		local nodes = {}
		for _, line in ipairs(split(text:gsub("\r\n", "\n"), "\n")) do
			local link = api.trim(line)
			if link:find("^ssd://") then
				local ok, links = pcall(expand_ssd, link:sub(7))
				if not ok then
					log(2, link, api.i18n.translate("Parsing error, skip this node."))
				end
				for _, v in ipairs(ok and links or {}) do tinsert(nodes, v) end
			else
				tinsert(nodes, line)
			end
		end

		for _, v in ipairs(nodes) do
			if v and not string.match(v, "^%s*$") then
				xpcall(function ()
					local result
					local node = api.trim(v)
					-- 只在第一个 :// 处拆分，参数和备注里也可能有网址。
					local dat = { node:match("^(.-)://(.+)$") }
					if dat[1] and dat[2] then
						if dat[1] == 'vmess' or dat[1] == 'ssr' then
							local link = api.trim(dat[2]:gsub("#.*$", ""))
							result = processData(dat[1], base64Decode(link), add_mode, group, sub_cfg)
						else
							local link = dat[2]:gsub("&amp;", "&"):gsub("%s*#%s*", "#")  -- 一些奇葩的链接用"&amp;"当做"&"，"#"前后带空格
							result = processData(dat[1], link, add_mode, group, sub_cfg)
						end
					end
					-- log(result)
					if result then
						local invalid = check_node(result)
						result.error_msg = result.error_msg or invalid
						if result.error_msg then
							log(2, api.i18n.translatef("Discard node: %s, Reason:", result.remarks) .. " " .. result.error_msg)
						elseif not result.type then
							log(2, api.i18n.translatef("Discard node: %s, Reason:", result.remarks) .. " " .. api.i18n.translate("No usable binary was found."))
							-- 过滤无效物理网络节点（回环、全零等非网络出站卡片）
						elseif (add_mode == "2" and is_filter_keyword(keyword_filter, result.remarks)) or not result.address or result.remarks == "NULL" or result.address == "127.0.0.1" or result.address == "0.0.0.0" or
								(not datatypes.hostname(result.address) and not (api.is_ip(result.address))) then
							log(2, api.i18n.translatef("Discard filter nodes: %s type node %s", result.type, result.remarks))
						else
							tinsert(node_list, result)
						end
						if add_mode == "2" then
							get_subscribe_info(cfgid, result.remarks)
						end
					end
				end, function (err)
					--log(err)
					log(2, v, api.i18n.translate("Parsing error, skip this node."))
				end
			)
			end
		end
		if #node_list > 0 then
			if add_mode ~= "2" then
				nodeResult[#nodeResult + 1] = {
					remark = group,
					list = node_list,
					sub_cfg = sub_cfg
				}
			end
		end
		log(2, api.i18n.translatef("Successfully resolved the [%s] node, number: %s", group, #node_list))
		return node_list
	else
		if add_mode == "2" then
			log(2, api.i18n.translatef("Get subscription content for [%s] is empty. This may be due to an invalid subscription address or a network problem. Please diagnose the issue!", group))
		end
		return {}
	end
end

local function log_error(e)
	flush_log_buffer()
	log(1, e)
	if type(debug) == "table" and type(debug.traceback) == "function" then
		log(1, debug.traceback())
	end
	log(1, api.i18n.translate("An error occurred during subscription."))
end

-- 出错时撤销没有提交的改动：写了一半的配置会让流量直连，留着还可能被其他程序提交
local function run(action, ...)
	local args = { ... }
	if not xpcall(function() action(unpack(args)) end, log_error) then
		for _, config in ipairs({ c_config, server_changed and api.s_config or nil }) do
			-- 写不进去可能是 ubus 暂时不可用，这时改用命令行撤销
			if not uci:revert(config) then luci.sys.call("uci -q revert " .. config) end
		end
		log(1, api.i18n.translate("The changes have been undone."))
	end
end

local execute = function()
	do
		local subscribe_list = {}
		local fail_list = {}
		if arg[2] ~= "all" then
			string.gsub(arg[2], '[^' .. "," .. ']+', function(w)
				local sub_cfg = uci_get(w)
				if sub_cfg and sub_cfg[".type"] == "subscribe_list" then
					subscribe_list[#subscribe_list + 1] = sub_cfg
				else
					log(1, api.i18n.translatef("Subscription [%s] does not exist, skipped.", w))
				end
			end)
		else
			uci_foreach("subscribe_list", function(o)
				subscribe_list[#subscribe_list + 1] = o
			end)
		end

		local manual_sub = arg[3] == "manual"

		-- 一个订阅用到的全部设置，用来判断下载期间有没有改过
		local function get_settings(id)
			local list = {}
			for _, section in ipairs({ uci_get(id) or {}, uci_get("@global_subscribe[0]") or {} }) do
				for key, value in pairs(section) do
					if key:sub(1, 1) ~= "." then list[#list + 1] = key .. "=" .. (type(value) == "table" and table.concat(value, "\n") or value) end
				end
			end
			table.sort(list)
			return table.concat(list, "\0")
		end
		local settings = {}
		for _, value in ipairs(subscribe_list) do settings[value[".name"]] = get_settings(value[".name"]) end

		local function fetch(value)
			local cfgid = value[".name"]
			local remark = value.remark or ""
			local url = value.url or ""
			local tmp_file, ua, headers

			local url_is_local
			if fs.access(url) then
				-- debug, reads local files.
				log(1, api.i18n.translatef("Start subscribing: %s", "【" .. remark .. "】" .. url))
				url_is_local = true
				tmp_file = url
			else
				ua = value.user_agent
				local access_mode = value.access_mode
				local result = (not access_mode) and api.i18n.translate("Auto") or (access_mode == "direct" and api.i18n.translate("Direct") or (access_mode == "proxy" and api.i18n.translate("Proxy") or api.i18n.translate("Auto")))
				log(1, api.i18n.translatef("Start subscribing: %s", "【" .. remark .. "】" .. url .. " [" .. result .. "]"))
				tmp_file = "/tmp/" .. cfgid
				local return_code
				return_code, value.http_code, headers = curl(url, tmp_file, ua, access_mode)
				if return_code ~= 0 then
					fail_list[#fail_list + 1] = value
					api.remove(tmp_file)
				end
			end
			if fs.access(tmp_file) then
				local stdout = fs.stat(tmp_file, "type") == "reg" and fs.readfile(tmp_file)
				if stdout then
					-- 去掉空行；url 可以是本地文件，不能改动它的内容
					local lines = {}
					for line in stdout:gmatch("[^\n]+") do
						if line:find("%S") then lines[#lines + 1] = line end
					end
					local raw_data = api.trim(table.concat(lines, "\n"))
					local auto_dns = value.domain_resolver == nil or value.domain_resolver == ""
					local resolver
					raw_data, resolver = parseClashNode(raw_data, remark, auto_dns)
					if auto_dns and resolver then
						-- Only enrich this run's sub_cfg; keep the subscription's Auto setting.
						value.domain_resolver = resolver.domain_resolver
						value.domain_resolver_dns = resolver.domain_resolver_dns
						value.domain_resolver_dns_https = resolver.domain_resolver_dns_https
					end
					-- 优先提取标准 Clash 订阅响应头中的账户用量与到期时间（不受节点变化与否影响）
					if headers and headers ~= "" then
						subscribe_info[cfgid] = parse_clash_sub_info(headers)
					end
					-- 开启日志事务缓冲：前置解析期间日志暂存，未变更时静默丢弃，避免定时任务刷屏
					log_buffer = {}
					local parsed_nodes = parse_link(raw_data, "2", remark, value)
					if auto_dns and resolver and resolver.nodes then
						for _, node in ipairs(parsed_nodes) do
							local dns = resolver.nodes[node.address:lower():gsub("%.$", "")]
							if dns and (node.type == "Xray" or node.type == "sing-box") then
								node.domain_resolver = dns.domain_resolver
								node.domain_resolver_dns = dns.domain_resolver_dns
								node.domain_resolver_dns_https = dns.domain_resolver_dns_https
							end
						end
					end
					local old_md5 = value.md5 or ""
					local md5_content = jsonStringify(parsed_nodes)
					if value.domain_resolver and value.domain_resolver ~= "" and value.domain_resolver ~= "disable" then
						local protocol = value.domain_resolver
						local dns = (protocol == "udp" or protocol == "tcp") and value.domain_resolver_dns or ""
						local doh = protocol == "https" and value.domain_resolver_dns_https or ""
						md5_content = md5_content .. jsonStringify({protocol, dns or "", doh or ""})
					end
					local new_md5 = #parsed_nodes > 0 and api.md5_string(md5_content) or ""
					-- 节点集合和最终生效的 DNS 都未变化时，跳过节点重写与服务重启。
					if not manual_sub and new_md5 ~= "" and old_md5 == new_md5 then
						log_buffer = nil -- 无物理变动，直接丢弃暂存的丢弃与计数明细
						log(1, api.i18n.translatef("Subscription: [%s] No changes, no update required.", remark))
					else
						-- 节点发生变动时，回放前置解析期间的节点统计与丢弃日志
						flush_log_buffer()
						-- 暂存有效节点及其 MD5，完成节点更新后再一起写入配置。
						if #parsed_nodes > 0 then
							nodeResult[#nodeResult + 1] = {
								remark = remark,
								list = parsed_nodes,
								sub_cfg = value,
								md5 = new_md5
							}
						end
					end
				else
					fail_list[#fail_list + 1] = value
				end
				if not url_is_local then
					api.remove(tmp_file)
				end
			end
		end
		for index, value in ipairs(subscribe_list) do
			-- 一个订阅出错时继续处理其他订阅，到这里还没有改动配置
			if not xpcall(function() fetch(value) end, log_error) then
				fail_list[#fail_list + 1] = value
				api.remove("/tmp/" .. value[".name"])
			end
		end
		if #fail_list > 0 then
			for index, value in ipairs(fail_list) do
				log(1, api.i18n.translatef("[%s] Subscription failed. This could be due to an invalid subscription address or a network issue. Please diagnose the problem! [%s]", (value.remark or ""), tostring(value.http_code or 0)))
			end
		end
		-- 下载需要一些时间，这期间订阅可能已经被删除或改过设置。按旧设置处理会缺少前置，或写到旧的分组名下，因此改过的这次不更新。
		-- 旧版 LuCI 读过的配置留在内存里，要重新读取
		uci:unload(c_config)
		uci:unload(api.s_config)
		for i = #nodeResult, 1, -1 do
			local id = nodeResult[i].sub_cfg[".name"]
			if not uci_get(id) then
				table.remove(nodeResult, i)
			elseif get_settings(id) ~= settings[id] then
				log(1, api.i18n.translatef("Subscription: [%s] Its settings were changed during the download, so it was not updated this time. Please update it again.", table.remove(nodeResult, i).remark))
			end
		end
		local nodes_changed = update_node(0)
		local info_changed = update_subscribe_info()
		-- 节点、引用关系和 MD5 必须在同一次提交中保存。
		for _, result in ipairs(nodeResult) do
			uci_set(result.sub_cfg[".name"], "md5", result.md5)
		end
		if nodes_changed or next(info_changed) then
			uci_save(true)
			restart_required = nodes_changed
			save_server()
			for _, value in ipairs(subscribe_list) do
				if info_changed[value[".name"]] then
					log(1, api.i18n.translatef("Refresh subscription [%s] account usage and expiration information.", (value.remark or "")))
				end
			end
		end
	end
end

if arg[1] == "start" then
	log(0, api.i18n.translate("Start subscribing..."))
	run(execute)
	log(0, api.i18n.translate("Subscription complete...") .. "\n")
elseif arg[1] == "add" then
	run(function()
		local raw = parseClashNode(assert(fs.readfile("/tmp/links.conf")), arg[2])
		parse_link(raw, "1", arg[2])
		if update_node(1) then
			uci_save(true)
			save_server()
		end
	end)
	api.remove("/tmp/links.conf")
elseif arg[1] == "truncate" then
	run(truncate_nodes, arg[2])
end
update_lock:close()
if restart_required then
	local action = arg[3] == "cron" and " cron" or ""
	luci.sys.call("/etc/init.d/passwall restart" .. action .. " > /dev/null 2>&1 &")
end
