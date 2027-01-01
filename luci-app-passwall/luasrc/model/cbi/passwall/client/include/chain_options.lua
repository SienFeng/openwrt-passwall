-- 各类型节点共用的前置节点选项
-- data.option：已有的前置节点选项（Xray、sing-box 页），只补充校验和路径显示
local m, s, data = ...

local api = m.api or require "luci.passwall.api"
local node_id = arg[1]
local o1 = data and data.option

if not o1 then
	local o = s:option(ListValue, "chain_proxy", translate("Chain Proxy"))
	o:value("", translate("Close(Not use)"))
	o:value("1", translate("Preproxy Node"))

	o1 = s:option(ListValue, "preproxy_node", translate("Preproxy Node"))
	o1:depends({ chain_proxy = "1" })
	o1.template = m:template_path("/cbi/nodes_listvalue")
	o1.group = {}
	for list_name, list in pairs(api.get_node_list()) do
		if list_name ~= "shunt_list" and list_name ~= "iface_list" then
			for _, v in ipairs(list) do
				if v.id ~= node_id then
					o1:value(v.id, v.remark)
					o1.group[#o1.group + 1] = (v.group and v.group ~= "") and v.group or translate("default")
				end
			end
		end
	end
end

local desc = translate("Traffic goes through the preproxy node first, then this node. A preproxy node can have its own preproxy node, with no limit on depth.")
	.. "<br>" .. translate("If the preproxy node does not support UDP, nodes based on UDP such as Hysteria2 and WireGuard cannot be used after it.")
local current = m:get(node_id) or {}
-- 已保存的前置与 Realms 组合（会被阻断），这样的节点要允许保存其他设置
local realms_front = current.type == s.type_name and current.hysteria2_realms == "1" and current.chain_proxy == "1" and current.preproxy_node
o1.is_used = function(self, section) return m:get(section, "chain_proxy") == "1" end
if api.chain.front_id(current) then
	local ok, err, ids = api.check_chain(current)
	desc = desc .. "<br>" .. translate("Saved path") .. ": <b>" .. api.util.pcdata(api.get_chain_text(ids)) .. "</b>"
	if not ok then
		desc = desc .. ' <font color="red">' .. translate(err == "loop" and "Loop, blocked" or "Missing node, blocked") .. "</font>"
	end
end
o1.description = desc

local validate = o1.validate
o1.validate = function(self, value, section)
	local checked, message = validate(self, value, section)
	if not checked then return checked, message end
	local realms = s.fields["realms"] or s.type_name == "Xray" and s.fields["hysteria2_realms"]
	if realms and realms:formvalue(section) == "1" and value ~= realms_front then
		return nil, translate("Hysteria2 Realms nodes connect to the realm server on their own and cannot be used after other nodes, except with the Sing-box core.")
	end
	-- 按保存后的样子校验：这是节点自己的前置，不能当作只对一条规则生效的规则级前置。
	-- 只拒绝循环；缺少节点时照样允许保存其他设置，流量会被阻断，上面的路径里有提示
	local edited = m:get(node_id) or { [".name"] = node_id }
	edited.chain_proxy, edited.preproxy_node = "1", value
	local _, err, ids = api.check_chain(edited)
	if err == "loop" then
		return nil, translate("Preproxy Node") .. ": " .. translate("Loop, blocked") .. " (" .. api.get_chain_text(ids) .. ")"
	end
	return value
end
