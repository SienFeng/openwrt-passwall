-- 各类型节点共用的前置节点选项，以及前置和落地不能用时的说明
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

local description = translate("Traffic goes through the preproxy node first, then this node. A preproxy node can have its own preproxy node, with no limit on depth.")
	.. "<br>" .. translate("If the preproxy node does not support UDP, nodes based on UDP such as Hysteria2 and WireGuard cannot be used after it.")
local current = m:get(node_id) or {}
-- 已保存的前置与 Realms 组合（会被阻断），这样的节点要允许保存其他设置
local realms_front = current.type == s.type_name and current.hysteria2_realms == "1" and current.chain_proxy == "1" and current.preproxy_node
o1.is_used = function(self, section) return m:get(section, "chain_proxy") == "1" end

-- 已保存的路径。保存后在同一次请求里就会重新显示，所以到显示时才计算
local render = o1.render
o1.render = function(self, ...)
	self.description = description
	local node = m:get(node_id) or {}
	if api.chain.front_id(node) then
		local ok, err, ids = api.check_chain(node)
		self.description = description .. "<br>" .. translate("Saved path") .. ": <b>" .. api.pcdata(api.get_chain_text(ids)) .. "</b>"
		if not ok then
			self.description = self.description .. ' <font color="red">' .. translate(err == "loop" and "Loop, blocked" or "Missing node, blocked") .. "</font>"
		else
			-- 路径完整，但其中有节点不能使用
			for _, reason in ipairs(m:get_blocked(node)) do
				self.description = self.description .. '<br><font color="red">' .. api.pcdata(reason) .. "</font>"
			end
		end
	end
	return render(self, ...)
end

-- 落地节点没有路径可看，在选择框下方说明会被阻断的原因
local o2 = s.fields["to_node"]
if o2 then
	o2.get_blocked = function()
		local node = m:get(node_id)
		return node and node.chain_proxy == "2" and m:get_blocked(node) or {}
	end
end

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
