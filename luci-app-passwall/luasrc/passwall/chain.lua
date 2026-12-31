module("luci.passwall.chain", package.seeall)

-- 解析节点的前置关系。只做纯计算，节点由调用方通过 get_node(id) 提供，便于脱离 LuCI 测试。

local EXTERNAL_TYPES = {
	["SS-Rust"] = true,
	["SSR"] = true,
	["Hysteria2"] = true,
	["Naiveproxy"] = true
}

-- 由自己的程序运行、无法在 Xray / sing-box 内直接串联的类型
function is_external(node)
	return EXTERNAL_TYPES[node.type] == true
end

-- 返回节点设置的前置节点 id。启用了前置但未选择时返回空字符串，由 check 按缺失处理。
function front_id(node)
	if node.chain_proxy ~= "1" or node.hysteria2_realms == "1" then return nil end
	return node.preproxy_node or ""
end

-- 经本地转发口连接时使用的服务器端口；端口跳跃的节点取第一个端口
function relay_port(node)
	local port = node.port or node.hysteria2_hop or node.hysteria_hop
	return port and tonumber(tostring(port):match("%d+")) or nil
end

-- 负载均衡类节点的成员 id 列表；get_batch(node) 用于按组批量添加的节点
function members(node, get_batch)
	if node.node_add_mode == "batch" then return get_batch(node) end
	local ids = {}
	for _, option in ipairs({ "balancing_node", "urltest_node" }) do
		local list = node[option] or {}
		for _, id in ipairs(type(list) == "table" and list or { list }) do ids[#ids + 1] = id end
	end
	if node.fallback_node and node.fallback_node ~= "" then ids[#ids + 1] = node.fallback_node end
	return ids
end

-- 节点测试使用的进程标记；不是测试时返回 nil
function test_flag(flag)
	flag = tostring(flag or "")
	return (flag:find("^url_test_") or flag:find("^test_node_")) and flag or nil
end

-- 启动参数中的服务器地址与节点不同，说明要连接的是本地转发口
function is_relayed(node, server_host)
	return server_host ~= nil and server_host ~= "" and server_host:lower() ~= (node.address or ""):lower()
end

-- 从最前一跳到节点自身的 id 列表，遇到缺失或循环即停止
function path(node_id, get_node, front)
	local ids, seen = { node_id }, { [node_id] = true }
	local node = get_node(node_id)
	local next_id = front or (node and front_id(node))
	while next_id and not seen[next_id] do
		table.insert(ids, 1, next_id)
		seen[next_id] = true
		node = get_node(next_id)
		next_id = node and front_id(node)
	end
	return ids
end

-- 校验节点的完整链路。
-- opts.front：规则级前置，替换节点自己的前置
-- opts.members(node)：返回负载均衡类节点的成员 id 列表
-- 返回 true，或 nil, "missing"|"loop", 出错路径（最前一跳在首位）
function check(node_id, get_node, opts)
	opts = opts or {}
	local on_chain = {}

	local function reversed(trail, last)
		local ids = { last }
		for i = #trail, 1, -1 do ids[#ids + 1] = trail[i] end
		return ids
	end

	-- 沿组成员继续查找，返回第一个回到链路上的节点 id；成员自身缺失不算本链路的错误
	local function find_back(id, seen)
		if on_chain[id] then return id end
		if seen[id] then return nil end
		seen[id] = true
		local node = get_node(id)
		if not node then return nil end
		if node[".type"] == "socks" then
			return node.node and find_back(node.node, seen)
		end
		if node.protocol and node.protocol:find("^_") then
			for _, member in ipairs(opts.members and opts.members(node) or {}) do
				local found = find_back(member, seen)
				if found then return found end
			end
			return nil
		end
		local front = front_id(node)
		return front and find_back(front, seen)
	end

	local function visit(id, front, trail)
		if on_chain[id] then
			return nil, "loop", reversed(trail, id)
		end
		local node = get_node(id)
		if not node then
			return nil, "missing", reversed(trail, id)
		end
		on_chain[id] = true
		trail[#trail + 1] = id
		if node[".type"] == "socks" then
			-- Socks 服务由独立进程运行，但它使用的节点若又以本链路为前置，流量会原地打转
			if node.node and get_node(node.node) then
				return visit(node.node, nil, trail)
			end
			return true
		end
		if node.protocol and node.protocol:find("^_") then
			-- 组本身作为起点时，成员在生成时逐个校验并剔除
			if id == node_id then return true end
			for _, member in ipairs(opts.members and opts.members(node) or {}) do
				local found = find_back(member, {})
				if found then return nil, "loop", reversed(trail, found) end
			end
			return true
		end
		front = front or front_id(node)
		if front then
			return visit(front, nil, trail)
		end
		return true
	end

	return visit(node_id, opts.front, {})
end
