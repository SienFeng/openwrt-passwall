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

-- 节点要接在其他节点之后时，能否由 core_type 核心自己连接，不能的经本地转发口交给它的进程。
-- SOCKS5 的 UDP 要发往服务器另外返回的地址，转发口承接不了，会绕开上一跳；因此另一核心的 SOCKS5 节点也改为 Socks 类型，由当前核心连接。
-- 只有开启 UDP over TCP 的例外：它的 UDP 也在原来的连接里，并且只有 sing-box 支持
function is_native(node, core_type)
	if node.type ~= core_type and node.protocol == "socks" and not (node.type == "sing-box" and node.uot == "1") then node.type = "Socks" end
	return node.type == core_type or node.type == "Socks"
end

-- 返回节点设置的前置节点 id。启用了前置但未选择时返回空字符串，由 check 按缺失处理。
function front_id(node)
	if node.chain_proxy ~= "1" then return nil end
	return node.preproxy_node or ""
end

-- 经上一跳连接时使用的服务器端口；端口跳跃的节点取第一个端口。没有填写或超出范围时返回 nil：核心遇到这样的端口会拒绝整份配置
function relay_port(node)
	local port = tonumber(tostring(node.port or node.hysteria2_hop or node.hysteria_hop):match("%d+"))
	return port and port >= 1 and port <= 65535 and port or nil
end

-- 分流、负载均衡类节点的成员 id 列表。
-- get_batch(node)：返回按组批量添加的节点；get_rules(node)：返回分流节点生效的规则名；get_node(id)：返回节点
function members(node, get_batch, get_rules, get_node)
	local ids = {}
	local function add(list)
		for _, id in ipairs(type(list) == "table" and list or { list }) do ids[#ids + 1] = id end
	end
	if node.protocol == "_shunt" then
		local function add_rule(target, front)
			-- _direct 等不是节点；目标已删除的规则没有流量，设了前置也会被阻断
			local section = target and get_node(target)
			if not section then return end
			if front == "" or front == target then front = nil end
			-- 目标是分组、网卡节点或 Socks 服务时不能再接前置，会被阻断
			if front and (section[".type"] == "socks" or section.protocol and section.protocol:find("^_")) then return end
			-- 规则级前置替换目标节点自己的前置，因此只沿它继续查找
			add(front or target)
		end
		for _, name in ipairs(get_rules(node)) do add_rule(node[name], node[name .. "_proxy_tag"]) end
		add_rule(node.default_node, node.default_proxy_tag)
		return ids
	end
	if node.node_add_mode == "batch" then
		add(get_batch(node))
	else
		add(node.balancing_node)
		add(node.urltest_node)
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

-- 流量经过节点、分组或 Socks 服务之后，可能去往的节点 id。
-- alternatives(node)：返回分流、负载均衡类节点的成员，或 Socks 服务自动切换的后备节点
function next_ids(node, alternatives)
	if node[".type"] == "socks" then
		local ids = { node.node }
		for _, id in ipairs(alternatives(node)) do ids[#ids + 1] = id end
		return ids
	end
	if node.protocol and node.protocol:find("^_") then return alternatives(node) end
	return { front_id(node) }
end

-- 找出沿 get_next 能走回 owner 的节点，返回以 id 为键的集合，以及它们走回 owner 的下一步。ids：owner 的候选成员；get_next(id)：id 接下来可能去往的 id。
-- 先从候选成员出发记下每一步的来路，再从 owner 沿来路倒推，每个节点只处理一次
function find_loops(owner, ids, get_next)
	local from, queue = { [owner] = {} }, {}
	local function add(prev_id, list)
		for _, id in ipairs(list) do
			if not from[id] then
				from[id] = {}
				queue[#queue + 1] = id
			end
			table.insert(from[id], prev_id)
		end
	end
	add(owner, ids)
	for _, id in ipairs(queue) do add(id, get_next(id)) end

	local loops, steps = {}, {}
	queue = { owner }
	for _, id in ipairs(queue) do
		for _, prev_id in ipairs(from[id]) do
			if not loops[prev_id] then
				loops[prev_id], steps[prev_id] = true, id
				queue[#queue + 1] = prev_id
			end
		end
	end
	return loops, steps
end

-- 从 id 出发的流量会不会经过 via 又回到 id。会时返回途经的 id，首尾都是它自己，最前一跳在首位
function find_cycle(id, via, get_next)
	local loops, steps = find_loops(id, get_next(id), get_next)
	if not loops[via] then return nil end
	local ids, next_id = { id }, id
	repeat
		next_id = steps[next_id]
		table.insert(ids, 1, next_id)
	until next_id == id
	return ids
end

-- 校验节点的完整链路。
-- opts.front：规则级前置，替换节点自己的前置
-- opts.members(node)：返回分流、负载均衡类节点的成员，或 Socks 服务自动切换的后备节点，用来查找循环
-- opts.backups(node)：返回 Socks 服务实际可以切换到的后备节点；不提供时与 members 相同
-- 返回 true，或 nil, "missing"|"loop", 出错路径（最前一跳在首位）
function check(node_id, get_node, opts)
	opts = opts or {}

	-- trail：已经走过的节点，既按顺序排列，也以 id 为键
	local function reversed(trail, last)
		local ids = { last }
		for i = #trail, 1, -1 do ids[#ids + 1] = trail[i] end
		return ids
	end

	local function copy(trail)
		local t = {}
		for k, v in pairs(trail) do t[k] = v end
		return t
	end

	-- 流量可能选中的其他节点
	local function alternatives(node)
		return opts.members and opts.members(node) or {}
	end

	-- 沿可能选中的节点继续查找，返回第一个回到链路上的节点 id；这些节点自身缺失不算本链路的错误。
	-- group：从这个分组出发，至今只经过各个分组的后备 fallback_id；这样指回它时由生成器断开，不算循环
	local function find_back(ids, seen, trail, group, fallback_id)
		for _, id in ipairs(ids) do
			local origin = id == fallback_id and group or nil
			-- 规则级前置只对这一条规则生效：从别处再用到起点时走它自己的前置，不一定成环
			if trail[id] and id ~= origin and not (id == node_id and opts.front) then return id end
			local node = not seen[id] and get_node(id)
			seen[id] = true
			if node then
				local found = find_back(next_ids(node, alternatives), seen, trail, origin, node.fallback_node)
				if found then return found end
			end
		end
	end

	local visit
	-- Socks 服务由独立进程运行，但它使用或可能切换到的节点若又以本链路为前置，流量会原地打转
	local function visit_socks(node, trail)
		local backups = alternatives(node)
		local found = find_back(backups, {}, trail)
		if found then return nil, "loop", reversed(trail, found) end
		local ok, err, ids = visit(node.node or "", nil, copy(trail))
		if ok or trail[ids[1]] or (node.node or "") == "" then return ok, err, ids end
		-- 当前节点自己的链路不完整时，服务会自动切换到后备节点，有一个可用就不算断开
		for _, id in ipairs(opts.backups and opts.backups(node) or backups) do
			if visit(id, nil, copy(trail)) then return true end
		end
		return nil, err, ids
	end

	function visit(id, front, trail)
		if trail[id] then
			return nil, "loop", reversed(trail, id)
		end
		local node = get_node(id)
		if not node then
			return nil, "missing", reversed(trail, id)
		end
		trail[#trail + 1], trail[id] = id, true
		if node[".type"] == "socks" then return visit_socks(node, trail) end
		if node.protocol and node.protocol:find("^_") then
			-- 组本身作为起点时，成员在生成时逐个校验并剔除
			if id == node_id then return true end
			local found = find_back(alternatives(node), {}, trail, id, node.fallback_node)
			if found then return nil, "loop", reversed(trail, found) end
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
