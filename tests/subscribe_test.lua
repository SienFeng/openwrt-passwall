-- 用法：在仓库根目录执行 lua5.1 tests/subscribe_test.lua
-- 取出 subscribe.lua 中真实的节点匹配与清空函数，检查前置节点引用不会被清掉或换成别的节点
local f = assert(io.open("luci-app-passwall/root/usr/share/passwall/subscribe.lua"))
local src = f:read("*a")
f:close()
local first = assert(src:find("local function truncate_nodes", 1, true))
local last = assert(src:find("-- 账户信息只在实际变化时写回", first, true))
local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then
		failed = failed + 1
		print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want)))
	end
end

local old = { [".name"] = "old", type = "Xray", remarks = "旧", address = "old.example.com", port = "443", group = "g", add_mode = "2" }
local new = { [".name"] = "new", type = "Xray", remarks = "新", address = "new.example.com", port = "443", group = "g", add_mode = "2" }
local renewed = { [".name"] = "id2", type = "Xray", remarks = "旧", address = "old.example.com", port = "443", group = "g", add_mode = "2" }
local function load_functions(config)
	local env = setmetatable({ CONFIG = config, nodes_table = { new }, log = function() end, uci_foreach = function() end,
		uci_del = function() end, uci_save = function() end }, { __index = _G })
	local chunk = assert(loadstring(src:sub(first, last - 1) .. "\nreturn truncate_nodes, select_node"))
	setfenv(chunk, env)
	return chunk()
end
local value
local function config(keep) value = "未改动"; return { remarks = "r", currentNode = old, keep = keep, set = function(_, v) value = v end } end

local cfg = config(true)
local truncate, select_node = load_functions({ cfg })
select_node({ new }, cfg)
eq("前置节点消失时保留引用", value, "未改动")
select_node({ new, renewed }, cfg)
eq("前置节点换了编号时跟随", value, "id2")
cfg = config(true)
truncate = load_functions({ cfg })
truncate()
eq("清空订阅时保留前置引用", value, "未改动")
cfg = config(nil)
truncate, select_node = load_functions({ cfg })
select_node({ new }, cfg)
eq("普通引用沿用官方行为", value, "new")
truncate()
eq("清空订阅时普通引用照旧清除", value, "")
local _, marks = src:gsub("keep = true,", "")
eq("节点自己的前置带保留标记", marks, 1)
eq("规则级前置带保留标记", src:find('keep = e[".name"]:find("_proxy_tag$") ~= nil', 1, true) ~= nil, true)

-- 取出真实的节点写入函数，检查订阅组的链式设置写给了哪些类型的节点
first = assert(src:find("local function update_node", 1, true))
last = assert(src:find("\n\tif next(CONFIG) then", first, true))
local function written(sub_cfg)
	local list, created = {}, {}
	for _, t in ipairs({ "Xray", "sing-box", "SS-Rust", "SSR", "Hysteria2", "Naiveproxy", "Socks", "Realms" }) do
		local realms = t == "Realms"
		list[#list + 1] = { type = realms and "Hysteria2" or t, remarks = t, address = "n.example.com", port = 443, hysteria2_realms = realms and "1" or nil }
	end
	local store = { front = { type = "SS-Rust", add_mode = "1" }, land = { type = "Xray", add_mode = "1" } }
	local env = setmetatable({ nodeResult = { { remark = "g", list = list, sub_cfg = sub_cfg } }, CONFIG = {}, c_config = "passwall",
		log = function() end, uci_foreach = function() end, uci_get = function(id, key) return store[id] and store[id][key] end,
		api = { gen_random_char = function() return "id" end }, uci = { section = function(_, _, _, _, v) created[v.remarks] = v end } }, { __index = _G })
	local chunk = assert(loadstring(src:sub(first, last - 1) .. "\nend\nreturn update_node"))
	setfenv(chunk, env)
	chunk()(0)
	return created
end
local function chain_of(v) return table.concat({ v.chain_proxy or "-", v.preproxy_node or "-", v.to_node or "-", v.outbound_iface or "-" }, " ") end
for name, want in pairs({
	["前置"] = { { chain_proxy = "1", preproxy_node = "front" }, "1 front - -", "1 front - -" },
	["落地"] = { { chain_proxy = "2", to_node = "land" }, "2 - land -", "- - - -" },
	["出口网卡"] = { { chain_proxy = "3", outbound_iface = "eth1" }, "3 - - eth1", "- - - -" },
	["没有链式设置"] = { {}, "- - - -", "- - - -" },
	["没有选择前置"] = { { chain_proxy = "1", preproxy_node = "" }, "- - - -", "- - - -" },
}) do
	local created = written(want[1])
	for _, t in ipairs({ "Xray", "sing-box" }) do eq(name .. "写给 " .. t, chain_of(created[t]), want[2]) end
	for _, t in ipairs({ "SS-Rust", "SSR", "Hysteria2", "Naiveproxy", "Socks" }) do eq(name .. "写给 " .. t, chain_of(created[t]), want[3]) end
	eq(name .. "不写给 Hysteria2 Realms", chain_of(created.Realms), "- - - -")
end

-- 在真实的引用表上执行清空、更新和界面删除。设了前置的规则丢失节点后要保留引用（由生成配置时阻断），重新订阅到原节点后恢复
package.path = "tests/?.lua;" .. package.path
local H = require "harness"
local api = require "luci.passwall.api"
getmetatable("").__mod = function(a, b) return a:format(unpack(type(b) == "table" and b or { b })) end
require("luci.jsonc").parse = function(text)
	local t = {}
	for k, v in text:gmatch('"([^"]+)":"([^"]*)"') do t[k] = v end
	return t
end
local serial = 0
api.gen_random_char = function() serial = serial + 1; return "id" .. serial end
local function part(text, from, to) local a = assert(text:find(from, 1, true)); return text:sub(a, assert(text:find(to, a, true)) - 1) end
local script = part(src, "local nodes_table = {}", "-- 取机场信息") .. part(src, "local function truncate_nodes", "-- 账户信息只在实际变化时写回")
	.. part(src, "local function update_node", "\nlocal function parse_link") .. "\nreturn truncate_nodes, update_node"
f = assert(io.open("luci-app-passwall/luasrc/controller/passwall.lua"))
local controller = part(f:read("*a"), "function delete_select_nodes()", "\nfunction get_node()")
f:close()
local function run(code, extra)
	H.logs = {}
	local env = { api = api, uci = api.uci, c_config = "passwall", datatypes = api.datatypes, log = api.log, uci_save = function() end,
		uci_get = api.uci_get_c, uci_set = api.uci_set_c, uci_del = api.uci_del_c, uci_foreach = api.uci_foreach_c }
	for k, v in pairs(extra or {}) do env[k] = v end
	return setfenv(assert(loadstring(code)), setmetatable(env, { __index = _G }))()
end
local function clear(group) (run(script))(group) end
local function update(remark, ...) (select(2, run(script, { nodeResult = { { remark = remark, list = { ... } } } })))(0) end
local function delete(ids) run(controller .. "\ndelete_select_nodes()", { http = { formvalue = function(k) return k == "ids" and ids or nil end } }) end

local function manual(name, extra)
	local n = { type = "Xray", protocol = "vmess", uuid = "11111111-1111-1111-1111-111111111111", security = "auto", transport = "raw", remarks = name, address = name .. ".example.com", port = "443" }
	for k, v in pairs(extra or {}) do n[k] = v end
	return n
end
local function sub(name) return manual(name, { group = "g", add_mode = "2" }) end
local function setup(extra)
	local s = { type = "Xray", protocol = "_shunt", remarks = "s", default_node = "t", default_proxy_tag = "p", R1 = "t", R1_proxy_tag = "p", R2 = "t",
		R3 = "p", R3_proxy_tag = "t", R4 = "_direct", R4_proxy_tag = "p", R5 = "t", R5_proxy_tag = "t" }
	for k, v in pairs(extra or {}) do s[k] = v end
	local t = { a = manual("a"), p = manual("p"), t = sub("t"), u = sub("u"), m = manual("m", { chain_proxy = "1", preproxy_node = "t" }), s = s, g = { [".type"] = "subscribe_list", remark = "g", md5 = "x" } }
	for i = 1, 5 do t["R" .. i] = { [".type"] = "shunt_rules", remarks = "r" .. i, network = "tcp,udp", domain_list = "r" .. i .. ".test" } end
	H.load(t)
end
-- 列出各规则的 目标/前置 和节点 m 的前置；括号表示节点已不存在，但引用还在
local function refs(only)
	local s, list = api.uci_get_c("s"), {}
	local function name(id) return not id and "-" or id:find("^_") and id or api.uci_get_c(id, "remarks") or "(" .. id .. ")" end
	for _, r in ipairs({ "default", "R1", "R2", "R3", "R4", "R5" }) do
		list[#list + 1] = r .. "=" .. name(s[r == "default" and "default_node" or r]) .. "/" .. name(s[r .. "_proxy_tag"])
	end
	list[#list + 1] = "m=" .. name(api.uci_get_c("m", "preproxy_node"))
	return table.concat(list, " ")
end
local function has_log(text) for _, l in ipairs(H.logs) do if l:find(text, 1, true) then return true end end return false end
-- 生成配置，返回默认出口和 R1 的出口
local function exits(core)
	local conf = H.gen(core, "s", { redir_port = "1041", tcp_proxy_way = "redirect" })
	local rules = (conf.routing or conf.route).rules
	local function exit(r) return r and (r.action == "reject" and "阻断" or r.outboundTag == "blackhole" and "阻断" or r.outboundTag or r.outbound) end
	local first
	for _, r in ipairs(rules) do if not first and H.encode(r):find("r1.test", 1, true) then first = exit(r) end end
	-- sing-box 没有默认出口时走第一个出站（直连）；末尾也可能是只拒绝 QUIC 的规则，没有附加条件的才算阻断
	local default = conf.route and (conf.route.final or H.encode(rules[#rules]) == '{"action":"reject"}' and "阻断" or "直连") or exit(rules[#rules])
	return tostring(default) .. " " .. tostring(first)
end
local function blocked(name)
	for _, core in ipairs({ "xray", "sing-box" }) do
		eq(name .. "：" .. core .. " 阻断", exits(core), "阻断 阻断")
		eq("  写日志", has_log("已阻断"), true)
	end
end
local function lost_records()
	local n = 0
	for _, id in ipairs({ "s", "m" }) do for k in pairs(api.uci_get_c(id)) do if k:find("_lost$") then n = n + 1 end end end
	return n
end

setup()
eq("初始引用", refs(), "default=t/p R1=t/p R2=t/- R3=p/t R4=_direct/p R5=t/t m=t")
clear("别的组")
eq("清空其他订阅组不影响", refs(), "default=t/p R1=t/p R2=t/- R3=p/t R4=_direct/p R5=t/t m=t")
clear()
-- R5 的前置就是目标自己，等于没有前置，沿用官方行为
eq("清空订阅：设了前置的目标保留引用", refs(), "default=(t)/p R1=(t)/p R2=-/- R3=p/(t) R4=_direct/p R5=-/(t) m=(t)")
eq("  写日志", has_log("分流r1节点") and has_log("分流默认节点"), true)
blocked("清空订阅后")
update("g", sub("u"))
eq("重新订阅但没有原节点：继续保留", refs(), "default=(t)/p R1=(t)/p R2=-/- R3=p/(t) R4=_direct/p R5=-/(t) m=(t)")
eq("  写日志", has_log("已保留原设置"), true)
blocked("重新订阅但没有原节点")
update("g", sub("u"), sub("t"))
eq("重新订阅到原节点：恢复", refs(), "default=t/p R1=t/p R2=-/- R3=p/t R4=_direct/p R5=-/t m=t")
eq("  不留下记录", lost_records(), 0)
eq("  恢复使用", (exits("xray") .. exits("sing-box")):find("阻断", 1, true), nil)

setup()
clear("g")
api.uci_set_c("s", "default_node", "_direct")
api.uci_set_c("s", "R1", "a")
update("g", sub("t"))
eq("清空后用户另选了目标：不再改回", refs():match("^(.-) R2"), "default=_direct/p R1=a/p")

setup()
update("g", sub("u"))
eq("更新后找不到节点：设了前置的保留，没设的沿用官方行为", refs(), "default=(t)/p R1=(t)/p R2=a/- R3=p/(t) R4=_direct/p R5=a/(t) m=(t)")
blocked("更新后找不到节点")
update("g", sub("t"))
eq("之后的更新里又有原节点：恢复", refs():match("^(.-) R2") .. refs():match(" R3=%S+") .. refs():match(" m=%S+"), "default=t/p R1=t/p R3=p/t m=t")

setup()
delete("t")
eq("界面删除节点：引用保留", refs(), "default=(t)/p R1=(t)/p R2=(t)/- R3=p/(t) R4=_direct/p R5=(t)/(t) m=(t)")
blocked("界面删除节点后")
update("g", sub("t"))
eq("  重新订阅到原节点：设了前置的恢复", refs(), "default=t/p R1=t/p R2=(t)/- R3=p/t R4=_direct/p R5=(t)/t m=t")

setup({ default_node = "a", default_proxy_tag = "p" })
delete("a,p")
update("default", manual("a"), manual("p"))
eq("手动添加的节点删除后不自动换成订阅节点", refs():match("^(.-) R2"), "default=(a)/(p) R1=t/(p)")

print(("subscribe_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
