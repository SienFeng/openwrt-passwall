-- 用法：在仓库根目录执行 lua5.1 tests/subscribe_test.lua
-- 取出 subscribe.lua 中真实的节点匹配与清空函数，检查前置节点引用不会被清掉或换成别的节点
local f = assert(io.open("luci-app-passwall/root/usr/share/passwall/subscribe.lua"))
local src = f:read("*a")
f:close()
local first = assert(src:find("local function save_server()", 1, true))
local last = assert(src:find("-- 账户信息只在实际变化时写回", first, true))
local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then
		failed = failed + 1
		print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want)))
	end
end

package.path = "tests/?.lua;" .. package.path
local H = require "harness"
H.set_language("zh-cn")
local api = require "luci.passwall.api"
local old = { [".name"] = "old", type = "Xray", remarks = "旧", address = "old.example.com", port = "443", group = "g", add_mode = "2" }
local new = { [".name"] = "new", type = "Xray", remarks = "新", address = "new.example.com", port = "443", group = "g", add_mode = "2" }
local renewed = { [".name"] = "id2", type = "Xray", remarks = "旧", address = "old.example.com", port = "443", group = "g", add_mode = "2" }
local function load_functions(config)
	local env = setmetatable({ CONFIG = config, nodes_table = { new }, load_nodes_table = function() end, renamed = {}, api = api, log = function() end, uci_foreach = function() end,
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
eq("节点自己的前置和落地、服务端的出口带保留标记", marks, 3)
eq("规则级前置带保留标记", src:find('keep = e[".name"]:find("_proxy_tag$") ~= nil', 1, true) ~= nil, true)

-- 取出真实的节点写入函数，检查订阅组的链式设置写给了哪些类型的节点
first = assert(src:find("local CHAIN_TARGET", 1, true))
last = assert(src:find("\n\tif next(CONFIG) then", first, true))
local function written(sub_cfg)
	local list, created = {}, {}
	for _, t in ipairs({ "Xray", "sing-box", "SS-Rust", "SSR", "Hysteria2", "Naiveproxy", "Socks", "Realms" }) do
		local realms = t == "Realms"
		list[#list + 1] = { type = realms and "Hysteria2" or t, remarks = t, address = "n.example.com", port = 443, hysteria2_realms = realms and "1" or nil }
	end
	local store = { front = { type = "SS-Rust", add_mode = "1" }, land = { type = "Xray", add_mode = "1" } }
	local env = setmetatable({ nodeResult = { { remark = "g", list = list, sub_cfg = sub_cfg } }, CONFIG = {}, c_config = "passwall",
		renamed = {}, holders = {}, load_nodes_table = function() end, save_server = function() end,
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
	eq(name .. "写给 Hysteria2 Realms", chain_of(created.Realms), want[3])
end

-- 在真实的引用表上执行清空、更新和界面删除。设了前置的规则丢失节点后要保留引用（由生成配置时阻断），重新订阅到原节点后恢复
getmetatable("").__mod = function(a, b) return a:format(unpack(type(b) == "table" and b or { b })) end
require("luci.jsonc").parse = function(text)
	local t = {}
	for k, v in text:gsub('"([^"]+)":(%b{})', function(k, v) t[k] = require("luci.jsonc").parse(v); return "" end):gmatch('"([^"]+)":"([^"]*)"') do t[k] = v end
	return t
end
local serial = 0
api.gen_random_char = function() serial = serial + 1; return "id" .. serial end
local function part(text, from, to) local a = assert(text:find(from, 1, true)); return text:sub(a, assert(text:find(to, a, true)) - 1) end
local script = part(src, "local nodes_table = {}", "-- 取机场信息") .. part(src, "local function save_server()", "-- 账户信息只在实际变化时写回")
	.. part(src, "local function match_nodes", "\nlocal function parse_link") .. "\nreturn truncate_nodes, update_node"
f = assert(io.open("luci-app-passwall/luasrc/controller/passwall.lua"))
local controller = part(f:read("*a"), "function delete_select_nodes()", "\nfunction get_node()")
f:close()
local function run(code, extra)
	H.logs = {}
	local env = { api = api, uci = api.uci, tinsert = table.insert, c_config = "passwall", datatypes = api.datatypes, log = api.log, uci_save = function() end,
		uci_get = api.uci_get_c, uci_set = api.uci_set_c, uci_del = api.uci_del_c, uci_foreach = api.uci_foreach_c }
	for k, v in pairs(extra or {}) do env[k] = v end
	return setfenv(assert(loadstring(code)), setmetatable(env, { __index = _G }))()
end
local function clear(group) (run(script))(group) end
-- 与真实流程一样带上订阅组的设置
local function update(remark, ...)
	local cfg
	api.uci_foreach_c("subscribe_list", function(o) if o.remark == remark then cfg = o end end)
	select(2, run(script, { nodeResult = { { remark = remark, list = { ... }, sub_cfg = cfg } } }))(0)
end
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
eq("  写日志", has_log("【分流 [r1] 节点】原节点已不存在") and has_log("【分流 [默认] 节点】原节点已不存在"), true)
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

-- 带前置或落地的节点 t 被各处引用。丢失后要保留引用（由生成配置时阻断），不能换成没有链式设置的节点；t 没有链式设置时照官方行为处理
local RULES = { "default", "R1" }
local function world(chain, extra)
	local t = sub("t"); for k, v in pairs(chain or {}) do t[k] = v end
	local w = { a = manual("a"), p = manual("p"), t = t, s = { type = "Xray", protocol = "_shunt", remarks = "s", default_node = "t", R1 = "t" }, R1 = { [".type"] = "shunt_rules", remarks = "r1", network = "tcp,udp", domain_list = "r1.test" },
		["@global[0]"] = { [".type"] = "global", node = "t" }, K = { [".type"] = "socks", enabled = "1", node = "t", port = "1081", autoswitch_backup_node = { "t", "a" } }, C = { [".type"] = "acl_rule", node = "t" },
		H = { [".type"] = "haproxy_config", lbss = "t", haproxy_port = "1181" }, G = { type = "Xray", protocol = "_balancing", remarks = "G", balancing_node = { "t", "a" }, fallback_node = "t" },
		U = { type = "sing-box", protocol = "_urltest", remarks = "U", urltest_node = { "t", "a" } }, m = manual("m", { chain_proxy = "1", preproxy_node = "t" }), n = manual("n", { chain_proxy = "2", to_node = "t" }), g = { [".type"] = "subscribe_list", remark = "g" } }
	for k, v in pairs(extra or {}) do w[k] = v or nil end
	H.load(w)
end
-- 节点写作“备注<前置”或“备注>落地”；括号表示节点已不存在，但引用还在
local function label(id)
	if type(id) == "table" then local t = {}; for i, v in ipairs(id) do t[i] = label(v) end return "{" .. table.concat(t, ",") .. "}" end
	local n = id and api.uci_get_c(id)
	if not n then return id and "(" .. id .. ")" or "-" end
	local front, land = api.chain.front_id(n), api.has_landing(n) and n.to_node
	return n.remarks .. (front and "<" .. (api.uci_get_c(front, "remarks") or "(" .. front .. ")") or "") .. (land and ">" .. (api.uci_get_c(land, "remarks") or "(" .. land .. ")") or "")
end
local function state()
	local function at(id, option) local s = api.uci_get_c(id); return s and label(s[option]) or "已移除" end
	return ("主节点=%s Socks=%s/%s 访问控制=%s 默认=%s R1=%s 前置=%s 落地=%s | haproxy=%s 后备=%s 成员=%s %s 切换=%s"):format(at("@global[0]", "node"), at("K", "node"), api.uci_get_c("K", "enabled"), at("C", "node"), at("s", "default_node"),
		at("s", "R1"), at("m", "preproxy_node"), at("n", "to_node"), at("H", "lbss"), at("G", "fallback_node"), at("G", "balancing_node"), at("U", "urltest_node"), at("K", "autoswitch_backup_node"))
end
api.get_random_normal_node = function() return { [".name"] = "a" } end
local LOST = "主节点=(t) Socks=(t)/1 访问控制=(t) 默认=(t) R1=(t) 前置=(t) 落地=(t) | haproxy=已移除 后备=- 成员={a} {a} 切换={a}"
local function same(id) return "主节点=X Socks=X/1 访问控制=X 默认=X R1=X 前置=X 落地=X | haproxy=X 后备=X 成员={X,a} {X,a} 切换={X,a}" end
local function all(text) return (same():gsub("X", (text:gsub("%%", "%%%%")))) end
for name, case in pairs({ ["前置"] = { { chain_proxy = "1", preproxy_node = "p" }, "t<p" }, ["落地"] = { { chain_proxy = "2", to_node = "p" }, "t>p" }, ["没有选择的前置"] = { { chain_proxy = "1" }, "t<()" } }) do
	local chain, text = case[1], case[2]
	world(chain); eq(name .. "：初始", state(), all(text))
	clear("g"); eq(name .. "：清空订阅", state(), LOST)
	blocked(name .. "：清空订阅后")
	world(chain); delete("t"); eq(name .. "：界面删除", state(), LOST)
	blocked(name .. "：界面删除后")
	world(chain); update("g", sub("u")); eq(name .. "：更新后没有这个节点", state(), LOST)
	eq("  写日志", has_log("【节点】原节点已不存在") and has_log("【Socks 节点列表 [1]】原节点已不存在") and has_log("【访问控制列表 [1]】原节点已不存在") and has_log("后备节点】原节点设有链式代理") and has_log("【HAProxy 节点列表 [1]】原节点设有链式代理"), true)
	blocked(name .. "：更新后没有这个节点")
	-- 地址或备注相同、但已经不能确定是同一节点：没有链式设置就不能顶替；它只作落地节点时不受影响
	world(chain); update("g", manual("t", { group = "g", add_mode = "2", port = "8443" }))
	eq(name .. "：换了端口且设置没有带过去", state(), (LOST:gsub(name == "落地" and "前置=%(t%) 落地=%(t%)" or "落地=%(t%)", name == "落地" and "前置=t 落地=t" or "落地=t")))
	eq("  写日志", has_log("手工设置"), true)
	blocked(name .. "：换了端口")
	world(chain); update("g", sub("t")); eq(name .. "：原节点还在", state(), all(text))
	-- 清空时手工设置随节点一起没有了，重新订阅后不能当作原来的链路恢复；重新设好前置再更新才恢复
	world(chain); clear("g"); update("g", sub("t"))
	eq(name .. "：清空再订阅，缺少原来的链式设置", state():match("^(.-) 前置="), LOST:match("^(.-) 前置="))
	blocked(name .. "：清空再订阅")
	local id; api.uci_foreach_c("nodes", function(e) if e.remarks == "t" then id = e[".name"] end end)
	for k, v in pairs(chain) do api.uci_set_c(id, k, v) end
	update("g", sub("t"))
	eq("  重新设好后恢复", state():match("^(.-) 前置="), all(text):match("^(.-) 前置="))
end

-- 没有链式设置：各处引用照官方行为
world(); clear("g"); eq("普通节点：清空订阅", state(), "主节点=- Socks=a/1 访问控制=- 默认=- R1=- 前置=(t) 落地=(t) | haproxy=已移除 后备=- 成员={a} {a} 切换={a}")
world(); delete("t"); eq("普通节点：界面删除", state(), "主节点=- Socks=a/1 访问控制=- 默认=(t) R1=(t) 前置=(t) 落地=(t) | haproxy=已移除 后备=- 成员={a} {a} 切换={a}")
world(); update("g", sub("u")); eq("普通节点：更新后没有这个节点", state(), "主节点=a Socks=a/1 访问控制=a 默认=a R1=a 前置=(t) 落地=(t) | haproxy=已移除 后备=a 成员={a} {a} 切换={a}")
world(); update("g", manual("t", { group = "g", add_mode = "2", port = "8443" })); eq("普通节点：换了端口仍跟随", state(), all("t"))
-- 规则自己设了前置时，目标自己的前置本来就不使用，不要求新节点带有
world({ chain_proxy = "1", preproxy_node = "p" }, { s = { type = "Xray", protocol = "_shunt", remarks = "s", default_node = "t", default_proxy_tag = "a", R1 = "t" } })
update("g", manual("t", { group = "g", add_mode = "2", port = "8443" }))
eq("规则级前置替换了目标的前置，换端口后仍跟随", label(api.uci_get_c("s", "default_node")) .. " " .. label(api.uci_get_c("s", "R1")), "t (t)")
-- 只有设置方式相同（都有前置，或都有落地）的节点才能替代
world({ chain_proxy = "2", to_node = "p" }, { m = false }); update("g", manual("t", { group = "g", add_mode = "2", port = "8443", chain_proxy = "1", preproxy_node = "p" }))
eq("带落地的节点不能换成带前置的节点", state():match("^(.-) 前置="), LOST:match("^(.-) 前置="))
-- 分组里的 Socks 服务不受清空订阅影响
world(nil, { G = { type = "Xray", protocol = "_balancing", remarks = "G", balancing_node = { "K2", "t", "a" } }, U = { type = "sing-box", protocol = "_urltest", remarks = "U", urltest_node = { "t", "K2" } }, K2 = { [".type"] = "socks", enabled = "1", node = "a", port = "1082" } })
clear("g"); eq("清空订阅保留分组里的 Socks 服务", table.concat(api.uci_get_c("G", "balancing_node"), ",") .. " " .. table.concat(api.uci_get_c("U", "urltest_node"), ","), "K2,a K2")
-- 引用所在的节点也被清空时，不给它写入记录，也不提示
world(nil, { x = sub("x") }); api.uci_set_c("x", "chain_proxy", "1"); api.uci_set_c("x", "preproxy_node", "t")
clear("g"); eq("引用所在的节点也被清空", tostring(api.uci_get_c("x")) .. " " .. tostring(has_log("节点 [x]")), "nil false")
-- 找不到替代时换上的节点必须存在，不能是刚被删除重建的旧编号
for name, lose in pairs({ ["更新"] = function() update("g", sub("0")) end, ["清空"] = function() clear("g") end }) do
	H.load({ ["0"] = sub("0"), ["1"] = manual("1", { add_mode = "2", group = "h" }), t = sub("t"), K = { [".type"] = "socks", enabled = "1", node = "t", port = "1081" }, g = { [".type"] = "subscribe_list", remark = "g" } })
	lose(); eq(name .. "时换上的是现有节点", label(api.uci_get_c("K", "node")), "1")
end

-- 落地节点丢失后阻断，重新订阅到原节点后恢复；手动添加的不自动找回
for name, lose in pairs({ ["清空订阅"] = function() clear("g") end, ["界面删除"] = function() delete("t") end, ["更新"] = function() update("g", sub("u")) end }) do
	world(); lose()
	eq("落地节点丢失：" .. name, tostring(api.uci_get_c("n", "chain_proxy")) .. " " .. label(api.uci_get_c("n", "to_node")), "2 (t)")
	for _, core in ipairs({ "xray", "sing-box" }) do
		api.uci_set_c("n", "type", core == "xray" and "Xray" or "sing-box")
		eq("  " .. core .. " 阻断", H.encode(H.gen(core, "n")):find('"outboundTag":"blackhole"', 1, true) ~= nil or H.encode(H.gen(core, "n")):find('"action":"reject"', 1, true) ~= nil, true)
		eq("  写日志", has_log("落地节点【t】已不存在，已阻断"), true)
	end
	update("g", sub("t")); eq("  重新订阅后恢复", label("n"), "n>t"); eq("  不留下记录", api.uci_get_c("n", "to_node_lost"), nil)
end
world(nil, { n = manual("n", { chain_proxy = "2", to_node = "a" }) }); delete("a"); update("g", sub("a"))
eq("手动添加的落地节点删除后不换成订阅节点", label("n"), "n>(a)")
world(nil, { n = manual("n", { chain_proxy = "2" }) }); update("g", sub("t"))
eq("没有选择落地节点时照旧", label("n") .. api.uci_get_c("n", "chain_proxy"), "n2")

-- 几个节点的地址、端口相同时，丢失的节点改了备注也按账户信息等找回，不换成旁边的节点；记录里不留下账户信息
do
	local function near(name, key, extra)
		local n = manual(name, { group = "g", add_mode = "2", address = "same.example.com", uuid = "uuid-of-" .. key, ws_host = { key .. ".test", "h.test" } })
		for k, v in pairs(extra or {}) do n[k] = v end
		return n
	end
	local function lost_text()
		local list = {}
		for _, id in ipairs({ "@global[0]", "K", "C", "s", "m", "n" }) do for k, v in pairs(api.uci_get_c(id)) do if k:find("_lost$") then list[#list + 1] = v end end end
		return table.concat(list, "\n")
	end
	local function heads() return label(api.uci_get_c("m", "preproxy_node")) .. " " .. label(api.uci_get_c("n", "to_node")) end
	for name, lose in pairs({ ["清空订阅"] = function() clear("g") end, ["界面删除"] = function() delete("t") end, ["更新"] = function() update("g", sub("u")) end }) do
		world(nil, { t = near("t", "t"), v = near("v", "v") }); lose()
		eq("地址相同的节点：" .. name, heads(), "(t) (t)")
		eq("  记录里没有账户信息", lost_text() ~= "" and lost_text():find("uuid-of-", 1, true) or nil, nil)
		update("g", sub("u")); eq("  再更新一次仍然没有", heads(), "(t) (t)")
		update("g", near("v2", "v"), near("t2", "t"), near("w2", "w")); eq("  改了备注后找回", heads(), "t2 t2")
	end
	-- 订阅组设了前置，几个节点都带有同样的设置
	world(nil, { t = near("t", "t"), v = near("v", "v"), g = { [".type"] = "subscribe_list", remark = "g", chain_proxy = "1", preproxy_node = "p" } })
	update("g", near("v", "v"), near("t", "t")); clear("g"); update("g", near("v2", "v"), near("t2", "t"))
	eq("  带有前置的节点", state():match("^(.-) 前置="), all("t2<p"):match("^(.-) 前置="))
	-- 自己的前置没有带过去时，账户信息相同也不能顶替
	world({ chain_proxy = "1", preproxy_node = "p" }, { t = near("t", "t", { chain_proxy = "1", preproxy_node = "p" }), v = near("v", "v"), m = false, n = false })
	clear("g"); update("g", near("v2", "v"), near("t2", "t"))
	eq("  缺少原来的前置", label(api.uci_get_c("@global[0]", "node")) .. " " .. label(api.uci_get_c("s", "R1")), "(t) (t)")
end

-- 服务端的出口节点记在另一个配置文件里，同样跟随更新；找不到时保留引用，由生成配置时阻断
do
	local saved
	api.uci_save_s = function(commit) saved = commit end
	local function server(name, change, want, id)
		saved = nil; change()
		eq("服务端的出口节点：" .. name, label(api.uci_get_c("V", "outbound_node")) .. (api.get_server_blocked(api.uci_get_c("V")) and " 阻断" or ""), want)
		if id then eq("  提交", saved, id == "变化" and true or nil) end
	end
	local function start(node_id) world(nil, { V = { [".type"] = "server", type = "Xray", remarks = "V", outbound_node = node_id or "t" } }) end
	start(); server("更新后仍在", function() update("g", sub("t")) end, "t", "变化")
	server("更新后没有这个节点", function() update("g", sub("u")) end, "(" .. api.uci_get_c("V", "outbound_node") .. ") 阻断", "变化")
	eq("  写日志", has_log("【服务端 [V] 出站节点】原节点已不存在"), true)
	server("之后又有原节点", function() update("g", sub("t")) end, "t", "变化")
	eq("  不留下记录", api.uci_get_c("V", "outbound_node_lost"), nil)
	start(); server("清空订阅", function() clear("g") end, "(t) 阻断", "变化")
	server("重新订阅后恢复", function() update("g", sub("t")) end, "t", "变化")
	start(); server("界面删除", function() delete("t") end, "(t) 阻断")
	start(); server("只剩另一核心的节点", function() update("g", manual("t", { type = "sing-box", group = "g", add_mode = "2" })) end, "(t) 阻断")
	start("a"); server("手动添加的节点", function() update("g", sub("t")) end, "a", "不变")
	start("_socks"); server("自定义出口", function() update("g", sub("t")) end, "(_socks)", "不变")
end

-- 订阅组设置的前置或落地节点失效：保留引用写给节点，由生成配置时阻断
for name, case in pairs({ ["前置"] = { { chain_proxy = "1", preproxy_node = "p" }, "t<(p)" }, ["落地"] = { { chain_proxy = "2", to_node = "p" }, "t>(p)" } }) do
	local g = { [".type"] = "subscribe_list", remark = "g", md5 = "x" }; for k, v in pairs(case[1]) do g[k] = v end
	world(nil, { g = g }); delete("p")
	eq("订阅组的" .. name .. "被删除：保留设置", label(api.uci_get_c("g", name == "前置" and "preproxy_node" or "to_node")) .. api.uci_get_c("g", "chain_proxy"), "(p)" .. case[1].chain_proxy)
	update("g", sub("t")); eq("  写给节点", label(api.uci_get_c("@global[0]", "node")), case[2])
	eq("  记下名称供界面显示", (api.get_lost_node(api.uci_get_c("g"), name == "前置" and "preproxy_node" or "to_node") or {}).remarks, "p")
end
-- 落地节点后来设了自己的前置、换成其他类型，或本身是订阅节点，也不能悄悄不写
for name, p in pairs({ ["自己有前置"] = manual("p", { chain_proxy = "1", preproxy_node = "a" }), ["外部类型"] = manual("p", { type = "SS-Rust" }), ["订阅节点"] = manual("p", { add_mode = "2", group = "h" }) }) do
	world(nil, { p = p, g = { [".type"] = "subscribe_list", remark = "g", chain_proxy = "2", to_node = "p" } }); update("g", sub("t"))
	eq("订阅组的落地节点" .. name, (label(api.uci_get_c("@global[0]", "node"))), "t>p")
end

-- 更新订阅后保留手工设置的链式选项。list：更新前的订阅节点；返回更新后各节点的样子
local function chains() local t = {}; api.uci_foreach_c("nodes", function(e) if e.add_mode == "2" then t[#t + 1] = label(e[".name"]) .. (e.chain_proxy == "3" and "@" .. e.outbound_iface or "") end end) return table.concat(t, " ") end
local function S(name, extra) local n = sub(name); for k, v in pairs(extra or {}) do n[k] = v end return n end
local UUID2, UUID3 = "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
local seq = 1000
api.gen_random_char = function() seq = seq + 1; return "n" .. seq end
local function keep(name, group, old, new, want, logged)
	local t = { a = manual("a"), p = manual("p"), q = manual("q"), g = { [".type"] = "subscribe_list", remark = "g" }, K = { [".type"] = "socks", enabled = "1", node = "a", port = "1081" } }
	for k, v in pairs(group or {}) do t.g[k] = v end
	for i, n in ipairs(old) do t["o" .. i] = n end
	H.load(t); update("g", unpack(new))
	eq(name, chains(), want)
	if logged ~= nil then eq(name .. "：写日志", has_log("没有保留"), logged) end
end
local F, L, I = { chain_proxy = "1", preproxy_node = "p" }, { chain_proxy = "2", to_node = "p" }, { chain_proxy = "3", outbound_iface = "eth1" }
local function by(chain, extra) local t = {}; for k, v in pairs(chain) do t[k] = v end for k, v in pairs(extra or {}) do t[k] = v end return t end
keep("保留手工前置", nil, { S("x", F), S("y") }, { S("y"), S("x") }, "y x<p", false)
keep("保留手工落地", nil, { S("x", L), S("y") }, { S("x"), S("y") }, "x>p y", false)
keep("保留手工出口网卡", nil, { S("x", I), S("y") }, { S("x"), S("y") }, "x@eth1 y", false)
keep("保留经 Socks 服务的前置", nil, { S("x", { chain_proxy = "1", preproxy_node = "K" }) }, { S("x") }, "x<(K)", false)
keep("密码更换后仍是同一节点", nil, { S("x", F), S("y") }, { S("x", { uuid = UUID2 }), S("y") }, "x<p y", false)
keep("只改了备注，其他字段都相同", nil, { S("x", F), S("y") }, { S("x", { remarks = "x 剩余 9G" }), S("y") }, "x 剩余 9G<p y", false)
keep("界面保存后少了默认字段", nil, { S("x", by(F, { security = false })) }, { S("x", { remarks = "x2" }) }, "x2<p", false)
keep("备注和密码都变了，不能确定", nil, { S("x", F) }, { S("x", { remarks = "x2", uuid = UUID2 }) }, "x2", true)
keep("换了端口，不能确定", nil, { S("x", F) }, { S("x", { port = "8443" }) }, "x", true)
keep("换了地址，不能确定", nil, { S("x", F) }, { S("x", { address = "z.example.com" }) }, "x", true)
keep("换了类型，不能确定", nil, { S("x", F) }, { S("x", { type = "sing-box" }) }, "x", true)
keep("节点已不在订阅里", nil, { S("x", F), S("y") }, { S("y") }, "y", true)
-- 几个节点的类型、备注、地址、端口都相同
keep("同名节点按密码区分", nil, { S("x", F), S("x", { uuid = UUID2 }) }, { S("x", { uuid = UUID2 }), S("x") }, "x x<p", false)
keep("同名节点各有前置", nil, { S("x", F), S("x", by({ chain_proxy = "1", preproxy_node = "q" }, { uuid = UUID2 })) }, { S("x", { uuid = UUID2 }), S("x") }, "x<q x<p", false)
keep("同名节点设置一样", nil, { S("x", F), S("x", by(F, { uuid = UUID2 })) }, { S("x", { uuid = UUID3 }), S("x", { uuid = "4" }) }, "x<p x<p", false)
keep("同名节点密码都换了，分不清", nil, { S("x", F), S("x", { uuid = UUID2 }) }, { S("x", { uuid = UUID3 }), S("x", { uuid = "4" }) }, "x x", true)
keep("完全相同的两个节点，只有一个设了前置", nil, { S("x"), S("x", F) }, { S("x"), S("x") }, "x x<p", false)
keep("完全相同的节点少了一个，分不清", nil, { S("x"), S("x", F) }, { S("x") }, "x", true)
keep("完全相同的节点少了一个，设置一样", nil, { S("x", F), S("x", F) }, { S("x") }, "x<p", true)
keep("完全相同的节点多了一个", nil, { S("x", F) }, { S("x"), S("x") }, "x<p x", false)
keep("新增了同名但不同的节点", nil, { S("x", F) }, { S("x", { uuid = UUID2 }), S("x") }, "x x<p", false)
keep("备注变化时有几个其他字段都相同的节点，分不清", nil, { S("x", F), S("x", { remarks = "剩余 9G" }) }, { S("x", { remarks = "x2" }), S("x", { remarks = "剩余 8G" }) }, "x2 剩余 8G", true)
-- 与订阅组设置的关系
keep("订阅组设了前置，以订阅组为准", { chain_proxy = "1", preproxy_node = "q" }, { S("x", F) }, { S("x"), S("y") }, "x<q y<q", false)
keep("订阅组改设落地，以订阅组为准", { chain_proxy = "2", to_node = "q" }, { S("x", F) }, { S("x") }, "x>q", false)
keep("订阅组选了前置但没有选节点，不算设置", { chain_proxy = "1" }, { S("x", F) }, { S("x") }, "x<p", false)
keep("订阅组的落地写不到这种类型，保留手工前置", { chain_proxy = "2", to_node = "q" }, { S("x", by(F, { type = "SS-Rust" })), S("y") }, { S("x", { type = "SS-Rust" }), S("y") }, "x<p y>q", false)
keep("旧版本写入的无法区分来源，按手工设置保留", nil, { S("x", F), S("y", F) }, { S("x"), S("y") }, "x<p y<p", false)
-- 订阅组设过、后来取消：不能当成手工设置；中途手工改过的仍然保留
local function later(name, edit, want)
	keep(name .. "：先由订阅组写入", { chain_proxy = "1", preproxy_node = "p" }, {}, { S("x"), S("y") }, "x<p y<p")
	api.uci_set_c("K", "node", (function() local id; api.uci_foreach_c("nodes", function(e) if e.remarks == "x" then id = e[".name"] end end) return id end)())
	api.uci_del_c("g", "chain_proxy"); api.uci_del_c("g", "preproxy_node")
	if edit then api.uci_set_c(api.uci_get_c("K", "node"), edit[1], edit[2]) end
	update("g", S("x"), S("y")); eq(name .. "：订阅组取消后", chains() .. " Socks=" .. label(api.uci_get_c("K", "node")), want)
end
later("订阅组写入的", nil, "x y Socks=x")
later("手工改了前置的", { "preproxy_node", "q" }, "x<q y Socks=x<q")
later("手工改成落地的", { "chain_proxy", "2" }, "x y Socks=x")
-- 引用的节点同时换了编号：前置和落地都要指向新的节点；丢失的继续阻断
keep("前置也在同一订阅里", nil, { S("x", { chain_proxy = "1", preproxy_node = "o2" }), S("y", { chain_proxy = "2", to_node = "o3" }), S("z") }, { S("z"), S("y"), S("x") }, "z y>z x<y")
keep("前置丢失后保留阻断", nil, { S("x", { chain_proxy = "1", preproxy_node = "o2" }), S("y") }, { S("x") }, "x<(o2)")
do
	local id; api.uci_foreach_c("nodes", function(e) if e.remarks == "x" then id = e[".name"] end end)
	eq("  记录跟随新节点", (api.get_lost_node(api.uci_get_c(id), "preproxy_node") or {}).remarks, "y")
	update("g", S("x")); eq("  再次更新仍保留", chains(), "x<(o2)")
	update("g", S("y"), S("x")); eq("  找回后恢复", chains(), "y x<y")
end
-- 引用跟随各自的节点：同名的两个节点只有一个有前置
H.load({ a = manual("a"), p = manual("p"), g = { [".type"] = "subscribe_list", remark = "g" }, o1 = S("x"), o2 = S("x", F), s = { type = "Xray", protocol = "_shunt", remarks = "s", default_node = "o1", R1 = "o2" }, R1 = { [".type"] = "shunt_rules", remarks = "r1" } })
update("g", S("x"), S("x"))
eq("引用不张冠李戴", label(api.uci_get_c("s", "default_node")) .. " " .. label(api.uci_get_c("s", "R1")), "x x<p")
-- 订阅组的链式设置随节点丢失后，重新订阅由订阅组写回；取消后不再要求
for _, cancel in ipairs({ false, true }) do
	world(nil, { g = { [".type"] = "subscribe_list", remark = "g", chain_proxy = "1", preproxy_node = "p" } }); update("g", sub("t")); eq("订阅组前置写给节点", label(api.uci_get_c("@global[0]", "node")), "t<p")
	clear("g"); eq("  清空后保留引用", label(api.uci_get_c("@global[0]", "node")):sub(1, 1), "(")
	if cancel then api.uci_del_c("g", "chain_proxy") end
	update("g", sub("t")); eq(cancel and "  取消后重新订阅" or "  重新订阅后恢复", label(api.uci_get_c("@global[0]", "node")) .. " " .. label(api.uci_get_c("s", "R1")), cancel and "t t" or "t<p t<p")
end

-- 订阅组改换链式方式后更新，或清空后改换再订阅：引用照样跟随，以订阅组现在的设置为准
do
	local KINDS = { ["不设"] = { {}, "t" }, ["前置"] = { { chain_proxy = "1", preproxy_node = "p" }, "t<p" }, ["另一个前置"] = { { chain_proxy = "1", preproxy_node = "a" }, "t<a" },
		["落地"] = { { chain_proxy = "2", to_node = "p" }, "t>p" }, ["出口网卡"] = { { chain_proxy = "3", outbound_iface = "eth1" }, "t" } }
	local function set(chain)
		for _, option in ipairs({ "chain_proxy", "preproxy_node", "to_node", "outbound_iface" }) do
			api.uci_del_c("g", option)
			if chain[option] then api.uci_set_c("g", option, chain[option]) end
		end
	end
	local function heads() return state():match("^(.-) 前置=") end
	for from, a in pairs(KINDS) do
		for to, b in pairs(KINDS) do
			if from ~= to then
				world(); set(a[1]); update("g", sub("t")); set(b[1]); update("g", sub("t"))
				eq("订阅组由" .. from .. "改为" .. to, state(), all(b[2]))
				if from ~= "不设" and from ~= "出口网卡" then
					world(); set(a[1]); update("g", sub("t")); clear("g"); set(b[1]); update("g", sub("t"))
					eq("  先清空再改", heads(), all(b[2]):match("^(.-) 前置="))
				end
			end
		end
	end
	-- 订阅组的落地写不到这种类型，新节点没有落地：不能顶替原来带落地的
	world(); set(KINDS["落地"][1]); update("g", sub("t")); update("g", sub("u"), (function() local n = sub("t"); n.type = "SS-Rust"; return n end)())
	eq("换成不支持落地的类型", heads(), (LOST:match("^(.-) 前置="):gsub("%(t%)", "(" .. api.uci_get_c("@global[0]", "node") .. ")")))
end

-- 机场节点共用入口地址、备注重复：设了链式的引用只跟随能确定是同一个的节点，否则保留并阻断；没有设的照官方行为
do
	local function N(name, port, key, address, extra)
		local n = manual(name, { group = "g", add_mode = "2", address = address or "same.example.com", port = port, uuid = key or "k" })
		for k, v in pairs(extra or {}) do n[k] = v end
		return n
	end
	local function place(id) local n = api.uci_get_c(id); return n and n.remarks .. "@" .. n.address:match("^[^.]+") .. ":" .. n.port .. "/" .. n.uuid or "丢失" end
	local function heads() return place(api.uci_get_c("m", "preproxy_node")) .. " " .. place(api.uci_get_c("n", "to_node")) .. " " .. place(api.uci_get_c("s", "default_node")) end
	local function load(old)
		local extra = { s = { type = "Xray", protocol = "_shunt", remarks = "s", default_node = "t", default_proxy_tag = "p", R1 = "t" } }
		for i, id in ipairs({ "t", "v", "w" }) do extra[id] = old[i] end
		world(nil, extra)
	end
	local function all_heads(want) return want .. " " .. want .. " " .. want end
	local function case(name, old, new, want)
		load(old); update("g", unpack(new)); eq(name, heads(), all_heads(want))
		load(old); clear("g"); update("g", unpack(new)); eq("  清空后再订阅", heads(), all_heads(want))
		load(old); delete("t"); update("g", unpack(new)); eq("  界面删除后再更新", heads(), all_heads(want))
	end
	local ports = { N("目标", "1"), N("甲", "2"), N("乙", "3") }
	case("不同端口：目标还在", ports, { N("乙", "3"), N("甲", "2"), N("目标", "1") }, "目标@same:1/k")
	case("不同端口：目标下架", ports, { N("甲", "2"), N("乙", "3") }, "丢失")
	case("不同端口：只剩一个别的", ports, { N("甲", "2") }, "丢失")
	case("不同端口：目标换端口", ports, { N("甲", "2"), N("目标", "9"), N("乙", "3") }, "目标@same:9/k")
	case("不同端口：目标改名", ports, { N("甲", "2"), N("新名", "1"), N("乙", "3") }, "新名@same:1/k")
	case("不同端口：几个节点互换端口", ports, { N("甲", "1"), N("目标", "2"), N("乙", "3") }, "目标@same:2/k")
	case("不同端口：目标换端口，别的节点占了原来的", ports, { N("丙", "1"), N("目标", "9"), N("乙", "3") }, "目标@same:9/k")
	case("不同端口：目标下架，后面的端口顺延", ports, { N("甲", "1"), N("乙", "2") }, "丢失")
	case("不同端口：目标下架，原来的端口给了新节点", ports, { N("甲", "2"), N("新名", "1"), N("乙", "3") }, "新名@same:1/k")
	local users = { N("目标", "1", "k1"), N("甲", "1", "k2"), N("乙", "1", "k3") }
	case("同地址同端口：目标下架", users, { N("甲", "1", "k2"), N("乙", "1", "k3") }, "丢失")
	case("同地址同端口：只剩一个别的", users, { N("甲", "1", "k2") }, "丢失")
	case("同地址同端口：全部改名", users, { N("甲2", "1", "k2"), N("目标2", "1", "k1"), N("乙2", "1", "k3") }, "目标2@same:1/k1")
	case("同地址同端口：目标换了密码", users, { N("甲", "1", "k2"), N("目标", "1", "k9"), N("乙", "1", "k3") }, "目标@same:1/k9")
	case("同地址同端口：全部改名又换了密码", users, { N("甲2", "1", "k7"), N("目标2", "1", "k8"), N("乙2", "1", "k9") }, "丢失")
	local names = { N("同名", "1", "k", "one.example.com"), N("同名", "1", "k", "two.example.com"), N("同名", "1", "k", "three.example.com") }
	case("备注都相同：目标还在", names, { names[3], names[2], names[1] }, "同名@one:1/k")
	case("备注都相同：目标下架", names, { names[2], names[3] }, "丢失")
	case("备注都相同：只剩一个，地址换过", names, { N("同名", "1", "k", "four.example.com") }, "丢失")
	case("备注都相同：只剩一个别的", names, { names[2] }, "丢失")
	case("原来不重名，更新后有几个同名的", { N("目标", "1", "k", "one.example.com") }, { N("目标", "1", "k", "two.example.com"), N("目标", "1", "k", "three.example.com") }, "丢失")
	case("原来不重名，更新后有同名的，原来的还在", { N("目标", "1", "k", "one.example.com") }, { N("目标", "1", "k", "two.example.com"), N("目标", "1", "k", "one.example.com") }, "目标@one:1/k")
	case("完全相同的两个节点", { N("目标", "1"), N("目标", "1") }, { N("目标", "1"), N("目标", "1") }, "目标@same:1/k")
	case("换了类型", { N("目标", "1") }, { N("甲", "2"), N("目标", "1", "k", nil, { type = "sing-box" }) }, "目标@same:1/k")

	-- 丢失以后才出现的节点，后来占了原来的端口；原来不重名的，中间出现过同名的
	load(ports); update("g", N("甲", "2")); update("g", N("甲", "2"), N("丙", "5")); update("g", N("甲", "2"), N("丙", "1"))
	eq("后来的节点占了原来的端口", heads(), all_heads("丢失"))
	update("g", N("甲", "2"), N("丙", "5"), N("目标", "7")); eq("  原来的节点重新出现", heads(), all_heads("目标@same:7/k"))
	load({ N("目标", "1", "k", "one.example.com") }); update("g", N("目标", "1", "k", "two.example.com"), N("目标", "1", "k", "three.example.com")); update("g", N("目标", "1", "k", "three.example.com"))
	eq("中间出现过几个同名的，只剩一个", heads(), all_heads("丢失"))
	-- 同名又同地址的几个节点都换了密码：手工前置相同可以带过去，但分不清谁是谁
	local front = { chain_proxy = "1", preproxy_node = "p" }
	load({ N("同名", "1", "k1", nil, front), N("同名", "1", "k2", nil, front) }); update("g", N("同名", "1", "k3"), N("同名", "1", "k4"))
	local carried = 0
	api.uci_foreach_c("nodes", function(n) if n.remarks == "同名" and n.preproxy_node == "p" then carried = carried + 1 end end)
	eq("同名同地址的节点都换了密码", heads() .. " " .. carried, all_heads("丢失") .. " 2")
	-- 旧版本的记录没有这些内容：备注相同照样找回，备注换过的不能确定
	for name, want in pairs({ ["目标"] = "目标@same:1/k", ["新名"] = "丢失" }) do
		load({ N("目标", "1") }); clear("g")
		for id, option in pairs({ m = "preproxy_node", n = "to_node", s = "default_node" }) do
			api.uci_set_c(id, option .. "_lost", require("luci.jsonc").stringify({ [".name"] = "t", [".type"] = "nodes", add_mode = "2", type = "Xray", remarks = "目标", address = "same.example.com", port = "1", group = "g", digests = { uuid = "1" } }))
		end
		update("g", N(name, "1")); eq("旧版本的记录：" .. name, heads(), all_heads(want))
	end

	-- 订阅组设了前置时，各处引用都这样处理
	local chain = { [".type"] = "subscribe_list", remark = "g", chain_proxy = "1", preproxy_node = "p" }
	world(nil, { t = N("t", "1"), v = N("v", "2"), g = chain }); update("g", N("t", "1"), N("v", "2")); eq("订阅组设了前置", state(), all("t<p"))
	local id = api.uci_get_c("@global[0]", "node")
	update("g", N("v", "2")); eq("订阅组设了前置：目标下架", state(), (LOST:gsub("%(t%)", "(" .. id .. ")")))
	-- 没有设链式的引用照官方行为，换成地址相同的第一个
	world(nil, { t = N("t", "1"), v = N("v", "2") }); update("g", N("v", "2")); eq("没有设链式的引用照官方行为", label(api.uci_get_c("@global[0]", "node")) .. " " .. label(api.uci_get_c("K", "node")) .. " " .. label(api.uci_get_c("m", "preproxy_node")), "v v (t)")

	-- 几个节点互换了端口：按地址和按备注看结果不同，手工设置的前置不能带到另一个节点上
	world(nil, { t = N("t", "1", "k", nil, { chain_proxy = "1", preproxy_node = "p" }), v = N("v", "2") }); update("g", N("t", "2"), N("v", "1"))
	eq("互换端口后不带过去手工前置", label(api.uci_get_c("@global[0]", "node")) .. " " .. label(api.uci_get_c("m", "preproxy_node")), "(t) (t)")
	eq("  写日志", has_log("没有保留"), true)
	world(nil, { t = N("t", "1", "k", nil, { chain_proxy = "1", preproxy_node = "p" }) }); update("g", N("t", "9"), N("x", "1"))
	eq("换端口后原来的端口给了别的节点", label(api.uci_get_c("@global[0]", "node")), "(t)")
end

-- 节点很多时耗时不能按平方增长：用虚拟机指令数衡量，不受电脑快慢影响
do
	local function cost(count, renamed, chain)
		local t = { a = manual("a"), p = manual("p"), m = manual("m", { chain_proxy = "1", preproxy_node = "o1" }), g = { [".type"] = "subscribe_list", remark = "g" } }
		local new = {}
		for i = 1, count do
			local name = ("n%04d"):format(i)
			t["o" .. i] = S(name, { address = "same.example.com", uuid = "k" .. i })
			for k, v in pairs(chain and F or {}) do t["o" .. i][k] = v end
			new[i] = S(name .. renamed, { address = "same.example.com", uuid = "k" .. i })
		end
		H.load(t)
		local steps = 0
		debug.sethook(function() steps = steps + 1 end, "", 1000)
		update("g", unpack(new))
		debug.sethook()
		return steps, label(api.uci_get_c("m", "preproxy_node"))
	end
	for name, chain in pairs({ ["只有引用"] = false, ["节点都有手工前置"] = true }) do
		for what, renamed in pairs({ ["内容不变"] = "", ["全部改名"] = "x" }) do
			if not (chain and renamed == "") then
				local few, one = cost(100, renamed, chain)
				local many, two = cost(400, renamed, chain)
				local want = "n0001" .. renamed .. (chain and "<p" or "")
				eq("大量节点，" .. name .. "，" .. what, one .. " " .. two .. " " .. (many < few * 8 and "正常" or ("%d 倍"):format(many / few)), want .. " " .. want .. " 正常")
			end
		end
	end
end

print(("subscribe_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
