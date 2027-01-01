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
	local env = setmetatable({ CONFIG = config, nodes_table = { new }, load_nodes_table = function() end, load_references = function() end, renamed = {}, api = api, log = function() end, uci_foreach = function() end,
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
		renamed = {}, holders = {}, load_nodes_table = function() end, load_references = function() end, save_server = function() end,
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
	.. part(src, "local function match_nodes", "\nlocal function parse_link") .. "\nreturn truncate_nodes, update_node, save_server"
f = assert(io.open("luci-app-passwall/luasrc/controller/passwall.lua"))
local controller = part(f:read("*a"), "function clear_all_nodes()", "\nfunction get_node()")
f:close()
local function run(code, extra)
	H.logs = {}
	local env = { api = api, uci = api.uci, tinsert = table.insert, c_config = "passwall", datatypes = api.datatypes, log = api.log, uci_save = function() end,
		uci_get = api.uci_get_c, uci_set = api.uci_set_c, uci_set_s = api.uci_set_s, uci_del = api.uci_del_c, uci_foreach = api.uci_foreach_c }
	for k, v in pairs(extra or {}) do env[k] = v end
	return setfenv(assert(loadstring(code)), setmetatable(env, { __index = _G }))()
end
local function clear(group) (run(script))(group) end
-- 与真实流程一样带上订阅组的设置
local function update(remark, ...)
	local cfg
	api.uci_foreach_c("subscribe_list", function(o) if o.remark == remark then cfg = o end end)
	local _, update_node, save_server = run(script, { nodeResult = { { remark = remark, list = { ... }, sub_cfg = cfg } } })
	update_node(0)
	save_server()
end
-- 执行控制器里真实的接口；get：不是带有 token 的 POST 请求
local function request(call, ids, get)
	run(controller .. "\n" .. call, { http = { formvalue = function(k) return k == "ids" and ids or nil end }, luci = { dispatcher = { test_post_security = function() return not get end } } })
end
local function delete(ids, get) request("delete_select_nodes()", ids, get) end
local function clear_all(get) request("clear_all_nodes()", nil, get) end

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
		["@global[0]"] = { [".type"] = "global", socks_enabled = "1", node = "t" }, K = { [".type"] = "socks", enabled = "1", node = "t", port = "1081", autoswitch_backup_node = { "t", "a" } }, C = { [".type"] = "acl_rule", node = "t" },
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
local get_random_normal_node = api.get_random_normal_node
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

-- 清空所有节点、批量删除节点只接受带有 token 的 POST 请求
for name, call in pairs({ ["清空所有节点"] = function() clear_all(true) end, ["批量删除"] = function() delete("t,a", true) end }) do
	world(); local before = H.encode(H.dump()); call(); eq(name .. "：拒绝其他请求", H.encode(H.dump()), before)
end

-- 清空所有节点：经过前置或落地的主节点和访问控制保留引用并阻断，包括经分流、分组和 Socks 服务间接用到的；其他的照官方行为清除
do
	local GROUP = { [".type"] = "subscribe_list", remark = "g", chain_proxy = "1", preproxy_node = "p" }
	local X = { type = "Xray", protocol = "_shunt", remarks = "X", default_node = "a", R1 = "a", R1_proxy_tag = "p" }
	local function heads() return label(api.uci_get_c("@global[0]", "node")) .. " " .. label(api.uci_get_c("C", "node")) end
	for name, chain in pairs({ ["前置"] = { chain_proxy = "1", preproxy_node = "p" }, ["落地"] = { chain_proxy = "2", to_node = "p" } }) do
		world(chain, { B = { [".type"] = "acl_rule", enabled = "1" } }); clear_all()
		eq("清空所有节点，原来有" .. name, heads(), "(t) (t)")
		eq("  记下名称", (api.get_lost_node(api.uci_get_c("C"), "node") or {}).remarks .. (api.get_lost_node(api.uci_get_c("@global[0]"), "node") or {}).remarks, "tt")
		eq("  开关关闭，节点、Socks 服务和负载均衡都已清空", tostring(api.uci_get_c("@global[0]", "enabled")) .. tostring(api.uci_get_c("K")) .. tostring(api.uci_get_c("H")) .. tostring(api.uci_get_c("a")) .. tostring(api.uci_get_c("s")), "0nilnilnilnil")
		clear_all(); eq("  再清空一次仍然保留", heads() .. (api.get_lost_node(api.uci_get_c("C"), "node") or {}).remarks, "(t) (t)t")
		update("g", sub("t")); eq("  重新订阅后没有原来的" .. name .. "，继续阻断", heads(), "(t) (t)")
	end
	world(nil, { g = GROUP }); update("g", sub("t")); local id = api.uci_get_c("C", "node"); clear_all(); eq("清空所有节点，订阅组设了前置", heads(), ("(%s) (%s)"):format(id, id))
	update("g", sub("t")); eq("  重新订阅后找回，前置已删除", heads(), "t<(p) t<(p)")
	world(); clear_all(); eq("清空所有节点，没有链式设置", heads(), "- -")
	for name, case in pairs({ ["分流节点"] = { "X", { X = X } }, ["负载均衡节点"] = { "G", { t = manual("t", { chain_proxy = "1", preproxy_node = "p" }) } }, ["Socks 服务"] = { "K", { t = manual("t", { chain_proxy = "1", preproxy_node = "p" }) } } }) do
		local target, extra = case[1], case[2]
		extra.C = { [".type"] = "acl_rule", enabled = "1", mode = "1", node = target }; extra["@global[0]"] = { [".type"] = "global", node = target }
		world(nil, extra); clear_all(); eq("清空所有节点，经" .. name .. "用到链式", heads(), ("(%s) (%s)"):format(target, target))
		if target ~= "K" then
			world(nil, extra); eq("  删除前提示", table.concat(api.get_blocked_by({ [target] = true }), ","):match("^[^,]*,[^,]*"), "代理节点,访问控制: C")
			delete(target); eq("  界面删除" .. name, heads(), ("(%s) (%s)"):format(target, target))
		end
	end
	for _, target in ipairs({ "s", "G", "K" }) do
		world(nil, { C = { [".type"] = "acl_rule", node = target }, ["@global[0]"] = { [".type"] = "global", node = target } }); clear_all(); eq("清空所有节点，" .. target .. " 没有用到链式", heads(), "- -")
	end
	-- 页面打开后节点已经删除，又在这个页面上删除一次
	world({ chain_proxy = "1", preproxy_node = "p" }); delete("t"); eq("删除带前置的节点", heads(), "(t) (t)"); delete("t"); eq("  重复删除时引用不变", heads(), "(t) (t)")
	world(nil, { ["@global[0]"] = { [".type"] = "global", node = "s" } }); delete("s"); eq("删除没有用到链式的分流节点", label(api.uci_get_c("@global[0]", "node")), "-")
	-- 分流节点和它间接用到的节点一起删除：不能因为分组和 Socks 服务的列表先改过，就当作没有用到
	world({ chain_proxy = "1", preproxy_node = "p" }, { X = { type = "Xray", protocol = "_shunt", remarks = "X", default_node = "G", R1 = "K" }, G = { type = "Xray", protocol = "_balancing", remarks = "G", balancing_node = { "t", "a" } },
		K = { [".type"] = "socks", enabled = "1", node = "a", port = "1081", enable_autoswitch = "1", autoswitch_backup_node = { "t" } }, ["@global[0]"] = { [".type"] = "global", node = "X" }, C = { [".type"] = "acl_rule", node = "X" } })
	for _, target in ipairs({ "G", "K" }) do
		api.uci_set_c("X", "default_node", target); local saved = H.dump(); delete("X,t"); eq("删除分流节点和它经 " .. target .. " 用到的节点", heads(), "(X) (X)"); H.load(saved)
	end
end

-- 服务端的出口节点：界面删除和清空所有节点时也要记下，订阅组改名后仍能找回
for name, lose in pairs({ ["界面删除"] = function() delete("t") end, ["清空所有节点"] = function() clear_all() end, ["清空订阅"] = function() clear("g") end }) do
	local saved, chained; api.uci_save_s = function() saved = true end
	world(nil, { V = { [".type"] = "server", type = "Xray", remarks = "V", outbound_node = "t" }, W = { [".type"] = "server", type = "Xray", remarks = "W" } }); lose()
	eq("服务端的出口节点" .. name, label(api.uci_get_c("V", "outbound_node")) .. (api.get_lost_node(api.uci_get_c("V"), "outbound_node") or {}).remarks .. tostring(saved) .. tostring(api.uci_get_c("W", "outbound_node_lost")), "(t)ttruenil")
	api.rename_group({ uci = api.uci, chain = function(_, config) chained = config end, foreach = function(_, t, fn) api.uci_foreach_c(t, fn) end, set = function(_, ...) return api.uci_set_c(...) end }, "G", "h")
	eq("  改名时一起保存服务端的配置", chained, "passwall_server")
	api.uci_set_c("g", "remark", "h"); update("h", manual("t", { group = "h", add_mode = "2" })); eq("  订阅组改名后找回", label(api.uci_get_c("V", "outbound_node")), "t")
end

-- Socks 服务或分组作链路的一跳时，它用到的节点也是链路的一部分：只跟随能确定的节点，找不到时服务保留引用并阻断，分组移除这个成员，都不换成别的
do
	local function near(name, port) return manual(name, { group = "g", add_mode = "2", address = "same.example.com", port = port }) end
	local X = { type = "Xray", protocol = "_shunt", remarks = "X", default_node = "a", default_proxy_tag = "K2", R1 = "a", R1_proxy_tag = "G2" }
	local function hops(extra)
		local t = { m = false, n = false, t = near("t", "1001"), v = near("v", "1002"), K2 = { [".type"] = "socks", enabled = "1", node = "t", port = "1082", autoswitch_backup_node = { "a", "t" } }, G2 = { type = "Xray", protocol = "_balancing", remarks = "G2", balancing_node = { "a", "t" }, fallback_node = "t" } }
		for k, v in pairs(extra) do t[k] = v end
		world(nil, t)
	end
	local function parts() return ("%s/%s %s/%s"):format(label(api.uci_get_c("K2", "node")), label(api.uci_get_c("K2", "autoswitch_backup_node")), label(api.uci_get_c("G2", "balancing_node")), label(api.uci_get_c("G2", "fallback_node"))) end
	local USES = { ["节点前置"] = { x = manual("x", { chain_proxy = "1", preproxy_node = "K2" }), y = manual("y", { chain_proxy = "1", preproxy_node = "G2" }) }, ["规则级前置"] = { X = X },
		["订阅组前置"] = { g = { [".type"] = "subscribe_list", remark = "g", chain_proxy = "1", preproxy_node = "K2" }, y = manual("y", { chain_proxy = "1", preproxy_node = "G2" }) },
		["经另一个分组"] = { G3 = { type = "Xray", protocol = "_balancing", remarks = "G3", balancing_node = { "K2", "a" }, fallback_node = "G2" }, y = manual("y", { chain_proxy = "1", preproxy_node = "G3" }) } }
	for use, extra in pairs(USES) do
		hops(extra); delete("t"); eq(use .. "：界面删除服务的节点", parts(), "(t)/{a} {a}/-")
		eq("  重新订阅后恢复", (function() update("g", near("v", "1002"), near("t", "1001")); return label(api.uci_get_c("K2", "node")):sub(1, 1) end)(), "t")
		hops(extra); clear("g"); eq(use .. "：清空订阅", parts(), "(t)/{a} {a}/-")
		if use ~= "订阅组前置" then
			hops(extra); update("g", near("v", "1002"), near("w", "1003")); eq(use .. "：更新后没有这个节点", parts(), "(t)/{a} {a}/-")
			eq("  写日志", has_log("【Socks 节点列表 [2]】原节点已不存在") and has_log("是链路中的一跳"), true)
			update("g", near("v", "1002"), near("t", "1009")); eq("  之后又有原节点", label(api.uci_get_c("K2", "node")), "t")
			hops(extra); update("g", near("v", "1002"), near("t", "1009")); eq(use .. "：换了端口仍跟随", parts(), "t/{a,t} {a,t}/t")
		end
		hops(extra); eq(use .. "：删除前提示", table.concat(api.get_blocked_by({ t = true }), ","):find("Socks 配置 [1082]", 1, true) ~= nil, true)
	end
	-- 后面接有落地节点的分组
	hops({ G2 = { type = "Xray", protocol = "_balancing", remarks = "G2", balancing_node = { "a", "t" }, fallback_node = "t", chain_proxy = "2", to_node = "p" } })
	update("g", near("v", "1002")); eq("接有落地节点的分组", label(api.uci_get_c("G2", "balancing_node")) .. "/" .. label(api.uci_get_c("G2", "fallback_node")), "{a}/-")
	-- 服务所用的分流节点
	hops({ K2 = { [".type"] = "socks", enabled = "1", node = "s", port = "1082" }, x = USES["节点前置"].x }); update("g", near("v", "1002"))
	eq("服务使用分流节点", label(api.uci_get_c("s", "default_node")) .. " " .. label(api.uci_get_c("s", "R1")), "(t) (t)")
	-- 页面打开后节点已经删除，又在这个页面上删除一次：保留的引用和记录不变
	hops(USES["节点前置"]); delete("t"); local first_deletion = H.dump()
	delete("t"); eq("重复删除同一个节点", H.encode(H.dump()), H.encode(first_deletion))
	-- 换成别的节点时，不换成会因这次删除而断开的
	local random, always_a = math.random, api.get_random_normal_node
	math.random, api.get_random_normal_node = function(from) return from end, get_random_normal_node
	for name, case in pairs({ ["还有其他节点"] = { { a = manual("a", { chain_proxy = "1", preproxy_node = "t" }) }, "p" }, ["没有其他节点"] = { { a = manual("a", { chain_proxy = "1", preproxy_node = "t" }), p = false, v = false }, "(t)" } }) do
		hops(case[1]); delete("t"); eq("没有用在链路里的服务换节点，" .. name, label(api.uci_get_c("K2", "node")) .. " " .. api.uci_get_c("K2", "enabled"), case[2] .. (case[2] == "p" and " 1" or " 0"))
	end
	math.random, api.get_random_normal_node = random, always_a
	-- 没有用在链路里的照官方行为
	hops({}); update("g", near("v", "1002")); eq("没有用在链路里：更新", parts(), "v/{a,v} {a,v}/v")
	hops({}); delete("t"); eq("没有用在链路里：界面删除", parts(), "a/{a} {a}/-")
	hops({}); eq("  删除前没有提示", table.concat(api.get_blocked_by({ t = true }), ","), "")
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

	-- 节点很多、地址都相同、备注全部改过：每一处引用都要跟上，不能因为备注的校验值碰巧相同而漏掉
	do
		local function links(suffix)
			local list = {}
			for i = 1, 800 do list[i] = N("节点" .. i .. suffix, "1", "k" .. i) end
			return unpack(list)
		end
		world(nil, { u = { type = "sing-box", protocol = "_urltest", remarks = "u", node_add_mode = "manual" }, g = { [".type"] = "subscribe_list", remark = "g", chain_proxy = "1", preproxy_node = "p" } })
		update("g", links(""))
		local members = {}
		api.uci_foreach_c("nodes", function(n) if n.group == "g" then members[#members + 1] = n[".name"] end end)
		api.uci_set_c("u", "urltest_node", members); update("g", links(" v2"))
		local count, list = 0, api.uci_get_c("u", "urltest_node")
		for _, id in ipairs(list) do if api.uci_get_c(id, "remarks"):match("%d+") == api.uci_get_c(id, "uuid"):match("%d+") then count = count + 1 end end
		eq("八百个节点全部改名", #members .. " " .. #list .. " " .. count, "800 800 800")
	end
	-- 更新后已经没有原节点，别的节点账户又相同：以后新出现的节点占用它的地址和端口，不能当成它改了备注
	load(ports); update("g", ports[2], ports[3]); update("g", ports[2], ports[3], N("丙", "1"))
	eq("下架以后新节点占用原来的端口", heads(), all_heads("丢失"))
	update("g", ports[2], ports[3], N("目标", "8")); eq("  原来的节点重新出现", heads(), all_heads("目标@same:8/k"))
	load(ports); update("g", ports[2], ports[3], N("丙", "5")); delete("丙"); clear("g"); update("g", ports[2], N("丙", "1"))
	eq("  其间清空过订阅", heads(), all_heads("丢失"))
	-- 账户只属于这个节点时，改了备注也能确定
	load(users); update("g", users[2], users[3]); update("g", users[2], users[3], N("新名", "1", "k1"))
	eq("下架以后换了备注重新出现", heads(), all_heads("新名@same:1/k1"))
	-- 清空以后只更新别的订阅，不影响以后按改过的备注找回
	load(ports); clear("g"); update("h", N("目标", "1", "k", nil, { group = "h" })); update("g", ports[2], ports[3], N("新名", "1"))
	eq("清空以后先更新了别的订阅", heads(), all_heads("新名@same:1/k"))
	-- 每处引用都有一份记录：更新多少次都不变长，节点很多的分组也不会太长
	load({ N("目标", "1", "k1"), N("甲", "1", "k2") })
	local length = {}
	for i = 1, 30 do update("g", N("甲 第" .. i .. "次", "1", "k2")); length[i] = #api.uci_get_c("m", "preproxy_node_lost") end
	eq("记录不会越来越长", length[30], length[1])
	local many = {}
	for i = 1, 600 do many[i] = N("节点" .. i, tostring(i)) end
	load({ N("目标", "1000") }); update("g", N("目标", "1000"), unpack(many)); clear("g")
	eq("  节点很多的分组", #api.uci_get_c("m", "preproxy_node_lost") < 500, true)
	update("g", N("新名", "1000")); eq("  备注换过", heads(), all_heads("丢失"))
	update("g", N("目标", "1000")); eq("  备注相同", heads(), all_heads("目标@same:1000/k"))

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

-- 地址校验必须对整个字符串进行，不能只看其中一段。datatypes 与 LuCI 一致：接受前缀长度，只读取前 93 个字符
local DATATYPES = {}
function DATATYPES.ip4addr(s)
	local a, b, c, d, bits = s:sub(1, 93):match("^(%d+)%.(%d+)%.(%d+)%.(%d+)/?(%d*)$")
	return a ~= nil and math.max(a, b, c, d) < 256 and tonumber(bits ~= "" and bits or 0) <= 32
end
function DATATYPES.ip6addr(s)
	local ip, bits = s:sub(1, 93):match("^([%x:%.]+)/?(%d*)$")
	return ip ~= nil and (ip:find("::", 1, true) or select(2, ip:gsub(":", "")) == 7) and tonumber(bits ~= "" and bits or 0) <= 128
end
function DATATYPES.ipaddr(s) return DATATYPES.ip4addr(s) or DATATYPES.ip6addr(s) end
function DATATYPES.port(s) return tonumber(s) ~= nil and tonumber(s) <= 65535 end
function DATATYPES.hostname(s)
	return #s < 254 and (s:match("^[a-zA-Z_]+$") or s:match("^[a-zA-Z0-9_][a-zA-Z0-9_%-%.]*[a-zA-Z0-9]$") and s:match("[^0-9%.]")) ~= nil
end
f = assert(io.open("luci-app-passwall/luasrc/passwall/api.lua"))
local real = setmetatable({ trim = api.trim, datatypes = DATATYPES }, { __index = _G })
setfenv(assert(loadstring(part(f:read("*a"), "-- 去掉包着整个地址的方括号", "\nfunction is_mac("))), real)()
f:close()
for _, v in ipairs({ "192.0.2.1", " 192.0.2.1 ", "192.0.2.0/24", "2001:db8::1", "[2001:DB8::1]", "::ffff:192.0.2.1" }) do eq("是地址：" .. v, tostring(real.is_ip(v) ~= false), "true") end
for _, v in ipairs({ "$(id)[::1]", "[::1]$(id)", "x[2001:db8::1]y", "[::1", "", "example.com", "192.0.2.1/" .. ("0"):rep(81) .. "24$(id)", "[2001:db8::1/" .. ("0"):rep(78) .. "64]$(id)" }) do
	eq("不是地址：" .. v, tostring(real.is_ip(v)) .. tostring(real.is_ipv6(v)) .. real.get_ipv6_only(v) .. real.get_ipv6_full(v), "falsefalse")
end
eq("带端口的 IPv6 地址", tostring(real.is_ipv6addrport("[2001:db8::1]:443")) .. tostring(real.is_ipv6addrport("x[2001:db8::1]:443")), "truefalse")
-- 域名以 10.、fd 开头时不是本地地址，否则远程 DNS 会直连
for _, v in ipairs({ "10.0.0.1", "tcp://10.0.0.1:53", "10.0.0.1#53", "https://10.0.0.1/dns-query,192.0.2.1", "tcp://10.0.0.1:53,192.0.2.1", "172.16.0.1", "192.168.1.1:5353", "::1", "fd00::1", "fd00::1#53", "[fd00::1]", "tcp://[fe80::1]:53" }) do
	eq("本地地址：" .. v, not real.is_local_ip(v), false)
end
for _, v in ipairs({ "10.example.com", "fd.example.com", "fc2.example.com", "https://feb.example.com/dns-query", "https://fd.example.com/dns-query,192.0.2.1", "127.example.com:853", "192.0.2.1", "2001:db8::1" }) do
	eq("不是本地地址：" .. v, not real.is_local_ip(v), true)
end

-- 运行整个 subscribe.lua。下载由真实的 shell 拆分参数后从 feed 取内容；配置的提交和撤销与真实流程一样，未提交的改动另外比较
local function parse_json(text)
	-- 与真实的 luci.jsonc 一致：没有内容时报错，以数字开头时只读到数字为止
	assert(type(text) == "string", "string expected")
	local number = text:match("^%d+")
	if number then return #number < #text and tonumber(number) or nil end
	local at = 1
	local function skip() at = text:find("[^%s]", at) or #text + 1 end
	local value
	local function list(close, item)
		local t = {}
		at = at + 1; skip()
		if text:sub(at, at) == close then at = at + 1; return t end
		while true do
			item(t); skip()
			local c = text:sub(at, at); at = at + 1
			if c == close then return t elseif c ~= "," then error("json") end
			skip()
		end
	end
	local function str()
		local out = {}
		at = at + 1
		while true do
			local c = text:sub(at, at)
			if c == "" then error("json") elseif c == '"' then at = at + 1; return table.concat(out) end
			if c == "\\" then
				local e = text:sub(at + 1, at + 1)
				if e == "u" then
					out[#out + 1], at = string.char(tonumber(text:sub(at + 2, at + 5), 16)), at + 6
				else
					out[#out + 1], at = ({ n = "\n", r = "\r", t = "\t" })[e] or e, at + 2
				end
			else
				out[#out + 1], at = c, at + 1
			end
		end
	end
	function value()
		skip()
		local c = text:sub(at, at)
		if c == "{" then return list("}", function(t) local k = str(); skip(); at = at + 1; t[k] = value() end) end
		if c == "[" then return list("]", function(t) t[#t + 1] = value() end) end
		if c == '"' then return str() end
		local word = text:match("^[%w%.%+%-]+", at) or error("json")
		at = at + #word
		if word == "true" then return true elseif word == "false" then return false elseif word == "null" then return nil end
		return tonumber(word) or error("json")
	end
	local ok, result = pcall(function() local v = value(); skip(); if at <= #text then error("json") end; return v end)
	if ok then return result end
end
local b64, unb64 = H.b64, H.unb64
local function start(args, o)
	o = o or {}
	local R = { commands = {}, reverted = {}, files = o.files or {}, saved = H.dump(), curl = {} }
	local cursor, undo = api.uci, {}
	local function replace(t, values) for k, v in pairs(values) do undo[#undo + 1] = { t, k, rawget(t, k) }; t[k] = v end end
	local function revert(_, config) R.reverted[#R.reverted + 1] = config; H.load(R.saved); return not o.no_revert end
	local function commit() R.saved = H.dump() end
	local writes, section, set = 0, cursor.section, cursor.set
	local function checked(write)
		return function(...)
			writes = writes + 1
			if writes == o.fail then
				if o.reject then return false end
				error("写入出错", 0)
			end
			write(...)
			return true
		end
	end
	R.writes = function() return writes end
	local function remove(...) for _, path in ipairs({ ... }) do R.files[path:gsub("^'(.*)'$", "%1")] = nil end end
	replace(cursor, { revert = revert, section = checked(section), set = checked(set) })
	replace(require "luci.jsonc", { parse = parse_json })
	replace(require "luci.util", { shellquote = function(s) return "'" .. s:gsub("'", "'\\''") .. "'" end })
	replace(api.nixio, { bin = { b64encode = b64, b64decode = unb64 }, open_flags = function() end,
		open = function() return { lock = function() return true end, read = function() end, write = function() end, seek = function() end, close = function() end } end })
	replace(api.fs, { access = function(path) return R.files[path] ~= nil end, readfile = function(path) return R.files[path] end, unlink = function(path) R.files[path] = nil end,
		writefile = function(path, text) R.files[path] = text; return #text end, stat = function(path) return R.files[path] and "reg" end })
	replace(api, { is_ip = real.is_ip, is_ipv6 = real.is_ipv6, get_ipv6_full = real.get_ipv6_full, get_ipv6_only = real.get_ipv6_only })
	replace(api.datatypes, DATATYPES)
	replace(api, { uci_save_c = commit, uci_save_s = function() commit(); R.server = true end, remove = remove, finded_com = function(name) return name ~= o.missing and "/usr/bin/" .. name or nil end, is_finded = function() return true end,
		get_version = function() return o.version or "26.12.31-1" end, md5_string = function(text) return "md5" .. #text .. text:sub(-40) end, exec_call = function(cmd)
			local f = io.popen("curl() { for a; do printf '%s\\n' \"$a\"; done; }; " .. cmd)
			local list, file = {}, nil
			for line in f:lines() do if list[#list] == "-o" then file = line end; list[#list + 1] = line end
			f:close()
			R.curl[#R.curl + 1] = list
			local feed = o.feed and o.feed[list[#list]]
			if type(feed) == "function" then feed = feed() end
			if not feed then return 22, "\n404" end
			R.files[file] = feed
			return 0, (o.headers or "HTTP/1.1 200 OK") .. "\r\n\r\n200"
		end })
	local env = setmetatable({ arg = args }, { __index = _G })
	env.luci = { sys = { call = function(cmd) R.commands[#R.commands + 1] = cmd; return 0 end, exec = function() return "" end } }
	env.os = setmetatable({ exit = function(code) error("exit " .. code, 0) end }, { __index = os })
	env.io = { open = function(path) local text = R.files[path]; return text and { read = function() return text end, close = function() end } end }
	env.loadfile = function(path) return setfenv(assert(loadfile("luci-app-passwall/root" .. path)), env) end
	H.logs = {}
	local ok, err = pcall(setfenv(assert(loadstring(src:gsub("^#![^\n]*", "--"))), env))
	for i = #undo, 1, -1 do undo[i][1][undo[i][2]] = undo[i][3] end
	R.ok, R.error = ok, err
	R.clean = H.encode(H.dump()) == H.encode(R.saved)
	R.restart = (R.commands[#R.commands] or ""):find("passwall restart", 1, true) ~= nil
	return R
end
local UUID = "11111111-1111-1111-1111-111111111111"
local function vmess(name, extra)
	local t = { v = "2", ps = name, add = "n" .. name:gsub(".", function(c) return ("%02x"):format(c:byte()) end) .. ".example.com", port = "443", id = UUID, aid = "0", net = "tcp", type = "none", host = "", path = "", tls = "" }
	for k, v in pairs(extra or {}) do t[k] = v end
	return "vmess://" .. b64(H.encode(t))
end
local function links(...) return b64(table.concat({ ... }, "\n")) end
local function named(name) local found; api.uci_foreach_c("nodes", function(n) if n.remarks == name then found = n end end) return found end
local function names()
	local list = {}
	api.uci_foreach_c("nodes", function(n) if n.add_mode == "2" then list[#list + 1] = tostring(n.remarks) end end)
	table.sort(list)
	return table.concat(list, ",")
end
-- 两个机场；主节点带有订阅组写入的前置，服务端也用到其中一个节点
local function airports(extra)
	local t = { p = manual("p"), A = { [".type"] = "subscribe_list", remark = "机场A", url = "https://a.example.com/sub" }, B = { [".type"] = "subscribe_list", remark = "机场B", url = "https://b.example.com/sub" },
		["@global[0]"] = { [".type"] = "global" }, ["@global_subscribe[0]"] = { [".type"] = "global_subscribe", ss_type = "sing-box", hysteria2_type = "hysteria2" }, V = { [".type"] = "server", remarks = "V" } }
	for id, values in pairs(extra or {}) do t[id] = t[id] or {}; for k, v in pairs(values) do t[id][k] = v end end
	H.load(t)
	local R = start({ "start", "all", "manual" }, { feed = { ["https://a.example.com/sub"] = links(vmess("甲"), vmess("乙")), ["https://b.example.com/sub"] = links(vmess("丙")) } })
	api.uci_set_c("@global[0]", "node", named("甲")[".name"]); api.uci_set_c("V", "outbound_node", named("丙")[".name"])
	return R
end
local function subscribe(a, o)
	o = o or {}
	o.feed = { ["https://a.example.com/sub"] = a, ["https://b.example.com/sub"] = o.b or links(vmess("丙"), vmess("丁")) }
	return start({ "start", o.ids or "all", o.mode or "manual" }, o)
end
local function main_node() return api.uci_get_c(api.uci_get_c("@global[0]", "node") or "", "remarks") or "悬空" end

do
	local R = airports()
	eq("完整运行一次订阅", names() .. " " .. tostring(R.ok) .. " " .. tostring(R.clean) .. " " .. tostring(R.restart), "丙,乙,甲 true true true")

	-- 内容异常的节点单独跳过，不影响同一订阅里的其他节点和别的订阅组，也不留下没有提交的改动
	for name, extra in pairs({ ["tfo 为 true"] = { tfo = true }, ["tfo 为 false"] = { tfo = false }, ["host 为 false"] = { host = false }, ["aid 为 true"] = { aid = true }, ["sni 为 true"] = { sni = true, tls = "tls" }, ["add 为 true"] = { add = true },
		["port 为 true"] = { port = true }, ["fp 为 true"] = { fp = true, tls = "tls" }, ["scy 为 true"] = { scy = true }, ["ps 为 true"] = { ps = true }, ["ps 为数组"] = { ps = { "x", "y" } }, ["ps 为对象"] = { ps = { a = "b" } }, ["id 为数组"] = { id = { "x" } }, ["id 为 false"] = { id = false },
		["host 为数组"] = { host = { "a", true }, net = "ws" }, ["path 为对象"] = { path = { a = { b = "c" } }, net = "ws" }, ["alpn 为数组"] = { alpn = { "h2" }, tls = "tls" }, ["port 为小数"] = { port = 443.5 }, ["port 过大"] = { port = 70000 }, ["port 为 0"] = { port = 0 }, ["port 含命令"] = { port = "443;reboot" },
		["port 换行"] = { port = "443\n80" }, ["ps 换行"] = { ps = "坏\nx.address='192.0.2.9'" }, ["host 换行"] = { host = "a\n=acl_rule", net = "ws" }, ["地址含命令"] = { add = "$(id)[::1]" }, ["地址为网段"] = { add = "192.0.2.0/24" }, ["sni 含命令"] = { sni = "a$(id)", tls = "tls" } }) do
		airports()
		local R = subscribe(links(vmess("甲"), vmess("坏", extra), vmess("戊")))
		local others = names():gsub("坏[^,]*,", ""):gsub("443[^,]*,", ""):gsub("true:443,", "")
		eq("字段异常：" .. name, tostring(R.ok) .. " " .. main_node() .. " 未提交=" .. tostring(not R.clean) .. " 中断=" .. tostring(has_log("订阅过程中发生错误")), "true 甲 未提交=false 中断=false")
		eq("  其他节点照常更新", tostring(named("戊") ~= nil) .. tostring(named("丁") ~= nil) .. tostring(named("乙")), "truetruenil")
		api.uci_foreach_c("nodes", function(n)
			for k, v in pairs(n) do
				for _, item in ipairs(type(v) == "table" and v or { v }) do
					if type(item) ~= "string" or item:find("%c") or (k == "address" or k == "port" or k == "tls_serverName") and item:find("[;$(/]") then eq("  写入的内容合法：" .. k, tostring(item), "") end
				end
			end
		end)
	end
	-- 写法不同但内容正常的照样导入
	for name, t in pairs({ ["端口为数字"] = { { port = 8443 }, "port", "8443" }, ["端口前后有空格"] = { { port = " 8443 " }, "port", "8443" }, ["没有开启 tfo"] = { { tfo = false }, "tcp_fast_open", nil }, ["开启 tfo"] = { { tfo = true }, "tcp_fast_open", "1" },
		["地址末尾有换行"] = { { add = " 192.0.2.9\n" }, "address", "192.0.2.9" }, ["IPv6 地址"] = { { add = "2001:db8::1" }, "address", "2001:db8::1" }, ["多行的 ECH"] = { { tls = "tls", ech = "-----BEGIN ECH CONFIGS-----\r\nAEX+\n-----END ECH CONFIGS-----\n" }, "ech_config", "-----BEGIN ECH CONFIGS-----\\nAEX+\\n-----END ECH CONFIGS-----" } }) do
		airports(); subscribe(links(vmess("甲"), vmess("好", t[1]))); eq(name, tostring((named("好") or {})[t[2]]), tostring(t[3]))
	end

	-- 写入途中出错：两份配置都撤销，不留下半成品，也不重启
	local function change(o) o.b = links(vmess("丁")); return subscribe(links(vmess("甲"), vmess("戊")), o) end
	airports(); local writes = change({}).writes()
	eq("更新时的写入次数", writes > 5, true)
	for _, reject in ipairs({ false, true }) do
		for i = 1, writes do
			airports()
			local before = H.encode(H.dump())
			local R = change({ fail = i, reject = reject })
			eq(("第 %d 次写入%s"):format(i, reject and "被拒绝" or "出错"), ("%s %s 撤销=%s 重启=%s 服务端=%s"):format(tostring(R.ok), tostring(H.encode(H.dump()) == before), R.reverted[2] or "", tostring(R.restart), tostring(R.server)),
				("true true 撤销=passwall 重启=false 服务端=nil"))
			eq("  写日志", has_log("订阅过程中发生错误"), true)
			if i == writes then eq("  服务端的改动也撤销", R.reverted[3], "passwall_server") end
		end
	end
	airports(); R = change({ fail = 1, no_revert = true })
	eq("ubus 不可用时用命令行撤销", R.commands[#R.commands], "uci -q revert passwall")
	airports(); local R = subscribe(links(vmess("甲")), { b = links(vmess("己")) })
	eq("服务端的改动在节点之后提交", tostring(R.server) .. " " .. tostring(api.get_lost_node(api.uci_get_c("V"), "outbound_node") ~= nil), "true true")

	-- ssd：内容无效、缺少字段，或只是节点名里有 ssd://，都不影响其他节点和订阅组
	local function ssd(t) return "ssd://" .. b64(type(t) == "table" and H.encode(t) or t) end
	local function airport(extra) local t = { airport = "别的名字", port = 8388, encryption = "aes-128-gcm", password = "pw", servers = { { server = "s1.example.com", remarks = "甲" }, { server = "s2.example.com", remarks = "乙", port = 8389 } } }; for k, v in pairs(extra or {}) do t[k] = v end return t end
	for name, t in pairs({ ["内容无效"] = { ssd("not json"), "丁,丙,乙,甲" }, ["没有服务器"] = { ssd({ airport = "x", port = 1 }), "丁,丙,乙,甲" }, ["服务器不是列表"] = { ssd({ airport = "x", servers = "y" }), "丁,丙,乙,甲" },
		["其中一项无效"] = { ssd(airport({ servers = { "x", { server = true, remarks = "坏" }, { server = "s1.example.com", remarks = "甲" } } })), "丁,丙,甲" }, ["分行"] = { (ssd(airport()):gsub(("."):rep(40), "%0\n")), "丁,丙,乙,甲" },
		["节点名里有 ssd://"] = { links("trojan://pw@a.example.com:443#ssd://x", vmess("甲")), "ssd://x,丁,丙,甲" }, ["与其他链接混在一起"] = { links(vmess("戊"), ssd(airport())), "丁,丙,乙,戊,甲" } }) do
		airports(); local R = subscribe(t[1]); eq("ssd：" .. name, names() .. " " .. tostring(has_log("订阅过程中发生错误")) .. tostring(R.clean), t[2] .. " falsetrue")
	end
	for core, want in pairs({ ["sing-box"] = "aes-128-gcm/1/obfs-local", ["xray"] = "aes-128-gcm/nil/nil", ["shadowsocks-rust"] = "aes-128-gcm/1/obfs-local" }) do
		airports({ ["@global_subscribe[0]"] = { ss_type = core } })
		subscribe(ssd(airport({ servers = { { server = "s1.example.com", remarks = "甲", plugin = "simple-obfs", plugin_options = "obfs=http;obfs-host=o.example.com" } } })))
		local n = named("甲")
		eq("ssd 的插件：" .. core, table.concat({ tostring(n.method), tostring(n.plugin_enabled), tostring(n.plugin) }, "/") .. " " .. tostring(n.tcp_guise or n.plugin_opts), want .. " " .. (core == "xray" and "http" or "obfs=http;obfs-host=o.example.com"))
	end
	-- 分组固定为订阅组的备注，多次更新不会越来越多，也能清空
	airports(); for _ = 1, 3 do subscribe(ssd(airport())) end
	eq("ssd 连续更新", names() .. " " .. named("甲").group, "丁,丙,乙,甲 机场A")
	start({ "truncate", "机场A" }); eq("  清空该组", names(), "丁,丙")

	-- 插件由 sslocal 以 root 运行，订阅只能指定常见的插件
	airports({ ["@global_subscribe[0]"] = { ss_type = "shadowsocks-rust" } })
	local function ss(name, plugin) return "ss://" .. b64("aes-128-gcm:pw") .. "@s.example.com:8388/?plugin=" .. api.UrlEncode(plugin) .. "#" .. name end
	subscribe(links(ss("一", "reboot"), ss("二", "v2ray-plugin;tls;host=o.example.com"), ss("三", "$(id);x"), ss("四", "/tmp/x;y"), ss("五", "xray-plugin;mode=grpc"), ss("六", "simple-obfs;obfs=http;obfs-host=o.example.com")))
	eq("订阅指定的插件", names(), "丁,丙,二,五,六"); eq("  写日志", has_log("reboot"), true)

	-- hysteria2 在地址里写多个端口
	for port, want in pairs({ ["443"] = "443 nil", ["443,5000-6000"] = "443 5000-6000", ["5000-6000"] = "5000 5000-6000", ["5000-6000,7000"] = "5000 5000-6000,7000", ["443,8443"] = "443 8443" }) do
		airports(); subscribe(links(("hysteria2://pw@h.example.com:%s/?sni=s.example.com#目标"):format(port)))
		local n = named("目标"); eq("hysteria2 端口 " .. port, n.port .. " " .. tostring(n.hysteria2_hop), want)
	end
	airports({ ["@global_subscribe[0]"] = { hysteria2_type = "sing-box" } }); subscribe(links("hysteria2://pw@h.example.com:443,8443/?sni=s.example.com#目标", "hysteria2://pw@h.example.com:443?mport=x;reboot#坏", "hysteria2://pw@h.example.com:443?mport=5000-99999#坏"))
	eq("sing-box 只认端口范围", tostring(named("目标").hysteria2_hop), "8443-8443"); eq("端口跳跃内容不合法", named("坏"), nil)
	airports(); subscribe(links("hysteria2://pw@h.example.com:443,5000-6000/?mport=7000-8000#目标")); eq("两种写法都有", named("目标").hysteria2_hop, "5000-6000,7000-8000")

	local function fields(name, ...)
		local node, list = named(name), {}
		for i, key in ipairs({ ... }) do
			local value = node and node[key]
			list[i] = type(value) == "table" and table.concat(value, ",") or tostring(value)
		end
		return node and table.concat(list, " ") or "没有导入"
	end
	-- 小火箭格式的 VMess：vmess://Base64(加密方式:UUID@地址:端口)?参数
	local function rocket(params, head) return "vmess://" .. (head or b64("auto:" .. UUID .. "@v.example.com:8443")) .. "?remarks=目标" .. params end
	local TLS, HOST = "&tls=1&peer=s.example.com", api.UrlEncode('{"Host":"h.example.com"}')
	for core, tcp in pairs({ xray = "raw", ["sing-box"] = "tcp" }) do
		for name, t in pairs({
			["没有 obfsParam"] = { TLS, tcp .. " nil nil 1 s.example.com" }, ["没有其他参数"] = { "", tcp .. " nil nil 0 nil" },
			["obfs=none"] = { "&obfs=none" .. TLS, tcp .. " nil nil 1 s.example.com" }, ["obfs=none，其余为空"] = { "&obfs=none&obfsParam=&path=" .. TLS, tcp .. " nil nil 1 s.example.com" }, ["obfs 为空"] = { "&obfs=&obfsParam=" .. TLS, tcp .. " nil nil 1 s.example.com" },
			["WebSocket"] = { "&obfs=websocket&obfsParam=h.example.com&path=/a" .. TLS, "ws h.example.com /a 1 s.example.com" }, ["WebSocket 没有 obfsParam"] = { "&obfs=websocket&path=/a" .. TLS, "ws nil /a 1 s.example.com" },
			["obfsParam 为 JSON"] = { "&obfs=websocket&obfsParam=" .. HOST .. "&path=/a" .. TLS, "ws h.example.com /a 1 s.example.com" }, ["obfsParam 以数字开头"] = { "&obfs=websocket&obfsParam=163.example.com&path=/a" .. TLS, "ws 163.example.com /a 1 s.example.com" },
			["路径里有 ?"] = { "&obfs=websocket&obfsParam=h.example.com&path=/a?ed=2048" .. TLS, "ws h.example.com /a?ed=2048 1 s.example.com" }, ["路径为 /?"] = { "&obfs=websocket&path=/?ed=2048" .. TLS, "ws nil /?ed=2048 1 s.example.com" },
		}) do
			airports({ ["@global_subscribe[0]"] = { vmess_type = core } }); subscribe(links(rocket(t[1])))
			eq("小火箭 VMess " .. core .. "：" .. name, fields("目标", "transport", "ws_host", "ws_path", "tls", "tls_serverName"), t[2])
		end
		airports({ ["@global_subscribe[0]"] = { vmess_type = core } }); subscribe(links(rocket("&obfs=http&obfsParam=h.example.com&path=/a")))
		eq("小火箭 VMess " .. core .. "：HTTP", fields("目标", "transport", "tcp_guise_http_host", "tcp_guise_http_path", "http_host", "http_path"), core == "xray" and "raw h.example.com /a nil nil" or "http nil nil h.example.com /a")
		-- 传输方式和加密写在 type、network、security 里的是别的格式，不能去掉这些设置后导入
		local broken = '{"ps":"目标","add":"v.example.com","port":"443","id":"' .. UUID .. '","net":"ws","path":"/?ed=2048",'
		for name, link in pairs({ ["type 和 security"] = rocket("&type=ws&path=/a&security=tls", UUID .. "@v.example.com:443"), ["network"] = rocket("&network=ws&wsPath=/a&tls=1"), ["不完整的 JSON"] = "vmess://" .. b64(broken) }) do
			airports({ ["@global_subscribe[0]"] = { vmess_type = core } }); subscribe(links(vmess("甲"), link))
			eq("其他格式的 VMess " .. core .. "：" .. name, names() .. " " .. tostring(has_log("URI 格式无法解析")), "丁,丙,甲 true")
		end
		-- mKCP 的伪装和种子要一起导入；sing-box 不支持 mKCP，不能当成 TCP
		for _, net in ipairs({ "kcp", "mkcp" }) do
			airports({ ["@global_subscribe[0]"] = { vmess_type = core } }); subscribe(links(vmess("甲"), vmess("目标", { net = net, type = "srtp", seed = "x" })))
			eq("VMess " .. core .. " " .. net, fields("目标", "transport", "mkcp_guise", "mkcp_seed"), core == "xray" and "mkcp srtp x" or "没有导入")
		end
		-- 一个节点的传输方式 Xray 不认识，就会使同一配置里的节点都不能用；sing-box 会忽略它，当成 TCP
		local ss = "ss://" .. b64("aes-256-gcm:pw") .. "@h.example.com:443?security=tls&type=%s&host=x.example.com&path=/a#目标"
		for scheme, link in pairs({ vless = "vless://" .. UUID .. "@h.example.com:443?security=tls&type=%s#目标", trojan = "trojan://pw@h.example.com:443?type=%s#目标", ss = ss, vmess = "" }) do
			for _, t in ipairs({ "quic", "mkcp", "ws" }) do
				airports({ ["@global_subscribe[0]"] = { [scheme .. "_type"] = core } }); subscribe(links(vmess("甲"), scheme == "vmess" and vmess("目标", { net = t }) or link:format(t)))
				-- sing-box 不支持 mKCP：vless 改用 Xray，vmess、trojan 跳过。Shadowsocks 的传输方式只有 Xray 支持
				local kind = (core == "xray" or t == "mkcp" or scheme == "ss") and "Xray" or "sing-box"
				local skipped = kind == "Xray" and t == "quic" or core == "sing-box" and t == "mkcp" and (scheme == "trojan" or scheme == "vmess")
				eq(scheme .. " " .. core .. " 传输方式 " .. t, fields("目标", "type", "transport"), skipped and "没有导入" or kind .. " " .. t)
				eq("  其他节点和日志", names():gsub(",目标$", "") .. " " .. tostring(has_log("目标 ，原因： 字段 transport=quic 的内容无效。")), "丁,丙,甲 " .. tostring(kind == "Xray" and t == "quic"))
			end
			-- 没有写明（配置里没有这一项）或写成 none 的就是普通 TCP
			for _, t in ipairs({ "", "none" }) do
				airports({ ["@global_subscribe[0]"] = { [scheme .. "_type"] = core } }); subscribe(links(vmess("甲"), scheme == "vmess" and vmess("目标", { net = t }) or link:format(t)))
				local transport, want = fields("目标", "transport"), scheme == "ss" and "raw" or tcp
				eq(scheme .. " " .. core .. " 传输方式为“" .. t .. "”", transport == "nil" and t == "" and want or transport, want)
			end
		end
		airports({ ["@global_subscribe[0]"] = { ss_type = core } }); subscribe(links(ss:format("httpupgrade")))
		eq("ss " .. core .. " 的 HTTPUpgrade", fields("目标", "transport", "httpupgrade_host", "httpupgrade_path"), "httpupgrade x.example.com /a")
	end

	-- Shadowsocks 的传输方式、伪装、TLS 和 FinalMask 只有 Xray 支持。选用其他程序时改用 Xray，没有安装就说明原因，不能导入成连不上的节点
	for _, core in ipairs({ "shadowsocks-rust", "sing-box", "xray" }) do
		local own = ({ ["shadowsocks-rust"] = "SS-Rust", ["sing-box"] = "sing-box", xray = "Xray" })[core]
		local function ss(query, missing)
			airports({ ["@global_subscribe[0]"] = { ss_type = core } })
			subscribe(links(vmess("甲"), "ss://" .. b64("aes-256-gcm:pw") .. "@h.example.com:443" .. query .. "#目标"), { missing = missing })
		end
		for _, query in ipairs({ "", "?type=tcp", "?type=", "?type=none", "?type=RAW&headerType=none&security=none", "?headerType=none", "?fm=", "?plugin=", "?plugin=none&type=tcp" }) do
			ss(query); eq("SS " .. core .. " 普通链接 " .. query, fields("目标", "type", "tcp_guise", "plugin"):gsub(" none", " nil"), own .. " nil nil")
		end
		for query, want in pairs({ ["type=WS&host=a.example.com&path=/a"] = { "ws", "nil nil a.example.com", "ws" }, ["type=tcp&headerType=http&host=a.example.com"] = { "raw", "nil http nil", "http" }, ["type=kcp&headerType=srtp"] = { "mkcp", "nil nil nil", "mkcp" },
			["type=tcp&security=tls&sni=a.example.com"] = { "raw", "a.example.com none nil", "tls" }, ["security=tls&sni=a.example.com"] = { "raw", "a.example.com none nil", "tls" }, ["fm=%7B%7D"] = { "raw", "nil none nil", "finalmask" } }) do
			ss("?" .. query); eq("SS " .. core .. " 改用 Xray " .. query, fields("目标", "type", "transport", "tls_serverName", "tcp_guise", "ws_host"), "Xray " .. want[1] .. " " .. want[2])
			if core ~= "xray" then
				ss("?" .. query, "xray"); eq("  没有安装 Xray", fields("目标", "type") .. " " .. tostring(has_log("请更换 Xray 以支持 " .. want[3] .. " 传输方式")), "没有导入 true")
			end
		end
		ss("?type=tcp&udp=1"); eq("  UDP over TCP", fields("目标", "type", "uot"), own .. " 1")
		ss("?type=h2&host=a.example.com&path=/a"); eq("  HTTP/2", fields("目标", "type", "transport", "xhttp_mode", "xhttp_host", "xhttp_path"), "Xray xhttp stream-one a.example.com /a")
		ss("?type=kcp&headerType=srtp&seed=x"); eq("  mKCP", fields("目标", "type", "transport", "mkcp_guise", "mkcp_seed"), "Xray mkcp srtp x")
		ss("?fm=%7B%7D"); eq("  FinalMask 的内容", fields("目标", "use_finalmask", "finalmask"), "1 " .. b64("{}"))
		-- 有插件时传输方式由插件处理，仍用原来的程序
		ss("?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Da.example.com&type=ws"); eq("SS " .. core .. " 有插件", fields("目标", "type", "plugin_enabled", "plugin"), core == "xray" and "没有导入" or own .. " 1 v2ray-plugin")
		for _, obfs in ipairs({ "http", "tls" }) do
			ss("?plugin=obfs-local%3Bobfs%3D" .. obfs .. "%3Bobfs-host%3Da.example.com&type=tcp")
			eq("  有插件又写了 type=tcp，obfs=" .. obfs, fields("目标", "type", "plugin", "tcp_guise", "tls"), core == "xray" and (obfs == "http" and "Xray nil http nil" or "Xray nil nil 1") or own .. " obfs-local nil nil")
		end
	end

	-- ECH 的内容里有 +，写不写成 %2B 都要保留
	for scheme, params in pairs({ tuic = "alpn=h3&sni=s.example.com", hysteria = "auth=x&peer=s.example.com", hysteria2 = "sni=s.example.com" }) do
		local auth = scheme == "tuic" and UUID .. ":pw@" or scheme == "hysteria2" and "pw@" or ""
		for _, ech in ipairs({ "AEX+DQ/B", "AEX%2BDQ%2FB" }) do
			airports(); subscribe(links(("%s://%sh.example.com:443?%s&ech=%s#目标"):format(scheme, auth, params, ech))); eq(scheme .. " 的 ech", fields("目标", "ech", "ech_config"), "1 AEX+DQ/B")
		end
		airports(); subscribe(links(("%s://%sh.example.com:443?%s&ech=#目标"):format(scheme, auth, params))); eq("  没有设置 ech", fields("目标", "ech", "ech_config"), "nil nil")
		-- Clash 订阅里的同一项
		package.loaded.lyaml = { load = parse_json }
		local clash = { name = "目标", type = scheme, server = "h.example.com", port = "443", uuid = UUID, password = "pw", sni = "s.example.com" }
		clash["ech-opts"] = { enable = true, config = "AEX+DQ/B" }
		airports(); subscribe(H.encode({ proxies = { clash } })); eq("  Clash 的 ech-opts", fields("目标", "ech", "ech_config"), "1 AEX+DQ/B")
		clash["ech-opts"] = { enable = false, config = "AEX+DQ/B" }
		airports(); subscribe(H.encode({ proxies = { clash } })); eq("  Clash 没有启用", fields("目标", "ech", "ech_config"), "nil nil")
		package.loaded.lyaml = nil
	end

	-- 流量信息的响应头不区分大小写；每个订阅只看自己的响应头
	for _, name in ipairs({ "subscription-userinfo", "Subscription-Userinfo", "SUBSCRIPTION-USERINFO" }) do
		airports(); subscribe(links(vmess("甲")), { headers = "HTTP/1.1 200 OK\r\n" .. name .. ": upload=0; download=0; total=1073741824; expire=1798675200" })
		eq("响应头 " .. name, api.uci_get_c("A", "rem_traffic"), "1.00GB")
	end

	-- 取不到版本号、编号不存在时，其他订阅照常更新；地址、用户代理按原样交给 curl
	for _, version in ipairs({ "", "26.12.31-1" }) do
		airports(); local R = subscribe(links(vmess("戊")), { version = version })
		eq("插件版本号为“" .. version .. "”", names() .. " " .. table.concat(R.curl[1], " "):match("%-%-user%-agent (%S+)"), "丁,丙,戊 passwall" .. (version ~= "" and "/26.12.31" or ""))
	end
	airports(); subscribe(links(vmess("戊")), { ids = "gone,A" }); eq("编号不存在", names() .. tostring(has_log("gone")), "丙,戊true")
	airports(); R = subscribe(links(vmess("戊")), { b = function() api.uci_del_c("B"); return links(vmess("丁")) end })
	eq("下载期间删除了订阅", names() .. " " .. tostring(api.uci_get_c("B")) .. " " .. tostring(has_log("订阅过程中发生错误")), "丙,戊 nil false")

	-- 下载期间在页面上改过的选择，以改过的为准
	local places = { { "@global[0]", "node" }, { "s", "default_node" }, { "k", "node" }, { "c", "node" }, { "V", "outbound_node" } }
	local function choose(name) for _, v in ipairs(places) do api.uci_set_c(v[1], v[2], named(name)[".name"]) end end
	airports({ s = { type = "Xray", protocol = "_shunt", remarks = "s" }, k = { [".type"] = "socks", port = "1081" }, c = { [".type"] = "acl_rule" }, m = manual("m") }); choose("甲")
	subscribe(links(vmess("甲"), vmess("乙")), { b = function() choose("乙"); return links(vmess("丙")) end })
	local chosen = {}; for i, v in ipairs(places) do chosen[i] = api.uci_get_c(api.uci_get_c(v[1], v[2]), "remarks") or "悬空" end
	eq("下载期间改了选择", table.concat(chosen, " "), "乙 乙 乙 乙 乙")
	local lost = api.uci_get_c("k", "node")
	subscribe(links(vmess("戊")), { b = function() api.uci_set_c("m", "chain_proxy", "1"); api.uci_set_c("m", "preproxy_node", "k"); return links(vmess("丙")) end })
	eq("下载期间 Socks 服务改作前置", tostring(api.uci_get_c("k", "node") == lost) .. tostring(api.uci_get_c("k", "node_lost") ~= nil), "truetrue")
	-- 订阅的设置改过时，按旧设置处理会缺少前置，或写到旧的分组名下，这次不更新
	for name, change in pairs({
		["设了前置"] = function() api.uci_set_c("A", "chain_proxy", "1"); api.uci_set_c("A", "preproxy_node", "p") end,
		["改了名"] = function() api.uci_set_c("A", "remark", "新机场"); for _, n in ipairs({ "甲", "乙" }) do api.uci_set_c(named(n)[".name"], "group", "新机场") end end,
		["改了关键字"] = function() api.uci_set_c("A", "filter_keyword_mode", "1"); api.uci_set_c("A", "filter_discard_list", { "戊" }) end,
		["保存了页面"] = function() end
	}) do
		-- 与页面一样，保存设置时清掉 md5
		airports(); local R = subscribe(links(vmess("戊")), { b = function() change(); api.uci_del_c("A", "md5"); return links(vmess("丁")) end })
		eq("下载期间订阅" .. name, names() .. " " .. tostring(R.ok) .. tostring(R.clean) .. tostring(has_log("【机场A】的设置在下载期间改过")), "丁,乙,甲 truetruetrue")
		subscribe(links(vmess("戊"), vmess("己")), { mode = "auto", b = links(vmess("丁")) }); eq("  下次更新（" .. name .. "）", names(), name == "改了关键字" and "丁,己" or "丁,己,戊")
	end
	airports(); api.uci_set_c("A", "url", "https://a.example.com/sub?a=1&b=$(echo x)`id`\"'$HOME"); api.uci_set_c("A", "user_agent", "a\"; echo x; \"$(id) 'b'")
	local R = start({ "start", "A", "manual" }, { feed = { ["https://a.example.com/sub?a=1&b=$(echo x)`id`\"'$HOME"] = links(vmess("戊")) } })
	local agent; for i, v in ipairs(R.curl[1]) do if v == "--user-agent" then agent = R.curl[1][i + 1] end end
	eq("地址和用户代理按原样传递", names() .. " " .. tostring(agent), "丙,戊 a\"; echo x; \"$(id) 'b'")
	-- 服务器接受连接后一直不回应时也要能结束，否则更新锁不释放，之后的订阅和规则更新都无法进行
	local args = table.concat(R.curl[1], " ")
	eq("下载限时", tostring(args:match("%-%-max%-time (%d+)")) .. " " .. tostring(args:match("%-%-retry%-max%-time (%d+)")), "300 300")

	-- 本地文件只读取，不修改
	local text = links(vmess("戊")) .. "\n\n  \n"
	airports(); api.uci_set_c("A", "url", "/root/my file.txt"); R = start({ "start", "A", "manual" }, { files = { ["/root/my file.txt"] = text } })
	eq("读取本地文件", names() .. tostring(R.files["/root/my file.txt"] == text) .. #R.commands, "丙,戊true1")

	-- 手动添加链接、清空订阅出错时同样撤销；临时文件总是删除
	airports(); R = start({ "add", "default" }, { files = { ["/tmp/links.conf"] = vmess("新") .. "\n" .. vmess("坏", { ps = { "x" }, port = true }) .. "\nssd://x" } })
	eq("添加链接", tostring(named("新") ~= nil) .. tostring(R.ok) .. tostring(R.clean) .. tostring(R.files["/tmp/links.conf"]), "truetruetruenil")
	airports(); local before = H.encode(H.dump()); R = start({ "add", "default" }, { files = { ["/tmp/links.conf"] = vmess("新") }, fail = 1 })
	eq("添加链接出错", tostring(R.ok) .. tostring(H.encode(H.dump()) == before) .. tostring(R.files["/tmp/links.conf"]), "truetruenil")
	airports({ m = manual("m", { chain_proxy = "1" }) }); api.uci_set_c("m", "preproxy_node", named("乙")[".name"]); before = H.encode(H.dump())
	R = start({ "truncate" }, { fail = 1 }); eq("清空订阅出错", tostring(R.ok) .. tostring(H.encode(H.dump()) == before), "truetrue")
end

print(("subscribe_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
