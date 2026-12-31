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

print(("subscribe_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
