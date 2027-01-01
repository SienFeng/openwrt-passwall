-- 在普通 Lua 5.1 中加载真实的 api.lua 与配置生成器，只替换 LuCI / 系统接口
local H = { calls = {}, logs = {}, files = {}, exists = {} } -- exists：测试中存在的文件
local SRC = (os.getenv("PASSWALL_SRC") or "luci-app-passwall/luasrc") .. "/passwall/"
local db = {}

local function deep(v)
	if type(v) ~= "table" then return v end
	local r = {}
	for k, x in pairs(v) do r[k] = deep(x) end
	return r
end

-- 与真实的 luci.jsonc 一致：空表写成数组，数组中的空位写成 null，同一张表第二次出现时也写成 null
local function encode(v, seen)
	local t = type(v)
	if t == "string" then
		return '"' .. v:gsub('[%c"\\]', function(c) return ("\\u%04x"):format(c:byte()) end) .. '"'
	elseif t == "nil" then
		return "null"
	elseif t ~= "table" then
		return tostring(v)
	end
	seen = seen or {}
	if seen[v] then return "null" end
	seen[v] = true
	local out, keys, size = {}, {}, 0
	for k in pairs(v) do
		keys[#keys + 1] = k
		size = size and type(k) == "number" and k > 0 and k % 1 == 0 and math.max(size, k)
	end
	if size then
		for i = 1, size do out[i] = encode(v[i], seen) end
		return "[" .. table.concat(out, ",") .. "]"
	end
	table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
	for i, k in ipairs(keys) do out[i] = encode(tostring(k)) .. ":" .. encode(v[k], seen) end
	return "{" .. table.concat(out, ",") .. "}"
end
function H.encode(v) return encode(v) end

local last
local cursor = {}
function cursor:get_all(_, id) return deep(db[id]) end
function cursor:get(_, id, opt)
	local s = db[id]
	if not s then return nil end
	if opt then return deep(s[opt]) end
	return s[".type"]
end
function cursor:unload() return true end
function cursor:foreach(_, stype, fn)
	local ids = {}
	for id, s in pairs(db) do if s[".type"] == stype then ids[#ids + 1] = id end end
	table.sort(ids)
	for _, id in ipairs(ids) do if fn(deep(db[id])) == false then return end end
end
-- 与真实的 uci 一样返回是否成功：删除不存在的选项时返回 false，把它当作 foreach 回调的返回值会让遍历提前结束
function cursor:set(_, id, opt, v)
	if v then
		if not db[id] then return false end
		db[id][opt] = deep(v)
	else
		db[id] = { [".name"] = id, [".type"] = opt }
	end
	return true
end
cursor.set_list = cursor.set
function cursor:delete(_, id, opt)
	if not db[id] or opt and db[id][opt] == nil then return false end
	if opt then db[id][opt] = nil else db[id] = nil end
	return true
end
function cursor:section(_, stype, id, values)
	db[id] = deep(values or {})
	db[id][".name"], db[id][".type"] = id, stype
end
setmetatable(cursor, { __index = function() return function() end end })

-- 读取真实的译文文件，按出现的顺序返回 { msgid, msgstr }
function H.load_po(language)
	local entries, field = {}
	for line in io.lines("luci-app-passwall/po/" .. language .. "/passwall.po") do
		local name, text = line:match('^(msg%a+) "(.*)"$')
		if name == "msgid" then entries[#entries + 1] = { msgid = "", msgstr = "" } end
		field, text = name or field, text or line:match('^"(.*)"$')
		if text then
			local entry = entries[#entries]
			entry[field] = entry[field] .. text:gsub("\\(.)", function(c) return c == "n" and "\n" or c end)
		end
	end
	return entries
end

-- 界面和日志使用的语言；不指定时直接显示原文
local messages = {}
function H.set_language(language)
	messages = {}
	for _, entry in ipairs(language and H.load_po(language) or {}) do messages[entry.msgid] = entry.msgstr end
end
local function translate(text) return messages[text] or text end

local function kspairs(t)
	local keys, i = {}, 0
	for k in pairs(t) do keys[#keys + 1] = k end
	table.sort(keys)
	return function() i = i + 1; return keys[i], t[keys[i]] end
end

-- 与真实的 luci.cbi.datatypes 一致，只写用到的几种；没有写的一律返回 false
local datatypes = setmetatable({}, { __index = function() return function() return false end end })
function datatypes.ip4addr(s)
	local a, b, c, d, mask = tostring(s):match("^(%d+)%.(%d+)%.(%d+)%.(%d+)/?(%d*)$")
	return a ~= nil and math.max(a, b, c, d) <= 255 and (tonumber(mask) or 0) <= 32
end
function datatypes.ip6addr(s)
	local ip, mask = tostring(s):match("^([%x:%.]+)/?(%d*)$")
	return ip ~= nil and ip:find(":", 1, true) ~= nil and (tonumber(mask) or 0) <= 128
end
function datatypes.ipaddr(s) return datatypes.ip4addr(s) or datatypes.ip6addr(s) end
function datatypes.hostname(s) return type(s) == "string" and s:match("^[%w%-%._]+$") ~= nil and s:match("[^0-9%.]") ~= nil end

-- Base64，路由器上由 nixio 提供
local CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
function H.b64(s)
	return (s:gsub("..?.?", function(c)
		local a, b, d = c:byte(1, 3)
		local n, out = a * 65536 + (b or 0) * 256 + (d or 0), ""
		for i = 3, 0, -1 do local v = math.floor(n / 64 ^ i) % 64; out = out .. CHARS:sub(v + 1, v + 1) end
		return out:sub(1, #c + 1) .. ("="):rep(3 - #c)
	end))
end
function H.unb64(s)
	return (s:gsub("=", ""):gsub("..?.?.?", function(c)
		local n = 0
		for i = 1, 4 do n = n * 64 + CHARS:find(c:sub(i, i), 1, true) - 1 end
		return string.char(math.floor(n / 65536), math.floor(n / 256) % 256, n % 256):sub(1, #c - 1)
	end))
end

local function sys_call(cmd) H.calls[#H.calls + 1] = cmd; return 1 end
local mods = {
	["luci.passwall.com"] = {},
	["nixio"] = setmetatable({ bin = { b64encode = H.b64, b64decode = H.unb64 } }, { __index = function() return function() end end }),
	["nixio.util"] = {},
	["nixio.fs"] = { access = function(path) return H.exists[path] or false end, readfile = function() end, writefile = function(path, text) H.files[path] = text end, mkdir = function() end, mkdirr = function() end, unlink = function() end },
	["luci.sys"] = { call = sys_call, exec = function() return "" end },
	["luci.model.uci"] = { cursor = function() return cursor end },
	["luci.util"] = { shellquote = function(s) return "'" .. tostring(s):gsub("'", "'\\''") .. "'" end, kspairs = kspairs },
	["luci.cbi.datatypes"] = datatypes,
	["luci.jsonc"] = { stringify = function(t) last = t; return encode(t) end, parse = function() end },
	["luci.i18n"] = { default = "en", setlanguage = function() end, translate = translate, translatef = function(text, ...) return translate(text):format(...) end },
}
for name, m in pairs(mods) do package.preload[name] = function() return m end end
for _, name in ipairs({ "api", "chain", "node_check", "util_xray", "util_sing-box", "util_hysteria2", "util_naiveproxy", "util_shadowsocks" }) do
	local f = loadfile(SRC .. name .. ".lua")
	if f then package.preload["luci.passwall." .. name] = f end
end

arg = {}
local api = require "luci.passwall.api"
local port = 0
-- 使用真实的格式：第一个参数必须是级别，漏写时与路由器上一样出错
api.log = function(...) H.logs[#H.logs + 1] = api.format_log(...) end
api.get_new_port = function() port = port + 1; return 40000 + port end
api.gen_random_char = function() port = port + 1; return "random" .. port end
api.get_socks_port_by_cache = function() end
api.set_socks_port_to_cache = function() end
api.get_app_version = function(n) return n == "xray" and "26.12.31" or "1.14.13" end
api.compare_versions = function(a, op, b)
	local function num(v) local r = 0; for i = 1, 3 do r = r * 1000 + (tonumber(({ v:match("(%d+)%.(%d+)%.?(%d*)") })[i]) or 0) end return r end
	if op == ">=" then return num(a) >= num(b) elseif op == "<" then return num(a) < num(b) elseif op == ">" then return num(a) > num(b) elseif op == "<=" then return num(a) <= num(b) end
	return num(a) == num(b)
end

function H.load(sections)
	db = {}
	for id, s in pairs(sections) do
		s = deep(s)
		s[".name"], s[".type"] = id, s[".type"] or "nodes"
		-- 没有特别说明的 Socks 服务都是启用的
		if s[".type"] == "socks" and s.enabled == nil then s.enabled = "1" end
		db[id] = s
	end
	if not db["@global[0]"] then db["@global[0]"] = { [".name"] = "@global[0]", [".type"] = "global", socks_enabled = "1" } end
	-- 按组批量添加会缓存全部节点，换配置后要清掉
	for i = 1, 60 do
		local name, value = debug.getupvalue(api.get_batch_nodes, i)
		if name == "normal_nodes" then for k in pairs(value) do value[k] = nil end end
	end
end

-- 当前的全部配置，可以再交给 H.load
function H.dump() return deep(db) end

-- core: "xray" | "sing-box"；返回配置表和 JSON 文本
function H.gen(core, node, extra)
	H.calls, H.logs, port, last = {}, {}, 0, nil
	local var = { flag = "t", node = node, local_socks_address = "127.0.0.1", local_socks_port = "39000" }
	for k, v in pairs(extra or {}) do var[k] = v end
	local util = require("luci.passwall.util_" .. core)
	-- 真实运行时每份配置是一个新进程，这里要清掉模块记住的上一份配置中节点单独使用的 DNS
	for i = 1, 60 do
		local name, value = debug.getupvalue(util.gen_outbound, i)
		if name == "GLOBAL" then value.DNS_SERVER = {} end
	end
	local json = util.gen_config(var)
	return last, json
end

function H.run(name, var, func)
	last = nil
	require("luci.passwall." .. name)[func or "gen_config"](var)
	return last
end

return H
