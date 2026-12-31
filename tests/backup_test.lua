-- 用法：在仓库根目录执行 lua5.1 tests/backup_test.lua
-- 在临时目录里用真实的 tar 执行备份和还原接口
local failed, total = 0, 0
local function eq(name, got, want)
	total = total + 1
	if got ~= want then failed = failed + 1; print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, tostring(got), tostring(want))) end
end
local function output(cmd) local f = io.popen(cmd); local s = f:read("*a"); f:close(); return s end
local T = output("mktemp -d"):match("%S+")
-- 接口用到的 /etc、/tmp、/usr 都换到临时目录
local function map(path) return path:sub(1, #T) ~= T and path:gsub("^/(%a+)/", function(dir) return (dir == "etc" or dir == "tmp" or dir == "usr") and T .. "/" .. dir .. "/" end) or path end
local function map_command(cmd)
	-- 打包时用绝对路径，包里的名字不带开头的 /；在临时目录里换成等价的写法
	if cmd:find("^tar %-czf") then cmd = cmd:gsub("(%-C %S+)(.*) passwall%-version", function(dir, files) return "-C " .. T .. files:gsub(" /", " ") .. " " .. dir .. " passwall-version" end) end
	return (cmd:gsub("([%s>])(/[^%s;&]+)", function(before, path) return before .. map(path) end))
end
local open = io.open
io.open = function(path, mode) return open(map(path), mode) end
local function read(path) local f = io.open(T .. path, "rb"); if not f then return nil end local s = f:read("*a"); f:close(); return s end
local function write(path, s)
	os.execute("mkdir -p '" .. (T .. path):match("^(.*)/") .. "'")
	local f = assert(io.open(T .. path, "wb")); f:write(s); f:close()
end

local form, reply, status, headers, calls, logs, version, allowed, migrate, full = {}, nil, 200, {}, {}, {}, "26.12.26-101", true, 0
local stub = function() return setmetatable({}, { __index = function() return function() end end }) end
local fs = {
	access = function(path) return output("[ -e '" .. map(path) .. "' ] && echo 1") ~= "" end,
	readfile = function(path) local f = io.open(path, "rb"); if not f then return nil end local s = f:read("*a"); f:close(); return s end,
	writefile = function(path, s) local f = assert(io.open(path, "wb")); f:write(s); f:close(); return true end,
	stat = function(path, field)
		local f = io.open(path, "rb"); if not f then return nil end
		local size = f:seek("end"); f:close()
		return field == "size" and size or (output("ls -l '" .. map(path) .. "'"):sub(2, 10) == "rw-------" and 600 or 644)
	end,
	chmod = function(path, mode) return os.execute(("chmod %d '%s'"):format(mode, map(path))) == 0 end,
	rename = function(a, b) return (os.rename(map(a), map(b))) end,
}
local sys = {
	call = function(cmd)
		calls[#calls + 1] = cmd
		if cmd:find("migrate.lua", 1, true) then return migrate end
		if cmd:find("init.d", 1, true) then return 0 end
		-- 空间不足：只写了一部分就失败
		if full and cmd:find("^cp ") then os.execute("echo part > " .. map(cmd:match("%S+%.new"))); return 1 end
		return os.execute(map_command(cmd))
	end,
	exec = function(cmd) return output(map_command(cmd)) end,
}
local api = setmetatable({
	appname = "passwall", c_config = "passwall", s_config = "passwall_server", fs = fs,
	uci = { revert = function() end },
	get_version = function() return version end,
	log = function(...) logs[#logs + 1] = table.concat({ ... }, " ") end,
	sh_uci_set = function() end,
	remove = function(...) for _, path in ipairs({ ... }) do os.execute("rm -rf -- " .. map(path)) end end,
}, { __index = function() return function() end end })
local http = {
	formvalue = function(key) return form[key] end, prepare_content = function() end,
	write = function(s) reply = s end, header = function(k, v) headers[k] = v end, status = function(code) status = code end,
}
luci = {
	sys = sys, http = http, jsonc = { stringify = function(t) return t end, parse = function() end },
	dispatcher = { test_post_security = function() if not allowed then status = 403 end return allowed end },
}
nixio = { bin = { b64decode = function(s) if s ~= "bad" then return s end end }, fs = fs }
for name, m in pairs({ ["luci.passwall.api"] = api, ["luci.http"] = http, ["luci.util"] = stub(), ["luci.i18n"] = { translate = function(s) return s end, translatef = string.format } }) do
	package.preload[name] = function() return m end
end
assert(loadfile("luci-app-passwall/luasrc/controller/passwall.lua"))()
local controller = package.loaded["luci.controller.passwall"]

local lists = { "block_host", "block_ip", "direct_host", "direct_ip", "proxy_host", "proxy_ip", "lanlist_ipv4", "lanlist_ipv6", "domains_excluded" }
local function reset()
	os.execute("rm -rf '" .. T .. "'"); write("/tmp/x", "")
	write("/etc/config/passwall", "client"); write("/etc/config/passwall_server", "server")
	os.execute("chmod 600 '" .. T .. "'/etc/config/*")
	for _, name in ipairs(lists) do write("/etc/passwall/rules/" .. name, name) end
	calls, logs, headers, status, reply, version, allowed, migrate, full = {}, {}, {}, 200, nil, "26.12.26-101", true, 0, false
end
local function called(text) for _, c in ipairs(calls) do if c:find(text, 1, true) then return true end end return false end
local function state() return table.concat({ read("/etc/config/passwall"), read("/etc/config/passwall_server"), read("/etc/passwall/rules/direct_host") }, ",") end
local function leftovers() return (output("cd '" .. T .. "'/tmp && ls | grep -vx -e x -e log"):gsub("%s+$", "")) end
-- 打包 files 里的文件：{ 路径 = 内容 }
local function archive(files)
	os.execute("rm -rf '" .. T .. ".src'; mkdir -p '" .. T .. ".src'")
	local names = {}
	for path, s in pairs(files) do
		os.execute("mkdir -p '" .. (T .. ".src" .. path):match("^(.*)/") .. "'")
		local f = assert(io.open(T .. ".src" .. path, "wb")); f:write(s); f:close(); names[#names + 1] = path:sub(2)
	end
	local s = output("cd '" .. T .. ".src' && COPYFILE_DISABLE=1 tar -czf - " .. table.concat(names, " "))
	os.execute("rm -rf '" .. T .. ".src'")
	return s
end
-- 按页面的方式分片上传，stop 为只传前几片。返回最后一次的结果
local function upload(data, options)
	options = options or {}
	local size, i = options.chunk or #data, 0
	for offset = 0, #data - 1, size do
		i = i + 1
		form = { type = options.type or "all", id = options.id or "a1", offset = tostring(offset), size = tostring(options.size or #data), chunk = data:sub(offset + 1, offset + size) }
		controller.restore_backup()
		if type(reply) ~= "table" or reply.status ~= "success" or i == options.stop then break end
	end
	return reply and reply.status
end

-- 备份
reset(); controller.create_backup()
local data = reply
eq("备份文件名", headers["X-Backup-Filename"]:match("^passwall%-%d+%-backup%.tar%.gz$") ~= nil, true)
eq("临时文件已清理", leftovers(), "")
write("/made.tar.gz", data)
eq("备份内容", output("tar -xzOf '" .. T .. "/made.tar.gz' etc/config/passwall etc/config/passwall_server etc/passwall/rules/direct_host passwall-version"), "clientserverdirect_host26.12.26\n")
reset(); version = ""; controller.create_backup()
eq("取不到版本时照常备份", type(reply) == "string" and #reply > 100, true)
reset(); os.execute("rm '" .. T .. "'/etc/passwall/rules/block_ip"); controller.create_backup()
eq("缺少个别文件时照常备份", type(reply) == "string" and status, 200)
reset(); os.execute("rm -rf '" .. T .. "'/etc"); controller.create_backup()
eq("没有可以备份的文件时报错", status .. "," .. type(reply), "500,nil")
reset(); allowed = false; controller.create_backup()
eq("备份要求 POST 和 token", status .. "," .. type(reply), "403,nil")

-- 还原
local new = archive({ ["/etc/config/passwall"] = "client2", ["/etc/config/passwall_server"] = "server2", ["/etc/passwall/rules/direct_host"] = "list2", ["/passwall-version"] = "26.12.26\n" })
reset(); eq("还原", upload(new) .. ":" .. state(), "success:client2,server2,list2")
eq("  转换旧版设置", called("migrate.lua"), true)
eq("  重启客户端和服务端", called("/init.d/passwall restart") and called("/init.d/passwall_server restart"), true)
eq("  临时文件已清理", leftovers(), "")
eq("  配置仍只有所有者可读", output("ls -l '" .. T .. "/etc/config/passwall'"):sub(1, 10), "-rw-------")
eq("  没有留下中间文件", output("ls '" .. T .. "/etc/config'"):gsub("%s+", " "), "passwall passwall_server ")
eq("  日志写明备份的版本", table.concat(logs, "\n"):find("26.12.26", 1, true) ~= nil, true)
reset(); eq("分片还原", upload(new, { chunk = 50 }) .. ":" .. state(), "success:client2,server2,list2")
reset(); eq("只还原客户端", upload(new, { type = "client" }) .. ":" .. state(), "success:client2,server,list2")
reset(); eq("只还原服务端", upload(new, { type = "server" }) .. ":" .. state(), "success:client,server2,direct_host")
eq("  不重启客户端", called("/init.d/passwall restart"), false)
reset(); eq("26.9.26 及更早的备份：列表在旧位置", upload(archive({ ["/etc/config/passwall"] = "client1", ["/usr/share/passwall/rules/direct_host"] = "list1", ["/passwall-version"] = "26.1.1\n" })) .. ":" .. state(), "success:client1,server,list1")

-- 中断后再上传
reset(); upload(new, { chunk = 50, stop = 2 })
eq("上传中断时不改动设置", state(), "client,server,direct_host")
eq("  再次上传不受残留影响", upload(new, { chunk = 50 }) .. ":" .. state(), "success:client2,server2,list2")
reset(); upload(new, { chunk = 50, stop = 2 })
eq("  换了编号同样如此", upload(new, { chunk = 50, id = "b2" }) .. ":" .. state(), "success:client2,server2,list2")
eq("  清理以前的残留", leftovers(), "")
reset(); upload(new, { chunk = 50, stop = 1 })
form = { type = "all", id = "a1", offset = "100", size = tostring(#new), chunk = new:sub(101, 150) }; controller.restore_backup()
eq("缺少中间的分片时报错", reply.status .. ":" .. state(), "error:client,server,direct_host")

-- 不接受的请求
reset(); allowed = false; reply = nil; upload(new)
eq("还原要求 POST 和 token", status .. ":" .. state() .. ":" .. leftovers(), "403:client,server,direct_host:")
for name, options in pairs({ ["编号含命令"] = { id = "x;touch " .. T .. "/pwned;" }, ["编号含路径"] = { id = "../etc/config/passwall" }, ["类型不正确"] = { type = "other" }, ["超过大小限制"] = { size = 11 * 1024 * 1024 }, ["内容多于声明的大小"] = { size = 10 } }) do
	reset(); eq(name, upload(new, options) .. ":" .. state() .. ":" .. leftovers() .. tostring(read("/pwned")), "error:client,server,direct_host:nil")
end
reset(); form = { type = "all", id = "a1", offset = "0", size = "3", chunk = "bad" }; controller.restore_backup()
eq("分片无法解码", reply.status, "error")
reset(); eq("文件损坏", upload(new:sub(1, 120)) .. ":" .. state() .. ":" .. leftovers(), "error:client,server,direct_host:")
eq("  不重启服务", called("init.d"), false)
reset(); eq("备份里没有设置", upload(archive({ ["/other"] = "x" })) .. ":" .. state(), "error:client,server,direct_host")
eq("  不重启服务", called("init.d"), false)
reset(); migrate = 1; eq("转换失败时写入日志", upload(new) .. ":" .. tostring(table.concat(logs, "\n"):find("Failed to convert the settings of the older version", 1, true) ~= nil), "success:true")
reset(); full = true; eq("空间不足时保留原来的设置", upload(new) .. ":" .. state(), "error:client,server,direct_host")
eq("  没有留下写了一半的文件", output("ls '" .. T .. "/etc/config'"):gsub("%s+", " "), "passwall passwall_server ")
eq("  不重启服务", called("init.d"), false)

os.execute("rm -rf '" .. T .. "'")
print(("backup_test: %d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
