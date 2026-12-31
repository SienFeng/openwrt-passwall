-- 测试用的 UCI：只实现迁移脚本用到的部分，直接读写目录里的配置文件
local M = {}

-- 按 UCI 的写法切分：空白分隔，单双引号可跨行，反斜杠转义，# 到行尾是注释。每条语句返回一组单词
local function statements(text)
	local list, words, word, i = {}, {}, nil, 1
	local function end_word() if word then words[#words + 1] = word; word = nil end end
	while i <= #text do
		local c = text:sub(i, i)
		if c == "'" or c == '"' then
			word = word or ""
			i = i + 1
			while text:sub(i, i) ~= c do
				if c == '"' and text:sub(i, i) == "\\" then i = i + 1 end
				assert(i <= #text, "引号没有结束")
				word = word .. text:sub(i, i)
				i = i + 1
			end
		elseif c == "\\" then
			i = i + 1
			word = (word or "") .. text:sub(i, i)
		elseif c == "\n" then
			end_word()
			if #words > 0 then list[#list + 1] = words; words = {} end
		elseif c:find("%s") then
			end_word()
		elseif c == "#" and not word then
			i = (text:find("\n", i, true) or #text + 1) - 1
		else
			word = (word or "") .. c
		end
		i = i + 1
	end
	end_word()
	if #words > 0 then list[#list + 1] = words end
	return list
end

-- 段按顺序保存，选项另存一份顺序，写回文件时顺序不变
local function parse(text)
	local list = {}
	for _, words in ipairs(statements(text)) do
		local s, kind, option, value = list[#list], words[1], words[2], words[3]
		if kind == "config" then
			list[#list + 1] = { type = option, name = value or ("cfg%02x"):format(#list + 1), anonymous = not value, order = {}, values = {} }
		elseif kind == "option" then
			if s.values[option] == nil then s.order[#s.order + 1] = option end
			s.values[option] = value
		else
			assert(kind == "list", "无法识别：" .. kind)
			if s.values[option] == nil then s.order[#s.order + 1] = option; s.values[option] = {} end
			table.insert(s.values[option], value)
		end
	end
	return list
end

local function export(list)
	local function quote(s) return "'" .. s:gsub("'", "'\\''") .. "'" end
	local out = {}
	for _, s in ipairs(list) do
		out[#out + 1] = "\nconfig " .. s.type .. (s.anonymous and "" or " " .. quote(s.name))
		for _, option in ipairs(s.order) do
			local value = s.values[option]
			for _, v in ipairs(type(value) == "table" and value or { value }) do
				out[#out + 1] = ("\t%s %s %s"):format(type(value) == "table" and "list" or "option", option, quote(v))
			end
		end
	end
	return table.concat(out, "\n") .. "\n\n"
end

function M.cursor(dir)
	local files, changed, last, cursor = {}, {}, nil, {}
	local function load(config)
		if not files[config] then
			local f = io.open(dir .. "/" .. config)
			if not f then return {} end
			files[config] = parse(f:read("*a"))
			last = config
			f:close()
		end
		return files[config]
	end
	local function find(config, name)
		for i, s in ipairs(load(config)) do if s.name == name then return s, i end end
	end

	function cursor:get(config, name)
		local s = find(config, name)
		return s and s.type or nil
	end
	function cursor:foreach(config, stype, fn)
		local found = false
		for i, s in ipairs(load(config)) do
			if not stype or s.type == stype then
				local copy = { [".name"] = s.name, [".type"] = s.type, [".anonymous"] = s.anonymous, [".index"] = i - 1 }
				for option, v in pairs(s.values) do copy[option] = type(v) == "table" and { unpack(v) } or v end
				found = true
				if fn(copy) == false then break end
			end
		end
		return found
	end
	function cursor:get_all(config)
		local all = {}
		self:foreach(config, nil, function(s) all[s[".name"]] = s end)
		return files[config] and all or nil
	end
	function cursor:set(config, name, option, value)
		assert(type(name) == "string" and type(option) == "string", "参数无效")
		changed[config] = true
		local s = find(config, name)
		if value == nil then
			-- 三个参数：新建段，或改变段的类型
			if s then s.type = option else table.insert(load(config), { type = option, name = name, order = {}, values = {} }) end
			return true
		end
		assert(type(value) == "table" or type(value) == "string", "值只能是字符串或列表")
		assert(type(value) ~= "table" or #value > 0, "Cannot set an uci option to an empty table value")
		if not s then return false end
		if s.values[option] == nil then s.order[#s.order + 1] = option end
		s.values[option] = type(value) == "table" and { unpack(value) } or value
		return true
	end
	function cursor:delete(config, name, option)
		assert(type(name) == "string", "参数无效")
		local s, i = find(config, name)
		if not s or (option and s.values[option] == nil) then return false end
		changed[config] = true
		if not option then table.remove(load(config), i); return true end
		s.values[option] = nil
		for n, o in ipairs(s.order) do if o == option then table.remove(s.order, n) end end
		return true
	end
	function cursor:rename(config, name, new)
		local s = find(config, name)
		if not s or find(config, new) then return false end
		changed[config] = true
		s.name, s.anonymous = new, false
		return true
	end
	function cursor:commit(config)
		-- 与真实的 libuci 一样：提交后重新打开，排到最后；不是最后打开的那份，写入失败也可能返回成功
		local reliable = last == config
		last = config
		if changed[config] then
			local new = dir .. "/." .. config .. ".uci"
			local f = io.open(new, "w")
			if not f then return not reliable, "uci: I/O error" end
			f:write(export(files[config]))
			f:close()
			assert(os.rename(new, dir .. "/" .. config))
			changed[config] = nil
		end
		return true
	end
	return cursor
end

return M
