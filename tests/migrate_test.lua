-- 用法：在仓库根目录执行 lua5.1 tests/migrate_test.lua
-- 默认用 tests/uci.lua；设置 UCI_CPATH='/路径/?.so' 时改用真实的 libuci，结果应当相同
local MIGRATE = "luci-app-passwall/root/usr/share/passwall/migrate.lua"
if os.getenv("UCI_CPATH") then
	package.cpath = os.getenv("UCI_CPATH") .. ";" .. package.cpath
else
	package.path = "tests/?.lua;" .. package.path
end
local uci = require "uci"

local failed, total = 0, 0
local function show(v) return type(v) == "table" and "{" .. table.concat(v, " | ") .. "}" or tostring(v) end
local function eq(name, got, want)
	total = total + 1
	if show(got) ~= show(want) then
		failed = failed + 1
		print(("FAIL %s\n  got:  %s\n  want: %s"):format(name, show(got), show(want)))
	end
end

local dir = os.tmpname()
os.remove(dir)
assert(os.execute(("mkdir -p '%s/.delta'"):format(dir)) == 0)

local function read(name)
	local f = io.open(dir .. "/" .. name)
	if not f then return nil end
	local text = f:read("*a")
	f:close()
	return text
end
local function write(name, text)
	local f = assert(io.open(dir .. "/" .. name, "w"))
	f:write(text)
	f:close()
end
local function migrate()
	arg = { dir, dir .. "/.delta" }
	return pcall(assert(loadfile(MIGRATE)))
end

-- 读出一份配置：可以按段名取，也可以用 of(类型) 取某类型的全部段
local function load(config)
	local result, all = {}, {}
	uci.cursor(dir, dir .. "/.delta"):foreach(config, nil, function(s) result[s[".name"]] = s; all[#all + 1] = s end)
	function result.of(stype)
		local list = {}
		for _, s in ipairs(all) do if s[".type"] == stype then list[#list + 1] = s end end
		return list
	end
	return result
end

-- 迁移一次并返回两份配置；同时确认再运行一次时文件不变
local function run(name, client, server)
	write("passwall", client or "")
	write("passwall_server", server or "")
	local ok, err = migrate()
	eq(name .. "：运行成功", ok and "ok" or err, "ok")
	local p, s = read("passwall"), read("passwall_server")
	migrate()
	eq(name .. "：重复运行结果不变", tostring(read("passwall") == p) .. tostring(read("passwall_server") == s), "truetrue")
	return load("passwall"), load("passwall_server")
end

-- 26.1.1 默认配置中的全局部分
local GLOBAL_2611 = [[
config global
	option enabled '1'
	option socks_enabled '0'
	option tcp_node_socks_port '1070'
	option dns_shunt 'chinadns-ng'
	option dns_mode 'xray'
	option use_default_dns 'direct'
	option log_tcp '0'
	option log_udp '0'
	option loglevel 'error'
	%s

config global_forwarding
	option tcp_no_redir_ports 'disable'
	option udp_no_redir_ports 'disable'
	option tcp_proxy_drop_ports 'disable'
	option udp_proxy_drop_ports '443'
	option use_nft '0'
	%s

config global_rules
	option auto_update '0'

config shunt_rules 'Direct'

config shunt_rules 'Proxy'

config shunt_rules 'Media'
]]
local function old(global, rest, forwarding) return GLOBAL_2611:format(global or "", forwarding or "") .. "\n" .. (rest or "") end

-- ===== 规则前置：preproxy_enabled + main_node + <规则>_proxy_tag='main' =====
local NODES = [[
config nodes 'front'
	option type 'Xray'
	option protocol 'vless'

config nodes 'land'
	option type 'Xray'
	option protocol 'vless'

config nodes 'other'
	option type 'Xray'
	option protocol 'vless'

config nodes 'group'
	option type 'Xray'
	option protocol '_balancing'
	list balancing_node 'land'
	option fallback_node 'group2'

config nodes 'group2'
	option type 'Xray'
	option protocol '_balancing'
	list balancing_node 'other'

config nodes 'wan2'
	option type 'Xray'
	option protocol '_iface'
]]
local function shunt(options)
	return NODES .. "\nconfig nodes 'shunt'\n\toption type 'Xray'\n\toption protocol '_shunt'\n" .. options
end
local n = run("规则前置", old("", shunt [[
	option preproxy_enabled '1'
	option main_node 'front'
	option Direct '_direct'
	option Direct_proxy_tag 'main'
	option Proxy 'land'
	option Proxy_proxy_tag 'main'
	option Media 'front'
	option Media_proxy_tag 'main'
	option default_node 'other'
	option default_proxy_tag 'main'
]])).shunt
eq("规则前置换成节点", n.Proxy_proxy_tag, "front")
eq("默认节点的前置换成节点", n.default_proxy_tag, "front")
eq("直连规则没有前置", n.Direct_proxy_tag, nil)
eq("目标就是前置节点时没有前置", n.Media_proxy_tag, nil)
eq("旧选项已删除", tostring(n.preproxy_enabled) .. tostring(n.main_node), "nilnil")

n = run("规则前置：目标不能接前置", old("", shunt [[
	option preproxy_enabled '1'
	option main_node 'front'
	option Direct '_default'
	option Direct_proxy_tag 'main'
	option Proxy 'group'
	option Proxy_proxy_tag 'main'
	option Media 'wan2'
	option Media_proxy_tag 'main'
	option default_node '_blackhole'
	option default_proxy_tag 'main'
]])).shunt
eq("旧版会忽略的前置都删除", show({ tostring(n.Direct_proxy_tag), tostring(n.Proxy_proxy_tag), tostring(n.Media_proxy_tag), tostring(n.default_proxy_tag) }), "{nil | nil | nil | nil}")

n = run("规则前置：前置是负载均衡", old("", shunt [[
	option preproxy_enabled '1'
	option main_node 'group'
	option Proxy 'land'
	option Proxy_proxy_tag 'main'
	option Media 'other'
	option Media_proxy_tag 'main'
	option default_node 'front'
	option default_proxy_tag 'main'
]])).shunt
eq("成员和后备成员不再接自己所在的组", tostring(n.Proxy_proxy_tag) .. tostring(n.Media_proxy_tag), "nilnil")
eq("组外的节点仍以组为前置", n.default_proxy_tag, "group")

for label, options in pairs({
	["未启用"] = "\toption preproxy_enabled '0'\n\toption main_node 'front'\n",
	["没有启用选项"] = "\toption main_node 'front'\n",
	["没有选择节点"] = "\toption preproxy_enabled '1'\n",
	["节点已删除"] = "\toption preproxy_enabled '1'\n\toption main_node 'gone'\n",
}) do
	n = run("规则前置：" .. label, old("", shunt(options .. "\toption Proxy 'land'\n\toption Proxy_proxy_tag 'main'\n"))).shunt
	eq("规则前置：" .. label .. "时删除", show({ tostring(n.Proxy_proxy_tag), tostring(n.main_node), tostring(n.preproxy_enabled), n.Proxy }), "{nil | nil | nil | land}")
end

n = run("新写法不受影响", old("", shunt "\toption Proxy 'land'\n\toption Proxy_proxy_tag 'other'\n\toption default_node 'land'\n\toption default_proxy_tag 'front'\n")).shunt
eq("新写法不受影响", n.Proxy_proxy_tag .. n.default_proxy_tag, "otherfront")

-- ===== Socks 段改名，单个引用和列表里的引用都要跟着改 =====
local p = run("Socks 引用", old("option tcp_node 'Socks_abc123'", shunt [[
	option preproxy_enabled '1'
	option main_node 'Socks_abc123'
	option Proxy 'land'
	option Proxy_proxy_tag 'main'
	option default_node 'Socks_abc123'

config nodes 'multi'
	option type 'Xray'
	option protocol '_balancing'
	list balancing_node 'land'
	list balancing_node 'Socks_abc123'

config socks 'abc123'
	option node 'land'
	option port '1080'

config socks 'socks_keep1'
	option node 'front'
	option port '1081'

config acl_rule
	option remarks 'a'

config subscribe_list
	option remark 'b'
]]))
local socks = p.of("socks")[1][".name"]
eq("Socks 段改名", socks:find("^socks_%w%w%w%w%w$") ~= nil and p.of("socks")[2][".name"], "socks_keep1")
eq("全局节点", p.of("global")[1].node, socks)
eq("分流默认节点", p.shunt.default_node, socks)
eq("负载均衡列表", p.multi.balancing_node, { "land", socks })
eq("规则前置", p.shunt.Proxy_proxy_tag, socks)
eq("匿名访问控制规则有了名字", p.of("acl_rule")[1][".name"]:find("^acl_%w%w%w%w%w$"), 1)
eq("匿名订阅有了名字", p.of("subscribe_list")[1][".name"]:find("^sub_%w%w%w%w%w$"), 1)

-- ===== TCP、UDP 节点合并成一个 =====
local function ports(global, forwarding, acl)
	local p = run("合并节点 " .. global, old(global, acl and "config acl_rule 'acl_00001'\n\t" .. acl .. "\n" or "", forwarding))
	local g, f, a = p.of("global")[1], p.of("global_forwarding")[1], p.acl_00001 or {}
	return ("%s %s %s"):format(tostring(g.node), f.tcp_no_redir_ports, f.udp_no_redir_ports),
		("%s %s %s"):format(tostring(a.node), tostring(a.tcp_no_redir_ports), tostring(a.udp_no_redir_ports)), g, a
end
local TCP = "option tcp_node 'land'\n\t"
eq("没有选择节点时不改端口", (ports("")), "nil disable disable")
eq("UDP 与 TCP 相同", (ports(TCP .. "option udp_node 'tcp'")), "land disable disable")
eq("UDP 选了同一个节点", (ports(TCP .. "option udp_node 'land'")), "land disable disable")
eq("UDP 选了别的节点时改用同一个", (ports(TCP .. "option udp_node 'front'")), "land disable disable")
eq("UDP 关闭：不代理，仍屏蔽 443", (ports(TCP)), "land disable 1:442,444:65535")
eq("UDP 关闭且不屏蔽端口", (ports(TCP, "option udp_proxy_drop_ports 'disable'")), "land disable 1:65535")
eq("UDP 关闭：屏蔽多个端口", (ports(TCP, "option udp_proxy_drop_ports '80,443,1000:2000'")), "land disable 1:79,81:442,444:999,2001:65535")
eq("UDP 关闭：原本不代理的端口优先", (ports(TCP, "option udp_proxy_drop_ports '80,443'\n\toption udp_no_redir_ports '1:100'")), "land disable 1:442,444:65535")
eq("只代理 UDP", (ports("option udp_node 'land'")), "land 1:65535 disable")
eq("旧选项已删除", (function()
	local _, _, g = ports(TCP)
	return tostring(g.tcp_node) .. tostring(g.udp_node) .. tostring(g.log_tcp) .. tostring(g.log_udp) .. g.log_node .. g.node_socks_port
end)(), "nilnilnilnil01070")

local function acl(global, options, forwarding) return (select(2, ports(global, forwarding, options))) end
local BOTH = TCP .. "option udp_node 'tcp'"
eq("规则随全局", acl(BOTH, "option use_global_config '1'"), "nil nil nil")
eq("规则随全局且全局 UDP 关闭", acl(TCP, "option use_global_config '1'"), "nil nil nil")
eq("规则自己的 UDP 关闭", acl(BOTH, "option tcp_node 'front'"), "front nil 1:442,444:65535")
eq("规则 UDP 随全局而全局关闭", acl(TCP, "option tcp_node 'front'\n\toption udp_node 'default'"), "front nil nil")
eq("全局 UDP 关闭但规则开启", acl(TCP, "option tcp_node 'front'\n\toption udp_node 'tcp'"), "front nil disable")
eq("规则自己的端口保留", acl(TCP, "option tcp_node 'front'\n\toption udp_node 'tcp'\n\toption udp_no_redir_ports '53'"), "front nil 53")
eq("规则自己屏蔽的端口", acl(BOTH, "option tcp_node 'front'\n\toption udp_proxy_drop_ports '80'"), "front nil 1:79,81:65535")
eq("规则没有节点时不改端口", acl(TCP, "option remarks 'x'"), "nil nil nil")
eq("全局没有节点，规则 UDP 随全局", acl("", "option tcp_node 'front'\n\toption udp_node 'default'"), "front nil 1:442,444:65535")
eq("全局只代理 UDP，规则随全局", acl("option udp_node 'land'", "option tcp_node 'default'\n\toption udp_node 'default'"), "default nil nil")

-- 已经是新写法的配置：节点合并之后用户自己改过的端口不能被覆盖
p = run("已合并的配置", [[
config global
	option node 'land'
	option node_socks_port '1070'
	option log_node '1'
	option remote_fakedns '1'

config global_forwarding
	option udp_no_redir_ports '53'
]])
eq("已合并的配置不改端口", p.of("global_forwarding")[1].udp_no_redir_ports, "53")

-- ===== 访问控制 =====
local _, _, g, a = ports(TCP .. "option loglevel 'warning'\n\toption v2ray_dns_mode 'tcp+doh'", nil, "option tcp_node 'front'\n\toption v2ray_dns_mode 'tcp+doh'\n\toption loglevel 'warning'")
eq("访问控制规则原来都是代理", a.mode, "1")
eq("访问控制规则标为自定义", a.proxy_mode_preset, "custom")
eq("全局标为自定义", g.proxy_mode_preset, "custom")
eq("远程 DNS 协议", g.v2ray_dns_mode .. "," .. a.v2ray_dns_mode, "doh,doh")
eq("日志等级", g.loglevel .. "," .. a.loglevel, "warn,warn")
_, _, _, a = ports(BOTH, nil, "option mode '0'\n\toption proxy_mode_preset 'gfwlist'")
eq("已有的模式保留", a.mode .. a.proxy_mode_preset, "0gfwlist")
_, _, _, a = ports(BOTH, nil, "option use_global_config '1'")
eq("使用全局配置的规则没有自己的模式", a.proxy_mode_preset, nil)

-- 26.9.16 到 26.12.26：规则选了与全局相同的节点时，页面不保存它自己的模式，运行时用全局的
local function same_node(name, options, enabled)
	local p = run("规则的模式：" .. name, ([[
config global
	option enabled '%s'
	option node 'land'
	option proxy_mode_preset 'gfw'
	option use_block_list '1'
	option chn_list '0'
	option tcp_proxy_mode 'disable'
	option udp_proxy_mode 'disable'

config acl_rule 'acl_00001'
	option tcp_redir_ports '1:65535'
	%s
]]):format(enabled or "1", options))
	local a, list = p.acl_00001, {}
	for i, option in ipairs({ "use_global_config", "node", "proxy_mode_preset", "use_block_list", "chn_list", "tcp_proxy_mode", "udp_proxy_mode", "tcp_redir_ports" }) do list[i] = tostring(a[option]) end
	return table.concat(list, " ")
end
eq("与全局节点相同：改为使用全局配置，自己的端口保留", same_node("总开关打开", "option node 'land'"), "1 nil nil nil nil nil nil 1:65535")
eq("  总开关没有打开时抄下全局的模式", same_node("总开关关闭", "option node 'land'", "0"), "nil land gfw 1 0 disable disable 1:65535")
eq("  有自己的模式时不变", same_node("有自己的模式", "option node 'land'\n\toption proxy_mode_preset 'chn_whitelist'\n\toption chn_list 'direct'\n\toption tcp_proxy_mode 'proxy'\n\toption udp_proxy_mode 'proxy'"),
	"nil land chn_whitelist nil direct proxy proxy 1:65535")
eq("  不代理的规则不变", same_node("不代理", "option node 'land'\n\toption mode '0'"), "nil land custom nil nil nil nil 1:65535")
eq("与全局节点不同：写明一直在用的默认模式", same_node("其他节点", "option node 'front'"), "nil front custom nil direct proxy proxy 1:65535")
eq("更早的版本同样如此，与全局节点相同时也按自己的设置", same_node("26.1.1", "option tcp_node 'land'\n\toption udp_node 'tcp'"), "nil land custom nil direct proxy proxy 1:65535")
eq("没有选择节点的规则不变", same_node("没有节点", "option remarks 'x'"), "nil nil custom nil nil nil nil 1:65535")

-- ===== 分流 FakeDNS =====
local FAKE = [[
	option Direct '_direct'
	option Proxy 'land'
	option Media '_default'
	option default_node '%s'
]]
n = run("分流 FakeDNS", old("option tcp_node 'shunt'\n\toption remote_fakedns '1'", shunt(FAKE:format("front")))).shunt
eq("开启节点的 FakeDNS", show({ n.fakedns, tostring(n.Direct_fakedns), n.Proxy_fakedns, n.Media_fakedns, n.default_fakedns }), "{1 | nil | 1 | 1 | 1}")
n = run("分流 FakeDNS：默认直连", old("option tcp_node 'shunt'\n\toption remote_fakedns '1'", shunt(FAKE:format("_direct")))).shunt
eq("默认直连时不开启", tostring(n.default_fakedns), "nil")
n = run("没有开启 FakeDNS", old("option tcp_node 'shunt'", shunt(FAKE:format("front")))).shunt
eq("没有开启 FakeDNS", tostring(n.fakedns), "nil")

-- ===== 定时任务 =====
p = run("定时更新", [[
config global

config global_rules
	option auto_update '1'
	option week_update '3'
	option time_update '5'

config global_delay
	option stop_week_mode '7'
	option stop_time_mode '3'
	option start_week_mode '8'
	option start_interval_mode '4'
	option restart_week_mode '8'
	option restart_interval_mode '6'
	option restart_time_mode '0:30'

config subscribe_list 'sub_00001'
	option auto_update '1'
	option week_update '8'
	option interval_update '12'

config subscribe_list 'sub_00002'
	option auto_update '1'

config subscribe_list 'sub_00003'
	option auto_update '0'
	option week_update '7'
	option time_update '1'

config subscribe_list 'sub_00004'
	option update_week_mode '7'
	option update_time_mode '4:15'
]])
local function update(s) return show({ tostring(s.update_week_mode), tostring(s.update_time_mode), tostring(s.update_interval_mode), tostring(s.auto_update or s.week_update or s.time_update or s.interval_update) }) end
eq("每周三 5 点更新规则", update(p.of("global_rules")[1]), "{3 | 5:00 | nil | nil}")
eq("每 12 小时更新订阅", update(p.sub_00001), "{8 | nil | 12 | nil}")
eq("只开启自动更新时每天 0 点", update(p.sub_00002), "{7 | 0:00 | nil | nil}")
eq("没有开启自动更新", update(p.sub_00003), "{nil | nil | nil | nil}")
eq("新写法不变", update(p.sub_00004), "{7 | 4:15 | nil | nil}")
local d = p.of("global_delay")[1]
eq("定时关闭", d.stop_week_mode .. " " .. d.stop_time_mode, "7 3:00")
eq("循环启动已经取消", tostring(d.start_week_mode) .. tostring(d.start_interval_mode), "nilnil")
eq("循环重启保留", show({ d.restart_week_mode, d.restart_interval_mode, d.restart_time_mode }), "{8 | 6 | 0:30}")

-- ===== 其他全局设置 =====
p = run("全局设置", [[
config global
	option tcp_node 'x'
	option udp_node 'tcp'
	option tcp_node_http_port '1090'
	option tcp_node_socks_bind_local '1'
	option dns_shunt 'smartdns'
	option use_default_dns 'remote'

config global_forwarding
	option use_nft '1'

config global_haproxy
	option health_check_type 'passwall_logic'

config global_xray
	option sniffing '1'
	option fragment '1'
	option fragment_length '100-200'
	option fragment_interval '10-20'

config global_app
	option github_proxy '1'

config global_subscribe
	option domain_strategy 'prefer_ipv6'

config subscribe_list 'sub_00001'
	option domain_strategy 'ipv4_only'

config subscribe_list 'sub_00002'
	option domain_strategy 'global'

config subscribe_list 'sub_00003'
]])
g = p.of("global")[1]
eq("HTTP 端口", g.node_http_port, "1090")
eq("仅本机访问", g.node_socks_bind_local, "1")
eq("SmartDNS 的默认 DNS", g.smartdns_default_dns, "remote")
eq("防火墙工具", p.of("global_forwarding")[1].prefer_nft, "1")
eq("负载均衡检查方式", p.of("global_haproxy")[1].health_check_type, "script_logic")
local x = p.of("global_xray")[1]
eq("Xray 嗅探", show({ tostring(x.sniffing), x.sniffing_override_dest }), "{nil | 1}")
eq("Xray 分片", show({ x.fragment_lengths, x.fragment_delays, tostring(x.fragment_length or x.fragment_interval) }), "{100-200 | 10-20 | nil}")
eq("GitHub 代理", p.of("global_app")[1].gh_proxy_url, "https://gh-proxy.org/")
eq("订阅的域名解析策略", show({ p.sub_00001.domain_strategy, p.sub_00002.domain_strategy, p.sub_00003.domain_strategy, tostring(p.of("global_subscribe")[1].domain_strategy) }), "{UseIPv4 | UseIPv6v4 | UseIPv6v4 | nil}")
x = run("fragment_delay", "config global_xray\n\toption fragment_delay '5-9'\n\toption sniffing '1'\n\toption route_only '1'\n").of("global_xray")[1]
eq("中间版本的分片延迟", x.fragment_delays, "5-9")
eq("只用于路由的嗅探不改目标地址", tostring(x.sniffing_override_dest), "nil")
eq("GitHub 代理关闭", tostring(run("GitHub 代理关闭", "config global_app\n\toption github_proxy '0'\n").of("global_app")[1].gh_proxy_url), "nil")

-- ===== 节点 =====
local PIN = ("ab"):rep(32)
p = run("节点", ([[
config nodes 'hy2'
	option type 'Hysteria2'
	option hysteria2_obfs "it's"
	option hysteria2_tls_pinSHA256 '%s'
	option hysteria2_hop_interval '30s'
	option hysteria2_idle_timeout '60s'
	option hysteria2_recv_window '8388608'
	option hysteria2_recv_window_conn '20000'
	option add_from 'Example'

config nodes 'hy2new'
	option type 'Hysteria2'
	option hysteria2_obfs 'old'
	option hysteria2_obfs_type 'gecko'
	option hysteria2_obfs_password 'new'
	option hysteria2_hop_interval '10-30'

config nodes 'hy1'
	option type 'sing-box'
	option protocol 'hysteria'
	option hysteria_alpn 'h3'
	option hysteria_hop_interval '20s'

config nodes 'ssr'
	option type 'SS-Rust'
	option tcp_fast_open 'true'
	option ss_method 'aes-256-gcm'

config nodes 'ssr2'
	option type 'SSR'
	option tcp_fast_open 'false'
	option method 'aes-128-cfb'

config nodes 'pin1'
	option type 'Xray'
	option tls_CertSha '%s'

config nodes 'pin2'
	option type 'Xray'
	option tls_chain_fingerprint '%s'

config nodes 'pin3'
	option type 'Xray'
	option tls_chain_fingerprint 'q83vq83vq83vq83vq83vq83vq83vq83vq83vq83vq80='

config nodes 'ws1'
	option type 'sing-box'
	option ws_path '/a'
	option ws_enableEarlyData '1'
	option ws_maxEarlyData '2048'
	option ws_earlyDataHeaderName 'Sec-WebSocket-Protocol'

config nodes 'ws2'
	option type 'sing-box'
	option ws_path '/a?x=1'
	option ws_maxEarlyData '1024'
	option ws_earlyDataHeaderName 'X Early'

config nodes 'ws3'
	option type 'sing-box'
	option ws_maxEarlyData '512'
]]):format(PIN, PIN, PIN))
n = p.hy2
eq("Hysteria2 混淆", show({ tostring(n.hysteria2_obfs), n.hysteria2_obfs_type, n.hysteria2_obfs_password }), "{nil | salamander | it's}")
eq("Hysteria2 证书指纹", n.tls_pinSHA256 .. tostring(n.hysteria2_tls_pinSHA256), PIN .. "nil")
eq("Hysteria2 时间去掉单位", n.hysteria2_hop_interval .. " " .. n.hysteria2_idle_timeout, "30 60")
eq("Hysteria2 接收窗口换成 MB，最小 1", n.hysteria2_stream_recv_win .. " " .. n.hysteria2_conn_recv_win, "8 1")
eq("旧接收窗口已删除", tostring(n.hysteria2_recv_window or n.hysteria2_recv_window_conn), "nil")
eq("节点分组", n.group .. tostring(n.add_from), "Examplenil")
eq("新的混淆设置优先", show({ tostring(p.hy2new.hysteria2_obfs), p.hy2new.hysteria2_obfs_type, p.hy2new.hysteria2_obfs_password }), "{nil | gecko | new}")
eq("端口跳跃的时间范围不变", p.hy2new.hysteria2_hop_interval, "10-30")
eq("Hysteria ALPN", p.hy1.alpn .. tostring(p.hy1.hysteria_alpn) .. p.hy1.hysteria_hop_interval, "h3nil20")
eq("SS-Rust", p.ssr.tcp_fast_open .. p.ssr.method .. tostring(p.ssr.ss_method), "1aes-256-gcmnil")
eq("SSR", p.ssr2.tcp_fast_open .. p.ssr2.method, "0aes-128-cfb")
eq("Xray 证书指纹", p.pin1.tls_pinSHA256 .. p.pin2.tls_pinSHA256, PIN .. PIN)
eq("旧版证书链哈希不能当证书指纹用", tostring(p.pin3.tls_pinSHA256), "nil")
eq("WebSocket 提前数据", p.ws1.ws_path .. tostring(p.ws1.ws_enableEarlyData or p.ws1.ws_maxEarlyData or p.ws1.ws_earlyDataHeaderName), "/a?ed=2048nil")
eq("路径已有参数，请求头不是默认值", p.ws2.ws_path, "/a?x=1&ed=1024&eh=X%20Early")
eq("没有路径", p.ws3.ws_path, "/?ed=512")

-- ===== 服务端 =====
local function server(name, options, extra)
	local _, s = run("服务端 " .. name, nil, "config global 'global'\n\toption enable '1'\n\nconfig user 'srv'\n\toption port '1000'\n" .. options .. (extra or ""))
	local list, ref = {}, s.srv.users or (s.srv.user and { s.srv.user }) or {}
	for i, id in ipairs(ref) do list[i] = s[id] end
	return s.srv, list, s
end
local function login(u) return u and ("%s/%s/%s"):format(u.username, u.password, u.uuid) or "没有用户" end
local UUID = "00000000-0000-4000-8000-00000000000"
local function is_uuid(v) return v and v:find("^%x%x%x%x%x%x%x%x%-%x%x%x%x%-4%x%x%x%-[89ab]%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil end

local s, u, all = server("microsocks", "\toption type 'Socks'\n\toption auth '1'\n\toption username 'me@example.com'\n\toption password 'pw'\n")
eq("类型改为 server", s[".type"], "server")
eq("microsocks 用户", u[1] and u[1].username .. u[1].password, "me@example.compw")
eq("用户名密码原样保留，补上 UUID", is_uuid(u[1] and u[1].uuid), true)
eq("microsocks 仍要认证", s.auth, "1")
eq("旧字段已删除", tostring(s.username) .. tostring(s.password), "nilnil")
eq("原来自动放行，继续放行", s.firewall_allow .. s.firewall_allow_src, "1*")

s, u = server("microsocks 无认证", "\toption type 'Socks'\n\toption auth '0'\n")
eq("无认证时没有用户，也不对外放行", #u .. tostring(s.firewall_allow), "0nil")

s, u = server("SS-Rust", "\toption type 'SS-Rust'\n\toption method 'aes-256-gcm'\n\toption password 'pw'\n")
eq("SS-Rust 用户", s.user and u[1].password, "pw")
eq("SS-Rust 用户名可用", u[1].username:find("^[%w_]+$") ~= nil and #u[1].username <= 24, true)

s, u = server("VLESS", "\toption type 'Xray'\n\toption protocol 'vless'\n\tlist uuid '" .. UUID .. "1'\n\tlist uuid '" .. UUID .. "2'\n")
eq("VLESS 每个 UUID 一个用户", show({ u[1].uuid, u[2].uuid, tostring(s.uuid) }), show({ UUID .. "1", UUID .. "2", "nil" }))
eq("用户名不重复", u[1].username ~= u[2].username, true)
eq("补上的密码不是空的", #u[1].password >= 16 and u[1].password ~= u[2].password, true)

s, u = server("Trojan", "\toption type 'sing-box'\n\toption protocol 'trojan'\n\tlist uuid 'secret'\n")
eq("Trojan 的 uuid 是密码", u[1].password .. tostring(is_uuid(u[1].uuid)), "secrettrue")

s, u = server("TUIC", "\toption type 'sing-box'\n\toption protocol 'tuic'\n\tlist uuid '" .. UUID .. "1'\n\toption password 'pw'\n")
eq("TUIC", u[1].uuid .. u[1].password, UUID .. "1pw")

for _, protocol in ipairs({ "socks", "http", "mixed" }) do
	s, u = server("sing-box " .. protocol, "\toption type 'sing-box'\n\toption protocol '" .. protocol .. "'\n\toption auth '1'\n\toption username 'u'\n\toption password 'p'\n")
	eq(protocol .. " 认证", u[1].username .. u[1].password .. tostring(s.auth), "upnil")
	s, u = server("sing-box " .. protocol .. " 无认证", "\toption type 'sing-box'\n\toption protocol '" .. protocol .. "'\n\toption auth '0'\n\toption username 'u'\n\toption password 'p'\n")
	eq(protocol .. " 无认证", #u .. tostring(s.firewall_allow) .. tostring(s.username), "0nilnil")
end
s, u = server("认证信息不全", "\toption type 'Xray'\n\toption protocol 'socks'\n\toption auth '1'\n", "\nconfig user 'person'\n\toption username 'me'\n\toption password 'x'\n")
eq("开启认证但没有填写时，不能变成无认证，也不能借用别人的账号", #u .. tostring(u[1].username ~= "me" and #u[1].password >= 16), "1true")

s, u = server("Shadowsocks", "\toption type 'Xray'\n\toption protocol 'shadowsocks'\n\toption password 'pw'\n")
eq("Shadowsocks 密码", show({ s.ss_password, tostring(s.password), #u, s.firewall_allow }), "{pw | nil | 0 | 1}")
s, u = server("NaiveProxy", "\toption type 'sing-box'\n\toption protocol 'naive'\n\toption username 'u'\n\toption password 'p'\n")
eq("NaiveProxy", u[1].username .. u[1].password, "up")
s, u = server("已取消的 Trojan-Plus", "\toption type 'Trojan-Plus'\n\tlist uuid 'secret'\n")
eq("已取消的类型也保留密码", u[1].password .. s.type, "secretTrojan-Plus")
s, u = server("自定义配置", "\toption type 'SS-Rust'\n\toption custom '1'\n\toption config_str 'e30='\n")
eq("自定义配置不建用户，不自动对外放行", #u .. tostring(s.firewall_allow), "0nil")
s, u = server("AnyTLS", "\toption type 'sing-box'\n\toption protocol 'anytls'\n\toption password 'p'\n")
eq("AnyTLS", u[1].password, "p")
s, u = server("Hysteria", "\toption type 'sing-box'\n\toption protocol 'hysteria'\n\toption hysteria_auth_type 'string'\n\toption hysteria_auth_password 'p'\n\toption hysteria_alpn 'h3'\n")
eq("Hysteria 字符串认证", u[1].password .. s.alpn .. tostring(s.hysteria_auth_password or s.hysteria_auth_type), "ph3nil")
s, u = server("Hysteria base64", "\toption type 'sing-box'\n\toption protocol 'hysteria'\n\toption hysteria_auth_type 'base64'\n\toption hysteria_auth_password 'cGFzcw=='\n")
eq("Hysteria base64 认证", u[1].password, "pass")
s, u = server("Hysteria 无认证", "\toption type 'sing-box'\n\toption protocol 'hysteria'\n\toption hysteria_auth_type 'disable'\n")
eq("Hysteria 无认证", #u .. tostring(s.firewall_allow), "0nil")
s, u = server("sing-box Hysteria2", "\toption type 'sing-box'\n\toption protocol 'hysteria2'\n\toption hysteria2_auth_password 'p'\n")
eq("sing-box Hysteria2", u[1].password .. tostring(s.hysteria2_auth_password), "pnil")

-- Hysteria2 核心用单个密码认证时，客户端不发送用户名；换成“用户名:密码”会让客户端全部连不上
s, u = server("Hysteria2", "\toption type 'Hysteria2'\n\toption hysteria2_auth_password 'p'\n\toption hysteria2_obfs 'o'\n")
eq("Hysteria2 保留单个密码", s.hysteria2_auth_password .. #u, "p0")
eq("Hysteria2 服务端混淆", show({ tostring(s.hysteria2_obfs), s.hysteria2_obfs_type, s.hysteria2_obfs_password, s.firewall_allow }), "{nil | salamander | o | 1}")

s = server("端口转发", "\toption type 'Xray'\n\toption protocol 'dokodemo-door'\n\toption d_port '1'\n")
eq("端口转发改名，不自动对外放行", s.protocol .. tostring(s.firewall_allow), "tunnelnil")
s = server("仅本机", "\toption type 'Xray'\n\toption protocol 'vmess'\n\tlist uuid '" .. UUID .. "1'\n\toption bind_local '1'\n")
eq("只供本机使用时不放行", tostring(s.firewall_allow) .. tostring(s.bind_local), "nilnil")

-- 相同的账号只建一个用户；已有的用户不动
_, _, all = server("多个服务端", "\toption type 'Xray'\n\toption protocol 'vless'\n\tlist uuid '" .. UUID .. "1'\n", [[

config user 'srv2'
	option type 'Xray'
	option protocol 'vmess'
	list uuid ']] .. UUID .. [[1'

config user 'person'
	option username 'user1'
	option password 'x'
	option uuid ']] .. UUID .. [[9'

config server 'modern'
	option type 'Xray'
	option protocol 'vless'
	list users 'person'
	option firewall_allow '0'
]])
eq("相同的 UUID 共用一个用户", all.srv.users[1] == all.srv2.users[1] and #all.of("user"), 2)
eq("用户名避开已有的", all[all.srv.users[1]].username ~= "user1", true)
eq("已有的用户和新服务端不动", login(all.person) .. show(all.modern.users) .. all.modern.firewall_allow, "user1/x/" .. UUID .. "9{person}0")

-- 26.8.19 起类型已经是 server，分不清是否自动放行过，不自动放行
_, s = run("26.8.19 的服务端", nil, "config server 'srv'\n\toption type 'Xray'\n\toption protocol 'trojan'\n\tlist uuid 'p'\n")
eq("26.8.19 的服务端：迁移账号，不放行", s[s.srv.users[1]].password .. tostring(s.srv.firewall_allow), "pnil")

-- ===== 新配置完全不变；出错时不写入；没有配置文件时不报错 =====
local f = assert(io.open("luci-app-passwall/root/usr/share/passwall/0_default_config"))
local default = f:read("*a"); f:close()
write("passwall", default)
write("passwall_server", "\nconfig global 'global'\n\toption enable '0'\n")
migrate()
eq("默认配置不变", read("passwall") == default, true)
eq("默认服务端配置不变", read("passwall_server"), "\nconfig global 'global'\n\toption enable '0'\n")

local before = old(TCP)
write("passwall", before)
os.remove(dir .. "/passwall_server")
eq("没有服务端配置时正常迁移", (migrate()) and load("passwall").of("global")[1].node, "land")
os.remove(dir .. "/passwall")
eq("没有配置文件时不报错", (migrate()), true)
eq("没有配置文件时不创建", read("passwall"), nil)

local real = uci.cursor
uci.cursor = function(...)
	local c = real(...)
	return setmetatable({ set = function() error("模拟写入失败") end }, { __index = function(_, k) return c[k] and function(_, ...) return c[k](c, ...) end end })
end
write("passwall", before)
eq("中途出错会报告", (migrate()), false)
eq("中途出错时不写入", read("passwall"), before)
uci.cursor = real

-- 写不进去（例如存储空间已满）时要报告。root 用户不受目录权限限制，无法模拟
if os.execute("test $(id -u) = 0") ~= 0 then
	for name, text in pairs({ ["客户端"] = before, ["服务端"] = default }) do
		write("passwall", text)
		write("passwall_server", "\nconfig user 'srv'\n\toption type 'Socks'\n")
		assert(os.execute(("chmod 555 '%s'"):format(dir)) == 0)
		local ok, err = migrate()
		assert(os.execute(("chmod 755 '%s'"):format(dir)) == 0)
		eq(name .. "配置写不进去会报告原因", not ok and err:match("uci: .*"), "uci: I/O error")
		eq(name .. "配置写不进去时保持原样", read("passwall"), text)
	end
end

os.execute(("rm -rf '%s'"):format(dir))
print(("%d 项，失败 %d"):format(total, failed))
os.exit(failed == 0 and 0 or 1)
