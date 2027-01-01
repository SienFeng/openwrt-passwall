#!/bin/sh
# 用法：在仓库根目录执行 sh tests/shell_test.sh
# 从脚本中取出真实函数，替换 uci 读取和启动动作，检查带前置的节点由谁运行
APP=luci-app-passwall/root/usr/share/passwall
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
fn() { sed -n "/^$2() [({]/,/^[)}]/p" "$APP/$1"; }
{ for f in log log_i18n node_has_front is_lost_node is_node_enabled get_chain_core eval_set_val has_1_65535 normalize_ports load_acl_config; do fn utils.sh $f; done; fn app.sh run_socks; fn app.sh start_global; fn app.sh start_socks; fn app.sh acl_app; fn nftables.sh dns_nftsets_need_interval; fn test.sh url_test_node; } > "$T/fn.sh"
[ "$(grep -c '^[a-z0-9_]*() [({]' "$T/fn.sh")" = 16 ] || { echo "FAIL 缺少函数"; exit 1; }
grep '^ACL_OPTIONS=' "$APP/utils.sh" >> "$T/fn.sh"

UTIL_SINGBOX=u UTIL_XRAY=u
config_n_get() { eval "printf '%s' \"\${$(echo "$1" | sed 's/^@\(.*\)\[0\]$/\1/')_${2}:-$3}\""; }
config_get_type() { case "$1" in svc) echo socks ;; lost|gone|"") ;; *) echo nodes ;; esac; }
echolog_date() { echo "LOG $*" >> "$T/out"; }
# 路由器上由 i18n.lua 翻译，这里只把参数填进原文
i18n() { text="$1"; shift; printf "$text\n" "$@"; }
check_host() { return 0; }
run_singbox() { echo "sing-box $*" >> "$T/out"; }
run_xray() { echo "xray $*" >> "$T/out"; }
ln_run() { echo "plain $2" >> "$T/out"; }
lua() { :; }
first_type() { echo "$1"; }
json_init() { :; }; json_add_string() { :; }; json_add_null() { :; }; json_dump() { :; }
. "$T/fn.sh"
TMP_PATH=$T

w_type=Socks w_address=192.0.2.1 w_port=1080
c_type=Socks c_address=192.0.2.1 c_port=1080 c_chain_proxy=1 c_preproxy_node=a
h_type=Hysteria2 h_address=192.0.2.2 h_port=443 h_chain_proxy=1 h_preproxy_node=a
r_type=Hysteria2 r_address=192.0.2.2 r_port=443 r_chain_proxy=1 r_preproxy_node=a r_hysteria2_realms=1
x_type=Xray x_protocol=vmess x_address=192.0.2.3 x_port=443 x_chain_proxy=1 x_preproxy_node=a
b_type=sing-box b_protocol=vmess b_address=192.0.2.4 b_port=443
svc_port=1081

total=0 failed=0
check() { # 名称 期望前缀 实际
	total=$((total + 1))
	case "$3" in "$2"*) ;; *) failed=$((failed + 1)); echo "FAIL $1"; echo "  got:  $3"; echo "  want: $2" ;; esac
}
run() { : > "$T/out"; run_socks flag=f node=$1 bind=127.0.0.1 socks_port=1 config_file=c.json $2; echo "$?" > "$T/rc"; head -1 "$T/out"; }

SINGBOX_BIN=/bin/sb XRAY_BIN=/bin/xr
check "Socks 无前置照旧" "plain sing-box" "$(run w)"
check "Socks 服务照旧" "plain sing-box" "$(run svc)"
check "Socks 带前置走核心" "sing-box flag=f node=c" "$(run c)"
check "Hy2 带前置走核心" "sing-box flag=f node=h" "$(run h)"
check "Hy2 作为转发对象时直接运行" "plain hysteria" "$(run h relay_port=40001)"
check "Hy2 Realms 带前置也走核心，由核心阻断" "sing-box flag=f node=r" "$(run r)"
check "Xray 节点仍用自己的核心" "xray flag=f node=x" "$(run x)"
{ fn app.sh run_singbox; fn app.sh run_xray; } > "$T/core.sh"
for n in x:xray b:singbox; do
	run ${n%:*} as_hop=1 >/dev/null; check "作前置的进程带上标记 ${n#*:}" "yes" "$(grep -q ' as_hop=1' "$T/out" && echo yes)"
	run ${n%:*} >/dev/null; check "单独使用的进程没有标记 ${n#*:}" "no" "$(grep -q as_hop "$T/out" || echo no)"
	hop() { (. "$T/core.sh"; json_add_string() { echo "$1=$2"; }; run_${n#*:} flag=f node=${n%:*} config_file=$T/c.json no_run=1 $1 | grep -c '^as_hop='); }
	check "标记写进生成配置的参数 ${n#*:}" "1 0" "$(hop as_hop=1) $(hop)"
done
check "偏好核心" "xray" "$(get_chain_core xray)"
SINGBOX_BIN=
check "只有 Xray" "xray flag=f node=h" "$(run h)"
check "偏好的核心不存在" "xray" "$(get_chain_core sing-box)"
XRAY_BIN=
check "没有核心时报错" "LOG" "$(run h)"
check "没有核心时返回失败" "1" "$(cat "$T/rc")"
check "节点已被删除时日志里有名称" "LOG   - Socks node: [Deleted node], start failed 0.0.0.0:1" "$(run lost bind=0.0.0.0)"

# 主节点已不存在：原来带有前置或落地的留有记录，仍要启用并由核心阻断；没有记录的照官方行为不启用
SINGBOX_BIN=/bin/sb XRAY_BIN=/bin/xr
global_node=lost global_enabled=1 global_node_lost='{".name":"lost","remarks":"t"}'
check "有记录的节点" "yes" "$(is_lost_node @global[0] lost && echo yes)"
check "没有记录的节点" "no" "$(is_lost_node @global[0] gone || echo no)"
check "记录属于别的配置" "no" "$(is_lost_node acl1 lost || echo no)"
check "没有选择节点" "no" "$(is_lost_node @global[0] "" || echo no)"
global_node_lost='{".name":"old","remarks":"a"}'; check "记录已过时" "no" "$(is_lost_node @global[0] a || echo no)"
global_node_lost='{".name":"lost","remarks":"t"}'
for n in a:yes svc:yes lost:yes gone:no :no; do check "是否启用 ${n%:*}" "${n#*:}" "$(is_node_enabled @global[0] "${n%:*}" && echo yes || echo no)"; done
{ sed -n '/^get_config()/,/ENABLED_ACLS=/p' "$APP/app.sh"; echo '}'; } > "$T/cfg.sh"
get_new_port() { echo 1041; }; set_cache_var() { :; }
. "$T/cfg.sh"
for n in a:1 svc:1 lost:1 gone:0; do global_node=${n%:*}; get_config; check "主节点 $global_node 是否启用代理" "${n#*:}" "$ENABLED_DEFAULT_ACL"; done
start() { : > "$T/out"; NODE=$1; start_global > /dev/null; echo "$?" > "$T/rc"; grep -v LOG "$T/out" | head -1; }
GLOBAL_ACL_PATH=$T TCP_PROXY_WAY=redirect REDIR_PORT=1041 PROXY_IPV6=0 REDIRECT_LIST="socks ss-rust ssr sing-box xray naiveproxy hysteria2"
DNS_MODE=tcp; check "已丢失的主节点由核心阻断" "sing-box flag=global node=lost" "$(start lost)"
check "  写日志" "yes" "$(grep -q '^LOG The global node no longer exists' "$T/out" && echo yes)"
get_direct_dns_mode() { echo auto; }; normalize_dns() { echo "$1"; }
DNS_MODE=xray; check "  按 DNS 方式选择核心" "xray flag=global node=lost" "$(start lost)"
check "  Xray 节点照旧" "xray flag=global node=x" "$(start x)"
SINGBOX_BIN= XRAY_BIN=; start lost > /dev/null; check "  没有核心时不启动" "1" "$(cat "$T/rc")"
SINGBOX_BIN=/bin/sb XRAY_BIN=/bin/xr
# 分流节点的 FakeDNS 由各条规则决定，换成分流节点后页面不再显示全局选项，留下的设置不生效，日志也不写
fake() { start "$1" > "$T/first"; echo "$(grep -c 'remote_fakedns=1' "$T/first")$([ "${resolve_dns_log%+ FakeDNS}" != "$resolve_dns_log" ] && echo " 写日志")"; }
global_remote_fakedns=1 fx_type=Xray fx_protocol=_shunt fs_type=sing-box fs_protocol=_shunt
for n in xray:x:fx sing-box:b:fs; do
	DNS_MODE=${n%%:*}; n=${n#*:}
	check "全局的 FakeDNS 选项：$DNS_MODE 节点" "1 写日志" "$(fake ${n%:*})"
	check "  分流节点" "0end" "$(fake ${n#*:})end"
done
# 主节点由别的程序运行时，DNS 由单独的进程负责，它分配的假地址运行节点的进程不认识。页面不允许这样保存，从节点列表切换主节点时会留下原来的设置
{ fn app.sh can_use_fakedns; fn app.sh start_dns; } > "$T/dns.sh"
separate() (
	. "$T/dns.sh"; uci() { :; }; : > "$T/out"
	NODE=$1 DNS_MODE=$2 NO_PLUGIN_DNS= DNS_SHUNT=none DNS_REDIRECT=1 NEXT_DNS_LISTEN_PORT=15353 REMOTE_DNS=192.0.2.53#53 APP_PATH=$T
	start_dns > /dev/null 2>&1
	echo "$(grep -c "^$DNS_MODE .*dns_listen_port=15353" "$T/out") $(grep -c "^$DNS_MODE .*remote_fakedns=1" "$T/out") $(grep -c "^LOG .*type to use FakeDNS" "$T/out")"
)
for n in w x h; do check "单独的 DNS 进程不用 FakeDNS：$n" "1 0 1" "$(separate $n sing-box)"; done
check "  Xray" "1 0 1" "$(separate b xray)"
check "  Socks 服务照旧" "1 1 0" "$(separate svc xray)"
global_remote_fakedns=
check "  没有开启时不提示" "1 0 0" "$(separate x sing-box)"
# Socks 服务的节点丢失：不启动，日志说明原因
CONFIG=passwall SOCKS_ENABLED=1 APP_PATH=$T svc_enabled=1 svc_node=lost svc_node_lost=$global_node_lost
uci() {
	case "$*" in
	*"show passwall") echo "passwall.svc=socks"; echo "passwall.acl1=acl_rule"; echo "passwall.acl2=acl_rule" ;;
	*"show passwall.acl1") printf "passwall.acl1%s\n" "=acl_rule" ".enabled='1'" ".mode='1'" ".node='$acl1_node'" ".node_lost='$acl1_node_lost'" ".dns_mode='$acl1_dns_mode'" ".sources='192.0.2.10'" ;;
	*"show passwall.acl2") printf "passwall.acl2%s\n" "=acl_rule" ".enabled='1'" ".mode='1'" ".node='svc'" ".dns_mode='dns2socks'" ".sources='192.0.2.11'" ;;
	esac
}
printf '#!/bin/sh\n' > "$T/app.sh"; chmod +x "$T/app.sh"
: > "$T/out"; start_socks; check "Socks 服务的节点已丢失时写日志" "yes" "$(grep -q '^LOG   - The node of Socks service \[1081\] no longer exists' "$T/out" && echo yes)"
svc_node=a; : > "$T/out"; start_socks; check "  节点存在时不提示" "no" "$(grep -q 'no longer exists' "$T/out" || echo no)"
# 访问控制的节点丢失时同样由核心阻断
lua_api() { echo ip; }; get_cache_var() { :; }; need_shunt_rules() { return 1; }; md5sum() { cat > /dev/null; echo "k -"; }
run_dns2socks() { echo "dns2socks $*" >> "$T/out"; }; run_ipt2socks() { echo "ipt2socks $*" >> "$T/out"; }
TMP_ACL_PATH=$T/acl acl1_enabled=1 acl1_mode=1 acl1_node_lost=$global_node_lost acl1_dns_mode=dns2socks acl1_dns_shunt=chinadns-ng ENABLED_ACLS=1 ENABLED_DEFAULT_ACL=0 DNS_SHUNT=dnsmasq
acl() { acl1_node=$1 acl1_dns_mode=${2:-dns2socks}; : > "$T/out"; acl_app; grep -v LOG "$T/out" | head -1; }
check "访问控制：节点丢失时由核心阻断" "sing-box flag=lost node=lost" "$(acl lost)"
check "  写日志" "yes" "$(grep -q '^LOG     - The node of ACL \[.*\] no longer exists' "$T/out" && echo yes)"
check "  DNS 经过它的 Socks 端口" "yes" "$(grep -q 'dns2socks .*socks_address=127.0.0.1' "$T/out" && echo yes)"
check "  按 DNS 方式选择核心" "xray flag=lost node=lost" "$(acl lost xray)"
check "  Xray 节点照旧" "xray flag=x node=x" "$(acl x)"
check "  没有记录的不启用" "end" "$(acl gone)end"
s_type=Xray s_protocol=_shunt acl2_enabled=1
for m in dns2socks xray; do acl s $m > /dev/null; check "  前一项用分流节点、DNS 方式为 $m 时，后一项仍用自己的 DNS" "yes" "$(grep -q 'dns2socks flag=acl_acl2' "$T/out" && echo yes)"; done
acl2_enabled=0
need() { acl1_node=$1; dns_nftsets_need_interval && echo yes || echo no; }
check "  防火墙集合按已启用处理" "yes no" "$(need lost) $(need gone)"

acl1_mode=0; check "  不代理的规则不算" "no" "$(need lost)"; acl1_mode=1

# 设置和节点字段中的内容不当作命令执行；DNS 地址中的 & 和 ; 要完整保留
run="touch\${IFS}$T/hit"
hit() { [ -e "$T/hit" ] && { command rm -f "$T/hit"; echo yes; } || echo no; }
check "启动参数" "https://dns.example.com/q?x=1&y=2;$run|\$($run)|1|2|" "$(eval_set_val "a=https://dns.example.com/q?x=1&y=2;$run" "b=\$($run)" "c=1 d=2" "e;$run=1"; printf '%s|' "$a" "$b" "$c" "$d")"
check "  不执行" "no" "$(hit)"
# 没有第 4 个参数时 dash 执行 shift 会退出，busybox 不会
{ fn utils.sh hosts_foreach; fn utils.sh get_ip_port_from | sed 's/\(__ucipriority=.*\); shift 1/\1/'; fn utils.sh lua_api; fn utils.sh is_valid_endpoint; } > "$T/data.sh"
hosts() ( . "$T/data.sh"; REMOTE_DNS="192.0.2.1#5353,2001:db8::1#54,\$($run)"; each() { echo "$2 $3 $#;"; }; hosts_foreach REMOTE_DNS each 53 )
check "逐个处理 DNS 服务器" "192.0.2.1 5353 3; 2001:db8::1 54 3; \$($run) 53 3; no" "$(hosts | tr '\n' ' ')$(hit)"
check "调用 api.lua 时参数不拼进代码" "- iprange \"..os.execute('$run')..\"" "$(. "$T/data.sh"; lua() { command cat > /dev/null; echo "$*"; }; lua_api iprange "\"..os.execute('$run')..\"")"
{ fn nftables.sh insert_nftset; fn utils.sh get_geoip; } > "$T/set.sh"
for fw in nftables iptables; do
	{ fn $fw.sh filter_server_port; fn $fw.sh filter_node; fn $fw.sh comment; } > "$T/filter.sh"
	filter() ( # 地址 端口 端口跳跃
		. "$T/data.sh"; . "$T/filter.sh"; EXCLUDE_VPSIP='^127' ipt_n=ipt ipt_m=ipt ip6t_m=ipt NFTABLE_NAME="inet passwall"
		nft() { [ "$1" = list ] || echo "$*"; }; ipt() { [ "$1" = -n ] || echo "$*"; }
		n_address=$1 n_port=$2 n_hysteria2_hop=$3; filter_node n TCP | head -1
	)
	check "$fw：节点的地址和端口" "yes yes yes" "$(filter x.example.com 443 | grep -q 'x.example.com .*443' && echo yes) $(filter 2001:db8::1 443 | grep -q '2001:db8::1 .*443' && echo yes) $(filter 192.0.2.1 443 "20000:30000, 40000" | grep -q '192.0.2.1 .*[0-9]' && echo yes)"
	check "  写错时不加规则" "" "$(filter "x.example.com accept; flush ruleset" 443; filter "x.example.com;$run" 443; filter "\$($run)" 443; filter x.example.com "443 accept; flush ruleset"; filter x.example.com 443 "1;$run")"
	check "  不执行" "no" "$(hit)"
done

# 规则中的 IP 和 GeoIP 代码
check "只把 IP 地址加入集合" "add element inet passwall s { 192.0.2.1, 192.0.2.0/24, 2001:db8::/32, 192.0.2.5-192.0.2.9 } " "$( . "$T/set.sh"; NFTABLE_NAME="inet passwall"; nft() { command cat; }; printf '192.0.2.1\n192.0.2.0/24,2001:db8::/32\n192.0.2.3; flush ruleset\nface } x\r\n192.0.2.5-192.0.2.9\n' | insert_nftset s | tr -s ' \n' ' ')"
geoip() ( . "$T/set.sh"; md5sum() { command md5sum 2>/dev/null || command md5; }; config_n_get() { echo "$T/asset/"; }; first_type() { echo "$T/geoview"; }; TMP_PATH2=$T/tmp2; get_geoip "$1" ipv4 )
command mkdir -p "$T/asset"; echo x > "$T/asset/geoip.dat"; printf '#!/bin/sh\necho "$4" > "$8"\n' > "$T/geoview"; chmod +x "$T/geoview"
long=$(printf '%0400d' 0); command mkdir -p "$T/tmp2/geo_output"
check "GeoIP 代码：去掉注释和空白" "cn,us" "$(geoip "cn # 国内,us ")"
check "  代码中有路径或很长时也能取得内容" "../../x $long" "$(geoip ../../x) $(geoip "$long")"
check "  文件都在自己的目录中" "3" "$(ls "$T/tmp2/geo_output" | wc -l | tr -d ' ')"

# 测速：带前置的 Socks 不得直连自己的服务器
flock() { :; }; mkdir() { :; }; sleep() { :; }; busybox() { :; }; get_new_port() { echo 48900; }; check_port_exists() { echo 1; }
curl() { echo "$*" >> "$T/curl"; }
sed -i.bak 's#/usr/share/${CONFIG}/app.sh run_socks#echo RUN >> "$T/out"; : #' "$T/fn.sh"; . "$T/fn.sh"
LOCK_PATH=$T TMP_BIN_PATH=$T CONFIG=passwall
: > "$T/curl"; url_test_node w >/dev/null; check "测速：Socks 无前置直连" "yes" "$(grep -q '192.0.2.1:1080' "$T/curl" && echo yes)"
: > "$T/curl"; url_test_node c >/dev/null; check "测速：Socks 带前置走链路" "yes" "$(grep -q '192.0.2.1' "$T/curl" || { grep -q '127.0.0.1:48900' "$T/curl" && echo yes; })"

# 测速和切换节点时，转发子进程的插件也要结束
kill() { echo "$*" >> "$T/kill"; }
echo 71 > "$T/svc_plugin.pid"; echo 72 > "$T/svc_nodesocks_h_1_plugin.pid"; echo 73 > "$T/svc2_plugin.pid"; echo 74 > "$T/nodesocks_h_1_plugin.pid"
fn app.sh socks_node_switch | sed '/busybox pgrep/,$d' > "$T/sw.sh"; printf '}\n}\n' >> "$T/sw.sh"; . "$T/sw.sh"
socks_node_switch flag=svc new_node=h; check "切换节点只结束本服务的插件" "-9 71 -9 72 end" "$(tr '\n' ' ' < "$T/kill")end"
for f in test.sh socks_auto_switch.sh; do
	grep -q '"${TMP_PATH}/${test_flag}_"\*_plugin.pid' "$APP/$f"; check "$f 清理子进程插件" "0" "$?"
done

# 重启期间不直连：用到链式节点时始终启用阻断，其他情况与官方一致
mkdir() { :; }
{ for f in is_chain_used need_blackhole is_blackhole_stop remove_blackhole keep_blocked; do fn app.sh $f; done
	# 只取停服时处理规则的部分，不包含结束进程和删除文件
	fn app.sh stop | sed '/^	delete_ip2route$/,$d'; echo '}'
	# 从启动全局节点到新规则加载完成
	echo 'load_rules() {'; sed -n '/^	\[ "$ENABLED_DEFAULT_ACL" = 1 \] && {$/,/^	remove_blackhole$/p' "$APP/app.sh"; echo '}'; } > "$T/guard.sh"
mark=$T/.blackhole
# dash 没有 source；bash 的 POSIX 模式优先使用内建的 source
source() { _file=$1; shift; . "$_file"; }
guard() ( # 环境设置... -- 命令
	TMP_PATH2=$T APP_PATH=$T CHAIN_USED= USE_TABLES=iptables ENABLED_DEFAULT_ACL=1 ENABLED_ACLS=0 PASSWALL_RESTART=1 used=false
	global_enabled=1 global_acl_enable=0 global_forwarding_prefer_nft=1 global_forwarding_reload_blackhole=0
	. "$T/guard.sh"
	clean_log() { :; }; eval_cache_var() { :; }; set_cache_var() { echo "$1=$2" >> "$T/out"; }
	lua_api() { echo "$used"; }
	while [ "$1" != -- ]; do eval "$1"; shift; done
	shift; "$@"
)
is_guarded() { guard "$@" -- is_blackhole_stop && echo yes || echo no; }
command rm -f "$mark"
diff=""
for restart in 0 1; do for tables in "" iptables nftables; do for nft in 0 1; do for option in 0 1; do for on in 00 01 10 11; do for enabled in 00 01 10 11; do
	want=no
	[ "$restart$tables$nft$option" = 1nftables11 ] && [ "$on" != 00 ] && [ "$enabled" != 00 ] && want=yes
	[ "$(is_guarded PASSWALL_RESTART=$restart USE_TABLES=$tables global_forwarding_prefer_nft=$nft global_forwarding_reload_blackhole=$option \
		ENABLED_DEFAULT_ACL=${on%?} ENABLED_ACLS=${on#?} global_enabled=${enabled%?} global_acl_enable=${enabled#?})" = $want ] || diff="$diff $restart/$tables/$nft/$option/$on/$enabled"
done; done; done; done; done; done
check "没有链式节点时，停服是否阻断与官方条件一致" "end" "${diff}end"
check "原来用到链式节点" "yes yes" "$(is_guarded CHAIN_USED=1) $(is_guarded CHAIN_USED=1 USE_TABLES=nftables)"
check "  改用 iptables 时同样阻断" "yes" "$(is_guarded CHAIN_USED=1 USE_TABLES=nftables global_forwarding_prefer_nft=0)"
check "新配置用到链式节点" "yes" "$(is_guarded CHAIN_USED=0 used=true)"
check "单独停服" "no" "$(is_guarded CHAIN_USED=1 PASSWALL_RESTART=)"
check "停用透明代理后重启" "no" "$(is_guarded CHAIN_USED=1 global_enabled=0)"
check "原来没有启用透明代理" "no" "$(is_guarded CHAIN_USED=1 ENABLED_DEFAULT_ACL=0)"
echo iptables > "$mark"; check "上次重启没有完成" "yes" "$(is_guarded USE_TABLES= ENABLED_DEFAULT_ACL=)"; command rm -f "$mark"

# 参数与 fail 文件的内容相同时失败
for f in iptables.sh nftables.sh app.sh; do printf '#!/bin/sh\necho "%s $*" >> "%s/out"\n[ "$*" != "$(cat "%s/fail")" ]\n' $f "$T" "$T" > "$T/$f"; chmod +x "$T/$f"; done; : > "$T/fail"
out() { tr '\n' ';' < "$T/out"; [ ! -f "$mark" ] || printf '标记 %s' "$(cat "$mark")"; echo end; }
: > "$T/out"; guard CHAIN_USED=1 -- stop; check "停服时改为阻断并记录类型" "iptables.sh blackhole;标记 iptablesend" "$(out)"
: > "$T/out"; guard USE_TABLES= -- stop; check "上次停在停服之后：继续阻断" "iptables.sh blackhole;标记 iptablesend" "$(out)"
: > "$T/out"; guard -- remove_blackhole; check "新规则加载后删除阻断规则" "iptables.sh remove_blackhole;end" "$(out)"
echo iptables > "$mark"; : > "$T/out"; guard PASSWALL_RESTART= -- stop; check "单独停服时一并删除" "iptables.sh stop;iptables.sh remove_blackhole;end" "$(out)"
echo nftables > "$mark"; : > "$mark.nft"; : > "$T/out"; guard USE_TABLES=nftables -- remove_blackhole; check "nftables 的阻断规则已随新规则替换" "end" "$(out)"
check "  快照一并删除" "no" "$([ -e "$mark.nft" ] || echo no)"
echo nftables > "$mark"; : > "$T/out"; guard -- remove_blackhole; check "改用 iptables 后删除 nftables 的阻断规则" "nftables.sh remove_blackhole;end" "$(out)"
echo iptables > "$mark"; echo remove_blackhole > "$T/fail"; : > "$T/out"; guard -- remove_blackhole
check "没有删掉时写日志，保留记录" "iptables.sh remove_blackhole;LOG Failed to remove the blackhole rules used during reload. Proxied traffic may stay blocked.;标记 iptablesend" "$(out)"
: > "$T/fail"; command rm -f "$mark"

# 启动失败：没有链式节点时照旧停服；用到时照常加载规则，流量到达没有程序的端口而中断
load() { # 环境设置...
	: > "$T/out"
	guard 'start_global() { return ${g:-0}; }' 'start_dns() { echo "dns $NO_PLUGIN_DNS $resolve_dns_port" >> "$T/out"; return ${d:-0}; }' \
		'acl_app() { echo acl >> "$T/out"; }' 'wait_core_ready() { echo wait >> "$T/out"; return ${w:-0}; }' 'stop() { echo "stop $PASSWALL_RESTART" >> "$T/out"; }' \
		NODE=n REDIR_PORT=1041 GLOBAL_ACL_PATH=$T NO_PLUGIN_DNS= resolve_dns_port= "$@" -- load_rules && echo "ok $(out)" || echo "failed $(out)"
}
blocked="LOG Startup failed. Chained proxies are in use, so proxied traffic is blocked instead of going direct."
check "启动：没有链式节点" "ok dns  ;iptables.sh start;end" "$(load)"
check "  全局节点失败时停服" "failed LOG The global node failed to start. Stopping the service.;stop 1;end" "$(load g=1)"
check "  DNS 失败时停服" "failed dns  ;LOG DNS failed to start. Stopping the service.;stop 1;end" "$(load d=1)"
check "启动：用到链式节点" "ok dns  ;iptables.sh start;end" "$(load CHAIN_USED=1)"
check "  全局节点失败时仍加载规则" "ok $blocked;ACL_GLOBAL_node=n;ACL_GLOBAL_redir_port=1041;dns 1 1;iptables.sh start;end" "$(load CHAIN_USED=1 g=1)"
check "  DNS 失败时仍加载规则" "ok dns  ;$blocked;iptables.sh start;end" "$(load CHAIN_USED=1 d=1)"
# 用真实的 start_global：没有可用的核心，或节点的地址无效
fn app.sh start_global > "$T/start_global.sh"
kept="$blocked;ACL_GLOBAL_node=%s;ACL_GLOBAL_redir_port=1041;dns 1 1;iptables.sh start;end"
for n in h lost; do
	check "  没有核心：$n" "$(printf "$kept" $n)" "$(load '. "$T/start_global.sh"' CHAIN_USED=1 NODE=$n SINGBOX_BIN= XRAY_BIN= | sed 's/.*LOG Startup/LOG Startup/')"
done
check "  地址无效" "$(printf "$kept" x)" "$(load '. "$T/start_global.sh"' 'check_host() { return 1; }' CHAIN_USED=1 NODE=x | sed 's/.*LOG Startup/LOG Startup/')"
echo iptables > "$mark"; check "  规则加载后才删除阻断规则" "ok dns  ;iptables.sh start;iptables.sh remove_blackhole;end" "$(load CHAIN_USED=1)"
echo start > "$T/fail"; echo iptables > "$mark"; check "  规则没有加载完整时保留阻断规则" "failed dns  ;iptables.sh start;$blocked;标记 iptablesend" "$(load CHAIN_USED=1)"
command rm -f "$mark"; check "    首次启动时没有阻断规则，继续启动" "ok dns  ;iptables.sh start;end" "$(load CHAIN_USED=1)"
check "    没有用到链式节点时与官方一致" "ok dns  ;iptables.sh start;end" "$(load)"; : > "$T/fail"
check "nftables：没有链式节点且没有启用防泄漏" "ok dns  ;nftables.sh start;end" "$(load USE_TABLES=nftables)"
check "  启用防泄漏" "ok dns  ;acl;wait;nftables.sh start;end" "$(load USE_TABLES=nftables global_forwarding_reload_blackhole=1 ENABLED_ACLS=1)"
check "  核心没有就绪时停服" "failed dns  ;wait;LOG Proxy core failed to start. Stopping the service.;stop 0;end" "$(load USE_TABLES=nftables global_forwarding_reload_blackhole=1 w=1)"
echo start > "$T/fail"; check "  规则加载失败时停服" "failed dns  ;wait;nftables.sh start;app.sh stop;end" "$(load USE_TABLES=nftables global_forwarding_reload_blackhole=1)"; : > "$T/fail"
check "nftables：用到链式节点时不等待核心" "ok dns  ;acl;nftables.sh start;end" "$(load USE_TABLES=nftables CHAIN_USED=1 ENABLED_ACLS=1)"
echo start > "$T/fail"; echo nftables > "$mark"; check "  规则加载失败时保留阻断规则" "failed dns  ;nftables.sh start;$blocked;标记 nftablesend" "$(load USE_TABLES=nftables CHAIN_USED=1)"; : > "$T/fail"
check "  不再使用链式节点后的第一次重启" "ok dns  ;nftables.sh start;end" "$(load USE_TABLES=nftables CHAIN_USED=0)"

{ fn nftables.sh blackhole; fn nftables.sh start; } > "$T/nft.sh"
nft_run() ( # 是否用到链式节点 失败的步骤 blackhole|start
	CHAIN_USED=$1 fail=$2 TMP_PATH2=$T ENABLED_DEFAULT_ACL=1 ENABLED_ACLS=0; : > "$T/out"
	need_blackhole() { true; }; stop() { echo stop >> "$T/out"; }; remove_policy_routes() { :; }; flush_include() { :; }
	for step in blackhole_nftables add_firewall_rule gen_include; do eval "$step() { [ \"\$fail\" != $step ]; }"; done
	. "$T/nft.sh"
	$3 && echo "ok $(out)" || echo "failed $(out)"
)
check "nftables 停服" "ok LOG Switched nftables proxy rules to blackhole during reload.;end" "$(nft_run 0 "" blackhole)"
check "  没有改成时照旧停服；用到链式节点时保留原规则" "stop;end end" "$(nft_run 0 blackhole_nftables blackhole | cut -d' ' -f2) $(nft_run 1 blackhole_nftables blackhole | cut -d' ' -f2)"
check "nftables 加载失败" "failed stop;end failed end" "$(nft_run 0 add_firewall_rule start) $(nft_run 1 add_firewall_rule start)"
check "  没有记下快照" "failed end ok end" "$(nft_run 0 gen_include start) $(nft_run 1 gen_include start)"
# 停止再启动系统防火墙会删除所有表，由防火墙脚本恢复阻断规则。停服会删除 TMP_PATH，快照要放在别处
{ for f in flush_include gen_include blackhole; do fn nftables.sh $f; done; echo 'remove() {'; sed -n '/^remove_blackhole)$/,/^	;;$/p' "$APP/nftables.sh" | sed '1d;$d'; echo '}'; } > "$T/nft_include.sh"
command mkdir -p "$T/state" "$T/cache"
nft_include() ( # 系统中有没有规则 函数
	FWI=$T/state/include TMP_PATH=$T/cache TMP_PATH2=$T/state MY_PATH=: NFTABLE_NAME="inet passwall" CHAIN_USED=1 exists=$1; shift
	. "$T/nft_include.sh"; remove_policy_routes() { :; }; clear_blackhole_nftables() { echo clear; }
	blackhole_nftables() { :; }
	nft() { case "$*" in "list table inet passwall") echo blocked ;; "list chain"*) [ "$exists" = 0 ] || echo "jump PSW_DIVERT" ;; *) echo "nft $1 $(command cat "$2")" ;; esac; }
	"$@"
)
echo old > "$T/state/include"; nft_include 1 blackhole; command rm -rf "$T/cache"
check "nftables 停服后由防火墙脚本恢复阻断规则" "nft -f blocked" "$(nft_include 0 . "$T/state/include")"
check "  规则还在时不动" "end" "$(nft_include 1 . "$T/state/include")end"
check "  删除阻断规则时，防火墙脚本也不再恢复" "clear end" "$(nft_include 1 remove) $(nft_include 0 . "$T/state/include")end"
command mkdir -p "$T/cache"; nft_include 1 gen_include; check "  已改为恢复新规则时不动" "clear nft -f blocked" "$(nft_include 1 remove) $(nft_include 0 . "$T/state/include")"

# iptables 停服：删除规则之前先插入一份只阻断的副本
{ for f in iptables_batch blackhole_iptables clear_blackhole_iptables flush_include gen_include is_rules_loaded blackhole start stop; do fn iptables.sh $f; done
	echo 'remove() {'; sed -n '/^remove_blackhole)$/,/^	;;$/p' "$APP/iptables.sh" | sed '1d;$d'; echo '}'; } > "$T/ipt.sh"
command mkdir "$T/fw"
printf '#!/bin/sh\ncat "%s/fw/${0##*/}"\n' "$T" > "$T/v4-save"
printf '#!/bin/sh\n{ echo "${0##*/} $*"; cat; } >> "%s/fw/log"\n' "$T" > "$T/v4-restore"
cp "$T/v4-save" "$T/v6-save"; cp "$T/v4-restore" "$T/v6-restore"
printf '#!/bin/sh\ncase "$*" in\nsave) cat "%s/fw/sets" ;;\n"list -name") awk "/^create/ { print \\$2 }" "%s/fw/sets" ;;\n*) { echo "ipset $*"; cat; } >> "%s/fw/log" ;;\nesac\n' "$T" "$T" "$T" > "$T/ipset"
chmod +x "$T/v4-save" "$T/v6-save" "$T/v4-restore" "$T/v6-restore" "$T/ipset"
ipt_run() ( ipt=$T/v4 ip6t=$T/v6 PATH=$T:$PATH; : > "$T/fw/log"; . "$T/ipt.sh"; $1; echo "$?" >> "$T/fw/log"; cat "$T/fw/log" )
same() { command diff "$T/fw/want" "$T/fw/got" > "$T/fw/diff" && echo same || cat "$T/fw/diff"; }
cat > "$T/fw/v4-save" <<'EOF'
# Generated by iptables-save v1.8.7 on Thu Dec 31 12:00:00 2026
*nat
:PREROUTING ACCEPT [10:600]
:OUTPUT ACCEPT [5:300]
:PSW - [0:0]
:PSW_CUSTOM - [0:0]
:PSW_DNS - [0:0]
:PSW_OUTPUT - [0:0]
-A PREROUTING -m comment --comment PSW -m mark --mark 0x50005731 -j RETURN
-A PREROUTING -m set --match-set psw_lan src -j PSW_DNS
-A PREROUTING -m comment --comment "!fw3: Custom prerouting rule chain" -j prerouting_rule
-A PREROUTING -p tcp -j PSW
-A PREROUTING -j PSW_CUSTOM
-A OUTPUT -m comment --comment PSW_DIRECT -m owner --gid-owner 9911 -j RETURN
-A OUTPUT -o lo -p udp -m comment --comment PSW_DNS -m udp --dport 53 -j REDIRECT --to-ports 11400
-A PSW -m set --match-set psw_vps dst -j RETURN
-A PSW -p icmp -m comment --comment "默认" -j REDIRECT
-A PSW -p tcp -m comment --comment "默认" -m multiport --dports 80,443 -m set --match-set psw_gfw dst -j REDIRECT --to-ports 1041
-A PSW_CUSTOM -p tcp -j REDIRECT --to-ports 8080
-A PSW_DNS -s 192.0.2.10/32 -p udp -m udp --dport 53 -j REDIRECT --to-ports 53
-A PSW_DNS -p udp -m udp --dport 53 -j REDIRECT --to-ports 11400
COMMIT
*mangle
:PREROUTING ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:PSW - [0:0]
:PSW_DIVERT - [0:0]
:PSW_OUTPUT - [0:0]
:PSW_RULE - [0:0]
-A PREROUTING -p tcp -m socket --transparent -j PSW_DIVERT
-A PREROUTING -j PSW
-A OUTPUT -p udp -m comment --comment mangle-OUTPUT-PSW -j PSW_OUTPUT
-A PSW -m set --match-set psw_block dst -j MARK --set-xmark 0x58/0xffffffff
-A PSW -p udp -m set --match-set psw_chn dst -m mark ! --mark 0x50005731 -j RETURN
-A PSW -p udp -j PSW_RULE
-A PSW -p udp -m mark --mark 0x50005731 -j TPROXY --on-port 1041 --on-ip 0.0.0.0 --tproxy-mark 0x0/0x0
-A PSW_DIVERT -j MARK --set-xmark 0x50005731/0xffffffff
-A PSW_OUTPUT -p udp -j PSW_RULE
-A PSW_RULE -j CONNMARK --save-mark --nfmask 0xffffffff --ctmask 0xffffffff
COMMIT
*filter
:FORWARD ACCEPT [0:0]
-A FORWARD -p udp -m comment --comment PSW_REJECT -m mark --mark 0x58 -j REJECT --reject-with icmp-port-unreachable
COMMIT
EOF
printf '*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n' > "$T/fw/v6-save"
cat > "$T/fw/sets" <<'EOF'
create psw_lan hash:net family inet hashsize 1024 maxelem 1048576
add psw_lan 192.0.2.0/24
create psw_vps hash:net family inet hashsize 1024 maxelem 1048576
create psw_gfw hash:net family inet hashsize 1024 maxelem 1048576 timeout 172800
add psw_gfw 198.51.100.1 timeout 0
create psw_shunt hash:net family inet hashsize 1024 maxelem 1048576 timeout 172800
create mwan3_connected hash:net family inet hashsize 1024 maxelem 65536
add mwan3_connected 192.0.2.0/24
EOF
cat > "$T/fw/want" <<'EOF'
ipset -! restore
create pwb_lan hash:net family inet hashsize 1024 maxelem 1048576
add pwb_lan 192.0.2.0/24
create pwb_vps hash:net family inet hashsize 1024 maxelem 1048576
create pwb_gfw hash:net family inet hashsize 1024 maxelem 1048576 timeout 172800
add pwb_gfw 198.51.100.1 timeout 0
v4-restore -w -n
*nat
:PWB - [0:0]
:PWB_DNS - [0:0]
:PWB_OUTPUT - [0:0]
-A PWB -m set --match-set pwb_vps dst -j RETURN
-A PWB -p icmp -m comment --comment "默认" -j REDIRECT
-A PWB -p tcp -m comment --comment "默认" -m multiport --dports 80,443 -m set --match-set pwb_gfw dst -j REDIRECT --to-ports 1
-A PWB_DNS -s 192.0.2.10/32 -p udp -m udp --dport 53 -j REDIRECT --to-ports 53
-A PWB_DNS -p udp -m udp --dport 53 -j REDIRECT --to-ports 1
-I PREROUTING 1 -m comment --comment PWB -m mark --mark 0x50005731 -j RETURN
-I PREROUTING 3 -m set --match-set pwb_lan src -j PWB_DNS
-I PREROUTING 6 -p tcp -j PWB
-I OUTPUT 1 -m comment --comment PWB_DIRECT -m owner --gid-owner 9911 -j RETURN
-I OUTPUT 3 -o lo -p udp -m comment --comment PWB_DNS -m udp --dport 53 -j REDIRECT --to-ports 1
COMMIT
*mangle
:PWB - [0:0]
:PWB_OUTPUT - [0:0]
-A PWB -m set --match-set pwb_block dst -j DROP
-A PWB -p udp -m set --match-set pwb_chn dst -m mark ! --mark 0x50005731 -j RETURN
-A PWB -p udp -j DROP
-A PWB -p udp -m mark --mark 0x50005731 -j DROP
-A PWB_OUTPUT -p udp -j DROP
-I PREROUTING 2 -j PWB
-I OUTPUT 1 -p udp -m comment --comment mangle-OUTPUT-PWB -j PWB_OUTPUT
COMMIT
0
EOF
ipt_run blackhole_iptables > "$T/fw/got"; check "iptables 停服前插入只阻断的副本" "same" "$(same)"
# 停服后只剩副本时继续使用；真正停服或新规则加载后全部删除，其他规则不动
cp "$T/fw/v4-save" "$T/fw/psw"
cat > "$T/fw/v4-save" <<'EOF'
*nat
:PREROUTING ACCEPT [0:0]
:PSW_CUSTOM - [0:0]
:PWB - [0:0]
:PWB_DNS - [0:0]
-A PREROUTING -m comment --comment PWB -m mark --mark 0x50005731 -j RETURN
-A PREROUTING -m set --match-set pwb_lan src -j PWB_DNS
-A PREROUTING -j PSW_CUSTOM
-A OUTPUT -m comment --comment PWB_DIRECT -m owner --gid-owner 9911 -j RETURN
-A PWB -m set --match-set pwb_vps dst -j RETURN
COMMIT
*filter
:FORWARD ACCEPT [0:0]
COMMIT
EOF
printf 'create pwb_lan hash:net family inet\ncreate mwan3_connected hash:net family inet\ncreate pwb_vps hash:net family inet\n' > "$T/fw/sets"
check "  只剩副本时不再改动" "0" "$(ipt_run blackhole_iptables)"
cat > "$T/fw/want" <<'EOF'
v4-restore -w -n
*nat
-D PREROUTING -m comment --comment PWB -m mark --mark 0x50005731 -j RETURN
-D PREROUTING -m set --match-set pwb_lan src -j PWB_DNS
-D OUTPUT -m comment --comment PWB_DIRECT -m owner --gid-owner 9911 -j RETURN
-F PWB
-F PWB_DNS
-X PWB
-X PWB_DNS
COMMIT
ipset restore
destroy pwb_lan
destroy pwb_vps
0
EOF
ipt_run clear_blackhole_iptables > "$T/fw/got"; check "  删除副本" "same" "$(same)"
cp "$T/fw/psw" "$T/fw/v4-save"; echo 'create psw_lan hash:net family inet' > "$T/fw/sets"
check "  没有副本时什么也不做" "0" "$(ipt_run clear_blackhole_iptables)"

# 重启期间系统防火墙（fw3）重启会清空所有规则，由防火墙脚本恢复副本
protected() { # 有副本时 iptables-save 的内容
	cat <<-'EOF'
	*nat
	:PREROUTING ACCEPT [0:0]
	:OUTPUT ACCEPT [0:0]
	:PWB - [0:0]
	:PWB_DNS - [0:0]
	-A PREROUTING -m comment --comment PWB -m mark --mark 0x50005731 -j RETURN
	-A PREROUTING -m set --match-set pwb_lan src -j PWB_DNS
	-A PREROUTING -m comment --comment "!fw3: Custom prerouting rule chain" -j prerouting_rule
	-A PREROUTING -p tcp -j PWB
	-A OUTPUT -m comment --comment PWB_DIRECT -m owner --gid-owner 9911 -j RETURN
	-A PWB -p tcp -m comment --comment "默认" -m set --match-set pwb_gfw dst -j REDIRECT --to-ports 1
	-A PWB_DNS -p udp -m udp --dport 53 -j REDIRECT --to-ports 1
	COMMIT
	*mangle
	:PREROUTING ACCEPT [0:0]
	:PWB - [0:0]
	-A PREROUTING -j PWB
	-A PREROUTING -j mwan3_hook
	-A PWB -p udp -j DROP
	COMMIT
	EOF
}
printf '#!/bin/sh\nipt=%s/v4 ip6t=%s/v6\n. "%s/ipt.sh"\n[ "$1" != restore_iptables ] || iptables_batch "$2" restore "$3"\n' "$T" "$T" "$T" > "$T/restore"; chmod +x "$T/restore"
include() ( # 函数 参数…，停服时删除规则的动作和防火墙脚本的内容各记一行
	FWI=$T/fw/include MY_PATH=$T/restore CONFIG=passwall ipt=$T/v4 ip6t=$T/v6 PATH=$T:$PATH; : > "$T/fw/log"
	. "$T/ipt.sh"; log_i18n() { :; }; del_firewall_rule() { echo "delete $1 $(grep -q ' PWB ' "$FWI" && echo PWB)"; }; "$@"
)
fwi() { grep -o 'restore_iptables "[^"]*" *[A-Z]*' "$T/fw/include" | sed 's#"[^"]*/#"#' | tr '\n' ';'; echo end; }
protected > "$T/fw/v4-save"; echo old > "$T/fw/include"
check "iptables 停服后由防火墙脚本恢复阻断规则" 'delete 0 PWB;restore_iptables "v4" PWB;end' "$(include blackhole | tr '\n' ';'; fwi)"
check "  阻断期间不更新地址集合" "" "$(grep update_ "$T/fw/include")"
cat > "$T/fw/v4-save" <<'EOF'
*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -m comment --comment "!fw3: Custom prerouting rule chain" -j prerouting_rule
-A PREROUTING -i eth0 -j zone_wan_prerouting
COMMIT
*mangle
:PREROUTING ACCEPT [0:0]
-A PREROUTING -j mwan3_hook
COMMIT
EOF
cat > "$T/fw/batch" <<'EOF'
*nat
:PWB - [0:0]
:PWB_DNS - [0:0]
-I PREROUTING 1 -m comment --comment PWB -m mark --mark 0x50005731 -j RETURN
-I PREROUTING 2 -m set --match-set pwb_lan src -j PWB_DNS
-I PREROUTING 4 -p tcp -j PWB
-I OUTPUT 1 -m comment --comment PWB_DIRECT -m owner --gid-owner 9911 -j RETURN
-A PWB -p tcp -m comment --comment "默认" -m set --match-set pwb_gfw dst -j REDIRECT --to-ports 1
-A PWB_DNS -p udp -m udp --dport 53 -j REDIRECT --to-ports 1
COMMIT
*mangle
:PWB - [0:0]
-I PREROUTING 1 -j PWB
-A PWB -p udp -j DROP
COMMIT
EOF
{ echo "v4-restore -w -n --test"; cat "$T/fw/batch"; echo "v4-restore -w -n"; cat "$T/fw/batch"; } > "$T/fw/want"
: > "$T/fw/log"; ( . "$T/fw/include" ); cp "$T/fw/log" "$T/fw/got"; check "  系统防火墙重启后恢复" "same" "$(same)"
include remove; check "新规则没有加载、删除阻断规则时，防火墙脚本也不再恢复" "end" "$(fwi)"
echo 'restore_iptables "/usr/sbin/iptables" PSW <<' > "$T/fw/include"; include remove; check "  已改为恢复新规则时不动" 'restore_iptables "iptables" PSW;end' "$(fwi)"
# 规则加载期间系统防火墙重启，已经加载的规则会被清空
cat > "$T/fw/loaded" <<'EOF'
*filter
:FORWARD ACCEPT [0:0]
-A FORWARD -p tcp -m comment --comment PSW_REJECT -m mark --mark 0x58 -j REJECT --reject-with tcp-reset
COMMIT
*nat
:PSW - [0:0]
COMMIT
*mangle
:PSW_DIVERT - [0:0]
:PSW - [0:0]
COMMIT
EOF
reload() ( # 是否用到链式节点 每次加载后缺少哪张表，ok 为完整…
	CHAIN_USED=$1; shift; echo "$*" | tr ' ' '\n' > "$T/fw/results"
	add_firewall_rule() {
		echo "load${ACL_APP_STARTED:+ again}"
		sed "/^\*$(sed -n 1p "$T/fw/results")/,/^COMMIT/d" "$T/fw/loaded" > "$T/fw/v4-save"
		sed -i.bak 1d "$T/fw/results"
	}
	ENABLED_DEFAULT_ACL=1 ENABLED_ACLS=0
	protected > "$T/fw/v4-save"; include gen_include PWB
	{ include start && echo ok || echo failed; } | sed 's/^delete .*/delete/' | tr '\n' ';'; fwi
)
psw='restore_iptables "v4" PSW;end'
check "iptables 规则加载完整" "load;ok;$psw" "$(reload 1 ok)"
for table in filter nat mangle; do check "  中途被清空时重新加载：$table" "load;delete;load again;ok;$psw" "$(reload 1 $table ok)"; done
check "  仍不完整时只留下阻断规则" 'load;delete;load again;delete;failed;restore_iptables "v4" PWB;end' "$(reload 1 nat mangle)"
check "  系统不支持 REJECT 时照常使用" "load;delete;load again;ok;$psw" "$(reload 1 filter filter)"
check "  没有用到链式节点时与官方一致" "load;ok;$psw" "$(reload 0 mangle)"

# 阻断期间路由器自身的 DNS 不通，解析节点域名改用直连组
fn utils.sh get_host_ip > "$T/ip.sh"
lookup() ( TMP_PATH2=$T IPv4_REGEX='[0-9.]+'; resolveip() { echo "$*"; }; run_as_direct() { echo "direct $*"; }; . "$T/ip.sh"; get_host_ip ipv4 "$1" 1 )
check "解析节点域名" "192.0.2.9 -4 -t 1 a.example" "$(lookup 192.0.2.9) $(lookup a.example)"
echo iptables > "$mark"; check "  阻断期间" "direct resolveip -4 -t 1 a.example" "$(lookup a.example)"; command rm -f "$mark"

# opkg 升级时先让旧版停服，装好后再启动新版。用到链式节点时不停服，由新版启动时清理并重启，期间不直连；apk 升级时本来就不停
INIT=$APP/../../../etc/init.d/passwall
sed -n '/^# 升级/,/^}/p;/^stop() {/,/^}/p' "$INIT" > "$T/init.sh"
upgrade() ( # 环境设置…
	enabled=1 used=true PKG_UPGRADE=1 PASSWALL_UPGRADE= APP_FILE=app; for var; do eval "$var"; done
	app() { echo "$*"; }; enabled() { [ "$enabled" = 1 ]; }; lua_api() { echo "$used"; }
	set_lock_wait() { echo lock; }; unset_lock() { echo unlock; }
	export PKG_UPGRADE PASSWALL_UPGRADE; . "$T/init.sh"; stop | tr '\n' ';'; env | grep '^[A-Z]*_UPGRADE='; echo end
)
check "opkg 升级：用到链式节点时不停服，只等正在执行的操作完成" "lock;unlock;end" "$(upgrade)"
check "  没有用到时与官方一致" "lock;stop ;unlock;end" "$(upgrade used=false)"
check "  没有设为开机启动时新版不会启动，照常停服" "lock;stop ;unlock;end" "$(upgrade enabled=0)"
check "  卸载时照常停服" "lock;stop ;unlock;end" "$(upgrade PKG_UPGRADE=0 enabled=0)"
check "  一键更新重装同一版本时会先卸载，也不停服" "lock;unlock;end" "$(upgrade PKG_UPGRADE=0 enabled=0 PASSWALL_UPGRADE=1)"
check "  标记不传给启动的后台任务" "" "$(upgrade PASSWALL_UPGRADE=1 | grep =)"
check "单独停服不受影响" "lock;stop ;unlock;end" "$(upgrade PKG_UPGRADE=)"
# 新版启动时清理：进程还在，或者只剩规则
{ echo 'clean() {'; fn app.sh start | sed -n '2,/^	mkdir/p' | sed '$d'; echo '}'; } > "$T/clean.sh"
clean() ( # 是否有进程 上次启动是否用到链式节点
	running=$1 cached=$2 TMP_PATH=$T; : > "$T/out"; . "$T/clean.sh"
	busybox() { [ "$running" = 1 ]; }; get_cache_var() { [ "$1" != CHAIN_USED ] || echo "$cached"; }; logger() { :; }; sleep() { :; }
	is_chain_used() { [ "$CHAIN" = 1 ]; }; stop() { echo "stop $PASSWALL_RESTART" >> "$T/out"; }
	PASSWALL_RESTART=; clean; out
)
check "启动前没有残留" "end" "$(CHAIN=1 clean 0 0)"
check "  旧版的进程还在时按重启处理" "stop 1;end" "$(CHAIN=1 clean 1 1)"
check "  没有进程、规则还在时也要清理" "stop 1;end" "$(CHAIN=1 clean 0 1)"
check "  没有用到链式节点时照旧" "stop ;end" "$(CHAIN=0 clean 1 0)"

# 服务端：启动、停止、重启排队执行，服务进程不继承锁
sed -n '/^run_locked() {/,$p' "$APP/../../../etc/init.d/passwall_server" | sed "s#/var/lock#$T/lock#" > "$T/server.sh"
(
	flock() { echo "加锁 $*"; }
	lua() { echo "$2 $( { : >&9; } 2>/dev/null && echo 继承了锁)"; }
	command mkdir -p "$T/lock"; . "$T/server.sh"; restart; stop; start
) > "$T/out"
check "服务端的操作排队执行" "加锁 -x 9,stop ,start ,加锁 -x 9,stop ,加锁 -x 9,start ,end" "$(tr '\n' ',' < "$T/out")end"

# 26.9.26 及更早的版本把用户的列表存在默认列表的位置，升级后要搬到新位置。
# 用法：lists <列表> <opkg 留下的备份>，两个参数为空表示没有；返回升级后的列表，再执行一次结果不变
unset -f mkdir
R=$T/root
DEFAULTS=$APP/../../../etc/uci-defaults/luci-app-passwall
rewrite() { sed -E "s#([ \"=]|^)/(etc|usr|lib)/#\1$R/\2/#g"; }
sed -n '/^mkdir -p \/etc\/passwall\/rules/,/^done/p' "$DEFAULTS" | rewrite > "$T/lists.sh"
lists() {
	command rm -rf "$R"; mkdir -p "$R/usr/share/passwall/rules" "$R/etc/passwall/rules"
	for f in direct_host direct_ip proxy_host proxy_ip block_host block_ip lanlist_ipv4 lanlist_ipv6 domains_excluded; do echo default > "$R/usr/share/passwall/rules/$f"; done
	[ -z "$1" ] || cp "$1" "$R/etc/passwall/rules/direct_host"
	[ -z "$2" ] || echo "$2" > "$R/usr/share/passwall/rules/direct_host-opkg.backup"
	. "$T/lists.sh"; cat "$R/etc/passwall/rules/direct_host"
	first=$(cat "$R/etc/passwall/rules/"*); . "$T/lists.sh"; [ "$first" = "$(cat "$R/etc/passwall/rules/"*)" ] || echo 再次执行后改变
	[ "$(ls "$R/etc/passwall/rules" | wc -l | tr -d ' ')" = 9 ] || echo 缺少列表
}
echo mine > "$T/mine"; echo default > "$T/default"
check "没有改过列表：使用新的默认列表" "default" "$(lists "" "")"
check "用 opkg 的备份恢复改过的列表" "old" "$(lists "" old)"
check "  已经换成默认列表时也恢复" "old" "$(lists "$T/default" old)"
check "  升级后又改过的列表不覆盖" "mine" "$(lists "$T/mine" old)"
check "    备份另外保存" "old" "$(lists "$T/mine" old > /dev/null; cat "$R/etc/passwall/backup/direct_host")"
check "  恢复后再改回默认列表，不会再次恢复" "default" "$(lists "" old > /dev/null; cp "$T/default" "$R/etc/passwall/rules/direct_host"; . "$T/lists.sh"; cat "$R/etc/passwall/rules/direct_host")"
md5sum() { [ "$(cat)" = middle ] && echo "641ed67f4d58744da77df846e9f1f2a6  -" || echo "0  -"; }
echo middle > "$T/middle"; check "  正在用中间版本的默认列表时也恢复" "old" "$(lists "$T/middle" old)"

# 升级后清空缓存，但要留下阻断规则的记录，否则新规则加载后不会删除它们
( TMP_ETC=$T/etc; command mkdir -p "$TMP_ETC/passwall_tmp/cache"; : > "$TMP_ETC/passwall_tmp/.blackhole"; : > "$TMP_ETC/passwall_tmp/file"
  sed -n '/^rm .*passwall_tmp/p' "$DEFAULTS" | sed "s#/tmp/etc#$TMP_ETC#" > "$T/cache.sh"; . "$T/cache.sh" )
check "升级后清空缓存，留下阻断规则的记录" ".blackhole" "$(ls -A "$T/etc/passwall_tmp")"

# 转换旧设置失败时写入日志，只取第一行原因；语言包可能还没有更新，没有译文时用原文
sed -n '/^if ! error=/,/^fi/p' "$DEFAULTS" | rewrite | sed "s#/tmp/#$R/tmp/#g" > "$T/convert.sh"
convert() ( # migrate.lua 的返回值 是否有译文
	command rm -rf "$R"
	lua() { case "$1 $2" in *"/migrate.lua ") echo "disk full"; echo "stack traceback"; return "$rc" ;; *) [ -z "$translated" ] || echo "译文 $3" ;; esac; }
	rc=$1 translated=$2; . "$T/convert.sh"; sed 's/^[-0-9: ]*//' "$R/tmp/log/passwall.log" 2>/dev/null
)
check "转换旧设置失败时写入日志" "译文 disk full" "$(convert 1 1)"
check "  没有译文时用原文" "Failed to convert the settings of the older version. Free up storage space, then run a force update: disk full" "$(convert 1 "")"
check "  成功时不写" "" "$(convert 0 1)"

# apk 升级时直接覆盖，不留备份：安装包在替换文件之前搬走改过的列表
sed -n '/^define Package.*\/preinst$/,/^endef/p' "$APP/../../../../Makefile" | sed '1d;$d;s/\$\$/$/g' | rewrite > "$T/preinst.sh"
command -v sha256sum > /dev/null || sha256sum() { shasum -a 256 "$@"; }
preinst() {
	command rm -rf "$R"; mkdir -p "$R/usr/share/passwall/rules" "$R/lib/apk/packages" "$R/etc/config"
	echo config > "$R/etc/config/passwall_server"
	for f in direct_host proxy_host; do echo default > "$R/usr/share/passwall/rules/$f"; done
	for f in etc/config/passwall_server usr/share/passwall/rules/direct_host usr/share/passwall/rules/proxy_host; do echo "$R/$f $(sha256sum "$R/$f" | cut -d ' ' -f 1)"; done > "$R/lib/apk/packages/luci-app-passwall.conffiles_static"
	echo old > "$R/usr/share/passwall/rules/direct_host"
	[ -z "$1" ] || { mkdir -p "$R/etc/passwall/rules"; echo "$1" > "$R/etc/passwall/rules/direct_host"; }
	( . "$T/preinst.sh" )
	echo "$? $(cat "$R/etc/passwall/rules/direct_host" 2>/dev/null) $(ls "$R/etc/passwall/rules" 2>/dev/null | wc -l | tr -d ' ')"
}
check "apk 升级前搬走改过的列表，没有改过的不搬" "0 old 1" "$(preinst "")"
check "  新位置已有列表时不覆盖" "0 mine 1" "$(preinst mine)"
check "  编译固件时不执行" "0  0" "$(IPKG_INSTROOT=/x preinst "")"
command rm -rf "$R"; mkdir -p "$R"; check "  首次安装时什么也不做" "0 " "$( ( . "$T/preinst.sh" ); echo "$? $(ls "$R")")"

echo "shell_test: $total 项，失败 $failed"
[ "$failed" = 0 ]
