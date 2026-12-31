#!/bin/sh
# 用法：在仓库根目录执行 sh tests/shell_test.sh
# 从脚本中取出真实函数，替换 uci 读取和启动动作，检查带前置的节点由谁运行
APP=luci-app-passwall/root/usr/share/passwall
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
fn() { sed -n "/^$2() [({]/,/^[)}]/p" "$APP/$1"; }
{ fn utils.sh node_has_front; fn utils.sh is_lost_node; fn utils.sh is_node_enabled; fn utils.sh get_chain_core; fn app.sh run_socks; fn app.sh start_global; fn app.sh start_socks; fn app.sh acl_app; fn nftables.sh dns_nftsets_need_interval; fn test.sh url_test_node; } > "$T/fn.sh"
[ "$(grep -c '^[a-z_]*() [({]' "$T/fn.sh")" = 10 ] || { echo "FAIL 缺少函数"; exit 1; }

UTIL_SINGBOX=u UTIL_XRAY=u
config_n_get() { eval "printf '%s' \"\${$(echo "$1" | sed 's/^@\(.*\)\[0\]$/\1/')_${2}:-$3}\""; }
config_get_type() { case "$1" in svc) echo socks ;; lost|gone|"") ;; *) echo nodes ;; esac; }
echolog() { echo "LOG $*" >> "$T/out"; }
check_host() { return 0; }
run_singbox() { echo "sing-box $*" >> "$T/out"; }
run_xray() { echo "xray $*" >> "$T/out"; }
ln_run() { echo "plain $2" >> "$T/out"; }
lua() { :; }
first_type() { echo "$1"; }
json_init() { :; }; json_add_string() { :; }; json_add_null() { :; }; json_dump() { :; }
eval_set_val() { for i in "$@"; do eval "${i%%=*}=\"\${i#*=}\""; done; }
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
check "  写日志" "yes" "$(grep -q 'LOG.*已不存在' "$T/out" && echo yes)"
get_direct_dns_mode() { echo auto; }; normalize_dns() { echo "$1"; }
DNS_MODE=xray; check "  按 DNS 方式选择核心" "xray flag=global node=lost" "$(start lost)"
check "  Xray 节点照旧" "xray flag=global node=x" "$(start x)"
SINGBOX_BIN= XRAY_BIN=; start lost > /dev/null; check "  没有核心时不启动" "1" "$(cat "$T/rc")"
SINGBOX_BIN=/bin/sb XRAY_BIN=/bin/xr
# Socks 服务的节点丢失：不启动，日志说明原因
CONFIG=passwall SOCKS_ENABLED=1 APP_PATH=$T svc_enabled=1 svc_node=lost svc_node_lost=$global_node_lost
uci() {
	case "$*" in
	*"show passwall") echo "passwall.svc=socks"; echo "passwall.acl1=acl_rule"; echo "passwall.acl2=acl_rule" ;;
	*"show passwall.acl1") printf "passwall.acl1.%s\n" "enabled='1'" "node='$acl1_node'" "node_lost='$acl1_node_lost'" "dns_mode='$acl1_dns_mode'" "sources='192.0.2.10'" ;;
	*"show passwall.acl2") printf "passwall.acl2.%s\n" "enabled='1'" "node='svc'" "dns_mode='dns2socks'" "sources='192.0.2.11'" ;;
	esac
}
printf '#!/bin/sh\n' > "$T/app.sh"; chmod +x "$T/app.sh"
: > "$T/out"; start_socks; check "Socks 服务的节点已丢失时写日志" "yes" "$(grep -q '1081.*已不存在' "$T/out" && echo yes)"
svc_node=a; : > "$T/out"; start_socks; check "  节点存在时不提示" "no" "$(grep -q '已不存在' "$T/out" || echo no)"
# 访问控制的节点丢失时同样由核心阻断
lua_api() { echo ip; }; get_cache_var() { :; }; has_1_65535() { return 1; }; need_shunt_rules() { return 1; }; md5sum() { cat > /dev/null; echo "k -"; }
run_dns2socks() { echo "dns2socks $*" >> "$T/out"; }; run_ipt2socks() { echo "ipt2socks $*" >> "$T/out"; }
TMP_ACL_PATH=$T/acl acl1_enabled=1 acl1_node_lost=$global_node_lost acl1_dns_mode=dns2socks acl1_dns_shunt=chinadns-ng ENABLED_ACLS=1 ENABLED_DEFAULT_ACL=0 DNS_SHUNT=dnsmasq
acl() { acl1_node=$1 acl1_dns_mode=${2:-dns2socks}; : > "$T/out"; acl_app; grep -v LOG "$T/out" | head -1; }
check "访问控制：节点丢失时由核心阻断" "sing-box flag=lost node=lost" "$(acl lost)"
check "  DNS 经过它的 Socks 端口" "yes" "$(grep -q 'dns2socks .*socks_address=127.0.0.1' "$T/out" && echo yes)"
check "  按 DNS 方式选择核心" "xray flag=lost node=lost" "$(acl lost xray)"
check "  Xray 节点照旧" "xray flag=x node=x" "$(acl x)"
check "  没有记录的不启用" "end" "$(acl gone)end"
s_type=Xray s_protocol=_shunt acl2_enabled=1
for m in dns2socks xray; do acl s $m > /dev/null; check "  前一项用分流节点、DNS 方式为 $m 时，后一项仍用自己的 DNS" "yes" "$(grep -q 'dns2socks flag=acl_acl2' "$T/out" && echo yes)"; done
acl2_enabled=0
need() { acl1_node=$1; dns_nftsets_need_interval && echo yes || echo no; }
check "  防火墙集合按已启用处理" "yes no" "$(need lost) $(need gone)"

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
