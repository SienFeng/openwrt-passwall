#!/bin/sh
# 用法：在仓库根目录执行 sh tests/shell_test.sh
# 从脚本中取出真实函数，替换 uci 读取和启动动作，检查带前置的节点由谁运行
APP=luci-app-passwall/root/usr/share/passwall
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
fn() { sed -n "/^$2() [({]/,/^[)}]/p" "$APP/$1"; }
{ fn utils.sh node_has_front; fn utils.sh get_chain_core; fn app.sh run_socks; fn test.sh url_test_node; } > "$T/fn.sh"
[ "$(grep -c '^[a-z_]*() [({]' "$T/fn.sh")" = 4 ] || { echo "FAIL 缺少函数"; exit 1; }

UTIL_SINGBOX=u UTIL_XRAY=u
config_n_get() { case "$1" in @*) printf '%s' "$3"; return ;; esac; eval "printf '%s' \"\${${1}_${2}:-$3}\""; }
config_get_type() { [ "$1" = svc ] && echo socks || echo nodes; }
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
check "Hy2 Realms 忽略前置" "plain hysteria" "$(run r)"
check "Xray 节点仍用自己的核心" "xray flag=f node=x" "$(run x)"
check "偏好核心" "xray" "$(get_chain_core xray)"
SINGBOX_BIN=
check "只有 Xray" "xray flag=f node=h" "$(run h)"
check "偏好的核心不存在" "xray" "$(get_chain_core sing-box)"
XRAY_BIN=
check "没有核心时报错" "LOG" "$(run h)"
check "没有核心时返回失败" "1" "$(cat "$T/rc")"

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

echo "shell_test: $total 项，失败 $failed"
[ "$failed" = 0 ]
