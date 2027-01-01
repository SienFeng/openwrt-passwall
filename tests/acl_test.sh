#!/bin/sh
# 用法：在仓库根目录执行 sh tests/acl_test.sh
# 用真实的 acl_app 和 load_acl 处理访问控制，检查两种防火墙工具得到的规则：
# 顺序与页面一致，每一条只用自己的设置，用户填写的内容不会当作命令执行
APP=$PWD/luci-app-passwall/root/usr/share/passwall
CBI=$PWD/luci-app-passwall/luasrc/model/cbi/passwall/client/acl_config.lua
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
cd "$T" || exit 1
fn() { sed -n "/^$2() [({]/,/^[)}]/p" "$APP/$1"; }

total=0 failed=0
check() { # 名称 期望 实际
	total=$((total + 1))
	[ "$2" = "$3" ] || { failed=$((failed + 1)); echo "FAIL $1"; echo "  got:  $3"; echo "  want: $2"; }
}

# 与 uci show 的输出格式相同：值放在单引号里，列表的各项分开，换行原样输出。
# 没有名称的段（cfg 开头）只有加上 -X 时才输出它的编号
uci() {
	_name='s/^passwall\.cfg[0-9a-f]*/passwall.@acl_rule[0]/'
	while :; do case "$1" in -q) shift ;; -X) _name=; shift ;; *) break ;; esac; done
	case "$1" in
	show) awk -v k="$2" '/^passwall\./ { p = k == "passwall" || index($0, k ".") == 1 || index($0, k "=") == 1 } p' "$T/uci" | sed "$_name" ;;
	get)
		_value=$(awk -v k="$2=" '/^passwall\./ { p = index($0, k) == 1; if (p) $0 = substr($0, length(k) + 1) } p' "$T/uci")
		[ -n "$_value" ] && { eval "set -- $_value"; echo "$*"; } ;;
	esac
}
# 路由器上由 Lua 判断访问来源的格式；用 -e 执行的代码记下来
lua() {
	case "$1 $2" in
	"- iprange") case "$3" in *-*) echo true ;; *) echo nil ;; esac ;;
	"- ip_or_mac") case "$3" in *[!0-9A-Fa-f.:]*) echo nil ;; *.*) echo ip ;; *) echo mac ;; esac ;;
	"-e "*) echo "CODE $2" >> "$T/out"; case "$2" in *iprange*-*) echo true ;; *iprange*) echo nil ;; *ip_or_mac*[0-9].[0-9]*) echo ip ;; *) echo mac ;; esac ;;
	esac
}

# 生成规则：rules <nftables|iptables>，每行一条
rules() (
	: > "$T/out"; : > "$T/rules"; rm -rf "$T/tmp"
	sed "/^\. \/lib\//d; s#^TMP_PATH=.*#TMP_PATH=$T/tmp#; s#^LOG_FILE=.*#LOG_FILE=$T/log#" "$APP/utils.sh" > "$T/utils.sh"
	. "$T/utils.sh"
	{ fn app.sh need_shunt_rules; fn app.sh acl_app; } > "$T/app.sh"
	{ for f in factor comment nft_comment add_port_rules dst nft_rule_dual load_acl; do fn $1.sh $f; done; } > "$T/fw.sh"
	. "$T/app.sh"; . "$T/fw.sh"
	i18n() { text="$1"; shift; printf "$text\n" "$@"; }
	for f in run_xray run_singbox run_dns2socks ln_run gen_nftset insert_nftset get_geoip ipset network_get_gateway network_get_device; do eval "$f() { :; }"; done
	get_new_port() { echo "$1"; }; first_type() { :; }; md5sum() { cat > /dev/null; echo "k -"; }; get_direct_dns_mode() { echo auto; }
	REDIRECT() { echo "REDIRECT $1 $2"; }; get_jump_nft() { :; }; get_jump_ipt() { :; }
	nft() { printf '%s\n' "$*" >> "$T/rules"; }
	ipt() { for f in "$@"; do printf '%s ' "$f"; done >> "$T/rules"; echo >> "$T/rules"; }
	APP_PATH=$T XRAY_BIN=/x SINGBOX_BIN=/s ENABLED_ACLS=1 ENABLED_DEFAULT_ACL=0 CLIENT_PROXY=1 NODE=a is_tproxy=TPROXY TCP_PROXY_WAY=tproxy
	TCP_NO_REDIR_PORTS=disable UDP_NO_REDIR_PORTS=disable TCP_PROXY_DROP_PORTS=disable UDP_PROXY_DROP_PORTS=disable TCP_REDIR_PORTS=80,443 UDP_REDIR_PORTS=1:65535
	NFTABLE_NAME="inet passwall" nft_prerouting_chain=PSW_MANGLE NFTSET_BLACK=black NFTSET_WHITE=white NFTSET_BLOCK=block NFTSET_CHN=chn NFTSET_BLACK_STATIC=black_static
	IPSET_BLACK=black IPSET_WHITE=white IPSET_BLOCK=block IPSET_CHN=chn ipt_n="ipt nat" ipt_m="ipt mangle" ip6t_n=: ip6t_m=:
	printf '#!/bin/sh\n' > "$T/lease2hosts.sh"; chmod +x "$T/lease2hosts.sh"
	load_acl 2> "$T/err"
	cat "$T/rules"
)
# 命令是否执行过
hit() { [ -e "$T/hit" ] && { rm -f "$T/hit"; echo yes; } || echo no; }
# 每条规则的名称，按出现的顺序，去掉重复的
names() { rules $1 | sed -n 's/.*comment[ "]*\([^" ]*\).*/\1/p' | awk '!seen[$0]++' | tr '\n' ' '; }
# 在 $T/got 中：名称为 $1 的规则里，代理全部网站那一条使用的 TCP 端口；有没有带 $2 的规则
ports() { grep "comment[ \"]*$1[ \"]" "$T/got" | grep "tcp.*dport.*PSW_RULE" | grep -v "set\|@" | sed 's/.*dport[s]* *{*\([0-9:,-]*\).*/\1/' | sort -u | tr '\n' ' '; }
has() { grep "comment[ \"]*$1[ \"]" "$T/got" | grep -q -- "$2" && echo yes || echo no; }

cat > "$T/nodes" <<'EOF'
passwall.a=nodes
passwall.a.type='Xray'
passwall.a.protocol='vmess'
passwall.a.remarks='A'
passwall.b=nodes
passwall.b.type='Xray'
passwall.b.protocol='vmess'
passwall.b.remarks='B'
EOF
acl() { # 编号 选项=值 ...
	echo "passwall.$1=acl_rule"; echo "passwall.$1.enabled='1'"
	_id=$1; shift
	for _option in "$@"; do printf "passwall.%s.%s='%s'\n" "$_id" "${_option%%=*}" "$(printf '%s' "${_option#*=}" | sed "s/'/'\\\\''/g")"; done
}
load() { { cat "$T/nodes"; cat; } > "$T/uci"; }

for fw in nftables iptables; do
	# 编号是随机的，不能按它排序；编号里有 default 的也是普通规则
	{ acl zz1 remarks=first mode=1 node=a sources=192.0.2.10; acl mydefault2 remarks=second mode=1 node=b sources=192.0.2.11; acl aa3 remarks=third mode=1 node=a; } | load
	check "${fw}：按页面上的顺序匹配" "first second third " "$(names $fw)"

	for order in "zz1 aa3" "aa3 zz1"; do
		{ acl ${order% *} remarks=first mode=1 node=a sources=192.0.2.10; acl ${order#* } remarks=second mode=1 node=b sources=192.0.2.11 tcp_redir_ports=8443 tcp_proxy_drop_ports=9999; } | load
		rules $fw > "$T/got"
		check "${fw}：没有单独设置端口的规则使用全局的端口（${order}）" "80,443 " "$(ports first)"
		check "  单独设置的只对自己有效" "8443 " "$(ports second)"
		check "  包括要阻断的端口" "no yes" "$(has first 9999) $(has second 9999)"
	done

	# 没有写明模式时不代理，与列表页显示的一致；不能沿用另一条规则的模式
	for order in "zz1 aa3" "aa3 zz1"; do
		{ acl ${order% *} remarks=first mode=1 node=a sources=192.0.2.10; acl ${order#* } remarks=second node=b sources=192.0.2.11; } | load
		rules $fw > "$T/got"; check "${fw}：没有模式的规则不代理（${order}）" "yes no" "$(has first PSW_RULE) $(has second PSW_RULE)"
		{ acl ${order% *} remarks=first node=a sources=192.0.2.10; acl ${order#* } remarks=second mode=1 node=b sources=192.0.2.11; } | load
		rules $fw > "$T/got"; check "  排在前面时也一样" "no yes" "$(has first PSW_RULE) $(has second PSW_RULE)"
	done

	# 手工把选项写成列表时每一项都有效，不会当作命令执行
	{ acl zz1 remarks=first mode=1 node=a; echo "passwall.zz1.sources='192.0.2.10' '192.0.2.11'"; echo "passwall.zz1.node_lost='x' 'touch $T/hit'"; } | load
	rules $fw > "$T/got"; check "${fw}：来源写成列表" "yes yes no" "$(has first 192.0.2.10) $(has first 192.0.2.11) $(hit)"

	# 备注、端口、接口和来源是用户填写的
	{ acl zz1 "remarks=x\"; touch $T/hit; \$(touch $T/hit) \`touch $T/hit\` \\ 'q'" mode=1 node=a sources=192.0.2.10; } | load
	rules $fw > "$T/got"; check "${fw}：备注中的命令不执行" "no" "$(hit)"
	# nftables 的规则不经过 shell，注释中只有引号和反斜杠会破坏规则
	[ "$fw" = nftables ] && special='["\\]' || special='["\\`$;'"']"
	check "  规则的注释中没有特殊字符" "yes 0" "$(grep -q 192.0.2.10 "$T/got" && echo yes) $(sed 's/comment "\([^"]*\)"/\1/' "$T/got" | grep -c "$special")"
	{ acl zz1 "remarks=x
passwall.zz1.node='b'
touch $T/hit" mode=1 node=a sources=192.0.2.10; acl aa3 remarks=second mode=1 node=a sources=192.0.2.11; } | load
	rules $fw > "$T/got"; check "  备注中有换行" "yes yes no" "$(grep -q 192.0.2.10 "$T/got" && echo yes) $(has second 192.0.2.11) $(hit)"
	check "  每条规则都是一行" "0" "$(grep -vc '^add\|^nat\|^mangle' "$T/got")"
	{ acl zz1 remarks=first mode=1 node=a sources=192.0.2.10 "tcp_redir_ports=80, 443,\$(touch\${IFS}$T/hit),70000,9-5,8000-8080" "interface=br-lan;touch\${IFS}$T/hit" "tcp_no_redir_ports=1;touch\${IFS}$T/hit,22"
		acl aa3 remarks=second mode=1 node=a "sources=192.0.2.11 ipset:x;touch\${IFS}$T/hit 00:00:5e:00:53:01" tcp_redir_ports=abc tcp_no_redir_ports=abc; } | load
	rules $fw > "$T/got"; check "${fw}：端口、接口和来源中的命令不执行" "no 0" "$(hit) $(grep -c '[;$]' "$T/got")"
	check "  端口：去掉空格和写错的项" "no no yes yes" "$(has first 70000) $(has first '9[-:]5') $(has first '8000[-:]8080') $(has first '80,443')"
	check "  全部写错时使用全局的端口，不会变成全部端口直连" "80,443 " "$(ports second)"
	check "  其他来源照常" "yes yes" "$(has second 192.0.2.11) $(has second 00:00:5e:00:53:01)"
	check "  用户的输入没有拼进代码" "0" "$(grep -c "^CODE.*192" "$T/out")"

	# nftables 的注释最长 128 字节，iptables 的最长 255 字节，超出时规则加载失败。汉字按 3 字节算
	for long in $(printf '%0300d' 0) $(printf '%090d' 0 | sed 's/0/电/g'); do
		{ acl zz1 "remarks=$long" mode=1 node=a sources=192.0.2.10; } | load
		check "${fw}：备注过长时规则仍能加载" "yes" "$(rules $fw > "$T/got"; grep -q 192.0.2.10 "$T/got" && ! grep -q "$long" "$T/got" && echo yes)"
	done
	{ acl zz1 "remarks=客厅 电视" mode=1 node=a sources=192.0.2.10; } | load
	check "  中文备注照旧" "yes" "$(rules $fw | grep -q '客厅[ _]电视' && echo yes)"

	# 手工编辑的配置中可能有没有名称的段
	{ acl cfg0a1b2c remarks=first mode=1 node=a sources=192.0.2.10 tcp_redir_ports=8443; } | load
	rules $fw > "$T/got"; check "${fw}：没有名称的段" "yes 8443 " "$(has first 192.0.2.10) $(ports first)"

	# 用到链式代理的节点被删除后仍然加载规则，由核心阻断；日志里不能只有一对空括号
	{ acl zz1 remarks=first mode=1 node=gone 'node_lost={".name":"gone"}' sources=192.0.2.10; } | load
	: > "$T/log"; rules $fw > "$T/got"
	check "${fw}：节点已被删除" "yes 0 2" "$(has first PSW_RULE) $(grep -c 'node \[\]' "$T/log") $(grep -c 'node \[Deleted node\]' "$T/log")"
done

# 页面保存的选项都要读取，漏掉的会沿用前一条规则的值。两种核心的 DNS 协议都存为 v2ray_dns_mode
options=$(grep '^ACL_OPTIONS=' "$APP/utils.sh" > "$T/options"; . "$T/options"; echo " $ACL_OPTIONS ")
missing=""
for option in $(grep 'option(' "$CBI" | grep -v 'DummyValue\|HideValue\|Button' | sed -n 's/.*option(\("[A-Za-z]*", *\)\{0,1\}[A-Za-z]*, *"\([a-z][a-z0-9_]*\)".*/\2/p' | sed 's/^xray_dns_mode$/v2ray_dns_mode/; s/^singbox_dns_mode$/v2ray_dns_mode/'); do
	case "$options" in *" $option "*) ;; *) missing="$missing $option" ;; esac
done
check "读取页面保存的全部选项" "30 以上" "$([ "$(echo $options | wc -w)" -gt 30 ] && [ -z "$missing" ] && echo "30 以上" || echo "缺少$missing")"

echo "acl_test: $total 项，失败 $failed"
[ "$failed" = 0 ]
