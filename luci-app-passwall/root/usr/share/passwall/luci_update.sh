#!/bin/sh
CONFIG=passwall
ROOT="" # 仅测试时替换
dir="$1"
status="$2"
manager="$3"
force="$4"
target="$5"

acl_file="/usr/share/rpcd/acl.d/luci-app-${CONFIG}.json"
acl_md5_before=$(md5sum "$acl_file" 2>/dev/null | awk '{print $1}')

# 安装前备份配置，格式与“还原备份”页面一致；备份失败则不安装
backup_config() {
	local backup_dir="$ROOT/etc/${CONFIG}/backup" tmp="$dir/backup" f
	(umask 077; mkdir -p "$backup_dir" "$tmp/etc/config" "$tmp/etc/${CONFIG}") && chmod 700 "$backup_dir" || return 1
	for f in "etc/config/${CONFIG}" "etc/config/${CONFIG}_server" "etc/${CONFIG}/rules"; do
		[ ! -e "$ROOT/$f" ] || cp -rp "$ROOT/$f" "$tmp/$f" || return 1
	done
	echo "$version" > "$tmp/${CONFIG}-version"
	(umask 077; tar -czf "$backup_dir/new.tmp" -C "$tmp" etc "${CONFIG}-version") || {
		rm -f "$backup_dir/new.tmp"
		return 1
	}
	mv -f "$backup_dir/new.tmp" "$backup_dir/$(date +%Y%m%d%H%M%S)-${version:-unknown}.tar.gz" || return 1
	ls "$backup_dir"/*.tar.gz | sort -r | sed '1,3d' | while read -r f; do rm -f "$f"; done
}

# 已安装的版本，写法与发布版本一致（26.12.26-r101 → 26.12.26-101）
installed_version() {
	if [ "$manager" = apk ]; then
		apk --no-network list --installed "luci-app-${CONFIG}" 2>/dev/null | awk '{print $1}' | cut -d- -f4-
	else
		opkg list-installed "luci-app-${CONFIG}" 2>/dev/null | awk '{print $3}'
	fi | sed 's/-r\([0-9]*\)$/-\1/'
}

is_running() {
	busybox pgrep -f "/tmp/etc/$1/bin" >/dev/null 2>&1
}

version=$(cat "$ROOT/tmp/etc/${CONFIG}_tmp/${CONFIG}_version" 2>/dev/null)
if ! backup_config; then
	rm -rf "$dir"
	echo '{"code":2}' > "$status"
	(sleep 60; rm -f "$status") >/dev/null 2>&1 &
	exit 1
fi

# opkg 替换旧版前会停掉服务，此后安装失败时不会恢复；记下启用且正在运行的服务
running=""
for name in "$CONFIG" "${CONFIG}_server"; do
	"$ROOT/etc/init.d/$name" enabled 2>/dev/null && is_running "$name" && running="$running $name"
done

# 语言包可能有几个，也可能没有。它在同一上游版本内版本号不变，须强制重装才能更新；回退需要允许降级
ext=ipk
[ "$manager" = apk ] && ext=apk
app="$dir/luci-app-${CONFIG}.$ext"
set -- "$dir/luci-i18n-${CONFIG}-"*."$ext"
[ -f "$1" ] || shift
before=$(installed_version)
if [ "$manager" = apk ]; then
	extra=""
	# 25.12.0 自带的 apk 还没有这个参数；25.12.1、25.12.2 支持，但没有写进帮助
	apk add --force-reinstall --help 2>&1 | grep -q "unrecognized option" || extra="--force-reinstall"
	[ "$force" = 1 ] && extra="$extra --force-overwrite"
	output=$(apk add --allow-untrusted $extra "$app" "$@" 2>&1)
	result=$?
else
	# opkg 的 --force-reinstall 会先卸载再检查能否安装，主程序只做原地替换，失败时旧版本仍在
	extra="--force-downgrade"
	[ "$force" = 1 ] && extra="$extra --force-reinstall"
	output=$(opkg install $extra "$app" 2>&1)
	result=$?
fi

# 包管理器可能什么也没装却返回成功，以实际装上的版本为准；重装同一版本时看输出里有没有安装动作
changed=1
[ "$before" != "$target" ] || printf '%s\n' "$output" | grep -Eq "^(\([ 0-9]*/[0-9]*\) Reinstalling|Installing) luci-app-${CONFIG} " || changed=0
if [ "$(installed_version)" != "$target" ]; then
	result=1
elif [ "$changed" = 0 ]; then
	[ "$result" != 0 ] || result=4
elif [ "$manager" = apk ]; then
	# 几个包一起安装，主程序已装好时出错的是语言包
	[ "$result" = 0 ] || result=3
elif [ "$result" = 0 ] && [ "$#" -gt 0 ]; then
	opkg install --force-downgrade --force-reinstall "$@" || result=3
fi

rm -rf "$dir"
if [ "$result" = 0 ] || [ "$result" = 3 ]; then
	rm -f "/tmp/etc/${CONFIG}_tmp/${CONFIG}_version" /tmp/luci-indexcache /tmp/luci-indexcache.*
	acl_md5_after=$(md5sum "$acl_file" 2>/dev/null | awk '{print $1}')
	# rpcd only reads ACL definitions at startup. Restart it only when the ACL
	# file actually changed, so in-place updates no longer drop the web session.
	if [ "$acl_md5_before" != "$acl_md5_after" ] && [ -x /etc/init.d/rpcd ]; then
		/etc/init.d/rpcd restart >/dev/null 2>&1
	fi
	if [ -x /etc/init.d/uhttpd ]; then
		/etc/init.d/uhttpd reload >/dev/null 2>&1
	fi
else
	for name in $running; do
		is_running "$name" || "$ROOT/etc/init.d/$name" start
	done
fi
case "$result" in
	0|3|4) echo "{\"code\":$result}" ;;
	*) echo '{"code":1}' ;;
esac > "$status"
(sleep 60; rm -f "$status") >/dev/null 2>&1 &
