#!/bin/sh
CONFIG=passwall
ROOT="" # 仅测试时替换
dir="$1"
status="$2"
manager="$3"
force="$4"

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

version=$(cat "$ROOT/tmp/etc/${CONFIG}_tmp/${CONFIG}_version" 2>/dev/null)
if ! backup_config; then
	rm -rf "$dir"
	echo '{"code":2}' > "$status"
	(sleep 60; rm -f "$status") >/dev/null 2>&1 &
	exit 1
fi

# 语言包在同一上游版本内版本号不变，须强制重装才能更新；回退需要允许降级
app="$dir/luci-app-${CONFIG}" i18n="$dir/luci-i18n-${CONFIG}-zh-cn"
if [ "$manager" = apk ]; then
	extra=""
	# 25.12.0 自带的 apk 还没有这个参数
	apk add --help 2>&1 | grep -q -- "--force-reinstall" && extra="--force-reinstall"
	[ "$force" = 1 ] && extra="$extra --force-overwrite"
	apk add --allow-untrusted $extra "$app.apk" "$i18n.apk"
	result=$?
	app_result=$result
else
	# opkg 的 --force-reinstall 会先卸载再检查能否安装，主程序只做原地替换，失败时旧版本仍在
	extra="--force-downgrade"
	[ "$force" = 1 ] && extra="$extra --force-reinstall"
	opkg install $extra "$app.ipk"
	app_result=$?
	result=$app_result
	[ "$app_result" = 0 ] && { opkg install --force-downgrade --force-reinstall "$i18n.ipk" || result=3; }
fi

rm -rf "$dir"
if [ "$app_result" = 0 ]; then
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
fi
case "$result" in
	0|3) echo "{\"code\":$result}" ;;
	*) echo '{"code":1}' ;;
esac > "$status"
(sleep 60; rm -f "$status") >/dev/null 2>&1 &
