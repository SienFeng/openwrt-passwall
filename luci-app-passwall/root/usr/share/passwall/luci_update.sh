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

# 把结果交给页面，一分钟后删除
finish() {
	rm -rf "$dir"
	echo "{\"code\":$1}" > "$status"
	(sleep 60; rm -f "$status") >/dev/null 2>&1 9>&- &
	[ "$1" = 0 ] || [ "$1" = 3 ]
	exit
}

# 日志文字按界面语言翻译。更新失败后插件可能已经不完整，取不到译文时用原文
i18n() {
	lua "$ROOT/usr/share/${CONFIG}/i18n.lua" "$@" 2>/dev/null 9>&- | grep . || printf "$@"
}

# 失败原因写入插件日志，$output 是包管理器等程序的输出，只留最后几行，去掉下载地址里的账号和参数
log_failure() { # 文字 文字中的内容…
	mkdir -p "$ROOT/tmp/log"
	{
		echo "$(date +'%Y-%m-%d %H:%M:%S'): $(i18n "$@")"
		printf '%s\n' "$output" | sed -e 's#://[^/ ]*@#://#g' -e 's#\(://[^ ?]*\)?[^ ]*#\1#g' -e '/^ *$/d' -e 's/^/    /' | tail -n 8 | cut -c 1-200
	} >> "$ROOT/tmp/log/${CONFIG}.log"
}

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

# 已安装的版本，写法与发布版本一致（27.01.01-r001 → 27.01.01-001）。
# opkg 正被别的程序使用时查询会失败，稍后重试，否则已经装好也会被当作失败
installed_version() { # 包名
	local output try=0
	if [ "$manager" = apk ]; then
		output=$(apk --no-network list --installed "$1" 2>/dev/null 9>&- | awk '{print $1}')
		output=${output#"$1-"}
	else
		until output=$(opkg list-installed "$1" 2>/dev/null 9>&-); do
			try=$((try + 1))
			[ "$try" -le 10 ] || break
			sleep 3 9>&-
		done
		output=$(printf '%s\n' "$output" | awk '{print $3}')
	fi
	printf '%s\n' "$output" | sed 's/-r\([0-9]*\)$/-\1/'
}

# opkg 写文件出错（例如空间写满）时也返回成功，所以与安装包逐个比较，有文件没有写好时改变结果。
# /etc 里是配置和只运行一次的脚本，不比较；安装包解不开时不作判断
check_files() { # 安装包 有文件没有写好时的结果
	local f broken
	rm -rf "$dir/check"
	mkdir -p "$dir/check"
	tar -xzOf "$1" ./data.tar.gz 2>/dev/null | tar -xzf - -C "$dir/check" 2>/dev/null || return 0
	broken=$(cd "$dir/check" && find . -type f | while read -r f; do
		f=${f#.}
		case "$f" in (/etc/*) ;; (*) cmp -s "$dir/check$f" "$ROOT$f" || echo "$f" ;; esac
	done | head -n 5)
	[ -n "$broken" ] || return 0
	result=$2
	output="$(i18n "These files are incomplete. Free up storage space, then run a force update:")
$broken"
}

is_running() {
	busybox pgrep -f "/tmp/etc/$1/bin" >/dev/null 2>&1
}

# 同时只执行一个更新。锁在脚本退出时失效，异常中断也一样，前提是启动的程序都不继承它（9>&-）
output=""
mkdir -p "$ROOT/var/lock"
exec 9>"$ROOT/var/lock/${CONFIG}_update.lock"
if ! flock -xn 9; then
	log_failure "NetPilot was not updated to %s: another update is in progress." "$target"
	finish 5
fi

version=$(cat "$ROOT/tmp/etc/${CONFIG}_tmp/${CONFIG}_version" 2>/dev/null)
if ! output=$(backup_config 2>&1); then
	log_failure "NetPilot was not updated to %s: the configuration backup failed." "$target"
	finish 2
fi

# opkg 替换旧版前会停掉服务，安装失败时不会恢复。记下正在运行的服务，不管它是否开机启动
running=""
for name in "$CONFIG" "${CONFIG}_server"; do
	is_running "$name" && running="$running $name"
done

# 重装同一版本和回退都要加参数。主程序先单独安装，失败时不动语言包。语言包可能有几个，也可能没有
ext=ipk
[ "$manager" = apk ] && ext=apk
app="$dir/luci-app-${CONFIG}.$ext"
set -- "$dir/luci-i18n-${CONFIG}-"*."$ext"
[ -f "$1" ] || shift
before=$(installed_version "luci-app-${CONFIG}")
if [ "$manager" = apk ]; then
	extra=""
	# 25.12.0 自带的 apk 还没有这个参数；25.12.1、25.12.2 支持，但没有写进帮助
	apk add --force-reinstall --help 2>&1 9>&- | grep -q "unrecognized option" || extra="--force-reinstall"
	[ "$force" = 1 ] && extra="$extra --force-overwrite"
	output=$(apk add --allow-untrusted $extra "$app" "$@" 2>&1 9>&-)
	result=$?
else
	# 原地替换：依赖或空间检查不通过时旧版本不受影响，但替换文件途中出错时旧版本已不完整。
	# 重装同一版本只能用 --force-reinstall，它先卸载再安装，所以不用来更换版本：新版本缺依赖时插件会丢失
	extra="--force-downgrade"
	reinstall=""
	[ "$force" = 1 ] && [ "$before" = "$target" ] && extra="$extra --force-reinstall" && reinstall=1
	# 先卸载时旧版看不出是升级，告诉它装好后会启动新版
	output=$(PASSWALL_UPGRADE=$reinstall opkg install $extra "$app" 2>&1 9>&-)
	result=$?
fi

# 包管理器可能什么也没装却返回成功，以实际装上的版本为准；重装同一版本时看输出里有没有安装动作
changed=1
[ "$before" != "$target" ] || printf '%s\n' "$output" | grep -Eq "^(\([ 0-9]*/[0-9]*\) Reinstalling|Installing) luci-app-${CONFIG} " || changed=0
after=$(installed_version "luci-app-${CONFIG}")
if [ "$after" != "$target" ]; then
	result=1
elif [ "$changed" = 0 ]; then
	[ "$result" != 0 ] || result=4
elif [ "$manager" = apk ]; then
	# 几个包一起安装，主程序已装好时出错的是语言包
	[ "$result" = 0 ] || result=3
elif [ "$result" = 0 ]; then
	check_files "$app" 1
	[ "$result" != 0 ] || [ "$#" = 0 ] || output=$(opkg install $extra "$@" 2>&1 9>&-) || result=3
fi
# 缺依赖时 opkg 什么也没有装，却可能返回成功
for file in "$@"; do
	name=${file##*/}
	[ "$result" != 0 ] || [ "$(installed_version "${name%."$ext"}")" = "$target" ] || result=3
	[ "$result" != 0 ] || [ "$manager" = apk ] || check_files "$file" 3
done

# 版本变了，页面就不能再显示缓存的旧版本，即使安装得不完整
[ "$after" = "$before" ] || rm -f "/tmp/etc/${CONFIG}_tmp/${CONFIG}_version"
if [ "$result" = 0 ] || [ "$result" = 3 ]; then
	rm -f "/tmp/etc/${CONFIG}_tmp/${CONFIG}_version" /tmp/luci-indexcache /tmp/luci-indexcache.*
	acl_md5_after=$(md5sum "$acl_file" 2>/dev/null | awk '{print $1}')
	# rpcd only reads ACL definitions at startup. Restart it only when the ACL
	# file actually changed, so in-place updates no longer drop the web session.
	if [ "$acl_md5_before" != "$acl_md5_after" ] && [ -x /etc/init.d/rpcd ]; then
		/etc/init.d/rpcd restart >/dev/null 2>&1 9>&-
	fi
	if [ -x /etc/init.d/uhttpd ]; then
		/etc/init.d/uhttpd reload >/dev/null 2>&1 9>&-
	fi
	# 没有设为开机启动时，包管理器不启动新版
	for name in $running; do
		"$ROOT/etc/init.d/$name" enabled 9>&- || "$ROOT/etc/init.d/$name" start 9>&-
	done
else
	for name in $running; do
		[ ! -x "$ROOT/etc/init.d/$name" ] || is_running "$name" || "$ROOT/etc/init.d/$name" start 9>&-
	done
fi
case "$result" in
	0) ;;
	3) log_failure "NetPilot was updated to %s, but the language package was not installed." "$target" ;;
	4) log_failure "NetPilot was not updated to %s: the version has not changed." "$target" ;;
	*) result=1; log_failure "Failed to update NetPilot to %s. The installed version is now %s." "$target" "${after:-$(i18n "unknown")}" ;;
esac
finish "$result"
