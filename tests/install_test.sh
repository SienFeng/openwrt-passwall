#!/bin/sh
# 用法：在仓库根目录执行 sh tests/install_test.sh
# 在临时目录里用假的包管理器执行真实的安装脚本
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
SRC=luci-app-passwall/root/usr/share/passwall/luci_update.sh
total=0 failed=0
check() { total=$((total + 1)); [ "$2" = "$3" ] || { failed=$((failed + 1)); echo "FAIL $1"; echo "  got:  $3"; echo "  want: $2"; }; }
mkdir -p "$T/bin" "$T/etc/config" "$T/etc/init.d" "$T/etc/passwall/rules" "$T/tmp/etc/passwall_tmp" "$T/running" "$T/enabled"
echo conf > "$T/etc/config/passwall"; echo rule > "$T/etc/passwall/rules/direct_host"; echo 26.12.26-101 > "$T/tmp/etc/passwall_tmp/passwall_version"
# 假的包管理器：installed 是已装版本，new 是安装包的版本；输出和返回值按 opkg、apk 源码中的写法
cat > "$T/bin/opkg" <<EOF
#!/bin/sh
cd "$T"
[ "\$1" != list-installed ] || { [ ! -s installed ] || echo "\$2 - \$(cat installed)"; exit 0; }
echo "\$@" >> args
case "\$*" in *i18n*) exit \$(cat rc_i18n) ;; esac
[ ! -e prerm ] || rm -f running/*
[ ! -e removed ] || { : > installed; rm -f etc/init.d/*; }
[ "\$(cat rc)" = 0 ] || exit "\$(cat rc)"
[ ! -e noop ] || { echo "Package luci-app-passwall (\$(cat installed)) installed in root is up to date."; exit 0; }
echo "Installing luci-app-passwall (\$(cat new)) to root..."
cp new installed
EOF
cat > "$T/bin/apk" <<EOF
#!/bin/sh
cd "$T"
case "\$*" in *list*) [ ! -s installed ] || echo "luci-app-passwall-\$(cat installed) noarch {feeds/luci/luci-app-passwall} (GPL-3.0-only) [installed]"; exit 0 ;; esac
case "\$(cat apk):\$*" in
	25.12.0:*--force-reinstall*) echo "ERROR: command line: unrecognized option 'force-reinstall'" >&2; exit 1 ;;
	25.12.[12]:*--help | 25.12.0:*--help) echo "Usage: apk add [<OPTIONS>...] PACKAGES..."; exit 1 ;;
	*--help) echo "  --force-reinstall  Allow reinstalling already-installed packages"; exit 1 ;;
esac
echo "\$@" >> args
[ "\$(cat rc)" = 0 ] || { echo "ERROR: luci-app-passwall-\$(cat new): No space left on device"; exit "\$(cat rc)"; }
if ! cmp -s installed new; then echo "(1/2) Upgrading luci-app-passwall (\$(cat installed) -> \$(cat new))"
elif [ -e noop ]; then echo "(1/2) [APK unavailable, skipped] Reinstalling luci-app-passwall (\$(cat new))"
else case "\$*" in *--force-reinstall*) echo "(1/2) Reinstalling luci-app-passwall (\$(cat new))" ;; esac; fi
[ -e lying ] || cp new installed
[ "\$(cat rc_i18n)" = 0 ] || { echo "ERROR: luci-i18n-passwall-zh-cn-26.360.1: No space left on device"; exit "\$(cat rc_i18n)"; }
echo "OK: 62 MiB in 181 packages"
EOF
echo 25.12.3 > "$T/apk"
# 服务：running/<名称> 表示有进程在运行，enabled/<名称> 表示开机启动
cat > "$T/bin/busybox" <<EOF
#!/bin/sh
name="\${3##*/tmp/etc/}"
[ "\$1 \$2" = "pgrep -f" ] && [ -e "$T/running/\${name%/bin}" ]
EOF
services() {
	for name in passwall passwall_server; do
		cat > "$T/etc/init.d/$name" <<EOF
#!/bin/sh
case "\$1" in enabled) [ -e "$T/enabled/$name" ] ;; start) echo $name >> "$T/started"; : > "$T/running/$name" ;; esac
EOF
		chmod +x "$T/etc/init.d/$name"
	done
}
services
printf '#!/bin/sh\n[ "$1" = 60 ] || exec /bin/sleep "$@"\n' > "$T/bin/sleep"
printf '#!/bin/sh\necho x\n' > "$T/bin/md5sum"
# 备份按秒命名，每次安装给出不同的时间，结果不依赖运行快慢
printf '#!/bin/sh\necho x >> "%s/ticks"\nprintf "203001010000%%02d\\n" "$(wc -l < "%s/ticks")"\n' "$T" "$T" > "$T/bin/date"
# 结果文件由脚本延时删除，测试只看写入的内容
printf '#!/bin/sh\ncase "$*" in "-f %s/status") ;; *) exec /bin/rm "$@" ;; esac\n' "$T" > "$T/bin/rm"
chmod +x "$T/bin/"*
sed "s#^ROOT=.*#ROOT=\"$T\"#; s#/tmp/luci-indexcache#$T/tmp/luci-indexcache#g; s#\"/tmp/etc/#\"$T/tmp/etc/#g" "$SRC" > "$T/run.sh"
# 用法：run <包管理器> [安装包版本] [是否强制]。已装 101，页面选定的版本始终是安装包应有的版本；languages 是一起下载的语言包
run() {
	rm -f "$T/args" "$T/started"; mkdir -p "$T/work"
	case "$1" in apk) ext=apk ;; *) ext=ipk ;; esac
	for name in luci-app-passwall $(for i in $languages; do echo "luci-i18n-passwall-$i"; done); do : > "$T/work/$name.$ext"; done
	echo 26.12.26-101 > "$T/tmp/etc/passwall_tmp/passwall_version"
	new="${2:-26.12.26-102}"; echo "$new" > "$T/new"; echo "${old:-26.12.26-101}" > "$T/installed"
	PATH="$T/bin:$PATH" sh "$T/run.sh" "$T/work" "$T/status" "$1" "${3:-0}" "$(echo "$new" | sed 's/-r/-/')" > /dev/null 2>&1; cat "$T/status"
}

languages=zh-cn
echo 0 > "$T/rc"; echo 0 > "$T/rc_i18n"
check "安装成功" '{"code":0}' "$(run opkg)"
check "opkg 主程序原地替换" "install --force-downgrade $T/work/luci-app-passwall.ipk" "$(sed -n 1p "$T/args")"
check "opkg 语言包单独重装" "install --force-downgrade --force-reinstall $T/work/luci-i18n-passwall-zh-cn.ipk" "$(sed -n 2p "$T/args")"
B=$(ls "$T/etc/passwall/backup/"*.tar.gz)
check "备份内容" "conf rule 26.12.26-101" "$(mkdir "$T/x"; tar -xzf "$B" -C "$T/x"; echo $(cat "$T/x/etc/config/passwall" "$T/x/etc/passwall/rules/direct_host" "$T/x/passwall-version"))"
check "备份不含旧备份" "" "$(tar -tzf "$B" | grep backup)"
check "备份仅所有者可读" "-rw-------" "$(ls -l "$B" | cut -c1-10)"
check "成功后清除版本缓存" "" "$(ls "$T/tmp/etc/passwall_tmp")"
check "apk 重装" '{"code":0}' "$(run apk)"
check "apk 参数" "yes" "$(grep -q -- '--force-reinstall' "$T/args" && echo yes)"
echo 25.12.0 > "$T/apk"; run apk > /dev/null
check "旧 apk 不带不支持的参数" "" "$(grep -- '--force-reinstall' "$T/args")"

# 语言包可能有几个，也可能没有
languages="zh-cn zh-tw"
check "两个语言包" '{"code":0}' "$(run opkg)"
check "opkg 重装全部语言包" "install --force-downgrade --force-reinstall $T/work/luci-i18n-passwall-zh-cn.ipk $T/work/luci-i18n-passwall-zh-tw.ipk" "$(sed -n 2p "$T/args")"
run apk > /dev/null
check "apk 一次装完" 1 "$(grep -c "$T/work/luci-app-passwall.apk $T/work/luci-i18n-passwall-zh-cn.apk $T/work/luci-i18n-passwall-zh-tw.apk\$" "$T/args")"
echo 1 > "$T/rc_i18n"; languages=
check "没有语言包" '{"code":0}' "$(run opkg)"
check "opkg 只装主程序" "install --force-downgrade $T/work/luci-app-passwall.ipk" "$(cat "$T/args")"
echo 0 > "$T/rc_i18n"
check "apk 没有语言包" '{"code":0}' "$(run apk)"
check "apk 只装主程序" "" "$(grep i18n "$T/args")"
languages=zh-cn

# 核对实际装上的版本
old=26.12.26-r101
check "旧 apk 换版本" '{"code":0}' "$(run apk 26.12.26-r102)"
check "旧 apk 不能重装同一版本" '{"code":4}' "$(run apk 26.12.26-r101 1)"
echo 25.12.1 > "$T/apk"
check "apk 帮助里没有写但支持重装" '{"code":0}' "$(run apk 26.12.26-r101 1)"
check "没有写在帮助里的参数" "yes" "$(grep -q -- '--force-reinstall' "$T/args" && echo yes)"
echo 25.12.3 > "$T/apk"
check "apk 重装同一版本" '{"code":0}' "$(run apk 26.12.26-r101 1)"
check "没有真正安装时不清除版本缓存" "passwall_version" "$(touch "$T/noop"; run apk 26.12.26-r101 1 > /dev/null; ls "$T/tmp/etc/passwall_tmp")"
check "apk 跳过重装" '{"code":4}' "$(run apk 26.12.26-r101 1)"
rm -f "$T/noop"; touch "$T/lying"
check "返回成功但版本不符" '{"code":1}' "$(run apk 26.12.26-r102)"
rm -f "$T/lying"; echo 1 > "$T/rc_i18n"
check "apk 只有语言包失败" '{"code":3}' "$(run apk 26.12.26-r102)"
check "apk 重装时只有语言包失败" '{"code":3}' "$(run apk 26.12.26-r101 1)"
echo 0 > "$T/rc_i18n"; echo 1 > "$T/rc"
check "apk 安装失败" '{"code":1}' "$(run apk 26.12.26-r102)"
check "apk 重装失败" '{"code":1}' "$(run apk 26.12.26-r101 1)"
echo 0 > "$T/rc"; old=
check "opkg 重装同一版本" '{"code":0}' "$(run opkg 26.12.26-101 1)"
touch "$T/noop"
check "opkg 没有重装" '{"code":4}' "$(run opkg 26.12.26-101 1)"
check "opkg 返回成功但版本不符" '{"code":1}' "$(run opkg)"
rm -f "$T/noop"

# 安装前运行的服务，安装失败后要恢复
restored() { rm -f "$T/running/"* "$T/enabled/"*; for i in $1; do touch "$T/running/$i"; done; for i in $2; do touch "$T/enabled/$i"; done; run "$3" > /dev/null; echo $(cat "$T/started" 2>/dev/null); }
all="passwall passwall_server"
echo 1 > "$T/rc"; touch "$T/prerm"
check "opkg 失败后恢复被停掉的服务" "$all" "$(restored "$all" "$all" opkg)"
check "原来没有运行的不启动" "passwall" "$(restored passwall "$all" opkg)"
check "没有启用的不启动" "passwall_server" "$(restored "$all" passwall_server opkg)"
rm -f "$T/prerm"
check "仍在运行的不重复启动" "" "$(restored "$all" "$all" opkg)"
check "apk 失败时服务没有停过" "" "$(restored "$all" "$all" apk)"
touch "$T/prerm" "$T/removed"
check "旧版已被删除时如实返回" '{"code":1}' "$(restored "$all" "$all" opkg > /dev/null; cat "$T/status")"
rm -f "$T/removed"; services
echo 0 > "$T/rc"
check "安装成功时由安装包启动" "" "$(restored "$all" "$all" opkg)"
rm -f "$T/prerm"
echo 1 > "$T/rc_i18n"
check "只有语言包失败" '{"code":3}' "$(run opkg)"
echo 1 > "$T/rc"
check "安装失败如实返回" '{"code":1}' "$(run opkg)"
check "主程序失败后不动语言包" 1 "$(wc -l < "$T/args" | tr -d ' ')"
for i in 1 2 3 4; do : > "$T/etc/passwall/backup/2020010100000$i-old.tar.gz"; done
run opkg > /dev/null
check "最多保留 3 份备份" 3 "$(ls "$T/etc/passwall/backup" | wc -l | tr -d ' ')"
check "删除的是旧备份" "" "$(ls "$T/etc/passwall/backup" | grep '^2020')"
rm -f "$T/args"; printf '#!/bin/sh\nexit 1\n' > "$T/bin/tar"; chmod +x "$T/bin/tar"
check "备份失败" '{"code":2}' "$(run opkg)"
check "备份失败时不安装" "" "$(ls "$T/args" 2>/dev/null)"

echo "install_test: $total 项，失败 $failed"
[ "$failed" = 0 ]
