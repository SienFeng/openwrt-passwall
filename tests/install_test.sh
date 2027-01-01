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
# 检查是否继承锁要放在子 shell 里：dash 遇到重定向出错会退出整个脚本
# 假的包管理器：installed 是已装版本，installed_<语言> 是语言包的，new 是安装包的版本；输出和返回值按 opkg、apk 源码中的写法。
# rc_i18n 是安装语言包的返回值，nodep 里列出的语言因为缺少依赖而装不上
cat > "$T/bin/opkg" <<EOF
#!/bin/sh
cd "$T"
! ( : >&9 ) 2>/dev/null || echo "\$1" >> inherited
if [ "\$1" = list-installed ]; then
	# busy 里每有一行，查询就因为别的程序正在使用包管理器而失败一次
	[ ! -s busy ] || { sed -i.bak 1d busy; echo "opkg_conf_load: Could not lock /var/lock/opkg.lock: Resource temporarily unavailable." >&2; exit 255; }
	case "\$2" in *i18n*) file=installed_\${2#luci-i18n-passwall-} ;; *) file=installed ;; esac
	[ ! -s \$file ] || echo "\$2 - \$(cat \$file)"
	exit 0
fi
echo "\$@" >> args
echo "\$PASSWALL_UPGRADE" >> upgrade
case "\$*" in *i18n*)
	[ "\$(cat rc_i18n)" = 0 ] || { echo "Collected errors: language package"; exit \$(cat rc_i18n); }
	for file; do case "\$file" in *i18n*)
		file=\${file##*-passwall-}; file=\${file%.ipk}
		if grep -qx "\$file" nodep 2>/dev/null; then echo "Collected errors: cannot find dependency"; else cp new "installed_\$file"; fi ;;
	esac; done
	exit 0 ;;
esac
[ ! -e wait ] || { : > waiting; while [ -e wait ]; do /bin/sleep 0.1; done; }
[ ! -e prerm ] || rm -f running/*
[ ! -e removed ] || { : > installed; rm -f etc/init.d/* running/*; }
[ "\$(cat rc)" = 0 ] || { [ ! -e output ] || cat output; exit "\$(cat rc)"; }
[ ! -e noop ] || { echo "Package luci-app-passwall (\$(cat installed)) installed in root is up to date."; exit 0; }
echo "Installing luci-app-passwall (\$(cat new)) to root..."
cp new installed
EOF
cat > "$T/bin/apk" <<EOF
#!/bin/sh
cd "$T"
case "\$*" in *list*i18n*) for name; do :; done; echo "\$name-\$(cat installed_\${name#luci-i18n-passwall-}) noarch {feeds/luci/luci-app-passwall} (GPL-3.0-only) [installed]"; exit 0 ;; *list*) [ ! -s installed ] || echo "luci-app-passwall-\$(cat installed) noarch {feeds/luci/luci-app-passwall} (GPL-3.0-only) [installed]"; exit 0 ;; esac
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
[ "\$(cat rc_i18n)" = 0 ] || { echo "ERROR: luci-i18n-passwall-zh-cn-\$(cat new): No space left on device"; exit "\$(cat rc_i18n)"; }
for file; do case "\$file" in *i18n*) file=\${file##*-passwall-}; cp new "installed_\${file%.apk}" ;; esac; done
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
! ( : >&9 ) 2>/dev/null || echo "$name" >> "$T/inherited"
case "\$1" in enabled) [ -e "$T/enabled/$name" ] ;; start) echo $name >> "$T/started"; : > "$T/running/$name" ;; esac
EOF
		chmod +x "$T/etc/init.d/$name"
	done
}
services
printf '#!/bin/sh\n! ( : >&9 ) 2>/dev/null || echo sleep >> "%s/inherited"\necho "$1" >> "%s/slept"\n' "$T" "$T" > "$T/bin/sleep"
# macOS 没有 flock 命令，用同样的系统调用代替
command -v flock > /dev/null || cat > "$T/bin/flock" <<EOF
#!/usr/bin/env python3
import fcntl, sys
try:
    fcntl.flock(int(sys.argv[2]), fcntl.LOCK_EX | (fcntl.LOCK_NB if "n" in sys.argv[1] else 0))
except OSError:
    sys.exit(1)
EOF
printf '#!/bin/sh\necho x\n' > "$T/bin/md5sum"
# 翻译日志文字：存在 translated 时给出译文，否则相当于插件已不完整、没有任何输出
printf '#!/bin/sh\n! ( : >&9 ) 2>/dev/null || echo lua >> "%s/inherited"\n[ ! -e "%s/translated" ] || echo "译文 $*"\n' "$T" "$T" > "$T/bin/lua"
# 备份按秒命名，每次安装给出不同的时间，结果不依赖运行快慢
printf '#!/bin/sh\necho x >> "%s/ticks"\nprintf "203001010000%%02d\\n" "$(wc -l < "%s/ticks")"\n' "$T" "$T" > "$T/bin/date"
# 结果文件由脚本延时删除，测试只看写入的内容
printf '#!/bin/sh\ncase "$*" in "-f %s/status" | "-f %s/status2") ;; *) exec /bin/rm "$@" ;; esac\n' "$T" "$T" > "$T/bin/rm"
chmod +x "$T/bin/"*
sed "s#^ROOT=.*#ROOT=\"$T\"#; s#/tmp/luci-indexcache#$T/tmp/luci-indexcache#g; s#\"/tmp/etc/#\"$T/tmp/etc/#g" "$SRC" > "$T/run.sh"
# 用法：run <包管理器> [安装包版本] [是否强制]。已装 101，页面选定的版本始终是安装包应有的版本；languages 是一起下载的语言包
run() {
	rm -f "$T/args" "$T/started" "$T/upgrade"; mkdir -p "$T/work"; echo 26.12.26-101 > "$T/tmp/etc/passwall_tmp/passwall_version"
	case "$1" in apk) ext=apk ;; *) ext=ipk ;; esac
	for name in luci-app-passwall $(for i in $languages; do echo "luci-i18n-passwall-$i"; done); do [ -e "$T/work/$name.$ext" ] || : > "$T/work/$name.$ext"; done
	new="${2:-26.12.26-102}"; echo "$new" > "$T/new"; echo "${old:-26.12.26-101}" | tee "$T/installed" "$T/installed_zh-cn" > "$T/installed_zh-tw"
	PATH="$T/bin:$PATH" sh "$T/run.sh" "$T/work" "$T/status" "$1" "${3:-0}" "$(echo "$new" | sed 's/-r/-/')" > /dev/null 2>&1; cat "$T/status"
}

languages=zh-cn
echo 0 > "$T/rc"; echo 0 > "$T/rc_i18n"
check "安装成功" '{"code":0}' "$(run opkg)"
check "opkg 主程序原地替换" "install --force-downgrade $T/work/luci-app-passwall.ipk" "$(sed -n 1p "$T/args")"
check "opkg 语言包单独安装" "install --force-downgrade $T/work/luci-i18n-passwall-zh-cn.ipk" "$(sed -n 2p "$T/args")"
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
check "  opkg 全部安装" "install --force-downgrade $T/work/luci-i18n-passwall-zh-cn.ipk $T/work/luci-i18n-passwall-zh-tw.ipk" "$(sed -n 2p "$T/args")"
check "  强制重装时全部重装" "install --force-downgrade --force-reinstall $T/work/luci-i18n-passwall-zh-cn.ipk $T/work/luci-i18n-passwall-zh-tw.ipk" "$(run opkg 26.12.26-101 1 > /dev/null; sed -n 2p "$T/args")"
run apk > /dev/null
check "  apk 一次装完" 1 "$(grep -c "$T/work/luci-app-passwall.apk $T/work/luci-i18n-passwall-zh-cn.apk $T/work/luci-i18n-passwall-zh-tw.apk\$" "$T/args")"
for i in $languages; do echo $i > "$T/nodep"; check "  其中一个没有装上：$i" '{"code":3}' "$(run opkg)"; done; rm -f "$T/nodep"
echo 1 > "$T/rc_i18n"; languages=
check "没有语言包" '{"code":0}' "$(run opkg)"
check "  opkg 只装主程序" "install --force-downgrade $T/work/luci-app-passwall.ipk" "$(cat "$T/args")"
echo 0 > "$T/rc_i18n"
check "  apk 没有语言包" '{"code":0}' "$(run apk)"
check "  apk 只装主程序" "" "$(grep i18n "$T/args")"
languages=zh-cn

# 核对实际装上的版本
old=26.12.26-r101
check "旧 apk 换版本" '{"code":0}' "$(run apk 26.12.26-r102)"
check "换成日期版本（apk）" '{"code":0}' "$(run apk 27.01.01-r001)"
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
check "  主程序和语言包都重装" "2" "$(grep -c -- '--force-reinstall' "$T/args")"
check "  先卸载再安装，告诉旧版之后会启动新版" "1" "$(head -n 1 "$T/upgrade")"
check "opkg 强制换成不同的版本" '{"code":0}' "$(run opkg 26.12.26-102 1)"
check "  升级由 opkg 自己标明" "" "$(head -n 1 "$T/upgrade")"
check "  不先卸载旧版本，否则缺依赖时插件会丢失" "" "$(grep -- '--force-reinstall' "$T/args")"
echo zh-cn > "$T/nodep"
check "opkg 没有装上语言包却返回成功" '{"code":3}' "$(run opkg)"
rm -f "$T/nodep"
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
check "没有设为开机启动、但原来在运行的也要恢复" "$all" "$(restored "$all" passwall_server opkg)"
rm -f "$T/prerm"
check "仍在运行的不重复启动" "" "$(restored "$all" "$all" opkg)"
check "apk 失败时服务没有停过" "" "$(restored "$all" "$all" apk)"
touch "$T/prerm" "$T/removed"
check "旧版已被删除时如实返回" '{"code":1}' "$(restored "$all" "$all" opkg > /dev/null; cat "$T/status")"
rm -f "$T/removed"; services
echo 0 > "$T/rc"
check "安装成功时由安装包启动" "" "$(restored "$all" "$all" opkg)"
check "  没有设为开机启动时安装包不启动，原来在运行的在这里启动新版" "passwall" "$(restored "$all" passwall_server opkg)"
check "  原来没有运行的不启动" "" "$(restored "" "" opkg)"
rm -f "$T/prerm"; check "  apk 升级时旧版一直在运行，也要换成新版" "passwall" "$(restored "$all" passwall_server apk)"; touch "$T/prerm"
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

# 官方在 22.03 及更早系统上的安装包不带修订号
echo 0 > "$T/rc"; echo 0 > "$T/rc_i18n"; old=26.12.26
check "从不带修订号的官方版更新" '{"code":0}' "$(run opkg 26.12.26-r101)"
old=26.12.26-r101
sed 's/^cp new installed$/echo 26.12.26 > installed/' "$T/bin/opkg" > "$T/opkg.lost"; cp "$T/bin/opkg" "$T/opkg.good"
cat "$T/opkg.lost" > "$T/bin/opkg"
check "装上的版本丢了修订号时报失败" '{"code":1}' "$(run opkg 26.12.26-r102)"
cat "$T/opkg.good" > "$T/bin/opkg"; old=

# 包管理器正被别的程序使用时，查询版本要重试，不能把已装好的当作失败
rm -f "$T/slept"; printf '\n\n\n' > "$T/busy"
check "查询版本时包管理器被占用，稍后重试" '{"code":0}' "$(run opkg)"
check "  每次重试前等待" "3" "$(grep -vc '^60$' "$T/slept")"
i=0; while [ $i -lt 99 ]; do echo; i=$((i + 1)); done > "$T/busy"
check "一直被占用时不会无限等待" '{"code":1}' "$(run opkg)"
: > "$T/busy"

# 失败原因写入插件日志
log() { rm -f "$T/tmp/log/passwall.log"; run "$@" > /dev/null; cat "$T/tmp/log/passwall.log" 2>/dev/null; }
check "成功时不写日志" "" "$(log opkg)"
echo 1 > "$T/rc"
{ echo "Downloading https://user:secret@example.com/packages/Packages.gz?token=abc"; i=0; while [ $i -lt 50 ]; do echo "line $i"; i=$((i + 1)); done; echo " * satisfy_dependencies_for: Cannot satisfy the following dependencies for luci-app-passwall: foo"; } > "$T/output"
check "安装失败的原因" "yes" "$(log opkg | grep -q 'Cannot satisfy the following dependencies for luci-app-passwall: foo' && echo yes)"
check "  写明是更新失败，以及现在的版本" "yes" "$(log opkg | grep -q 'Failed to update NetPilot to 26.12.26-102. The installed version is now 26.12.26-101.' && echo yes)"
check "  按界面语言翻译" "yes" "$(touch "$T/translated"; log opkg | grep -q "译文 $T/usr/share/passwall/i18n.lua Failed to update NetPilot to %s. The installed version is now %s. 26.12.26-102 26.12.26-101" && echo yes)"
rm -f "$T/translated"
check "  行数有限" "yes" "$([ "$(log opkg | wc -l)" -le 12 ] && echo yes)"
echo "Downloading https://user:secret@example.com/packages/Packages.gz?token=abc $(printf '%0500d' 0)" > "$T/output"
check "  不写账号和参数" "" "$(log opkg | grep 'secret\|abc')"
check "  过长的行截断" "yes" "$([ "$(log opkg | wc -c)" -le 400 ] && echo yes)"
rm -f "$T/output"; echo 0 > "$T/rc"; echo 1 > "$T/rc_i18n"
check "语言包失败的原因" "yes" "$(log opkg | grep -q 'language package' && echo yes)"
check "apk 失败的原因" "yes" "$(log apk 26.12.26-r102 | grep -q 'No space left on device' && echo yes)"
echo 0 > "$T/rc_i18n"

# opkg 写文件出错（例如空间写满）时也返回成功，要与安装包逐个比较
ipk() { # 安装包 包内的文件…
	name="$1"; shift
	for f in "$@"; do mkdir -p "$T/pack/$name/$(dirname "$f")"; echo "new $f" > "$T/pack/$name/$f"; done
	mkdir -p "$T/pack/out" "$T/work"
	tar -czf "$T/pack/out/data.tar.gz" -C "$T/pack/$name" . && tar -czf "$T/work/$name.ipk" -C "$T/pack/out" ./data.tar.gz
}
packed() { ipk luci-app-passwall usr/share/passwall/app.sh "usr/share/a b/rules" etc/config/passwall; for i in $languages; do ipk luci-i18n-passwall-$i usr/lib/passwall.$i.lmo; done; run "$@"; }
languages="zh-cn zh-tw"
packed opkg > /dev/null; for i in luci-app-passwall luci-i18n-passwall-zh-cn luci-i18n-passwall-zh-tw; do cp -R "$T/pack/$i/usr" "$T/"; done
check "文件都写好了，自己改过的配置不算" '{"code":0}' "$(packed opkg)"
: > "$T/usr/share/a b/rules"
check "有文件没有写完" '{"code":1}' "$(packed opkg)"
check "  不再安装语言包" "" "$(grep i18n "$T/args")"
check "  版本已经变了，页面上不再显示旧版本" "" "$(ls "$T/tmp/etc/passwall_tmp")"
check "  日志写明是哪个文件" "yes" "$(rm -f "$T/tmp/log/passwall.log"; packed opkg > /dev/null; grep -q '/usr/share/a b/rules$' "$T/tmp/log/passwall.log" && echo yes)"
rm -rf "$T/usr/share"
check "缺少文件" '{"code":1}' "$(packed opkg)"
cp -R "$T/pack/luci-app-passwall/usr" "$T/"
for i in $languages; do
	: > "$T/usr/lib/passwall.$i.lmo"; check "语言包没有写完：$i" '{"code":3}' "$(packed opkg)"
	cp -R "$T/pack/luci-i18n-passwall-$i/usr" "$T/"
done
rm -rf "$T/usr"; languages=zh-cn

# 同时只能有一个更新
rm -f "$T/waiting"; touch "$T/wait"
run opkg > "$T/first" &
while [ ! -e "$T/waiting" ]; do /bin/sleep 0.1; done
mkdir -p "$T/work2"; before=$(ls "$T/etc/passwall/backup"; wc -l < "$T/args")
PATH="$T/bin:$PATH" sh "$T/run.sh" "$T/work2" "$T/status2" opkg 0 26.12.26-103 > /dev/null 2>&1
check "正在更新时拒绝另一个更新" '{"code":5}' "$(cat "$T/status2")"
check "  没有备份或安装" "$before" "$(ls "$T/etc/passwall/backup"; wc -l < "$T/args")"
check "  清理自己的安装包，不动正在用的" "work" "$(ls "$T" | grep '^work')"
rm -f "$T/wait"; wait
check "  先开始的照常完成" '{"code":0}' "$(cat "$T/first")"
# 更新脚本中途被结束：等包管理器也退出，锁就失效
rm -f "$T/waiting"; touch "$T/wait"; mkdir -p "$T/work"
PATH="$T/bin:$PATH" sh "$T/run.sh" "$T/work" "$T/status" opkg 0 26.12.26-102 > /dev/null 2>&1 & pid=$!
while [ ! -e "$T/waiting" ]; do /bin/sleep 0.1; done
kill -9 $pid; wait $pid 2> /dev/null
rm -f "$T/wait"; i=0
while result=$(run apk 26.12.26-r102); [ "$result" = '{"code":5}' ] && [ $i -lt 50 ]; do i=$((i + 1)); /bin/sleep 0.1; done
check "中途被结束后锁会失效" '{"code":0}' "$result"
check "启动的程序都不继承锁" "" "$(sort -u "$T/inherited" 2>/dev/null)"

rm -f "$T/args"; printf '#!/bin/sh\necho "tar: No space left on device" >&2\nexit 1\n' > "$T/bin/tar"; chmod +x "$T/bin/tar"
check "备份失败" '{"code":2}' "$(run opkg)"
check "备份失败时不安装" "" "$(ls "$T/args" 2>/dev/null)"
check "备份失败的原因" "yes" "$(log opkg | grep -q 'No space left on device' && echo yes)"

echo "install_test: $total 项，失败 $failed"
[ "$failed" = 0 ]
