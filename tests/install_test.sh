#!/bin/sh
# 用法：在仓库根目录执行 sh tests/install_test.sh
# 在临时目录里用假的包管理器执行真实的安装脚本
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
SRC=luci-app-passwall/root/usr/share/passwall/luci_update.sh
total=0 failed=0
check() { total=$((total + 1)); [ "$2" = "$3" ] || { failed=$((failed + 1)); echo "FAIL $1"; echo "  got:  $3"; echo "  want: $2"; }; }
mkdir -p "$T/bin" "$T/etc/config" "$T/etc/passwall/rules" "$T/tmp/etc/passwall_tmp"
echo conf > "$T/etc/config/passwall"; echo rule > "$T/etc/passwall/rules/direct_host"; echo 26.12.26-101 > "$T/tmp/etc/passwall_tmp/passwall_version"
printf '#!/bin/sh\ncase "$*" in *--help) [ -e "%s/oldapk" ] || echo " --force-reinstall"; exit 0 ;; esac\necho "$@" >> "%s/args"\ncase "$*" in *i18n*.ipk) exit $(cat "%s/rc_i18n") ;; esac\nexit $(cat "%s/rc")\n' "$T" "$T" "$T" "$T" > "$T/bin/opkg"
cp "$T/bin/opkg" "$T/bin/apk"
printf '#!/bin/sh\n[ "$1" = 60 ] || exec /bin/sleep "$@"\n' > "$T/bin/sleep"
printf '#!/bin/sh\necho x\n' > "$T/bin/md5sum"
# 备份按秒命名，每次安装给出不同的时间，结果不依赖运行快慢
printf '#!/bin/sh\necho x >> "%s/ticks"\nprintf "203001010000%%02d\\n" "$(wc -l < "%s/ticks")"\n' "$T" "$T" > "$T/bin/date"
# 结果文件由脚本延时删除，测试只看写入的内容
printf '#!/bin/sh\ncase "$*" in "-f %s/status") ;; *) exec /bin/rm "$@" ;; esac\n' "$T" > "$T/bin/rm"
chmod +x "$T/bin/"*
sed "s#^ROOT=.*#ROOT=\"$T\"#; s#/tmp/luci-indexcache#$T/tmp/luci-indexcache#g; s#\"/tmp/etc/#\"$T/tmp/etc/#g" "$SRC" > "$T/run.sh"
run() { rm -f "$T/args"; mkdir -p "$T/work"; echo 26.12.26-101 > "$T/tmp/etc/passwall_tmp/passwall_version"; PATH="$T/bin:$PATH" sh "$T/run.sh" "$T/work" "$T/status" "$1" 0 2>/dev/null; cat "$T/status"; }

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
touch "$T/oldapk"; run apk > /dev/null
check "旧 apk 不带不支持的参数" "" "$(grep -- '--force-reinstall' "$T/args")"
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
