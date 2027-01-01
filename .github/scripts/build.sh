#!/bin/bash
# 在 ghcr.io/openwrt/sdk 的正式版镜像里打包插件，仓库挂载在 /feed，结果放到 /feed/bin。
# 正式版镜像自带编译工具，不从 OpenWrt 官网下载。插件不含二进制程序，依赖由路由器的软件源提供，
# 所以只编译打包要用的 po2lmo、csstidy，再用 NO_DEPS 跳过依赖
set -e
cd /builder
sed -e 's,https://git.openwrt.org/feed/,https://github.com/openwrt/,' \
	-e 's,https://git.openwrt.org/openwrt/,https://github.com/openwrt/,' \
	-e 's,https://git.openwrt.org/project/,https://github.com/openwrt/,' feeds.conf.default > feeds.conf
echo "src-link passwall /feed" >> feeds.conf
./scripts/feeds update -a
./scripts/feeds install -p passwall -f luci-app-passwall
make defconfig
for tool in lua luci-base csstidy; do make "package/$tool/host/compile" V=s; done
make package/luci-app-passwall/compile NO_DEPS=1 V=s
mkdir -p /feed/bin
cp -r bin/packages /feed/bin/
