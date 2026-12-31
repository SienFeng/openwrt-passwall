# NetPilot

OpenWrt 上的代理插件，在 LuCI 网页里管理节点、分流规则和 DNS。

NetPilot 基于 [PassWall](https://github.com/Openwrt-Passwall/openwrt-passwall) 开发，由 [SienFeng](https://github.com/SienFeng) 独立维护，与 PassWall 官方项目无隶属关系。

## 功能

- **节点管理**：手动添加、分享链接导入、订阅自动更新，支持延迟测试和分组。
- **多种协议**：Shadowsocks、ShadowsocksR、VMess、VLESS、Trojan、Hysteria2、TUIC、WireGuard、AnyTLS、NaiveProxy、Socks、HTTP 等。
- **分流**：按域名、IP 等规则为不同网站选择不同节点，可使用 GFW 列表、中国列表和 Geo 规则文件。
- **DNS**：支持国内外域名分开解析，可搭配 ChinaDNS-NG、SmartDNS 或 Dnsmasq。
- **访问控制**：为局域网内的不同设备设置不同的代理方式。
- **负载均衡与自动切换**：在多个节点之间分配流量，节点失效时自动切换。
- **链式代理**：节点之间可以逐个串联。
- **Socks 服务与服务器端**：在路由器上提供代理服务，供其他设备连接。
- **在线更新**：在页面上更新插件和各个组件，也可以回退插件版本。

各协议由 Xray、sing-box、Shadowsocks-Rust 等程序提供支持，按需安装即可。

## 安装

在 [Releases](https://github.com/SienFeng/openwrt-passwall/releases) 按系统版本下载主程序 `luci-app-passwall` 和中文语言包 `luci-i18n-passwall-zh-cn`（繁体为 `luci-i18n-passwall-zh-tw`）：

| 文件名开头 | OpenWrt 版本 | 格式 |
| --- | --- | --- |
| `22.03-` | 22.03 及更早 | ipk |
| `23.05-24.10` | 23.05 至 24.10 | ipk |
| `25.12+` | 25.12 及以后 | apk |

把两个文件上传到路由器的同一个空目录，进入该目录执行：

```shell
# ipk
opkg update
opkg install --force-downgrade ./*.ipk

# apk
apk update
apk add --allow-untrusted ./*.apk
```

说明：

- 如果提示缺少依赖，请添加 [openwrt-passwall-build](https://github.com/moetayuko/openwrt-passwall-build) 软件源，或从它的[下载页](https://sourceforge.net/projects/openwrt-passwall-build/files/)获取安装包。
- 使用 Xray 时，版本需要不低于 26.12.22。
- 为兼容现有配置，安装包、配置文件和菜单仍使用 PassWall 的名称。安装后会替换官方版 PassWall，请先备份配置。

## 使用

1. 打开 LuCI 的“服务 → PassWall”。
2. 在“节点列表”添加节点，或在“节点订阅”添加订阅。
3. 在“基本设置”选择节点并打开主开关，然后保存并应用。

无法连接时，先查看插件的日志页面。

### 更新

点击页面顶部的版本号，可以检查更新或回退版本。更新前会自动备份配置，保存在 `/etc/passwall/backup`，保留最近 3 份。Xray、sing-box 等组件在“组件更新”页面更新。

### 换回官方版

下载官方版的安装包，用“安装”一节的命令安装。版本号相同时，ipk 的 `--force-downgrade` 不能省略。官方版只使用一层前置节点，多层链路会变短，请先检查节点设置。

## 编译

在 OpenWrt 源码目录执行 `./scripts/feeds install -a` 之后：

```shell
# 替换 feeds 自带的核心程序
rm -rf feeds/packages/net/{xray-core,v2ray-geodata,sing-box,chinadns-ng,dns2socks,hysteria,ipt2socks,microsocks,naiveproxy,shadowsocks-rust,shadowsocksr-libev,simple-obfs,tcping,v2ray-plugin,xray-plugin,geoview,shadow-tls,smartdns}
git clone https://github.com/Openwrt-Passwall/openwrt-passwall-packages package/passwall-packages

# 替换 feeds 自带的插件
rm -rf feeds/luci/applications/luci-app-passwall
git clone -b release https://github.com/SienFeng/openwrt-passwall package/passwall-luci
```

然后在 `make menuconfig` 的 `LuCI → Applications` 中选择 `luci-app-passwall`。

## 反馈

遇到问题请提交到[本仓库的 Issues](https://github.com/SienFeng/openwrt-passwall/issues)，并附上插件版本、系统版本和日志。请先删除日志里的服务器地址、密码等个人信息。

## 许可证

本项目采用 [GPLv3](LICENSE) 许可证。感谢 PassWall 官方团队和所有贡献者，官方名称与标识的使用说明见 [BRANDING.md](BRANDING.md)。
