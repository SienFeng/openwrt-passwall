# Multi-hop Chain Proxy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** 任意类型的单个节点都能指定前置节点，并沿前置关系串联任意层。

**Architecture:** 新增纯函数模块 `luci.passwall.chain` 负责解析与校验链路；两个核心的 `gen_outbound_get_tag` 递归生成前置出站；`app.sh` 把带前置的非核心类型节点交给核心运行。

**Tech Stack:** Lua 5.1、BusyBox ash、LuCI CBI；测试用纯 Lua 脚本，另用真实 xray / sing-box 校验配置。

**Spec:** `docs/superpowers/specs/2026-12-31-multi-hop-chain-design.md`

## Global Constraints
- 沿用 `chain_proxy="1"` + `preproxy_node`，不迁移配置；落地节点、出口网卡行为不变。
- 链路无效（缺失、循环）必须阻断：Xray 返回 `blackhole`，sing-box 返回 `block`；不得返回 nil 或直连。
- 负载均衡类节点只能作最前一跳；Hysteria2 Realms 不支持前置。
- 仓库公开：代码、测试、文档只用示例地址（192.0.2.0/24、example.com）。

## Review Focus
- 循环经过负载均衡成员或 Socks 服务：应阻断，不能无限递归或反复拉起进程。
- 同一前置被多条规则共用：出站 tag 不得重复（核心会拒绝启动）。
- 端口跳跃的 Hysteria2 作后续跳：取首个端口转发，不把跳跃范围套到本地转发口。
- 负载均衡中有一个成员链路失效：剔除该成员，其余照常。
- 前置节点被删除或订阅更新后消失：引用保留并阻断。

## Tasks

### Task 1: `luasrc/passwall/chain.lua`
Produces:
- `front_id(node) -> string|nil`
- `check(node_id, get_node, opts) -> true | nil, "missing"|"loop", ids`；`opts.front` 为规则级前置，`opts.members(node)` 返回组成员 id 列表
- `path(node_id, get_node, front) -> ids`（最前一跳在首位）
- `is_external(node) -> boolean`（SS-Rust、SSR、Hysteria2、Naiveproxy）
- `relay_port(node) -> number|nil`

- [ ] `tests/chain_test.lua`：1/4 层、无前置、缺失、自环、互环、经组成员成环、经 Socks 服务成环、规则级前置替换、Realms、端口跳跃
- [ ] 失败 → 实现 → 通过 → 提交

### Task 2: Xray 生成器
Modify `util_xray.lua`：`gen_outbound_get_tag` 增加 `proxy_table.front_id` / `as_front`；新增 `gen_front`、`gen_relay`；按 tag 去重；分流规则级前置改走 `front_id`。
- [ ] `tests/gen_test.lua`：断言 dialerProxy 链、Socks 任意位置、外部类型经转发口、规则级前置、共享前置、阻断、均衡剔除、单层与改前等价
- [ ] 失败 → 实现 → 通过；配置再交给 `xray run -test` → 提交

### Task 3: sing-box 生成器
同 Task 2，字段为 `detour`；ShadowTLS 节点的前置挂在 shadowtls 出站上。用 `sing-box check` 校验。

### Task 4: 转发时的 TLS 域名
`util_hysteria2.lua`、`util_naiveproxy.lua`、两个核心的 `gen_config`：`server_host` 为转发地址且未设 SNI 时，沿用原域名；核心忽略该节点自身前置。

### Task 5: 启动与测速
`app.sh`（`run_socks`、`start_global`、ACL）、`test.sh`、`haproxy.lua`：带前置的非核心节点交给核心；没有可用核心则报错退出。`tests/shell_test.sh` 覆盖选择逻辑。

### Task 6: 页面、删除、订阅
新增 `client/include/chain_options.lua` 供 5 个非核心类型页使用；sing-box / Xray 页共用其校验与路径显示；删除保留前置引用并提示受影响节点；订阅更新不清除前置引用；补翻译。

### Task 7: 终审
全部测试 + 真实核心端到端三跳 + 独立 Opus 全分支审查。
