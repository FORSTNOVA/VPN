# SmartVPN (Windows & Android)

SmartVPN 是面向 Windows 和 Android 的智能分流代理客户端。你可以导入多个订阅，为网站或应用分组指定直连、单个节点或 2–8 跳代理链。Windows 支持系统代理和 TUN，Android 通过系统 VPN 接管流量。

## 下载 v0.5.4-dev.60（预发布）

| 当前环境 | 下载 | 安装方法 |
|---|---|---|
| Windows x64 | [便携 ZIP](https://github.com/FORSTNOVA/VPN/releases/download/v0.5.4-dev.60/SmartVPN-0.5.4-dev.60-windows-x64.zip) | 从托盘完全退出，备份并保留 `SmartVPN-data`，将压缩包内容覆盖到原目录，再运行 `smartvpn_windows.exe` |
| Android ARM64，dev.50、dev.56 原签名版、dev.57–59 原签名普通版 | [dev.50 原签名 APK](https://github.com/FORSTNOVA/VPN/releases/download/v0.5.4-dev.60/SmartVPN-0.5.4-dev.60-android-arm64-dev50-upgrade.apk) | 直接覆盖安装，无需 Root。请勿卸载旧版或清除数据 |
| Android ARM64，全新安装 | [同一份原签名 APK](https://github.com/FORSTNOVA/VPN/releases/download/v0.5.4-dev.60/SmartVPN-0.5.4-dev.60-android-arm64-dev50-upgrade.apk) | 安装后请继续选用 dev.50 原签名升级包 |

**dev.60 仅提供 dev.50 原签名普通版。** dev.56 文件名含 `dev50-upgrade` 或 `signer-dev50` 的普通版都能直接升级。dev.51–56 的 dev51 签名普通版和所有并行版无法用这个 APK 覆盖，请保留原应用和数据，等待同包名、同证书的更新。

[SHA-256 校验文件](https://github.com/FORSTNOVA/VPN/releases/download/v0.5.4-dev.60/SmartVPN-0.5.4-dev.60-SHA256SUMS.txt) · [发布说明](https://github.com/FORSTNOVA/VPN/releases/tag/v0.5.4-dev.60) · [对应源码](https://github.com/FORSTNOVA/VPN/tree/v0.5.4-dev.60) · [完整变更记录](https://github.com/FORSTNOVA/VPN/blob/v0.5.4-dev.60/CHANGELOG.md)

### dev.60 更新

- **国内分流**　Windows 和 Android 共用 TCP、UDP 分流规则。网站、应用和订阅指定的出口仍然有效，UDP 专用规则及 WebRTC 保护仍按协议执行。订阅页面会说明哪些规则未被应用。
- **B 站视频双栈选址**　开启国内加速后，对已判定直连的 B 站视频域名，TCP（443、4483）和 QUIC（443）分别选择 IPv4 或 IPv6。TCP 建连超过 200 毫秒才尝试可用的 IPv6，应用数据只发往先连通的连接。QUIC 会独立校验证书，切网后重新选址。
- **连接诊断**　在「检测」页查看 TCP 建连、UDP 回包和 QUIC 握手结果。部分视频边缘服务的 UDP/486 证书与请求域名不匹配，仍可能影响播放。客户端保留证书校验和原始目标，不强制切换协议。

<details>
<summary>dev.56 双签名下载与升级范围</summary>

[dev.56 发布说明与校验值](https://github.com/FORSTNOVA/VPN/releases/tag/v0.5.4-dev.56) · [本次补发的构建源码](https://github.com/FORSTNOVA/VPN/tree/4bf71385eeeb8f18c3d96674e850ee7e1b1399c5)

已使用 dev.57 及以上版本的用户请勿降级。dev.50 普通版可直接升级，无需 Root。请先保留订阅链接，不要卸载应用或清除数据。

| 当前安装情况 | 下载 dev.56（Android ARM64） | 可覆盖范围 |
|---|---|---|
| dev.50 普通版 | [普通版 · dev50 签名](https://github.com/FORSTNOVA/VPN/releases/download/v0.5.4-dev.56/SmartVPN-0.5.4-dev.56-android-arm64-signer-dev50.apk) | 直接覆盖原版 dev.50 普通版。也可全新安装 |
| 想与普通版共存，尚未安装并行版 | [并行版 · dev50 签名](https://github.com/FORSTNOVA/VPN/releases/download/v0.5.4-dev.56/SmartVPN-0.5.4-dev.56-android-arm64-parallel-signer-dev50.apk) | 本签名的首个并行版，独立安装。无法覆盖普通版或已发布的 dev51 签名并行版 |
| dev.51–55 普通版 | [普通版 · dev51 签名](https://github.com/FORSTNOVA/VPN/releases/download/v0.5.4-dev.56/SmartVPN-0.5.4-dev.56-android-arm64.apk) | 直接覆盖 dev.51–55 同签名普通版 |
| dev.54 或 dev.55 并行版 | [并行版 · dev51 签名](https://github.com/FORSTNOVA/VPN/releases/download/v0.5.4-dev.56/SmartVPN-0.5.4-dev.56-android-arm64-parallel.apk) | 直接覆盖 dev.54、dev.55 同签名并行版 |
| 已装 dev.56 的 `dev50-upgrade` 专用包 | [保留的 dev.50 升级专用包](https://github.com/FORSTNOVA/VPN/releases/download/v0.5.4-dev.56/SmartVPN-0.5.4-dev.56-android-arm64-dev50-upgrade.apk) | 同样可覆盖 dev.50 普通版。已装此包无需重复安装第一行的普通版 |

五个 APK 的版本码均为 **115**。已装 dev.56 的用户无需重装。普通版包名为 `com.smartvpn.client`，并行版为 `com.smartvpn.client.parallel`，两者数据独立。相同包名只有证书一致才能覆盖，两个签名系列不能互换。

- **dev50 签名**的证书 SHA-256 以 `6b1f5a9eb54a` 开头，文件名含 `signer-dev50` 或 `dev50-upgrade`。
- **dev51 签名**的证书 SHA-256 以 `d9786fcc6749` 开头，沿用 dev.56 首次发布的 `android-arm64.apk` 和 `android-arm64-parallel.apk`。

</details>

### 可选迁移到并行版（dev.56）

仅在需要独立应用时使用[并行版](https://github.com/FORSTNOVA/VPN/releases/tag/v0.5.4-dev.56)。dev.50 用户可直接覆盖升级至 dev.60，再在「工具 → 备份与迁移」导出加密备份，在并行版中恢复。下列只读 Root 迁移仅适用于仍运行 dev.50 的设备。

1. 保留原版 dev.50。先在旧版「订阅 → 分享订阅」中确认能取得原始链接，妥善保管，勿上传截图或发给他人。
2. 断开旧版的 VPN，打开「SmartVPN 并行版 → 诊断与工具 → 备份与迁移 → Root 迁移 dev.50」。设置至少 10 个字符的回滚口令，点击「授权只读并预览」。
3. 核对订阅、节点、代理链和分流数量。旧版的订阅密钥属于旧应用。可按原记录补回链接，也可先勾选仅保留缓存。后者会暂停自动合并，之后在「订阅 → 补链接」填写地址，再刷新并按需恢复自动合并。
4. 确认恢复后核对前置、备用和出口。需要固定出口时，在「线路 → 智能选路」选「固定出口、稳定优先、均衡」并应用策略。首次连接需给并行版授予系统 VPN 权限。两版能同时安装，同一用户同一时间只运行一条系统 VPN 连接。
5. 验证新配置可用后，在「备份与迁移」导出一份加密备份。如需撤销本次恢复，在并行版选择「回滚上一次恢复」，使用第 2 步设置的口令。原版配置始终独立。

Root 入口仅识别当前 Android 用户下官方发布的 `com.smartvpn.client` dev.50（版本码 109），核对版本和签名后只读固定配置文件。没有可用的 Root 权限时请保留旧版，可使用旧版分享功能逐条导入订阅。此版本基于公开源码开发，未包含 dev.50 仅在安装包中提供的全部进程分流和 UDP 诊断改动。

### 备份和恢复

在 Windows 或 Android 的「工具 → 备份与迁移」选择导出或恢复 `.svpn` 文件。恢复前会预览来源和内容，确认后替换本机配置。仅保留最近一次恢复前的加密副本，使用该次恢复口令。请把日常备份另存到安全位置，口令丢失无法找回。跨平台恢复后请核对应用分组、连接模式和局域网共享，应用包名和 Windows 进程名不会自动转换。

dev.60 原签名 APK 的应用 ID 为 `com.smartvpn.client`，版本码为 119，使用 dev.50 的签名。Android 新版的本地配置会在首次启动时升级成加密格式，旧版本无法直接读取。Windows 便携数据目录仍使用本机原有格式，应当作为敏感数据保管。

### 近期更新

- **代理链与界面（dev.59）**　总览新增「检查当前路径」。Hysteria 2 第二跳可开启 QUIC 长连接保活，旧链失效后按间隔重建。链路编辑器支持拖动排序和重名检查。[界面与操作说明](frontend/TERMINAL_UI.md) · [dev.59 发布说明](https://github.com/FORSTNOVA/VPN/releases/tag/v0.5.4-dev.59)
- **连接内存（dev.58）**　TCP 收发缓冲区按需增长，保活时释放已排空的空间。转发时复用读缓冲区，Android 按实际包长保存排队的数据包，减少多连接和小包密集场景下的内存占用。
- **流量与显示（dev.58）**　总览和 Windows 桌宠只读取流量汇总，打开「流量」时再加载连接明细。列表按可见范围构建，离开页面后释放历史查询结果。总览图片和桌宠图集按显示大小加载，关闭桌宠时释放图形资源。
- **代理链与传输（dev.57）**　健康的前置节点可先建立连接，慢速备用节点在后台继续检查。SOCKS5 控制连接中断时及时释放对应 UDP 会话。支持会话恢复的标准 TLS 连接可在同一出站复用会话票据。Windows 改进多进程共用端口时的分流与流量归属。
- **总览与线路（dev.57）**　新增雪山通信站主题，区分已接管、已阻断和恢复中等状态。线路页分开标记实际前置、出口和手动选择，支持分段诊断。状态环和线路点亮遵循系统减少动画设置。[界面素材与许可](frontend/assets/README.md)
- **选路、传输与诊断（dev.56）**　在「诊断与工具」测试大文件上传、下载和双向并发，查看故障前后的流量曲线并导出脱敏报告。在「线路」查看固定出口双源核验结果和节点分段诊断，在「流量」核对前置用量和历史占用。严格拦截、经济优先和历史自动整理默认关闭。测速、诊断与订阅更新支持查看进度和取消。
- **上传与断线恢复（dev.55）**　修复持续上传时可能导致隧道退出的 TCP 窗口计算错误。单条连接异常会被隔离。遇到隧道读写故障时，沿用当前路由和 DNS 设置，依次等待 1、2、4 秒再试，手动断开可取消。可在「诊断与工具 → 连接诊断记录」查看故障类别、恢复次数和系统错误码。
- **备份与更新（dev.54）**　新增跨端加密备份、恢复预览和回滚。写盘失败会报告错误。发布前核验包名、版本和签名。订阅支持原位更换链接，保留 ID 和缓存，前缀在重新合并后生效。
- **固定出口（dev.54）**　首选备用前置的出口核验失败后，本轮会继续比较符合条件的候选，最多核验 3 条。工具页显示核验次数与切换原因。
- **稳定与延迟（dev.53）**　在「线路 → 智能选路」选择「固定出口」和「稳定优先」。使用同一出口时，按整链延迟、抖动和近期失败率选择前置。正常换线需综合耗时降低至少 10% 且节省 30 ms。「工具 → 本轮候选」显示成功次数、延迟和切换依据。
- **Android 测速（dev.53）**　单节点测速会在首选站失败时换站复测，保留首次成功的延迟，单独报告连接复用失败。逐跳检测验证握手或转发，整链可用性请用「测整链」检查。
- **智能选路（dev.51）**　在「线路 → 智能选路」选择自动、故障转移或固定出口。为代理链的前置跳添加候选后，固定出口模式会先比较整条路径的表现，再核对出口 IP。无法确认出口一致时保留原路径。
- **DNS 和省电（dev.51）**　开启国内加速与 DNS 防泄露后，境外分流查询会经代理选择 Cloudflare 或 Google。在「工具」查看切换记录与缓存命中率。省电、均衡和高性能三档可分别控制流量更新与线路巡检频率。
- **WARP 手动换入口（dev.43）**　优选会保存本批全部入口，列出测通入口的出口 IP 和地区。在线路页打开「WARP IP 优选」可选用其他入口，下次连接时生效。「复测本批 IP」保留当前选择和地址列表。
- **TUN 持续下载（dev.43）**　修复持续下载时 TCP 确认包排队导致的停顿。
- **热点与局域网共享（dev.42）**　Windows 和 Android 均可开启「允许局域网」，设置固定端口并复制代理地址，供同一网络的设备配置 HTTP 或 SOCKS5 代理。开关默认关闭。Windows TUN 同时修复了与系统移动热点共享的路由冲突。
- **DNS 与长连接（dev.40–41）**　高负载下的 DNS 请求使用独立配额。浏览器查询 HTTPS、SVCB 等记录时，Fake-IP 解析器会返回空应答，避免把域名误报为不存在。Windows 可在连接期间切换单节点与代理链，保留已建立的 TCP 连接。
- **节点与重连（dev.39）**　订阅刷新会区分重名节点。应用分组引用已失效的节点时，提示会指出需要修改的分组。Android 快速重连会等待上一次隧道关闭。

<details>
<summary>历史版本下载</summary>

- [Android ARM64 纯 Rust 预览版 v0.4.0-alpha.21](https://github.com/FORSTNOVA/VPN/releases/download/v0.5.4-dev.5/SmartVPN-0.4.0-alpha.21-rust-pure-arm64-v8a.apk)（已有手机安装后启动闪退的反馈）

### v0.5.3 · Android Rust 预发布版（2026-11-25）

国内加速使用可更新的 IPv4/IPv6 地址列表，按目的 IP 对 TCP 连接分流。应用分组指定的节点或代理链优先。开启 DNS 保护时，名单内的国内域名使用国内加密 DNS，其余域名经当前代理解析。代理链每一跳可设置备用节点，前台通知随隧道状态更新。真机验证中，国内网站可经 Wi-Fi 直连，境外 HTTPS 仍偶发连接重置。

- [下载 Android ARM64 APK（17.6 MiB）](https://github.com/FORSTNOVA/VPN/releases/download/v0.5.3/SmartVPN-0.5.3-release-arm64-v8a.apk) · [查看 v0.5.3 发布说明](https://github.com/FORSTNOVA/VPN/releases/tag/v0.5.3)
- SHA-256：`ca45b64a58a770c177aaf45fa0174a777bd3d42baf508a0d06b3566edf473ea3`

### v0.4.0-alpha.5 · 纯 Rust + `clash-rs` 预览版（Windows / Android）

- **Windows x64 便携 ZIP**：[SmartVPN-0.4.0-alpha.5-rust-pure-windows-x64.zip](https://github.com/FORSTNOVA/VPN/releases/download/v0.4.0-alpha.5/SmartVPN-0.4.0-alpha.5-rust-pure-windows-x64.zip)（~27 MiB）
- **Android ARM64 APK**：[SmartVPN-0.4.0-alpha.5-rust-pure-arm64-v8a.apk](https://github.com/FORSTNOVA/VPN/releases/download/v0.4.0-alpha.5/SmartVPN-0.4.0-alpha.5-rust-pure-arm64-v8a.apk)（~16.7 MiB，支持 Android 16 KB 页对齐）
- **发布说明与 SHA-256 校验**：[v0.4.0-alpha.5 Release](https://github.com/FORSTNOVA/VPN/releases/tag/v0.4.0-alpha.5)

### 传统 Mihomo 轨道
- **v0.3.0-dev.3（预发布）**：[Release 与校验](https://github.com/FORSTNOVA/VPN/releases/tag/v0.3.0-dev.3)（Windows 便携包 / Android APK）
- **v0.2.19（稳定版）**：[Release 与校验](https://github.com/FORSTNOVA/VPN/releases/tag/v0.2.19)

</details>

---

## 核心特性

- **出口 IP 检测**可从节点详情查询出口 IP、归属地、ASN 与 IPPure 风险分，并与 Cloudflare 观测到的出口对照。
- **Cloudflare WARP 入口优选**（Windows / Android）。每个原生 WARP 节点的详情都有「WARP IP 优选」，手动节点和订阅节点均可使用。除节点配置的入口外，每轮还从 WARP 的两个 IPv4 接入网段各抽取两个地址。订阅节点的优选结果保存在本机；同一节点的源配置发生变化后需要重新测速。在线路页选择「生成 WARP 节点」，同意条款后设备直连注册公钥。可直连优选，也可通过支持 UDP 的当前节点或代理链测试。每个候选入口测两轮，分别记录首次 HTTPS、复用连接 HTTPS 和隧道内 UDP DNS 延迟。按成功次数、热请求延迟、UDP 延迟和冷请求延迟选出最多四个入口，各自通过 WARP 隧道从 Cloudflare 串行下载 2 MiB，测速正文合计最多 8 MiB。完整下载成功的入口先按探测成功次数排序，同次数时按「热请求延迟 + 2 MiB 下载耗时的四分之一」从低到高排序，兼顾网页响应和下载速度。直连和每条前置路径分别保存本次全部候选。每个测通的入口显示 Cloudflare 实测的出口 IP 和地区。入口失效时，可在「WARP IP 优选」中展开已保存的列表，选用其他地址并重新连接；「复测本批 IP」只测试已保存的地址。「重新优选」会复用密钥并抽取新地址。
- **Cloudflare CDN 入口优选**（Windows / Android）。在使用 Cloudflare 的 WebSocket + TLS 节点详情中选择「CDN 入口优选」，可按 IPv4 或 IPv6 测试。节点详情使用 Cloudflare 服务域名的 DNS 应答。CFNext 面板使用当前节点 TLS 域名的 DNS 应答与订阅中同端口、同 TLS 和 WebSocket 域名的入口。域名入口通过系统 DNS 解析，结果与已有 IP 合并去重，对官方网段内全部不同候选地址逐个测 HTTPS 延迟并列出结果。可选择按延迟取前 1、3、5、10、20 个候选或全部通过检测的候选，与原入口各下载 2 MiB，按实测下载速度排序。测试链中节点时可指定已配置的前置首选路径。选择「存为节点」后，在线路列表或代理链编辑器选择新副本即可使用。
- **CFNext 面板与上报**。在线路页打开「CFNext 面板 → 一键部署 Pages」，填写账户 ID、具有 Pages 编辑和 Workers KV Storage 编辑权限的令牌及面板密码。SmartVPN 创建独立 Pages 项目和专用 KV，保存生产域名并自动登录，即可开始 IP 优选。也可连接已有面板或部署单文件 Worker。保存的面板地址可在下次启动时再次选择，密码、API 令牌和会话不写入面板地址簿。从测速结果勾选入口后，可在同一个管理页追加到目标面板的自定义订阅，按 IP 和端口去重并回读确认。部署模块校验固定版本 Worker 的 SHA-256。[Next_Kit](https://github.com/PAICNI/Next_Kit) · [CFNext](https://github.com/PAICNI/CFNext/tree/ee96768ee553da3535d15ca69d607d29d98b8914)
  CFNext 由 PAICNI 开发。应用内的 Pages 资源来自原作者发布的 CFNext 3.1.8 单文件部署包。

- **多订阅、静态出口 IP 导入与协议支持**：支持 Clash YAML、sing-box JSON、Base64/URI（`vmess` / `vless` / `trojan` / `ss` / `ss2022`（含多用户 EIH） / `anytls` / `hysteria2` / `tuic` / `warp` / `socks5`）及纯文本 `host:port:user:pass` 静态 SOCKS5 列表订阅拉取；内置公告伪节点过滤、不支持节点容错跳过、保底缓存、多源前缀合并、独立刷新 `Subscription-Userinfo` 剩余流量，以及专用「**导入出口 IP**」批量粘贴/网页表格识别/单条表单弹窗。
- **14 平台可用性检测**：内置节点与代理链出口检测，支持 TikTok、Spotify、Amazon Prime Video、Max (HBO)、巴哈姆特动画疯、Bilibili 港澳台、AbemaTV 等 14 个主流平台（Windows / Android 共享纯 Rust 引擎）。
- **2–8 跳代理链与真连接测速**：支持自定义多跳代理链（`dialer-proxy`），选节点面板支持**实时搜索**与**按订阅分组筛选/折叠**；支持单节点、前置路径与整链 HTTPS 延迟测速并持久化。
- **智能分流与防泄露**：
  - 自动抓取并缓存国内 IPv4/IPv6 CIDR 地址表（`SmartVPNChina`）实现国内直连；支持「国内加速」与软件分组分流。旧游戏名单升级后迁入「游戏直连」分组；Windows 可按进程名或完整路径匹配，Android 按应用包名在 VPN 内分流。一个软件只能加入一个分组，停用的分组也保留归属；要移动软件，先从原组移除。
  - 独立的 **WebRTC 防泄露** 与 **DNS 防泄露**（国内白名单 DoH 直连 + 海外经节点 DoH；支持 `ipv6: false` 与 `UDP/443` QUIC 回退 TCP）。
  - 兼容导入订阅原始分流顺序，并消除与国内加速/防泄露的规则冲突。
- **地区锁与健康巡检**：双源出口地理验证（24h 有效期）、故障驱动同地区自动切换、独立探测防误杀与 Fail-Closed 保护。
- **实时与历史流量统计**：查看实时连接表（进程、目标、命中规则、出站与速率），并以 SQLite 按小时 / 日 / 月 / 年本地持久化历史流量。
- **桌面体验（Windows）**：支持系统代理与 TUN 全设备模式（`wintun.dll` 签名校验下载）、开机登录自启、最小化至托盘、便携目录隔离（`portable.txt` → `SmartVPN-data/`）及可配置的阿米娅 Q 版桌宠（支持右键快捷控 VPN 与全屏自动切换紧凑状态条）。
- **隐私与安全**：本地 API 仅监听 `127.0.0.1` 随机端口并校验 per-run Bearer Token；订阅 URL 凭证自动脱敏不入日志；Android 订阅使用 Android Keystore 加密存储。

---

## 项目结构

| 目录 / 文件 | 说明 |
|---|---|
| `frontend/` | Windows 与 Android 共享 Flutter 界面（含 Windows 托盘与桌宠原生 Runner、Android `VpnService` 桥接） |
| `smartvpn-rust/` | Rust 运行时、Windows 原生服务及便携包构建脚本，也保留了早期预览版实现 |
| `backend/` | v0.2/v0.3 Go 本地服务与 Mihomo 适配层 |
| `backend-rust/` | 原生代理引擎 `engine/`（协议、路由和 TUN）、Rust 核心及 HTTP 宿主 |
| `backend-rust-store/` | Rust SQLite 存储库 |
| `smartvpn-rust/package-native-windows.ps1` / `android.ps1` | Windows x64 原生服务便携包与 Android APK 打包入口 |

---

## 构建与测试

要构建与上述预发布包对应的代码，请使用 [v0.5.4-dev.60 源码](https://github.com/FORSTNOVA/VPN/tree/v0.5.4-dev.60)。在仓库根目录的 PowerShell 中执行以下命令。

```powershell
# Rust 单元测试
. .\smartvpn-rust\build-env.ps1
cargo test --locked --manifest-path smartvpn-rust/Cargo.toml -p smartvpn-native-windows -p smartvpn-runtime --no-default-features --features smartvpn-runtime/smartvpn-engine
# 各模块独立锁定依赖，分开缓存可避免独立构建覆盖宿主依赖。
cargo test --locked --manifest-path backend-rust/engine/Cargo.toml --target-dir .tools/test-target/engine
cargo test --locked --manifest-path backend-rust/host/Cargo.toml --target-dir .tools/test-target/host
cargo test --locked --manifest-path backend-rust/Cargo.toml --target-dir .tools/test-target/core
cargo test --locked --manifest-path backend-rust-store/Cargo.toml --target-dir .tools/test-target/store

# 打包 Windows x64 便携 ZIP 和 dev.50 原签名 ARM64 APK
powershell -ExecutionPolicy Bypass -File smartvpn-rust\package-native-windows.ps1
powershell -ExecutionPolicy Bypass -File .\android.ps1 -Release -Dev50Upgrade

# 运行 Flutter 测试
cd frontend; & ..\.tools\flutter\bin\flutter.bat test
```

### 选择 Android 发布签名

| ARM64 构建目标 | `android.ps1` 参数 | `verify_release.py` 参数 |
|---|---|---|
| dev50 签名的普通版和并行版 | `-Release`，并行版另加 `-ParallelBuild` | `--signing-profile dev50` |
| dev51 签名的普通版和并行版 | `-Release -SigningProfile dev51`，并行版另加 `-ParallelBuild` | `--signing-profile dev51` |
| dev.50 普通版升级专用包 | `-Release -Dev50Upgrade` | `--android-track dev50 --previous-dev50-apk <旧版.apk>` |

两种签名的普通版与并行版校验都支持 `--previous-apk` 指定同签名的上版普通包。默认构建采用 dev50 签名。发布前请核对下载文件名与证书。单独的 `-Dev50Upgrade` 保持原有文件名和包名限制。

可在 Git 忽略的 `frontend/android/key.properties` 中写入 `dev50.storeFile=D:/keys/debug.keystore`，使用 UTF-8 和本机实际路径。`dev51.storeFile` 可单独指定原发布密钥。也可通过环境变量 `SMARTVPN_SIGNING_STORE`、`SMARTVPN_STORE_PASSWORD`、`SMARTVPN_KEY_ALIAS`、`SMARTVPN_KEY_PASSWORD` 覆盖本机设置。发布构建和校验工具均使用 `frontend/android/app/release-signers.properties` 中的公开证书指纹。不要提交密钥库或口令。

将 Windows ZIP 与原签名 APK 按上方下载文件名放入 `dist` 目录，再以此前签发的原版 APK 为参照，检查签名、应用 ID、版本递增、架构和接口，并生成 SHA-256 清单。

```powershell
python backend-rust/verify_release.py --build-tools "$env:ANDROID_HOME\build-tools\36.0.0" --android-track dev50 --previous-dev50-apk dist/android/SmartVPN-0.5.4-dev.50-release-arm64-v8a.apk
```

`--android-track current` 核验 Windows、普通版和并行版，可传 `--previous-apk` 检查普通版升级。`--android-track both` 同时校验两个签名系列，需要传 `--previous-dev50-apk`。

---

## 许可说明

- **当前纯 Rust 发行版**基于自研 `smartvpn-engine`（Windows 便携包随附 WireGuard `wintun.dll`），不含 Mihomo 与 GPL-3.0 组件。
- 历史 **v0.3.x / v0.2.x 轨道**曾随包分发 Mihomo（**GPL-3.0**），完整许可文件位于 `licenses/` 及对应历史发行包 `LICENSES/` 目录。
