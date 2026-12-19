# 更新记录

## v0.5.4-dev.51 · Windows x64 / Android ARM64 预发布版

**升级前请注意**　Android 版本码为 110，签名与 dev.50 不同，不能直接覆盖安装。请事先备份配置。本版以公开提交 `bdc91d3` 为基础，未包含 dev.50 仅在安装包中提供的全部进程分流和 UDP 诊断改动。

- 在「线路 → 智能选路」选择手动、自动选择、故障转移或固定出口。默认保留手动设置，选中具体节点会回到手动模式。选路可偏好稳定、低延迟或下载速度。默认连续失败 2 次后尝试切换，旧线路冷却 60 秒，需连续成功 3 次才重新参与竞争。启用地区锁后只使用验证有效的出口。
- 代理链按已配置的备用跳生成最多 64 种路径，按批次做整链 HTTPS 探测。固定出口模式保留末跳，切换前比对出口 IP。无法确认一致时保留原路径。切换只影响新连接，不主动关闭已有 TCP 连接。上游自己更换出口或物理网络断开时，原 IP 和连接仍可能变化。
- 境外分流 DoH 通过代理访问 Cloudflare 和 Google。默认等待 500 ms 后才发备用请求，主请求失败会立即重试。命中频繁的记录在 TTL 到期前刷新，换网或切换线路后隔离旧缓存。「工具」显示延迟、缓存命中率、失败率和最近切换记录。分流查询需同时打开国内加速和 DNS 防泄露。
- 省电、均衡、高性能三档常规每轮分别探测最多 2、4、8 条路径，前台流量每 5、2、1 秒更新，后台历史每 15、5、2 秒汇总。仅在速度优先且非省电时自动做小流量下载采样，每次启动选路后每 30 分钟最多 4 次，每次 128 KiB。网络变化通过系统回调触发复测，Android 退到后台时保留 VPN 服务。

**验证范围**　Rust 测试 237 项、Flutter 测试 166 项通过。另有 4 项依赖外部列表、实际节点或独立 Mihomo 环境的测试未运行。隔离环境验证了双跳探测、连续失败切换、保留已有 TCP 流、本地 DoH 延迟与缓存隔离、Windows 双窗口订阅和 Android 策略持久化。Android ARM64 APK 通过签名和 16 KB 对齐校验，使用本地调试证书。未在真机上测量功耗、Wi-Fi 与蜂窝数据切换时长或实际运营商的出口一致性。

## v0.5.4-dev.43 · Windows x64 / Android ARM64

- 修复 TUN 持续下载时 TCP 确认包排队导致的停顿。改动前 2 MiB 内存下载回归用例连续三次触发 5 秒超时，改动后三次均通过。64 MiB 内存 TUN 对照测试未显示明确的吞吐提升。
- WARP 入口优选按路径保存本批全部候选、连通结果及实测出口 IP 和地区。可手动选择已测通的入口，也可只复测上次拉取的地址。

## v0.5.4-dev.42 · Windows x64 / Android ARM64

- 修复 Windows 纯 Rust TUN 模式与系统移动热点（`icssvc` / `SharedAccess`）冲突导致的断网问题：
  - 将 `SmartVPN` Wintun 网卡跃点数由 `1` 调整为 `500` 并显式关闭转发与路由发现，避免抢占组播/广播及 ICS 热点共享目标；查找物理上游时排除 `SmartVPN` 自身。
  - 取消 TUN 启动时静态写死 `WINDOWS_EGRESS`，改为按目标 IP 动态查询当前路由表（局域网/热点子网直连，公网实时选择最优非 TUN 出口），物理网卡切换或热点重连后无需重启 TUN。
  - WFP `DnsGuard` 白名单新增 `NT SERVICE\SharedAccess` 与 `NT SERVICE\icssvc` 的远端 `53` 端口放行规则；同时支持 NRPT-only 模式，确保 `InterfaceMetric 500` 下 TUN DNS 始终稳定走 `198.18.0.2`。
- 新增 Windows & Android 跨平台「允许局域网连接」功能（默认关闭），支持热点与同局域网设备共享代理：
  - 开启后 HTTP / SOCKS5 混合代理监听 `0.0.0.0:<端口>`（本地控制面 API 仍严格仅限 `127.0.0.1`），Windows 管理员模式下自动安装 `SmartVPN-LAN-Proxy` 入站防火墙规则并在断开时清理。
  - 前端新增「允许局域网」开关、固定端口配置与一键复制热点/局域网代理地址（自动过滤回环/链路本地与 TUN 虚拟地址，优先置顶 Windows `192.168.137.1` 与 Android `192.168.43.1` 热点网关）。

## v0.5.4-dev.41 · Windows x64 / Android ARM64

- 修复 Fake-IP DNS 对非 `A`/`AAAA` 查询（如浏览器/Electron 发出的 `HTTPS(65)`、`SVCB(64)`、`TXT`、`SRV`）误返 `NXDOMAIN`（`RCODE 3`）的问题，统一返回空 `NOERROR`（`RCODE 0` / NODATA），同时保持 `DIRECT` 分流原样透传上游应答。
- 收紧国内加速 DoH 分类超时（复用连接 `2s` / 新建连接 `2.5s`），大幅减轻节点首连较慢或瞬时抖动时的新域名卡顿。
- 优化 Windows TUN WFP DNS 防泄露过滤器：在独立动态子层中仅精确放行 `NT SERVICE\NlaSvc`（Windows 10）与 `NT SERVICE\netprofm`（Windows 11 NCSI 宿主）的远端 `53` 端口连通性探针，继续严格阻断 `Dnscache` 及全部应用进程的非 TUN DNS 流量，消除 Windows NCSI 周期性 `SuspectDnsProbeFailed` 导致的网络状态震荡。

## v0.5.4-dev.40 · Windows x64 / Android ARM64

- 修复 TUN 高负载及长运行断流与 DNS 超时问题：
  - 将 UDP 53（DNS）与常规流上限解耦（普通 TCP/UDP 流上限升至 `4096`，DNS 独立 `256` 并发配额且应答后立即释放 worker，消除 30 秒僵尸 DNS 占满流配额导致的 `no such host`）。
  - 修复国内加速 DoH 分类持全局互斥锁做网络 I/O 导致的队头阻塞：改为短锁取放空闲连接并加严格超时（复用 3 秒 / 新建 5 秒）；DoH 瞬时分类失败时安全回落至非中国代理规则，不阻断连接也不直连泄露。
  - 修复 Windows Wintun 发送环满（`ERROR_BUFFER_OVERFLOW`）时直接终止整个 TUN 协议栈的问题，按背压丢包处理；修复 `recv_packet` 在 `select!` 取消下的唤醒竞争。
  - `FakeIpPool` 起始分配地址由 `198.18.0.2` 调整为 `198.18.0.3`（共 `65532` 个），避免与 TUN DNS 服务器 IP `198.18.0.2` 冲突。
- 强化长连接稳定性与建连可靠性：
  - TUN `smoltcp` 开启 30 秒本地 TCP Keep-Alive（保留 120 秒超时），出站 TCP socket 开启 30s/10s OS Keep-Alive，防止静默长连接被误杀或被 NAT 静默回收。
  - 出站 TCP 拨号按 IPv4 优先于 IPv6 稳定排序，单地址建连限时 10 秒，避免无 IPv6 路由时阻塞 21 秒。
  - `tcp_flow` 在中继或桥接读写异常退出时统一向本机客户端发送 TCP RST，避免应用层干等超时。
- 实现 Windows 端代理链之间、代理链与单节点之间的毫秒级无感热切换：
  - 解除代理链激活时选择单节点的 `409` 拦截，在节点列表点击单节点自动停用代理链并热切。
  - `smartvpn-native-windows` 支持内存编译并原子替换 `SmartVPN` 主出站，全程不拆建 Wintun 网卡、WFP/NRPT 与监听端口，既有 TCP 长连接不断开。

## v0.5.4-dev.39 · Windows x64 / Android ARM64

- Android 纯 Rust TUN 引擎启动失败时显示具体错误，便于定位原先仅显示 `code -2` 的故障。
- Windows 和 Android 在更新订阅时为重名节点和使用保留名（`DIRECT`、`REJECT`、`SmartVPN`、`GLOBAL`）的节点分配唯一名称，避免名称冲突导致内核配置构建失败。
- 两端在生成配置时检查应用分组指定的单个节点。若节点已随订阅更新失效，中文提示会指出分组名和节点名，并提示重新选择。
- Android 断开后快速重连时会等待 `closeTunnel()` 完成，并隔离停止与连接回调，避免旧连接的关闭操作影响新隧道。

## v0.5.4-dev.38 · Windows x64 / Android ARM64

- 优化 TUN 模式高负载下的 DNS 响应稳定性：`backend-rust/engine/src/tun/stack.rs` 为 UDP 53（DNS）应答拆分独立高优先级通道（容量 256）并在每次主循环及普通数据包发送前有界排空，消除大流量上传时 TCP 拥塞拖慢 DNS 应答导致的超时抖动。
- 强化 Windows TUN DNS 防泄露：`smartvpn-rust/crates/smartvpn-win-service/src/dns_guard.rs` 在保留原有动态 WFP 拦截非 TUN 网卡 53/853 端口的基础上，自动安装 `Comment="SmartVPN-TUN"` 的临时 Windows NRPT 全局策略（强制 `.` 命名空间仅走 `198.18.0.2`，安装前清理残留、断开 TUN 时自动移除），彻底避免 Windows 多宿主解析回落到物理网卡 DNS 引发 Event ID 1014 超时。

## v0.5.4-dev.37 · Windows x64 / Android ARM64

- 修复删除代理链或更换节点后持续提示「找不到代理链」的问题：在 `backend-rust` 中新增 `sanitize_chain_references`，删除代理链时同步停用仍引用该链的「应用分组」（保留应用成员不丢失），并在启动加载持久化状态时自动自愈已失效的 `active_chain_id` 与应用分组链引用；设置代理链按 `id` 激活前校验存在性，编译隧道失败时错误提示明确标出对应应用分组名称。

## v0.5.4-dev.36 · Windows x64 / Android ARM64

- 修复 Windows TUN 下 UDP/QUIC 双向并发转发帧损坏问题：`tun/udp.rs` 拆分上行与下行独立循环并共用 60 秒原子活跃计时，彻底消除 `tokio::select!` 取消 `VlessUdpSocket::recv_from` 半帧 `read_exact` 导致的 YouTube HTTP/3（QUIC）卡死与无法播放问题。
- 优化国内加速 + DNS 防泄露下的域名分类延迟：`Router::classify_address` 增加域名归一化与同域名并发去重（singleflight，取消或失败不缓存错误），`domestic.rs` 新增按 `Router` 隔离的 HTTP/1.1 Keep-Alive DoH 连接复用，显著缩短 YouTube 等多 CDN 域名切换时的首包等待。
- 优化 Android / Windows TUN 吞吐：解除 `tun/stack.rs` 中 `smoltcp` 32 段突发发包（`MAX_TX_BURST`）的 `#[cfg(windows)]` 限制，并将 TCP 收发缓冲与 `duplex` 升至 256 KiB、上下行临时缓冲升至 32 KiB 堆分配、输出/单流输入通道容量升至 512 / 128。

## v0.5.4-dev.35 · Windows x64 / Android ARM64

- 优化手机端「线路」页交互：搜索框下方新增横向滚动快捷操作条，直接外露 `测全部延迟`、`代理链`（启用时高亮并显示跳数）、`订阅分流`、`CFNext 面板` 与 `生成 WARP`，保留右上角完整工具菜单。
- 优化「总览」首页布局：拆分默认折叠的「代理模式与分流」，新增「快捷控制与分流」面板直接外露 Windows `系统代理 / TUN` 切换、`国内加速 / WebRTC / DNS 防泄露` 开关胶囊及 `网址分流 / 软件分组` 直达按钮；低频设置收进「高级与系统设置」；路径卡片支持点击「锁定地区」直达保护策略，操作区新增 `代理链` 与 `诊断与工具` 直达入口。
- 精简「订阅」页内核设置：纯 Rust 引擎下隐藏历史遗留的「Mihomo 程序路径」输入框，改为只读内核信息展示。
- 手机端底部「更多」抽屉改造成带实时状态的 2 列紧凑卡片宫格，并补齐 360px 窄屏与 1280px 宽屏跨页面 0 溢出布局测试。

## v0.5.4-dev.34 · Windows x64 / Android ARM64

- 原生 Rust 引擎（`smartvpn-engine`）新增 **Shadowsocks 2022（SIP022 / SIP023）** 客户端支持：覆盖 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305` 的 TCP 与 UDP，支持单用户 PSK 及冒号分隔的多用户 EIH（`server_psk:user_psk`）。
- 修复 Android 端订阅导入过严问题：与桌面端对齐，遇到个别引擎暂不支持的节点时自动跳过并计入 `skipped`，不再导致整份订阅拉取失败，同时保留对非法规则字段与全无效订阅的严格校验。
- 新增专用「**导入出口 IP**」模块（Windows / Android 共用）：支持从供应商网页表格直接批量粘贴（自动忽略表头/时间/状态并拼接国家与城市作节点名）、`host:port:user:pass`、`user:pass@host:port`、`host:port`、`socks5://` 实时预览与单条表单录入；底层同步支持拉取远程纯文本静态 SOCKS5 列表订阅。
- 精简发布打包脚本：移除 `package.ps1` 与 `android.ps1` 中的 Go 回退逻辑与 `mihomo.exe` 分发，Windows 端统一使用纯 Rust 单二进制 `smartvpn-native-windows` 打包。

## v0.5.4-dev.33 · Windows x64 / Android ARM64

- 优化纯 Rust 内核热路径：双向转发改用 64 KiB 缓冲，消除 Mixed 入站 SOCKS5 / HTTP CONNECT 裸 IP 建连的 100 ms 嗅探空等并启用 `TCP_NODELAY`，`smartvpn-engine` 开启 `opt-level = 3`。
- 优化 Windows 网络与进程归属：移除限制系统 TCP 接收窗口自动调优的固定 `SO_RCVBUF` 设定，大幅提升公网单流与多流下载吞吐；每线程复用 Windows 查表缓冲并增加 PID 路径短 TTL 缓存。
- 优化协议层性能：AnyTLS v2 新增 LIFO 空闲会话池（30 秒 TTL）与读帧缓冲复用；Shadowsocks AEAD 缓存已初始化的加密器实例并消除读写每块堆分配。
- 平台可用性检测扩展至 14 个主流平台：在原有 7 个平台基础上新增 TikTok、Spotify、Amazon Prime Video、Max (HBO)、巴哈姆特动画疯、Bilibili 港澳台与 AbemaTV（双端共享引擎同步生效）。

## v0.5.4-dev.32 · Windows x64 / Android ARM64

- CFNext「仅自定义入口」订阅只下发已保存的优选入口。应用会核对实际下发的地址与面板配置。
- 完整面板由 SmartVPN 实测 Cloudflare 入口的 TCP 延迟，并显示连接失败原因。
- 节点名称显示已验证的出口国家。节点分享支持原始格式、协议链接、Base64、Clash YAML / JSON 和 sing-box JSON。
- 节点二维码直接编码可导入的协议链接，订阅二维码编码所选客户端格式的订阅链接。

## v0.5.4-dev.31 · Windows x64 / Android ARM64

- CFNext Pages 和 Workers 节点改用独立站点测延迟，修复节点可用但测速全部失败的问题。
- CFNext 一键部署会等待 Pages 项目、部署记录和面板会话就绪，处理刚创建时的短暂 404 和 522。
- 小面板支持将已选入口上报到 CFNext，启用自定义订阅模式，并读回配置、检查订阅是否包含上报入口。

## v0.5.4-dev.30 · Windows x64 / Android ARM64

- 双端支持导入 Throne 分享的 `wg://` WARP 节点，也支持从明文或 Base64 订阅中导入这些节点。
- WARP 按 DNS 应答的有效期复用解析结果，同一域名的并发连接共享一次查询。扩大隧道内 TCP 的乱序重组容量，改善持续下载。
- 手动和订阅中的 WARP 节点均可重新优选入口。先测延迟，再通过 WARP 隧道实测下载速度。
- 节点详情新增 Cloudflare CDN 入口优选。CFNext 管理页支持一键部署 Pages、获取订阅链接、解析订阅中的域名入口、选择下载测速数量并上报结果。

## v0.5.4-dev.18 · Windows x64 / Android ARM64

- 代理链编辑器新增逐跳连接检测，使用当前复用、保活和候选节点设置，显示每一跳的握手耗时及失败阶段。
- 软件分组和网址分流支持多节点策略组。新连接按可达性和延迟选优，代理链的每一跳也支持自动选优。
- 在分组选择器内可直接测试候选节点的首次连接延迟、连接后延迟和下行带宽。

## v0.5.4-dev.15 · Windows x64 / Android ARM64

- 修复两端导入 VLESS REALITY 分享链接的兼容性。
- Windows 开启 TUN 后，节点连接可自动使用物理网络出口。
- Android 可在添加节点或订阅时扫描二维码。

## v0.5.4-dev.14 · Windows x64 / Android ARM64

- Windows 原生内核按国家数据库匹配带 `no-resolve` 的 GEOIP 规则，修复后续规则意外命中的问题。
- 系统代理连接计入实时流量和历史记录。已关闭连接的流量在历史记录写入成功后结算。
- 修复 DIRECT 节点测速和切换节点成功后的状态码。三跳代理链的备用节点健康检查支持指定本地测试地址。
- Android 断开 VPN 时主动关闭 TUN 隧道并释放文件描述符，修复断开后其他应用无法及时恢复底层网络的问题。

## v0.5.4-dev.13 · Windows x64 / Android ARM64

- 恢复「节点」列表中每个节点的「IP 检测」。查询经过所选节点，展示 IPPure 返回的出口 IP、归属地、ASN、运营商、住宅属性及欺诈风险分，并显示 Cloudflare 独立观测的出口 IP。来源查询失败时分别展示错误。

## v0.5.4-dev.12 · Windows x64 / Android ARM64

- 修复连接 SmartVPN 后仍需另开 VPN 才能刷新远程订阅的问题。Android 使用当前 TUN 的路由，Windows 使用当前内核的本地混合代理端口。用量刷新、单源刷新和合并更新使用同一连接策略。
- Windows 在使用订阅缓存时提示本次拉取失败，订阅列表显示最近一次成功获取节点的时间。
- 尚未连接 SmartVPN 时，远程订阅仍需要当前网络可以直达。

## v0.5.4-dev.11-r2 · Windows x64 / Android ARM64

- Android VPN 和 Windows TUN 开启后，使用 HTTPS 引导 DNS 解析代理节点域名。Android 通过 VpnService 保护上游连接。
- Android 节点巡检沿用当前隧道的套接字保护状态，保护状态随隧道启动和断开更新。
- Windows 并行处理延迟探测，客户端持续读取服务诊断输出。Wintun 网卡与出口路由在同一次网络配置中完成设置。

## v0.5.4-dev.11 · Windows x64 / Android ARM64

- Windows 和 Android 的代理链编辑器支持按节点开启「WebSocket 首包合并」。适用于通过 TLS 连接、服务端接受 `Sec-WebSocket-Protocol` 早期数据的 VLESS WebSocket 节点。新建代理链默认使用普通连接。
- Windows 便携版使用独立的 smartvpn-engine 内核，支持 Wintun 和系统代理。
- Windows 和 Android 新增首次连接延迟和连接复用后的统一延迟，默认使用 Cloudflare HTTPS 探测地址。
- 双端支持 VLESS REALITY 的 X25519MLKEM768 混合密钥交换。
- Shadowsocks 多跳 UDP 严格沿前置节点转发。前置节点不支持 UDP 时报告不可用，单跳仍可直接转发。
- Windows 在建立上游 TCP 连接前预设接收缓冲区。

## v0.5.3 — 2026-11-25（Android Rust 预发布）

- Rust 后台支持下载和校验国内 IPv4、IPv6 地址列表，也能读取已有缓存。更新失败时显示原因，完整列表发生变化时提示重新连接。
- 国内加速按目的地址对 TCP 连接分流。应用分组指定的节点或代理链优先；开启 DNS 保护时，国内域名名单使用国内加密 DNS，其余域名经当前代理解析。
- 代理链每一跳可配置备用节点。Android 前台通知随隧道状态更新。
- 真机验证了国内网站经 Wi-Fi 直连。境外 HTTPS 请求仍观察到偶发连接重置。

## v0.4.0-alpha.5 — 2026-11-22（纯 Rust + `clash-rs` 预览轨道）

独立纯 Rust 轨道（`smartvpn-rust/`，零 Go 运行时、零嵌入式 Mihomo，Apache-2.0 内核）迎来真机问题集中修复与全功能对齐，Android `arm64-v8a` APK 体积缩减至 **~16.7 MiB**、Windows 便携 ZIP 缩减至 **~27.1 MiB**：

- **订阅拉取与 Android 17 兼容**：补齐 `User-Agent: clash.meta`、301/302 重定向、UTF-8 BOM 与纯公告 `cla=1` 自动重试；Android 端新增显式直连 UDP DNS 解析（`223.5.5.5` / `119.29.29.29` + 保留 TLS SNI）与已连接状态下的拉取流程，修复手机端拉取订阅红字报错。
- **国内直连列表更新**：实现 `POST /api/direct/refresh`、IPv4/IPv6 CIDR 逐行校验、7 天缓存、失败保留旧表与 `SmartVPNChina` 自动挂载。
- **连接后测速与全页接口补齐**：补齐 `/api/latency`、`/api/nodes/chain/probe`、`/api/diagnose`、`/api/tun*`、`/api/path-checks*`、`/api/speedtest`、`/api/events`、`/api/health/params`、`/api/subscriptions/update` 等接口，消除连接后测试失败与页面 404。
- **海外站点延迟优化**：强制 `dns.ipv6: false`、补齐 `UDP/443` QUIC 拦截回退 TCP、`redir-host`、DNS 劫持与 MTU 1500，显著降低 YouTube 等海外站点在 IPv4-only / 无 UDP 节点上的超时卡顿。
- **真实订阅协议与日志加固**：修复 Hysteria2 缺省 `skip-cert-verify`、Trojan `network: tcp` 运行时拒启与 VLESS/URI 参数解析；收紧服务日志脱敏。
- **代理链节点选择优化**：追加/替换跳节点面板新增实时搜索（节点名与订阅分组名）与按订阅分组横向快捷筛选/折叠。
- **验证**：已在 Android 17（API 37、16 KB 页大小）模拟器完成全 6 页巡检、订阅拉取、直连列表更新、代理链 UI、真实 `VpnService` 隧道流量与 0 fd 泄漏 7 项实测，并通过 Hysteria2 / VLESS / Trojan 真实订阅 HTTPS 204 验收。

## v0.3.0-dev.3 — 2026-11-21

修复国内直连加速、WebRTC/DNS 防泄露与订阅分流规则之间的 5 项交互冲突（Go 与 Rust 核心同步更新）：

- **导入订阅分流顺序**：开启「导入订阅分流」且未启用防泄露/国内加速时，`SmartVPNChina` 国内 IP 表改为置于订阅规则之后作为兜底直连，不再抢跑覆盖订阅中的 `REJECT` 广告拦截或 `SmartVPN` 代理规则。
- **国内加速与订阅分流协作**：在防泄露/国内加速模式下，导入订阅的代理规则提前至国内加速规则之前，允许显式代理规则覆盖国内直连；开启国内加速时，订阅中合法的 `DIRECT` 规则（`DOMAIN`/`DOMAIN-SUFFIX`/`DOMAIN-KEYWORD`/`IP-CIDR`/`IP-CIDR6`）自动降级为 TCP-only 直连并置于 DNS 与 STUN 保护规则之后，兼顾分流且绝不泄露 UDP/STUN/DNS。
- **DNS 防泄露与国内加速联动**：国内加密 DNS 白名单分流（`nameserver-policy`）改为仅在同时开启「DNS 防泄露」与「国内加速」时生效；仅开 DNS 防泄露且关闭国内加速时，全部域名统一经代理节点加密解析，消除「国内 DNS 解析国内 CDN → 经境外节点绕路访问」错配。
- **扩充国内加密 DNS 白名单**：补齐抖音/字节、小红书、拼多多、美团/点评、斗鱼/虎牙、爱奇艺/优酷/芒果、网易、阿里/腾讯 CDN、高德、快手、钉钉、WPS、小米、华为及 `steamcontent.com` 等高频国内后缀。
- **补齐国内 QUIC（UDP/443）回退**：Windows 端在 Chrome/Edge/Firefox 基础上补充 `brave.exe`、`opera.exe`、`vivaldi.exe`、`arc.exe`；Android 端在同时开启国内加速与 WebRTC 防泄露时拦截发往国内地址表的 UDP/443 以回退国内直连 TCP（直连名单内游戏已在 VpnService UID 层排除）。

验证：Rust `config_core` 单测、`TestRustConfigParity`（512 组标志位 Go/Rust 逐字节一致）、`TestPrivacyWithPackagedKernel` 与新增独立回环内核冲突矩阵 `TestRoutingConflictsWithPackagedKernel`（`S1`–`S4`）全部通过。

## v0.3.0-dev.2

Windows 可在总览的「代理模式与分流」中开启登录自启。Android 从同一位置进入系统设置启用「始终开启 VPN」。启动连接会恢复手动选择、代理链或地区锁；使用自动策略时优先恢复仍在当前节点列表中的上次实际节点。

## v0.3.0-dev.1（开发中）

新内核以 SmartVPN 0.2.20 的 Windows 和 Android 客户端现有功能为兼容基线，包含已支持的节点导入、订阅合并、代理链、路由与 DNS、系统代理、TUN 和连接诊断。

独立 Rust 内核已实现 SOCKS5 TCP 和明文 HTTP CONNECT 出站，两者可按顺序组成代理链。已用两个独立的本机 Mihomo 实例验证 HTTP → SOCKS5 与 SOCKS5 → HTTP 两种顺序的双向数据传输。Windows x64 便携包和 Android 双架构 APK 包含该实验传输库，客户端的 VPN 流量仍由 Mihomo 转发。

## v0.2.20 — 2026-11-20

Windows 便携包和 Android APK 默认使用 Rust 核心、HTTP 宿主及 SQLite 存储。两端提供同版本 Go 回滚包，沿用原有设置、节点和数据库。Android 默认同时打包 arm64-v8a 与 x86_64。

## v0.2.19 — 2026-11-15

Windows 单节点测试支持 IPv6 入口。Windows 和 Android 的探测器按连接模式选择入口 DNS，并保留订阅指定的解析策略，减少动态 ECH 查询误判。节点列表在健康状态下方显示最近巡检的本地日期和时间，无记录时显示「待巡检」。

## v0.2.14 — 2026-11-14

Windows x64 独立便携版。开启 TUN 和 DNS 防泄露后，每分钟通过当前代理线路检测 Cloudflare 和 Google。首选上游失败，或延迟超过 500 毫秒且备用更快时，自动切换并记录到服务日志。实际查询超过 500 毫秒也会尝试备用，采用先到的有效答案。国内名单继续直连阿里加密 DNS。

本包使用 v0.2.11 的 Windows 界面及随包内核，配合新版后端。v0.2.13 独有的订阅导入策略等功能属于另一发行包。请解压至独立目录，使用单独的 SmartVPN-data。

## v0.2.13 — 2026-11-14

**本版仅更新安装包。** 构建 26 提供 Windows x64 便携版和 Android ARM64 安装包。`SHA256SUMS.txt` 列出了两个文件的校验值。GitHub 自动生成的源码压缩包仍对应 v0.2.11 的公开源码提交。[GitHub 发行说明](https://github.com/FORSTNOVA/VPN/releases/tag/v0.2.13)

Windows 和 Android 在单节点测速和实际连接时，都会使用订阅为节点入口域名指定的 HTTPS DNS。两端均支持并发尝试多个入口地址。Windows 便携版沿用上一公开版的优化内核。

现在可以查看订阅自带的分组和分流规则。手机端将「线路」页的工具移入独立面板，为节点列表留出更多显示空间。

## v0.2.11 — 2026-11-13

Windows 和 Android 均支持创建、命名并保存代理链。可从订阅和手动添加的节点中选择 2 至 8 个不同节点，依次连接。启用地区锁时，最后一跳须为已验证的目标地区出口。

「线路」页可对单个节点或全部节点做 HTTPS 延迟测试。代理链编辑器可测试候选节点、到指定一跳的前置路径或整条链。两个页面共享测试记录，重启后仍可查看。Android 修复了 VPN 尚未启动时的节点测速，原生代理库支持 16 KB 内存页。

## v0.2.8 — 2026-11-09

Windows 可在断开连接后，前往「总览 → 代理模式与分流」设置固定 SOCKS5 端口。重连或重启后可继续使用同一端口，留空恢复自动分配。修复了立即重连时旧内核尚未释放端口的问题；若端口被其他程序占用，客户端会提示更换端口。

## v0.2.7 — 2026-11-09

Android 隧道 DNS 改为返回真实目标地址，修复游戏加入直连名单后仍使用缓存的隧道虚拟地址、导致连接失败的问题。国内域名和其他域名继续按原策略分流解析。

Windows 和 Android 均将小黑盒图片域名 `cdn.max-c.com` 纳入国内加密 DNS 分流，以改善图片 CDN 的选择和加载速度。

## v0.2.6 — 2026-11-08

Android 游戏直连名单支持按应用名称或包名搜索，并可一次勾选多款游戏。切换搜索词会保留已选项。点「确定」返回名单，再点「保存」并重新连接后生效。

已在一加 13T 使用本次发布 APK 做系统路由对照：取消勾选并保存时，两款测试游戏均在 VPN 覆盖范围内；跨搜索重新勾选、保存并重连后，两款游戏的 UID 均被系统排除，对照浏览器仍在 VPN 内。按名称搜索、无匹配结果和取消操作也已验证。

本次为 Android 更新。附件为 ARM64 APK 和 SHA256SUMS.txt。Windows 用户可继续使用 [v0.2.5 便携版](https://github.com/FORSTNOVA/VPN/releases/download/v0.2.5/SmartVPN-0.2.5-portable.zip)。

## v0.2.5 — 2026-11-08

DNS 防泄露改为分流模式。.cn 和明确列出的国内服务使用国内加密 DNS，国外及未识别域名继续通过所选节点加密解析。Chrome 和 Edge 实测中，百度首屏耗时分别从 2.85 秒和 3.11 秒降至 0.44 秒和 0.23 秒；这是单次样本，Edge 的 MSN 起始页仍经节点。

新增自定义游戏直连名单。Windows 可直接选择游戏 EXE 并按完整路径匹配，Android 可从已安装的应用中选择。名单内游戏走直连，游戏服务器能看到直连公网 IP。B 站图片和视频 CDN 根据实际地址分流，避免境外图片节点被强制直连而超时。

Android「总览」新增「到 GitHub 查看更新」，打开本项目的最新发行页。下载 ARM64 APK 可覆盖升级。Windows 附件为不含个人数据的 x64 便携包，SHA256SUMS.txt 提供两份安装包的校验值。

## v0.2.4 — 2026-11-08

国内加速现在支持国内地址的非标准 TCP 端口，并优先直连米哈游、哔哩哔哩和 gov.cn 等指定域名的 TCP 请求。启用 WebRTC 防泄露时，Windows 版 Chrome、Edge 和 Firefox 访问国内地址的 UDP 443 会被拒绝，使支持回退的网页改用 TCP。

游戏公网 UDP 仍经节点，节点不支持 UDP 时阻断。DNS 防泄露继续通过节点解析普通 DNS 查询，并为常见国内加密解析器保留代理规则。

已用实际打包的 Mihomo 和本地回环服务验证非标准端口、指定域名、DNS 上游路径及 UDP 阻断。游戏账号登录、战斗和视频播放速度尚未实测。

## v0.2.3 — 2026-11-08

新增「国内加速」。断开连接后，在「总览 → 代理模式与分流」开启该模式，命中国内地址表的 TCP 80/443 网页请求会直连。使用境外 CDN 的中文网站仍可能经过节点。

「WebRTC 防泄露」与「DNS 防泄露」现在可独立设置。开启国内加速会同时启用两项保护，之后可以分别调整。WebRTC 保护让公网 UDP 经过节点，不支持 UDP 时阻断。DNS 保护让普通 DNS 查询通过节点加密解析。升级时，原先开启的严格保护会迁移为两项开启，国内加速由用户选择。

一加 13T 测试版通过同一国内网站做了开关对照，确认出口从境外节点切换为国内直连。Edge 的 WebRTC 测试仅观察到隧道内地址，DNS 测试只观察到 Google 与 Cloudflare 的解析器。实际语音通话尚未验证。

## v0.2.2 — 2026-11-08

新增可选的 WebRTC 与 DNS 防泄露模式。在「总览 → 代理模式与分流」中开启，Windows 需使用管理员权限并选择「TUN 全设备」。连接期间，国内外流量均走节点，普通 DNS 查询通过节点使用加密 DNS。节点不支持 UDP 时会阻断相应流量，部分实时通话可能无法接通。

修正检测页对 STUN 和 DNS 结果的说明。节点中继的探测结果与浏览器自身的网络路径需要分别验证。

验证期间，一加 13T 上的测试版通过 Edge 复测，未复现运营商公网 IP 或 DNS 泄露。四个 STUN 服务在观察期间只返回隧道内部地址，通话可用性尚未验证。Windows 已通过构建和内核环回测试。

附件提供 Windows x64 干净便携包、Android ARM64 APK 和 SHA256SUMS.txt。

## v0.2.1 — 2026-11-06

发布文件：Windows x64 便携 ZIP（构建号 4）及 SHA-256 校验文件。便携包不附带个人订阅、数据库或设置。本次更新只涉及 Windows 桌宠；Android 沿用 v0.2.0。

- 重绘阿米娅透明角色图集，加入待机、眨眼、招手和查看终端姿态。
- 改为角色优先：悬停时展开节点与上下行网速，移开后收起；全屏时显示小型状态条。
- 默认状态移除脚下文字栏，仅以角色旁的小菱形光点提示状态：青色已连接、灰色未连接、暖黄色受阻。
- 分离点击与拖拽，支持双击返回主界面、记住摆放位置及全屏结束后恢复。
- 重做桌宠设置面板；关闭桌宠时停止绘制与检测定时器。

验证：Flutter 分析、97 项测试及 Windows Release 构建通过。原生渲染检查覆盖待机、悬停、招手、受阻状态、紧凑模式尺寸边界和缺图回退；真实窗口中的设置面板已检查。当前桌面自动化工具不能选中透明桌宠工具窗口，拖拽、点击及全屏切换仍需人工验收。

## v0.2.0 — 2026-11-05

- 重构为明日方舟风格的工业控制台界面，重新组织总览、线路、订阅、流量、保护策略和工具；适配手机、平板和桌面布局。
- 新增应用及各连接的上行、下行历史流量，支持小时、日、月、年查询、日期切换、应用下钻和分页。
- 连接期间由后端独立采集，SQLite 持久化增量和检查点；关闭流量页面仍会记录，断开连接及重启后可查询已保存的数据。
- 新增跨小时／日／月／年边界、计数器重置、事务失败重试、分页、接口验证及多尺寸界面测试。
- 清理废弃界面辅助代码和重复的旧版纯文本文档；当前行为以 README 和源码为准，Word 文档保留作设计参考。
- Windows 打包支持指定已构建目录，临时打包文件限定在项目 `.stage` 目录。
- Android 打包显式指定目标架构，避免混入没有对应 VPN 内核的其他架构运行库。

统计从使用本版本开始，不补录旧流量。数据来自每秒一次的内核连接快照，短连接和两次采样之间结束的尾部流量可能漏计；按采样时刻归入本地时区，不作为计费依据。仅记录经过 SmartVPN 内核的流量（包含 DIRECT），应用名称取决于系统提供的进程或 UID 信息。

发布文件：Windows x64 便携 ZIP、Android ARM64 APK（版本 0.2.0，构建号 3，沿用已有调试签名用于侧载）。

验证：Go 全量测试、Flutter 分析和界面测试通过，Windows 与 Android 发布构建及包内版本检查通过。未在本次发布中完成 Android 真机验收或跨平台长时间流量对账。

## v0.1.1

- 独立刷新订阅剩余流量，保留 Windows 与 Android 双平台发行包。

## v0.1.0

- 首次发布 Windows 便携版与 Android ARM64 客户端。
