# Clash Party 跨端协同状态总览（协调中心文档）

> 本文档作为当前工作空间（分支 `smart_core`）的**单一协同入口（Single Source of Truth）**，集中记录各端当前进度、已验证结论、待办事项以及关联专题分析文档。后续所有架构决策、性能调优、安全审计与发版状态均同步沉淀到本目录（`docs/coordination/`）。
>
> **安全红线**：本目录归属 Git 仓库，**严禁写入**任何节点密码、UUID、证书指纹、私钥、设备 UDID、公网服务器 IP 或敏感日志原文。

---

## 1. 当前全局状态（更新时间：2026-12-01）

| 维度                 | 当前状态                                                               | 说明 / 关联提交                                                                                                                          |
| :------------------- | :--------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------- |
| **Git 分支 / HEAD**  | `smart_core` @ `58418fe1`                                              | 已推送至 `origin/smart_core`，工作树干净                                                                                                 |
| **最新桌面 Release** | `v2.0.4-fork.50`                                                       | 含 macOS / Windows / iOS 防泄漏加固与 `boot-guard` 卡顿修复；`58418fe1` 的新特性待切 `v2.0.4-fork.51` 发版                               |
| **macOS 端**         | 运行稳定，待更新至 `58418fe1` 新包                                     | 本机已装 `v2.0.4-fork.50` + 新版 `boot-guard`；主网卡切换热重载代码已入仓                                                                |
| **Windows 端**       | 代码已入仓，待 CI 编出新安装包                                         | 新增可选 `ClashPartyBootGuard` 开机前防泄漏服务 + NSIS 卸载清理，待 Windows Runner 构建验证                                              |
| **iOS 端**           | 15 Pro Max / iPhone 17 Pro 已装 Hysteria2 内核版；扫码同步版待覆盖安装 | 已补齐 `mihomo-ios-core` 原生 Hysteria2（`811a6f86`）与跨端加密/局域网扫码（`58418fe1`），`xcodebuild` 已通过                            |
| **自动化验证**       | 全绿                                                                   | `format:check` / `lint:check` / `typecheck` 0 错 0 警；`pnpm test` 82/82（1004 用例）；`check:protection` 7/7；`check:live-leak` 全 PASS |

---

## 2. 已确认与已完成的关键成果

### 2.1 系统稳定性与三端防泄漏加固（`48803e3b` / `ac52a9cd` / `v2.0.4-fork.50`）

- **修复 macOS 严重卡顿与 34 GB/天 SSD 写入风暴**：修复 `party.mihomo.boot-guard` 缺失 `-Fpn` 与每 2 秒无条件重写系统 DNS 的问题；清理宿主机多余远程控制守护进程及失效网络扩展（仅保留 UU 远程）。修复后 `boot-guard` 连续运行 17h+ 仅占 ~0.6% CPU、0% 内存。
- **三端防泄漏与防锁死审计**：完成 macOS / Windows / iOS 防泄漏与防永久断网锁死边界审计，确认 iOS 断开 VPN 前的敏感流量阻塞护卫（`DisconnectSensitiveTrafficGuard`）在手动断开与快捷指令两条路径均完整生效。

### 2.2 线路性能诊断与 Hysteria2 跨端落地（`21b85f07` / `081afced` / `811a6f86`）

- **瓶颈定位**：首尔节点在电信 163 晚高峰下存在约 180 ms RTT 与 6%–12% 丢包，单纯 TCP（VLESS + REALITY）开启 `fq` + 16 MB 缓冲后仅提升至 1.22–1.40 MB/s。
- **三端 Hysteria2 + 自动兜底**：服务端部署 Hysteria2（UDP 443 + SHA-256 指纹固定 + `masquerade: proxy` + `1.1.1.1` DoH），客户端配置 `⚡ 自动切线`（`fallback`：优先 Hysteria2，异常自动切回 VLESS+REALITY）。
- **iOS 内嵌 Go 内核原生补齐 Hysteria2**：在 `modules/mihomo-ios-core`（基于 Clash.Meta 1.10.0）中基于已有 `metacubex/quic-go` 实现 `hysteria2` outbound（TCP 流 + UDP Datagram 分片/重组 + HTTP/3 鉴权 + Brutal 拥塞控制 + 指纹固定），重编 `MihomoMobile.xcframework` 并通过真机运行验证。
- **性能实测**：Mac 端持续下载从 1.02 MB/s 提升至 **10.04 MB/s（~80.3 Mbps）**，TLS 握手从 1.54s 降至 **0.26s**，Google 204 TTFB 从 2.04s 降至 **0.46s**。

### 2.3 体验升级、防泄漏自动化与跨端加密扫码同步（`58418fe1`）

1. **macOS 插/拔网线自动热重载**：监听 `State:/Network/Global/IPv4` 物理主网卡变更（过滤 `utun*`/`awdl*`/`bridge*`），防抖后经单飞协调器热重载 Mihomo，保持系统 DNS `127.0.0.1` fail-closed 不降级。
2. **Windows 开机登录前防泄漏持久化服务**：在 `integrations/windows-network-guard/main.cpp` 中增加 `FWPM_FILTER_FLAG_BOOTTIME`（内核启动至 BFE 就绪）+ `ClashPartyBootGuard` 动态 WFP 服务（BFE 就绪至登录起核，检测到用户态护卫互斥量自动交接）+ `boot-disable` / NSIS 卸载清理，不写 `FWPM_FILTER_FLAG_PERSISTENT` 避免永久锁死。
3. **双层防泄漏自动化测试**：
   - 离线：`pnpm test` + `pnpm run check:protection`（7 组真实 `mihomo` 回环对照，覆盖 `hysteria2` / `fallback` / STUN 3478 & 5349）。
   - 在线：`pnpm run check:live-leak`（一键检测出口 IP/风控评分、DNS 泄漏与国家漂移、RFC 5389 STUN/WebRTC 直连暴露）。
4. **跨端增量便携同步 + 可选 AES-256-GCM 加密 + 局域网一次性扫码**：
   - `.cpbundle` / `.cpbundle.enc`（PBKDF2-SHA256 200,000 轮 + AES-256-GCM），已通过 Node ↔ Swift `CryptoKit` 双向互通与增量合并验证。
   - 桌面端支持 90 秒一次性局域网加密二维码共享与拖拽导入；iOS 端支持原生 `AVFoundation` 扫码、链接粘贴兜底与加密导出。

---

## 3. 关联分析与参考文档索引

### 3.1 本目录专题分析文档

- [网络线路调优、Hysteria2 Brutal 与 DNS 漂移分析](./network-and-transport-analysis.md) — 电信 163 丢包根因、Brutal 100 Mbps vs 200 Mbps 甜点值实测、DNS 漂移排查（`8.8.8.8` → `1.1.1.1` DoH）与 iOS VPN 下测速 504 回路成因。
- [跨端防泄漏架构、测试体系与便携同步协议](./cross-platform-sync-and-guards.md) — macOS 主网卡热重载、Windows 两阶段 Boot-Guard 防锁死机制、双层防泄漏测试（离线单测 + `check:live-leak`）以及 `.cpbundle` 加密/扫码协议细节。

### 3.2 仓库核心安全与架构文档

- [三端隐私保护架构](../three-platform-privacy.md)
- [网络保护审计记录](../network-protection-audit.md)
- [网络防泄漏验证指南](../network-validation.md)
- [macOS 系统 DNS 管理说明](../macos-system-dns.md)
- [隐私与配置指南](../privacy-and-configuration.md)
- [自构建与发版指南](../self-build.md)
- [Windows WFP 网络护卫文档](../../integrations/windows-network-guard/README.md)
- [iOS 内嵌 Go 内核来源与边界](../../modules/mihomo-ios-core/SOURCE.md)

---

## 4. 下一步待办与协同检查单

- [ ] **桌面端发版（`v2.0.4-fork.51`）**：在 `smart_core` 切 Tag 发版，触发 GitHub Actions 编译 macOS / Windows 新版安装包（含新版带 `ClashPartyBootGuard` 的 `party.mihomo.network-guard.exe`），并在 Windows 实机上验证 `install-boot-guard` / `boot-status` / `boot-disable` / 卸载清理。
- [ ] **iOS 实机同步新版（带扫码同步）**：将 `58418fe1` 编译出的 `ClashParty.app` 覆盖安装到两台 iPhone，实测「桌面端生成二维码 → iPhone 扫码增量合并」完整链路。
- [ ] **本地明文凭据扫尾**：Windows 导入完 Hysteria2 配置后，删除 Mac `~/Downloads/` 下临时导出的明文配置以及两台 iPhone `Documents/` 中已导入完成的旧 `.yaml` / `.json` 源文件。
- [ ] **持续维护约定**：每次修改内核协议、规则模板或服务端 DNS 后，顺序运行 `pnpm run review`、`pnpm test`、`pnpm run check:protection` 与 `pnpm run check:live-leak`，并将结论追加回本目录对应专题文档。

### 4.1 观察期风险备忘（待新版本日常实测后再按需处理，避免过度设计）

- [ ] **iOS `Documents/` 暴露面收敛**：评估将诊断日志（`clashparty-runtime-diagnostics.json` 等）移出对「文件」App 可见的 `Documents/`（迁至 `Library/Application Support/`），或在稳定使用局域网扫码后关闭 `UIFileSharingEnabled`。
- [ ] **iOS Packet Tunnel 50 MiB 内存上限压测**：实机高并发大文件下载下观察 `ClashPartyTunnel` 峰值 RSS；如逼近 40 MiB，再进一步收紧 `hysteria2.go` 默认连接窗口。
- [ ] **macOS 网卡热重载冷却窗**：如日常插拔扩展坞遇到接触不良引发高频切换，再给 `interfaceReloadCoordinator` 增加最小冷却窗（如 10 秒内最多触发 1 次）。
- [ ] **`traffic-usage.db` 定期裁剪与 WAL checkpoint**：本机库体积已达 ~41.7 MB（WAL ~4.2 MB），长期使用若出现流量页变慢或磁盘刷盘偏多，再加按保留天数清理与 `wal_checkpoint(TRUNCATE)`。
- [ ] **浏览器侧与单机房边界**：确认主力浏览器开启 `webrtc-guard` 并关闭浏览器内置国内 DoH；后续预算允许时在 `⚡ 自动切线` 第 3 位补一台不同机房备用节点消除单点风险。
