# 跨端防泄漏架构、测试体系与便携同步协议

> 所属协调中心：[STATUS.md](./STATUS.md)

---

## 1. macOS 物理主网卡切换自动热重载

- **源码位置**：
  - 纯逻辑追踪器：[networkInterfaceTracker.ts](../../src/main/sys/networkInterfaceTracker.ts)
  - macOS `scutil` 监听器：[networkInterfaceWatcher.ts](../../src/main/sys/networkInterfaceWatcher.ts)
  - 单元测试：[networkInterfaceWatcher.test.ts](../../src/main/sys/networkInterfaceWatcher.test.ts)
  - 核心协调接入：[manager.ts](../../src/main/core/manager.ts)、[resumeReload.ts](../../src/main/core/resumeReload.ts)、[init.ts](../../src/main/utils/init.ts)、[lifecycle.ts](../../src/main/lifecycle.ts)
- **防竞态与 fail-closed 保障**：
  1. 通过 `scutil -w State:/Network/Global/IPv4` 监听系统网络变更，仅提取 `PrimaryInterface` 并过滤全部虚拟接口（`utun*`、`lo*`、`awdl*`、`llw*`、`bridge*`、`anpi*` 等）。
  2. 瞬态断链（如 `en10 -> null -> en0`）保留上一物理网卡基线，待新物理网卡就绪且 800ms 防抖收敛后触发单次热重载。
  3. 复用 `ResumeReloadCoordinator` 单飞锁与有界退避重试；若热重载失败且保护未确认，则走 `restartCoreOnce(true)`（`forceStop=true`），**绝不将系统 DNS 交还给路由器**。
  4. 手动 `stopCore` / `restartCore` / `stopCoreForExit` 与系统 `suspend` / `resume` 均自动取消待执行的网卡热重载，避免叠加竞争。

---

## 2. Windows 开机登录前防泄漏持久化服务（两阶段防锁死）

- **源码位置**：
  - 原生 WFP 护卫与 SCM 服务：[main.cpp](../../integrations/windows-network-guard/main.cpp)
  - 使用与边界说明：[README.md](../../integrations/windows-network-guard/README.md)
  - Electron 主进程封装与测试：[windowsBootLeakGuard.ts](../../src/main/core/windowsBootLeakGuard.ts)、[windowsBootLeakGuard.test.ts](../../src/main/core/windowsBootLeakGuard.test.ts)
  - 边界单测：[windows-network-guard.test.ts](../../scripts/windows-network-guard.test.ts)
  - NSIS 卸载清理：[installer.nsh](../../build/installer.nsh)
- **两阶段防锁死设计**：
  1. **阶段 A（内核启动 → BFE 就绪）**：`install-boot-guard` 在固定 `BootProviderKey` / `BootSubLayerKey` 下写入 `FWPM_FILTER_FLAG_BOOTTIME` 过滤规则（允许 Loopback / LAN / ICMPv6 ND / DHCP，阻断 53/853 与公网出站）。按 Windows WFP 内核机制，`BOOTTIME` 规则在 BFE 启动完成后自动停用，**不写入 `FWPM_FILTER_FLAG_PERSISTENT`**，杜绝永久断网风险。
  2. **阶段 B（BFE 就绪 → 用户登录并起核）**：`ClashPartyBootGuard` Windows Service（`--service`，`LocalSystem`，`SERVICE_AUTO_START`，依赖 `BFE`）持有**动态 WFP 会话**（`FWPM_SESSION_FLAG_DYNAMIC`）守住登录前窗口；每 500ms 检查用户态护卫互斥量 `Global\ClashParty.NetworkGuard.v1.Owner`，一旦 Clash Party 运行期护卫接管即自动释放自身动态会话，同时支持 BFE 重启自愈。
  3. **显式恢复与卸载通道**：运行 `boot-disable`、停止服务或卸载程序（`customUnInstall` 调用 `uninstall-boot-guard` + `sc.exe` 兜底）均可立即恢复直连网络。

---

## 3. 双层防泄漏自动化测试体系

### 3.1 第一层：离线确定性测试（每次 `pnpm test` / CI 运行）

- **配置静态隐私审计**（[privacyAudit.test.ts](../../src/shared/privacyAudit.test.ts)）：覆盖 `hysteria2` 节点、`fallback` 策略组（含检测成员包含 `DIRECT` 告警）、`dns.fallback` 出站绑定、`any:53` IPv6 劫持等。
- **真实 `mihomo` 隔离回环测试**（`pnpm run check:protection` → [check-desktop-protection.ts](../../scripts/check-desktop-protection.ts)）：不改系统 DNS/路由/防火墙，使用本地 TCP/UDP 陷阱验证 7 组正/反对照，包含 `hysteria2 + fallback` 策略组加载以及 STUN 3478/5349 fail-closed 保护。

### 3.2 第二层：一键在线隐私体检（改完节点 / 服务端或发版前运行）

- **命令**：`pnpm run check:live-leak [-- --proxy http://127.0.0.1:7890 --expected-country KR --json]`
- **源码与单测**：[check-live-leak.ts](../../scripts/check-live-leak.ts)、[check-live-leak.test.ts](../../scripts/check-live-leak.test.ts)
- **检测项**：
  1. **出口 IP 与风控评分**：查询 `ipinfo.io` + `ipapi.is`，检查归属国、ASN、`datacenter/proxy/vpn/abuser` 标记及 `abuser_score`。
  2. **真实 DNS 泄漏与漂移**：触发 `bash.ws` 随机子域解析并回收解析器列表，出现 `CN` 立即 `FAIL`，漂移至非目标国家则 `WARN`。
  3. **WebRTC / STUN 直连暴露**：构造标准 RFC 5389 STUN Binding Request 探测 `stun.cloudflare.com:3478` 与 `stun.l.google.com:19302`，解析 `XOR-MAPPED-ADDRESS` / `MAPPED-ADDRESS`，若暴露非代理出口公网 IP 立即 `FAIL`。

---

## 4. 增量合并式跨端便携同步与局域网扫码协议

### 4.1 设计原则：共享意图层 + 平台适配层

- **跨端共享层（`.cpbundle` JSON v1）**：仅包含 `proxies`、`proxyGroups`、平台无关的 `customRules`（自动剔除 `PROCESS-NAME`、`RULE-SET`、`GEOSITE`、防泄漏 `REJECT` 基线）与 `privacyPreferences`。
- **增量合并规则**：
  - 节点按 `name` 增量更新（同名替换、新节点前置插入、其余保留）；
  - 策略组按 `name` 增量更新，导入 iOS 时自动保留/补齐 `select` 组的 `empty-fallback: REJECT`；
  - 自定义规则去重并插入在 `GEOSITE` / `RULE-SET` / `GEOIP` / `MATCH` 之前、顶部防泄漏 `REJECT` 规则之后，**绝不覆盖目标平台的 DNS / TUN / 防泄漏基线**。

### 4.2 跨端加密信封（`.cpbundle.enc`）

- **算法**：`PBKDF2-HMAC-SHA256`（200,000 轮，16 字节随机 Salt，输出 32 字节密钥）+ `AES-256-GCM`（12 字节随机 Nonce + 16 字节 Auth Tag）。
- **零第三方依赖互通**：桌面端用 Node 内置 `node:crypto`（[portableBundle.ts](../../src/shared/portableBundle.ts)），iOS 端用系统 `CommonCrypto` + `CryptoKit`（[PortableBundleService.swift](../../apps/ios/ClashPartyShared/Compatibility/PortableBundleService.swift)），已通过双向加解密实测。

### 4.3 局域网一次性扫码同步协议

- **QR URI 格式**：`clashparty-sync://v1?u=<http://LAN_IP:PORT/bundle>&t=<128bit-token>&k=<base64url-256bit-key>&e=<0|1>`
- **安全边界**（[portableSyncServer.ts](../../src/main/resolve/portableSyncServer.ts) & [QRCodeScannerSheet.swift](../../apps/ios/ClashParty/Views/QRCodeScannerSheet.swift)）：
  - 服务端仅响应私有局域网 IPv4（`10/8`、`172.16/12`、`192.168/16`、`127/8`），拒绝一切公网请求；
  - `timingSafeEqual` 校验一次性令牌，成功拉取 **1 次后 300ms 自动关闭**，最长 **90 秒过期销毁**；
  - 即使走局域网 HTTP，负载仍由二维码内一次性 256-bit 密钥 `k` 做端到端 AES-256-GCM 封装；若发送端额外填写了口令（`e=1`），则构成双层加密（外层传输密钥 + 内层口令加密）。
- **本地凭据暴露提示**：`apps/ios/ClashParty/Resources/Info.plist` 当前开启了 `UIFileSharingEnabled`（方便「文件」App 访问），导入完成后建议及时清理设备 `Documents/` 与桌面 `~/Downloads/` 中的临时明文配置文件，或优先使用加密 `.cpbundle.enc` / 局域网扫码同步。
