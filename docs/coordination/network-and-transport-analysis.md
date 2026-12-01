# 网络线路调优、Hysteria2 Brutal 与 DNS 漂移分析

> 所属协调中心：[STATUS.md](./STATUS.md)

---

## 1. 电信 163 跨国线路瓶颈诊断与实测对比

在晚高峰中国电信 163（AS4134）普通民用国际出口访问首尔机房（AS138195）时，实测链路特征为 **~180 ms RTT、6%–12% 丢包**。瓶颈位于跨国骨干网拥塞与运营商 UDP/TCP 调度策略，而非机房本地 200 Mbps 端口。

### 同环境实测演进对比

| 阶段                              | 协议与调优                                               |     TLS 握手      |  Google 204 TTFB  |          持续下载速度          |
| :-------------------------------- | :------------------------------------------------------- | :---------------: | :---------------: | :----------------------------: |
| 初始基线                          | VLESS + REALITY (TCP)                                    |      1.54 s       |      2.04 s       |     1.02 MB/s (~8.2 Mbps)      |
| 服务端 TCP 调优                   | `fq` qdisc + 16 MB TCP 缓冲 + `tcp_mtu_probing=1`        |      0.56 s       |      0.77 s       | 1.22 – 1.40 MB/s (~10–11 Mbps) |
| **上线 Hysteria2（100M 甜点值）** | **Hysteria2 (QUIC/UDP + Brutal, server `up: 100 mbps`)** | **0.26 – 0.31 s** | **0.46 – 0.53 s** |  **10.04 MB/s (~80.3 Mbps)**   |
| 对比试验（200M 过载）             | Hysteria2 (server `up: 200 mbps`)                        |         —         |         —         |   **4.44 MB/s (~35.5 Mbps)**   |

### 关键结论

1. **Brutal 拥塞控制不能盲目填满机房标称口宽**：Brutal 按 `目标速率 / (1 - 丢包率)` 恒速发包。当服务端 `bandwidth.up`（对应客户端下行）设为 `200 mbps` 时，超出电信 163 晚高峰单流 UDP 承受上限，直接触发运营商 UDP QoS 与剧烈重传，吞吐反而从 **80 Mbps 跌至 35 Mbps**。
2. **`100 mbps` 为当前线路甜点值**：压在 163 UDP QoS 阈值以下，扣除 QUIC 封装与重传后稳定输出 ~80 Mbps（10 MB/s），较优化前提升 **~7–10 倍**。
3. **双协议自动兜底架构**：客户端通过 `⚡ 自动切线`（`type: fallback`，30s 探测）优先走 Hysteria2，遇屏蔽 UDP 443 的公共 Wi-Fi 时自动切回 TCP VLESS + REALITY。

---

## 2. 服务端 DNS 漂移根因与统一方案

### 现象

切换至 Hysteria2 后，浏览器测试 `dnsleaktest.com` 与 `ip.net.coffee` 出现美国 / 日本 DNS 解析节点（确认无本地 CN DNS 泄漏）。

### 根因

- 在 Clash Party `fake-ip` 模式下，客户端将海外测试域名直接送入代理隧道，由**远端代理服务端**发起解析。
- 原 Xray 配置显式指定了 `"https+local://1.1.1.1/dns-query"`（经 Cloudflare 首尔 ICN 节点解析，出口在韩国）。
- 新部署的 `/etc/hysteria/config.yaml` 初始未配置 `resolver`，回退到 VPS 系统 `/etc/resolv.conf`（首行为 `8.8.8.8`），Google Public DNS 从首尔发出的递归出口漂移至日本/美国。

### 解决方案与验证

- 在 `/etc/hysteria/config.yaml` 中显式配置加密 DoH 解析器（与 Xray 保持一致）：
  - `resolver.type: https`、`addr: 1.1.1.1:443`、`sni: cloudflare-dns.com`、`insecure: false`。
- 修改后通过 `pnpm run check:live-leak` 实测确认：出口 IP 为韩国首尔，全部 DNS 解析器均为 **KR（Cloudflare）**，零国内泄漏、零美日漂移。

---

## 3. iOS 端内嵌内核与测速 504 现象说明

### 3.1 iOS 内嵌 Go 内核补齐 Hysteria2

- 仓库 [modules/mihomo-ios-core](../../modules/mihomo-ios-core/SOURCE.md) 基于 Clash.Meta 1.10.0 定制，原仅支持 `hysteria` v1、未编译 `hysteria2`。
- 在不引入任何新 Go 依赖的前提下，基于仓库已有的 `github.com/metacubex/quic-go`（`http3` + `quicvarint` + `BrutalSender`）实现了 [hysteria2.go](../../modules/mihomo-ios-core/adapter/outbound/hysteria2.go)（含 iOS 友好的 2M/8M 流窗口与 4M/16M 连接窗口，适配 Network Extension 内存上限）与 [hysteria2_test.go](../../modules/mihomo-ios-core/adapter/outbound/hysteria2_test.go)。
- 节点地址解析沿用 `resolveUDPAddrWithPrefer` → `resolver.LookupIPProxyServerHost`，拨号沿用 `dialer.ListenPacket`，不引入任何 DNS 或隧道旁路风险。

### 3.2 iOS 连着 VPN 给 Hysteria2 节点测速报 `HTTP 504` 的成因

- **原因**：iOS 端在 VPN 运行状态下触发节点测速时，主 App 会拉起独立无 TUN 的轻量测速内核直连节点；其发出的 UDP 443 探测包进入正在运行的系统 VPN 后，因严格防泄漏规则未放行节点 IP 直连，被规则匹配再次送入 `KR-Primary-Hy2` 形成 UDP 套娃回环超时。
- **决策**：不影响任何实际业务流量与 Hysteria2 隧道本身；为保持最严格的零直连规则集，**不额外添加节点 IP `DIRECT` 放行规则**（已在两台真机复测确认无 DNS 与 WebRTC 泄漏）。

---

## 4. 宿主机（macOS）日志与双网卡使用结论

- **日志健康度（2026-12-01 核查）**：`core-2026-12-01.log` 全天 18,600+ 行 0 条 `error`、0 次断线回切，全部代理流量稳定走 `KR-Primary-Hy2`；系统日志中周期性出现的 `utun6` 上下线属 macOS CoreDevice 无线发现附近 iPhone 通道，非 Clash Party 异常。
- **同时插网线 + 开 Wi-Fi**：网卡优先级为有线扩展坞（`AX88179A` / `en10`）高于 `Wi-Fi`（`en0`），可同时开启以保留 AirDrop 与无线调试；`58418fe1` 引入的 macOS 主网卡切换自动热重载上线后，热插拔网线亦无需手动重启内核。
