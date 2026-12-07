---
name: cisco-troubleshoot
description: Cisco 網路查修（troubleshooting）專用流程，涵蓋 IOS、IOS XE（Catalyst 9000）、NX-OS（Nexus、vPC）、Catalyst 9800 / AireOS WLC、IOS XR、Cisco Business / Catalyst 1200/1300，先辨識 OS 再依 OSI 七層逐層隔離故障，依據 Cisco 原廠文件給出 read-only show 指令、判讀標準與下一步。Use when the user reports a Cisco switch/router/WLC problem — 查修、斷線、連不上、ping 不通、port down、err-disabled、CRC errors、介面 flapping、VLAN/trunk/STP、vPC peer-link down、OSPF/EIGRP/BGP neighbor down、ACL/NAT、DHCP/DNS/AAA/SSH/NTP 失敗、AP join 不上、CAPWAP、Wi-Fi 連不上、802.1X 失敗，or pastes `show` output / syslog such as `%LINK-3-UPDOWN`, `%ETHPORT-5-IF_DOWN_LINK_FAILURE`, `%CAPWAP-3-DTLS_CLOSED_ERR`, `%LINK-W-Down`.
---

# Cisco 查修（OSI 七層）

範圍：IOS、IOS XE（Catalyst 9000、ISR/ASR/C8000）、NX-OS（standalone mode）、Catalyst 9800 與 AireOS WLC、IOS XR、Cisco Business 250/350 與 Catalyst 1200/1300。
**不在範圍**：Meraki MS（雲端管理，用 Dashboard）、ACI mode 的 Nexus（由 APIC 管理）。遇到時直接告訴使用者並改看該產品文件。

## Step 0. 先辨識 OS（決定指令與 log 格式）

使用者沒說時，請他貼 `show version` 的前幾行（AireOS 用 `show sysinfo`），依特徵分流：

| 特徵 | OS | 細節檔 |
|---|---|---|
| `Cisco IOS XE Software`；Catalyst 9000、ISR 4000、C8000 | IOS XE | [osi-layers.md](references/osi-layers.md) |
| `Cisco IOS Software` + `15.x`；2960-X 等舊機 | IOS | [osi-layers.md](references/osi-layers.md)（2960-X：軟體維護已於 2023-10-31 結束，security fix 與 Last Date of Support 到 2027-10-31） |
| `Cisco Nexus Operating System (NX-OS)`；log 有 `%ETHPORT-` | NX-OS | [nxos.md](references/nxos.md) |
| `C9800`、`show wireless ...` 可用；log 有 `wncd`、`AP Event:` | 9800 WLC（IOS XE） | [wireless.md](references/wireless.md) + osi-layers.md |
| `show sysinfo` 有 `Product Version 8.x`；prompt `(Cisco Controller) >` | AireOS WLC | [wireless.md](references/wireless.md) |
| `Cisco IOS XR Software`；log 開頭 `RP/0/RP0/CPU0:` | IOS XR | [iosxr.md](references/iosxr.md) |
| CBS250/350、C1200/C1300；log `%LINK-W-Down: gi1/0/1` | Cisco Business | [cbs.md](references/cbs.md) |

各 OS 關閉分頁：IOS / IOS XE / NX-OS / IOS XR 用 `terminal length 0`；AireOS 用 `config paging disable`；Cisco Business 用 `terminal datadump`。

## 0. 安全規則（每次都遵守）

1. **先只用 read-only 指令**（`show`、`ping`、`traceroute`）。任何 `configure terminal`、`clear`、`shutdown/no shutdown`、`reload` 都要先跟使用者確認，並說明影響。
2. **禁止 `debug all`**。debug 前先 `show processes cpu sorted` 確認 CPU 有餘裕，並 `no logging console`（大量 debug 送到 console 可能讓設備 hang），改用 `logging buffered` 或 VTY `terminal monitor` 觀看。只開範圍最小的 debug（例如 `debug ip ospf adj`）；注意 `debug condition interface` 只會過濾部分 debug（主要是 AAA、PPP、dialer 等），**不會**過濾 OSPF 等 routing debug。量測完立即 `undebug all`。
3. **`clear counters` 前先存一次輸出**，作為比較基準。
4. 變更前先備份：`copy running-config flash:pre-change.cfg`（會寫入 flash，先確認空間與檔名，並經使用者同意），或請使用者用既有備份流程。
5. IOS XE 26.1.1 起預設封鎖 insecure CLI 指令（類別：line transport、device server、file transfer、SNMP、passwords、miscellaneous；完整清單見 Resilient Infrastructure Playbook，其中包含 telnet client `telnet <ip>`）。升級時若 running-config 已有 insecure 設定，系統會自動加上 `system mode insecure` 避免中斷。指令被拒時先 `show version` 確認版本、`show system insecure configuration`（17.18.2 起）查看；**不要自行開啟 `system mode insecure`**（原廠定位為暫時性、未來版本會移除），改用安全替代指令。26.2.1 起 factory config 預設關閉 HTTPS server（Web UI / RESTCONF 需 `ip http secure-server`）；SSH v1 不支援。
6. 有 management VRF（如 Catalyst 9000 的 `Mgmt-vrf`、NX-OS 的 `management`）時，`ping`、`traceroute`、AAA、NTP 測試要指定 `vrf <name>`，否則結果會誤導。
7. 各 OS 的變更特性：**AireOS 的 `config ...` 指令立即生效**（沒有 configure 模式緩衝）；**IOS XR 為兩段式 commit**，遠端變更建議 `commit confirmed <秒數>`；9800 查 client / AP 問題優先用 RA trace（`debug wireless mac <mac>`），影響比傳統 debug 小；NX-OS vPC 環境不要同時對兩台 peer 做 reload 或改 peer-link。

## 1. 選擇查修方法

| 方法 | 何時用 |
|---|---|
| **Bottom-up**（L1→L7） | 症狀不明、整條鏈路或多台設備受影響、剛換線/換 SFP。預設用這個。 |
| **Top-down**（L7→L1） | 只有單一應用失敗（如只有 SSH 不行、只有某網站不行），其他流量正常。 |
| **Divide-and-conquer**（從 L3 `ping` 開始） | 有經驗時最快：ping 通→往上查；ping 不通→往下查。 |

每一層都要得到明確結論（**正常 / 異常 / 無法判斷**），再往下一層。不要跳層下結論。

## 2. 開場資訊蒐集

先問清楚（缺的就問使用者）：設備型號與版本（`show version`，Step 0 已取得）、stack / 備援狀態（`show switch`、`show redundancy`）、受影響範圍（單一 host / VLAN / 站點）、開始時間、最近變更（`show archive log config all`，需事先設定 `archive` → `log config` → `logging enable`，且不完整記錄所有變更；或 `show logging | include CONFIG_I`）。

接著取得 log：`show logging`（或 `show logging | include %`）。**若使用者貼了 log 或 show 輸出，用 `cisco-log-verify` skill 的 script 自動分類到 OSI 層**，再依下列各層深入。

## 3. 逐層查修

下表為 **IOS / IOS XE 基準**，細節在 [references/osi-layers.md](references/osi-layers.md)。其他 OS 依 Step 0 的結果改用對應檔（nxos.md、wireless.md、iosxr.md、cbs.md）的指令，不要直接套用下表的 IOS 語法。概要：

| 層 | 主要檢查 | 關鍵指令 |
|---|---|---|
| L1 Physical | link 狀態、cable、SFP/DOM、CRC、runts/giants、duplex、PoE、溫度/電源 | `show interfaces <if>`、`show interfaces status`、`show interfaces transceiver detail`、`test cable-diagnostics tdr`（會中斷 link，需確認）、`show power inline`、`show environment all` |
| L2 Data Link | err-disabled、VLAN、trunk、STP、EtherChannel、port-security、MAC flap、CDP/LLDP | `show interfaces status err-disabled`、`show errdisable recovery`、`show vlan brief`、`show interfaces trunk`、`show spanning-tree`、`show etherchannel summary`、`show mac address-table` |
| L3 Network | IP/mask、ARP、routing table、OSPF/EIGRP/BGP neighbor、HSRP/VRRP、重複 IP | `show ip interface brief`、`show ip route`、`show ip arp`、`show ip ospf neighbor`、`show ip eigrp neighbors`、`show ip bgp summary`、`show standby brief` |
| L4 Transport | ACL 命中、NAT 轉譯、TCP/UDP port 可達、MTU/MSS | `show access-lists`、`show ip nat translations`、`show ip nat statistics`、`show tcp brief`、`ping <ip> size 1500 df-bit` |
| L5–L7 | DHCP、DNS、AAA（RADIUS/TACACS+）、802.1X/MAB、SSH、NTP、SNMP、HTTP(S) | `show ip dhcp binding`、`show ip dhcp conflict`、`show aaa servers`、`show access-session`、`show ip ssh`、`show ntp associations`、`show snmp` |

L5–L7 在 router/switch 上可見的資訊有限，主要是「設備自身提供的服務」與「轉送路徑上的 helper」（如 `ip helper-address`）。終端應用問題要請使用者在 client 端驗證。

## 4. 輸出格式

查修結論用這個格式回覆：

```
## 查修摘要
- 症狀：
- 判定故障層：L?（依據：哪條 log / 哪個計數器）
- Root cause（推定 / 已確認）：
## 逐層結果
| 層 | 結果 | 證據 |
## 建議處置（需使用者確認才執行）
1. 指令 + 影響
## 修復後驗證
- 要跑的 show 指令，以及預期看到什麼
```

修復後請使用者貼回驗證輸出，再用 `cisco-log-verify` 判定 **HEALTHY / ISSUES FOUND**。

## 5. 平台差異（簡表）

| 項目 | IOS / IOS XE | NX-OS | IOS XR | AireOS | Cisco Business |
|---|---|---|---|---|---|
| Log | `show logging` | `show logging logfile` | `show logging` | `show msglog`、`show traplog` | `show logging`、`show logging file` |
| err-disabled | `show interfaces status err-disabled` | `show interface status err-disabled` | `show error-disable`（Ethernet OAM、UDLD 等觸發） | — | `show errdisable interfaces` |
| OSPF neighbor | `show ip ospf neighbor` | `show ip ospf neighbors` | `show ospf neighbor` | — | — |
| Log tag | `%FAC-SEV-MNEM` | `%FAC-SEV-MNEM`（`ETHPORT`、`ETH_PORT_CHANNEL`、`VPC`） | `node: proc[pid]: %GRP-FAC-SEV-MNEM` | `*task: ... %CAPWAP-3-...` 與純文字 | `%FAC-<字母>-Mnem`（W=warning、I=informational） |

**生命週期提醒**（查閱日 2026-12-06）：AireOS 8.10 已 end-of-life，security fix 於 2025-01-30 結束、TAC 支援到 2027-01-31（8.10.190.0 為最後排定版本，之後另出 8.10.196.0，TAC 推薦 8.10.196.0），應規劃遷移至 9800；Catalyst 2960-X（IOS 15.2E）軟體維護 2023-10-31 結束，security fix 與 Last Date of Support 到 2027-10-31。

## References（原廠文件，查閱日 2026-12-06）

- [Release Notes, Cisco IOS XE 26](https://www.cisco.com/c/en/us/support/ios-nx-os-software/ios-xe-26/products-release-notes-list.html)（最新 26.2.x；26.1.1 起封鎖 insecure CLI）
- [Catalyst 9300 Release Notes, IOS XE 26.1.x](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/26-x/release_notes/ol-26-1-x-9300.html)（insecure CLI 封鎖、`system mode insecure`）
- [C9000 IOS XE Resilient Infrastructure Playbook](https://www.cisco.com/c/en/us/products/collateral/networking/switches/catalyst-9000-switches/c9000-ios-xe-resilient-infra-pb.html)（insecure 指令完整清單；未逐條查閱）
- [Catalyst 9300 Release Notes, IOS XE 26.2.x](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/26-2/release_notes/ol-26-2-x-9300.html)
- [System Message Guide for Cisco IOS XE 26.1.x](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/26_xe/syslogs/26-1-x/b-system-message-guide-26-1-x.pdf)
- [Troubleshoot Switch Port and Interface Problems (Doc 12027)](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-6500-series-switches/12027-53.html)
- [Recover Errdisable Port State on Cisco IOS Platforms (Doc 69980)](https://www.cisco.com/c/en/us/support/docs/lan-switching/spanning-tree-protocol/69980-errdisable-recovery.html)
- [Understand Resilient Infrastructure on IOS XE (Doc 225978)](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xe-17181/225978-understand-resilient-infrastructure-on.html)
- [OSPF Neighbor Stuck in Exstart/Exchange (Doc 13684)](https://www.cisco.com/c/en/us/support/docs/ip/open-shortest-path-first-ospf/13684-12.html)、[OSPF Neighbor Stuck in INIT (Doc 13702)](https://www.cisco.com/c/en/us/support/docs/ip/open-shortest-path-first-ospf/13702-7.html)
- [Understand the Ping and Traceroute Commands (Doc 12778)](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-software-releases-121-mainline/12778-ping-traceroute.html)
- [Troubleshoot HSRP (Doc 10583)](https://www.cisco.com/c/en/us/support/docs/ip/hot-standby-router-protocol-hsrp/10583-62.html)
- [TDR for Cable Status (Catalyst 9000)](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/infra/tdr/tdr-for-cable-status.html)
- [Catalyst 9300 Command Reference, IOS XE 17.18](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-18/command_reference/b_1718_9300_cr.html)
- [Catalyst 2960-X Series support page](https://www.cisco.com/c/en/us/support/switches/catalyst-2960-x-series-switches/series.html)、[IOS 15.2(7)E EoL notice（Industrial IoT 系列）](https://www.cisco.com/c/en/us/products/collateral/switches/industrial-ethernet-5000-series-switches/ios-release-15-2-7e-industrial-iot-switches-eol.html)（EoS 日期依機型不同，以該機型頁面為準）
- [Catalyst 2960-X EoS/EoL Notice](https://www.cisco.com/c/en/us/products/collateral/switches/catalyst-2960-x-series-switches/eos-eol-notice-c51-744432.html)
- 其他 OS 的原廠文件列在各自的 references 檔（nxos.md、wireless.md、iosxr.md、cbs.md）。

版本會更新：回答「最新版」相關問題前，先重新查 Cisco 官網，不要只依這份清單。
