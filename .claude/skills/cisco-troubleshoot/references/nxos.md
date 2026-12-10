# NX-OS（Nexus 3000/9000，standalone NX-OS mode）

查修邏輯同 [osi-layers.md](osi-layers.md)，此檔只列 NX-OS 的差異。ACI mode 的 Nexus 不在範圍內（由 APIC 管理，CLI 與 log 不同）。

版本（查閱日 2026-12-10）：Nexus 9000 最新為 10.6(4)M / 10.6(3)F，另有 10.6(3s)F（release notes 2026-10-21）。回答「最新版」前先重新查 release notes。

## 共通差異

- 分頁：`terminal length 0`。設定模式同 IOS（`configure terminal`）；存檔用 `copy running-config startup-config`。
- Log：`show logging logfile`（持久 log 檔），`show logging last 50`。格式：`2024 Jan 21 05:27:35 N9K-C93180YC-FX %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/5 is down (Link failure)`。
- 介面名稱：`Ethernet1/5`、`port-channel100`、`mgmt0`、`loopback0`、`nve1`。
- 管理介面在 `management` VRF：`ping 10.1.1.1 vrf management`。
- 功能需先 `feature <name>` 才有指令（`feature ospf`、`feature vpc`、`feature lacp`）；指令不存在時先 `show running-config | include feature`。

## L1 Physical

| 指令 | 判讀 |
|---|---|
| `show interface Ethernet1/5` | 首行 `Ethernet1/5 is down (Link not connected)` / `(Link failure)` / `(errDisabled)` / `(Administratively down)`；計數器 `CRC`、`runts`、`giants`、`input error`、`output error`、`input/output discard`；10.2(1) 起另有 `Stomped CRC` |
| `show interface counters errors non-zero` | 只列非零錯誤（`FCS-Err`、`Rcv-Err`、`OutDiscards`、`Stomped-CRC` 等） |
| `show interface status` | `connected`、`notconnec`、`sfpAbsent`、`xcvrAbsen`、`disabled`、`errDisabled` |
| `show interface brief` | Ethernet / Port-channel 區段看 `Status` 與 `Reason`（`SFP not inserted`、`Link not connected`、子介面 `Configuration Incomplete`）；另有 mgmt0、SVI（`Interface Secondary VLAN(Type) Status Reason`）、loopback 區段 |
| `show interface Ethernet1/5 transceiver details` | DOM 值與 alarm/warning 門檻 |
| `show environment` | `PLATFORM-2-PS_FAIL`、FAN、`MOD_TEMP` 告警的狀態 |

CRC 與 Stomped CRC（Doc 216239）：N9K 預設 cut-through，收到壞 frame 時已開始轉送，只能把 CRC「stomp」掉，所以下游每一跳都會累計 CRC。`Stomped CRC` 等於 CRC 代表錯誤來自上游，本 port 的線材 / SFP 不是原因；沿流量來源找 CRC 增加但不是 stomped 的 port，那裡才是實體問題。

Link flap（Doc 221572）：`%ETHPORT-5-IF_DOWN_LINK_FAILURE` 反覆出現 → 先看兩端 `show interface ... transceiver details`、換線/光模組；同時檢查 port-channel 成員事件（`%ETH_PORT_CHANNEL-5-PORT_DOWN`）。

## L2 Data Link

- err-disabled：`show interface status err-disabled`（`Status` 為 `down`，`Reason` 如 `BPDUGuard errDisable`）。**errdisable recovery 預設關閉**；開啟後預設 interval 300 秒（範圍 30–65535），`errdisable recovery cause <cause>`。
- Port-channel：`show port-channel summary`（`(P)` up in port-channel、`(s)` suspended、`(D)` down）。
- STP：`show spanning-tree`、`show spanning-tree blockedports`、`show spanning-tree inconsistentports`。
- MAC move：`%L2FM-4-L2FM_MAC_MOVE` → `show mac address-table address <mac>`。

### vPC（Doc 217989）

```
show vpc brief
show vpc peer-keepalive
show vpc consistency-parameters global
show vpc consistency-parameters interface port-channel <N>
show vpc consistency-parameters vlans
```

| 欄位 | 正常 | 異常的意義 |
|---|---|---|
| `Peer status` | `peer adjacency formed ok` | `peer link is down`：peer-link 斷，secondary 會 suspend 自己的 vPC |
| `vPC keep-alive status` | `peer is alive` | keepalive 斷 + peer-link 斷 = 可能 dual-active |
| `Configuration consistency status` | `success` | **Type-1** 不一致：vPC 被 suspend。graceful consistency check（預設開啟）時只 suspend secondary 的 vPC 成員，primary 仍轉送 |
| `Type-2 consistency status` | `success` | Type-2 不一致：vPC 不 suspend，但可能造成部分 VLAN 或功能異常 |
| vPC 列 `Consistency` | `success` | `failed` + Reason（如 `Compatibility check failed`、`Peer-link is down`） |

常見 vPC syslog（N9K System Messages Reference 10.6(2)F）：

| 異常 | 恢復 |
|---|---|
| `%VPC-3-VPC_PEER_LINK_DOWN`、`%VPC-2-VPC_SUSP_ALL_VPC` | `%VPC-5-VPC_PEER_LINK_UP` |
| `%VPC-2-PEER_KEEP_ALIVE_RECV_FAIL` / `SEND_FAIL` | `%VPC-5-PEER_KEEP_ALIVE_RECV_SUCCESS` / `SEND_SUCCESS` |
| `%VPC-5-VPC_DOWN: vPC [dec] is down ([chars])` | `%VPC-5-VPC_UP` |
| `%VPC-3-GLOBAL_CONSISTENCY_FAILED`、`%VPC-3-INTF_CONSISTENCY_FAILED` | `%VPC-5-GLOBAL_CONSISTENCY_SUCCESS`、`%VPC-5-INTF_CONSISTENCY_SUCCESS` |
| `%VPC-4-VPC_PER_VLAN_CONSISTENCY_FAILED` | `%VPC-6-VPC_PER_VLAN_CONSISTENCY_PASSED` |
| `%VPC-5-ORPHANPORT_SUSPEND` | `%VPC-5-ORPHANPORT_RESUME` |

處置（需確認）：依 `consistency-parameters` 列出的差異讓兩台設定一致；**不要**同時在兩台 reload 或關 peer-link。

## L3 Network

| IOS | NX-OS |
|---|---|
| `show ip ospf neighbor` | `show ip ospf neighbors [vrf all]` |
| `show ip bgp summary` | `show bgp ipv4 unicast summary [vrf all]` |
| `show ip interface brief` | `show ip interface brief [vrf all]` |
| `show standby brief` | `show hsrp brief` |

OSPF log（N9K Routing Messages Reference 10.5(2)F）：`%OSPF-5-ADJCHANGE: Nbr [chars] on [chars] went [chars]`（adjacency 建立或中斷）；`%OSPF-5-NBRSTATE: Process [chars], Nbr [chars] on [chars] from [chars] to [chars], [chars]`（狀態轉換）；`%OSPF-5-BFD_DOWN`（BFD 通知 neighbor down）。實際 log 常見 `ospf-1 [7264] Nbr 10.100.16.6 on Ethernet10/3 went DOWN` 這種帶 process tag 與 pid 的形式。

## 系統

- `show system resources`、`show processes cpu sort`、`show system internal ...`（內部指令，輸出隨版本變）。
- `%SYSMGR-2-HASWITCHOVER_START`：supervisor 切換 → `show module`、`show system reset-reason`。
- Debug 優先用 `ethanalyzer local interface inband`（control-plane 抓包）而不是大量 debug；開任何 debug 前同樣遵守 SKILL.md 安全規則。

## 參考

- [Troubleshoot Link Flap Issue on Nexus 9000 (Doc 221572)](https://www.cisco.com/c/en/us/support/docs/switches/nexus-9000-series-switches/221572-troubleshoot-link-flap-issue-on-nexus-90.html)
- [Identify and Trace Nexus 9000 Cloud Scale ASIC CRC (Doc 216239)](https://www.cisco.com/c/en/us/support/docs/switches/nexus-9000-series-switches/216239-nexus-9000-cloud-scale-asic-crc-identifi.html)（`show interface` 與 `counters errors` 範例、Stomped CRC）
- [Nexus 5500 Interfaces Command Reference: Show Commands](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus5500/sw/interfaces/command/cisco_nexus5500_interfaces_command_ref/show_commands.html)（`show interface brief`、`status err-disabled` 範例）
- [Nexus 9000 Interfaces Configuration Guide, 10.4(x): Basic Interface Parameters](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-104x/m_configuring_basic_interface_parameters_93x.html)（`counters errors` 5 張表完整範例）
- [Nexus 9000 Fundamentals Configuration Guide, 10.1(x): Understanding the CLI](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/configuration/fundamentals/cisco-nexus-9000-nx-os-fundamentals-configuration-guide-101x/m-understanding-the-cli.html)（10.x `show interface brief` 範例）
- [Understand and Configure Nexus 9000 vPC with Best Practices (Doc 218333)](https://www.cisco.com/c/en/us/support/docs/switches/nexus-9000-series-switches/218333-understand-and-configure-nexus-9000-vpc.html)（`show ip interface brief` 範例）
- [Troubleshoot vPC Inconsistency Issues on Nexus (Doc 217989)](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/nx-os-software/217989-troubleshoot-vpc-inconsistency-issues-on.html)
- [Nexus 9000 System Messages Reference, 10.6(2)F](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/system-messages/n9k-syslogs-10-6-2-f.html)（ETHPORT、VPC 等）
- [Nexus 9000 System Routing Messages Reference, 10.5(2)F](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/105x/system-messages/n9k-syslogs-routing-10-5-2-f.html)（OSPF）
- [Nexus 9000 Interfaces Configuration Guide, 10.6(x)](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-106x/m_configuring_basic_interface_parameters_93x.html)（errdisable recovery）
- [Nexus 9000 Release Notes 清單](https://www.cisco.com/c/en/us/support/switches/nexus-9000-series-switches/products-release-notes-list.html)（10.6(4)M、10.6(3)F、10.6(3s)F 等）
