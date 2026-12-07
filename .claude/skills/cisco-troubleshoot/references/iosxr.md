# IOS XR（簡要）

IOS XR 主要用在 SP router（ASR 9000、NCS 5500、Cisco 8000），不是 campus switch，此檔只列與 IOS 不同、查修會踩到的地方。查閱時（2026-12-07）release notes 已到 26.3.1（依平台不同），回答前先查最新清單。

## 安全與設定

- 分頁：`terminal length 0`。
- **兩段式 commit**：`configure` 後的變更在 `commit` 前不生效；`show configuration` 看待提交內容，`abort` 放棄。
- 建議用 `commit confirmed <秒數>`：時間內沒有再下 `commit` 會自動 rollback，適合遠端改 ACL / routing 時避免失聯。
- 回溯：`show configuration commit list`、`rollback configuration last 1`（需使用者確認）。

## Log 格式

```
RP/0/RP0/CPU0:Mar  5 06:58:13.053 UTC: config[66985]: %MGBL-SYS-5-CONFIG_I : Configured from console by lab
LC/0/4/CPU0:Jun 29 12:51:26.887 : ifmgr[142]: %PKT_INFRA-LINK-3-UPDOWN : Interface HundredGigE0/0/0/0, changed state to Up
```

開頭是 node（`RP/0/RP0/CPU0`、`LC/0/4/CPU0`），之後是 process[pid]。Tag 為 `%GROUP-FACILITY-SEV-MNEMONIC`。

常見查修相關訊息（原廠範例）：

```
%ROUTING-OSPF-5-ADJCHG : Process 66, Nbr 10.10.66.155 on GigabitEthernet0/1/0/8 in area 0 from FULL to DOWN, Neighbor Down: dead timer expired
%ROUTING-BGP-5-ADJCHANGE : neighbor 10.10.10.4 Up (VRF: default) (AS: 4)
%ROUTING-BGP-5-ADJCHANGE_DETAIL : neighbor 10.10.10.10 Down - BGP Notification received, maximum number of prefixes reached ...
%SECURITY-LOGIN-4-AUTHEN_FAILED : Failed authentication attempt by user lab  from 'console' on 'con0_RP0_CPU0'
%SECURITY-SSHD-4-INFO_FAILURE : Failed authentication attempt by user lab  from '192.168.122.1' on 'vty0'
```

NTP 失去同步在 IOS XR 為 `%IP-IP_NTP-5-SYNC_LOSS : Synchronization lost : <peer> : <reason>`（severity 5，格式只有 Cisco Community 佐證）→ `show ntp associations`、`show ntp status`。

登入失敗的 username 預設顯示為 unknown，7.10.1 起可用 `aaa display-login-failed-users` 顯示。

## 指令對照

| 用途 | IOS | IOS XR |
|---|---|---|
| 介面摘要 | `show ip interface brief` | `show ipv4 interface brief`（欄位 `Interface IP-Address Status Protocol`，部分版本多 `Vrf-Name`；Status 為 `Up` / `Down` / `Shutdown`；只列 default VRF，其他 VRF 用 `show ipv4 vrf <vrf-name> interface brief`） |
| 介面細節 | `show interfaces <if>` | `show interfaces <if>`（名稱如 `HundredGigE0/0/0/0`、`Bundle-Ether1`） |
| EtherChannel | `show etherchannel summary` | `show bundle Bundle-Ether1` |
| OSPF | `show ip ospf neighbor` | `show ospf neighbor` |
| BGP | `show ip bgp summary` | `show bgp ipv4 unicast summary` |
| Route | `show ip route` | `show route` |
| 模組/平台 | `show module` | `show platform` |
| 光模組 / DOM | `show interfaces transceiver` | `show controllers optics <R/S/I/P>`（ASR 9000 的 `show controllers <if> phy` 只看 Ethernet PHY） |

有 error-disable，但觸發來源較少（如 Ethernet OAM、UDLD）：`show error-disable`、`error-disable recovery cause ...`、`clear error-disable`（需確認）。一般 link 問題看 `show interfaces` 與 `show logging`。

## 參考

- [Cisco 8000 System Monitoring Command Reference: Logging Services](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/system-monitoring/b-system-monitoring-cr-cisco8k/logging_services_commands.html)
- [ASR 9000 System Security Configuration Guide 24.x: Configuring AAA Services](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/24xx/system-security/configuration/guide/b-system-security-cg-asr9000-24xx/configuring-aaa-services.html)（AUTHEN_FAILED、SSHD INFO_FAILURE）
- [IOS XR Deployment Best Practices for OSPF/IS-IS and BGP](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/IOS-XR-Best-Practices/IOSXR-Deployment-BestPractices.html)（BGP ADJCHANGE_DETAIL）
- [IOS XR Routing Command Reference, BGP (XR 12000 5.1.x)](https://www.cisco.com/c/en/us/td/docs/routers/xr12000/software/xr12k_r5-1/routing/command/reference/b_routing_cr51xxr12k/b_routing_cr51xxr12k_chapter_00.html)（BGP ADJCHANGE Up）
- [Cisco Expo: IOS XR Troubleshooting (PDF)](https://www.cisco.com/c/dam/global/cs_cz/assets/expo2012/pdf/T_SP5_IOS_XR_Troubleshooting_Jakub_Horn.pdf)（OSPF ADJCHG）
- [Cisco 8000 System Management Command Reference: Configuration Management](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/system-management/b-system-management/m-conf-mgmt-commands.html)（`show ipv4 interface brief` 範例，4 欄）
- [Cisco 8000 IP Addresses and Services Command Reference (PDF)](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/ip-addresses/b-ip-addresses-cr-8k.pdf)（`show ipv4 interface`、`show ipv6 interface brief` 範例）
- [IOS XR Release Notes 清單](https://www.cisco.com/c/en/us/support/ios-nx-os-software/ios-xr-software/products-release-notes-list.tab2.html)
- [ASR 9000 Interface and Hardware Component Command Reference（error-disable）](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/interfaces/command/reference/b-interfaces-hardware-component-cr-asr9000/b-interfaces-hardware-component-cr-ask9000_chapter_011.html)
