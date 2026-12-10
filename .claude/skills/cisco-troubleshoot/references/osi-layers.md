# OSI 七層查修細節（Cisco IOS / IOS XE）

**這是 IOS / IOS XE 的基準版本**。其他 OS 先看差異檔：[nxos.md](nxos.md)、[wireless.md](wireless.md)（9800 / AireOS）、[iosxr.md](iosxr.md)、[cbs.md](cbs.md)。傳統 IOS 15.2E（如 Catalyst 2960-X）指令大致相同；2960-X 軟體維護已於 2023-10-31 結束，不再有 bug fix，security fix 與支援到 2027-10-31。

**目錄**

- [L1 Physical](#l1-physical)
- [L2 Data Link](#l2-data-link)
- [L3 Network](#l3-network)
- [L4 Transport](#l4-transport)
- [L5–L7 Session / Presentation / Application](#l5l7-session--presentation--application)
- [系統層](#系統層跨層不屬-osi-但常是-root-cause)：stack、CPU、記憶體、重開機、環境

每層格式：**症狀 → 指令 → 異常判讀 → 處置（需確認）**。處置欄的設定變更一律先給使用者確認。

---

## L1 Physical

**症狀**：link down、`notconnect`、介面 flapping、CRC/input errors 增加、速度降級、PoE 設備不開機。

**指令**
```
show interfaces <if>
show interfaces status
show interfaces <if> counters errors
show interfaces transceiver detail          ! SFP DOM：Tx/Rx power、溫度
show inventory                              ! 確認 SFP 型號是否 Cisco 支援
test cable-diagnostics tdr interface <if>   ! 只支援銅線 port；可能影響 link state，視為中斷風險，需確認
show cable-diagnostics tdr interface <if>
show power inline [<if>]
show environment all                        ! 電源、風扇、溫度
```

**判讀**（依 Cisco Doc 12027）

| 輸出 | 意義 | 下一步 |
|---|---|---|
| `is down, line protocol is down` | 沒有實體 link | 查 cable、對端、SFP；`show interfaces status` 看是否 `notconnect` |
| `is administratively down` | 被 `shutdown` | 確認是否刻意關閉 |
| `is up, line protocol is down` | L1 有訊號但 L2 keepalive / encapsulation 不符 | 往 L2 查（trunk/encap/對端設定） |
| CRC、input errors 持續增加 | checksum 不符：cable、雜訊、duplex mismatch、壞 SFP/NIC | `clear counters` 後觀察是否持續增加；先查 duplex，再換線/換 port 看錯誤是否跟著走 |
| runts（< 64 bytes 且 bad CRC） | 常見於 duplex mismatch、碰撞 | 兩端都 auto，或兩端硬設相同 speed/duplex；**不要一端 auto 一端硬設** |
| giants | 超過 IEEE 802.3 上限（非 jumbo 為 1518 bytes）且 FCS 錯誤的 frame | 檢查 NIC/cable；若兩端有 jumbo frame 需求，確認兩端 MTU 設定一致 |
| late collision、Half-duplex | duplex mismatch 或線太長 | 同上 duplex 處置；確認 cable 長度 ≤ 100 m |
| output drops 持續增加 | 擁塞 / buffer 不足（不一定是 L1） | `show interfaces <if> | include drops`、檢查 QoS、評估頻寬 |
| DOM Rx power 低於 low warning | 光衰：髒污接頭、光纖彎折、距離過長 | 清潔接頭、量測光功率、換 patch cord |
| `%ILPOWER-*` / `show power inline` 為 `faulty`/`deny` | PoE 預算不足或設備異常 | `show power inline` 看剩餘功率預算 |

---

## L2 Data Link

**症狀**：port 為 `err-disabled`、同 VLAN 不通、跨 switch 不通、broadcast storm、MAC flapping、EtherChannel 只剩部分成員。

**指令**
```
show interfaces status err-disabled
show errdisable recovery
show vlan brief
show interfaces trunk
show interfaces <if> switchport
show spanning-tree vlan <id>
show spanning-tree inconsistentports
show spanning-tree detail | include ieee|occurr|from|is exec
show etherchannel summary
show port-security interface <if>
show mac address-table address <mac>
show cdp neighbors detail      /  show lldp neighbors detail
```

**判讀**

| 輸出 / log | 意義 | 處置（需確認） |
|---|---|---|
| `err-disabled` + reason `bpduguard` | PortFast + BPDU Guard 的 port 收到 BPDU（接了 switch） | 拔除非法 switch 或修正設計，然後 `shutdown` / `no shutdown` |
| reason `psecure-violation` | port-security 違規 | `show port-security interface` 確認 MAC；修正後 `shutdown`/`no shutdown` |
| reason `link-flap` | 短時間內 link 反覆 up/down | 回到 L1 查 cable/SFP |
| reason `udld` | 單向鏈路（光纖 Tx/Rx 一條斷） | 回到 L1 查光纖 |
| reason `channel-misconfig` | EtherChannel 兩端設定不一致 | 對齊兩端 mode / speed / duplex / VLAN |
| 自動恢復 | 所有 cause 預設**關閉**；以 `errdisable recovery cause <cause>` 啟用後，預設間隔 300 秒（`errdisable recovery interval`） | 只在 root cause 已排除後才啟用，否則會反覆 err-disable |
| VLAN 不在 `show vlan brief` | VLAN 未建立 | 建立 VLAN（VTP 環境要確認 VTP mode/domain） |
| VLAN 不在 trunk 的 `allowed and active` | trunk 未放行 | `switchport trunk allowed vlan add <id>` |
| `%CDP-4-NATIVE_VLAN_MISMATCH` | 兩端 native VLAN 不同 | 兩端對齊 native VLAN |
| `%CDP-4-DUPLEX_MISMATCH` | duplex 不一致 | 見 L1 duplex 處置 |
| STP `BKN*` / `*TYPE_Inc` / `*PVID_Inc` / root inconsistent | 保護機制觸發（Root Guard、Loop Guard、PVID 不一致） | 依類型修正拓樸或設定 |
| TCN 次數持續增加（`occurr`） | 某 port 在 flap 造成 topology change | 從 `from <if>` 追到來源 port，回到 L1 |
| `%SW_MATM-4-MACFLAP_NOTIF` | 同一 MAC 在兩個 port 之間跳動，常為 L2 loop | 立即確認 STP 狀態與是否有迴圈 |
| EtherChannel 成員為 `(s)` suspended / `(I)` stand-alone | 成員參數不一致或對端未設 LACP/PAgP | 對齊成員設定與協定 |

---

## L3 Network

**症狀**：ping 不通 gateway 或遠端、routing neighbor down、路由不見、間歇性不通（重複 IP）。

**指令**
```
show ip interface brief
show ip interface <if>
show ip route [<prefix>]
show ip cef <prefix>
show ip arp [<ip>]
ping <ip> source <if>
traceroute <ip> source <if>
show ip ospf neighbor          / show ip ospf interface <if>
show ip eigrp neighbors        / show ip eigrp interfaces
show ip bgp summary            / show ip bgp neighbors <ip>
show standby brief             / show vrrp brief
```

**判讀**

| 輸出 / log | 意義 | 下一步 |
|---|---|---|
| `show ip int brief` Status `down` Protocol `down` | L1/L2 問題 | 回 L1/L2 |
| Status `up` Protocol `down` | encapsulation / keepalive / L2 問題 | 回 L2 |
| IP `unassigned` 但應有 IP | 未設定或 DHCP client 失敗 | 查設定 / L7 DHCP |
| `ping` 回 `.....` | timeout：無回程路由、ACL、對端關閉 | `show ip route` 兩端都查、`traceroute` 找斷點 |
| `ping` 回 `U` | 收到 ICMP unreachable | 檢查路徑上設備路由或 ACL |
| `ping ... df-bit` 回 `M` | Could not fragment：路徑 MTU 小於封包 | 縮小 size 找出 path MTU，見 L4 |
| ARP `Incomplete` | 對端沒回 ARP：L2 不通或對端不存在 | 回 L2；確認 VLAN 與對端 |
| OSPF 卡在 `INIT` | 只收到單向 hello：單向鏈路、ACL 擋 224.0.0.5/6、authentication 只有一端啟用、L2 multicast 問題 | 兩端比對 `show ip ospf interface`，檢查 ACL 與單向鏈路 |
| OSPF 卡在 `EXSTART` / `EXCHANGE` | 最常見為 MTU 不一致；其他原因：duplicate router-ID、unicast 被 ACL/NAT 擋 | `show ip ospf interface` 比對 MTU；修正 MTU（原廠指出 `ip ospf mtu-ignore` 僅在少數情況需要） |
| OSPF 沒有 neighbor | area、hello/dead timer、authentication、network type、subnet 不一致 | `show ip ospf interface <if>` 兩端比對 |
| `%OSPF-5-ADJCHG ... FULL to DOWN` 附原因 `Dead timer expired` | 失去 hello | 往下查 L1/L2 或 CPU |
| EIGRP `%DUAL-5-NBRCHANGE ... down: holding time expired` / `retry limit exceeded` | hello 遺失 / 可靠傳輸失敗 | 查鏈路品質、MTU、單向流量 |
| BGP State 為 `Idle` / `Active` / `Connect` | session 未建立 | 檢查 TCP 179 可達（L4 ACL）、`update-source`、`ebgp-multihop`、AS 號碼、密碼 |
| `%BGP-3-NOTIFICATION` | 對端送出錯誤通知（hold timer、AS 錯誤、認證） | `show ip bgp neighbors <ip>` 看 Last reset 原因 |
| `%IP-4-DUPADDR` | 重複 IP | `show ip arp <ip>` 找 MAC → `show mac address-table address <mac>` 找 port |
| HSRP 兩台都是 Active | hello 互相收不到：L2 分割（VLAN/trunk/VTP pruning/STP）、UDP 1985 被 ACL 擋、group 或 virtual IP 不一致、單向鏈路、CPU 過高 | 回 L2 查 VLAN / trunk；比對兩端 `show standby` 設定；檢查 ACL 與 CPU |

---

## L4 Transport

**症狀**：ping 通但服務連不上、部分 port 不通、大封包失敗、NAT 後不通。

**指令**
```
show access-lists                         ! 看每條 ACE 的 matches 計數
show ip interface <if> | include access list
show ip nat translations
show ip nat statistics
ping <ip> size 1500 df-bit                ! PMTU 測試
show tcp brief                            ! 設備自身的 TCP session 狀態（如 BGP 179）
telnet <ip> <port>                        ! 舊版本可用來測 TCP 可達；IOS XE 26.1.1+ 屬 insecure 指令，預設被封鎖
```

> IOS XE 26.1.1+：telnet client（`telnet <ip>`）列在原廠 Resilient Infrastructure Playbook 的 insecure 指令中，預設被封鎖。不要為此開 `system mode insecure`；改用 `show tcp brief`、`show ip bgp neighbors <ip> | include state|Last reset`、ACL `matches` 計數，或從 client 端測試 port。
>
> `ping ... size` 的大小是否包含 IP header 依平台而異，PMTU 測試時以「回 `M` 的最小 size」反推，不要直接假設 1500 = MTU。

**判讀**

| 輸出 / log | 意義 | 下一步 |
|---|---|---|
| deny ACE 的 matches 持續增加 | 流量被 ACL 擋 | 確認 ACL 套用方向（in/out）與 ACE 順序；最後有隱含 `deny any` |
| `%SEC-6-IPACCESSLOGP ... denied` | ACL log 記到被拒流量 | 依 log 中的 src/dst/port 修正 ACL |
| NAT translations 沒有對應項目 | 未命中 NAT rule | 檢查 `ip nat inside/outside` 介面角色與 ACL/route-map |
| NAT statistics `misses` 增加且 translations 滿 | pool 耗盡 | 擴大 pool 或用 overload（PAT） |
| `df-bit` ping 大封包失敗、小封包正常 | MTU / fragmentation 問題 | 調整 MTU 或 `ip tcp adjust-mss` |
| `telnet <ip> <port>`（舊版本）顯示 `Connection refused` | 對端無服務或主動拒絕 | L7 查服務 |
| `telnet <ip> <port>`（舊版本）一直 `Trying...` | 路徑中有過濾 | 查 ACL / firewall |

---

## L5–L7 Session / Presentation / Application

Router/switch 在這幾層主要是「自身服務」與「代轉服務」。

**指令**
```
show ip dhcp binding / show ip dhcp conflict / show ip dhcp pool
show ip interface <if> | include Helper     ! DHCP relay
show hosts                                    ! DNS cache
show aaa servers                              ! RADIUS/TACACS+ 狀態 UP/DEAD
test aaa group <group> <user> <password> new-code   ! 只支援 RADIUS，不支援 TACACS+；用測試帳號，由使用者自行輸入（明文會留在 CLI history）
show access-session [interface <if> details]  ! 802.1X / MAB session 狀態
show ip ssh / show ssh
show ntp associations / show ntp status / show clock detail
show snmp / show snmp user
show crypto pki certificates                  ! HTTPS / 憑證過期
```

**判讀**

| 輸出 / log | 意義 | 下一步 |
|---|---|---|
| client 拿不到 IP、`show ip dhcp binding` 沒有該 MAC | DHCP 未到 server | 確認 SVI 上 `ip helper-address`、L2 VLAN 通 |
| `%DHCPD-4-PING_CONFLICT` / `show ip dhcp conflict` 有項目 | pool 內有 IP 被靜態佔用 | 排除衝突位址（`ip dhcp excluded-address`），清除 conflict |
| `show aaa servers` 為 `DEAD`；`%RADIUS-4-RADIUS_DEAD` | AAA server 不可達 | 查 L3/L4 到 server 的路徑、shared key、source interface |
| `%SEC_LOGIN-4-LOGIN_FAILED` 大量出現 | 密碼錯誤或暴力嘗試 | 查來源 IP；考慮 `login block-for` 與 VTY ACL |
| `%SSH-*` 錯誤或 SSH 無法連線 | 無 RSA key、版本不符、VTY `transport input` 未允許 ssh | `show ip ssh`、`show line vty 0 4` |
| `show ntp associations` 沒有 `*`（未同步） | NTP 未同步 → log 時間不準、憑證驗證失敗 | 查到 NTP server 的 UDP 123 可達、authentication |
| `%SNMP-3-AUTHFAIL` | 錯誤 community / SNMPv3 認證失敗 | 對齊 NMS 設定 |
| `show access-session` 該 port 為 `Unauth` / 沒有 session | 802.1X/MAB 認證失敗或未觸發 | `show access-session interface <if> details` 看 method 與失敗原因；查 RADIUS（上列） |
| 憑證已過期 | HTTPS/RESTCONF/SD-WAN control 失敗 | 更新憑證；注意 IOS XE 26.2.1 起 factory config 預設關閉 HTTPS server，需 `ip http secure-server` |

---

## 系統層（跨層，不屬 OSI 但常是 root cause）

| 輸出 / log | 意義 | 下一步 |
|---|---|---|
| Stack member 不見或 redundancy 非 `SSO` | stack cable / 版本不一致 / 備援切換 | `show switch`、`show switch stack-ports`、`show redundancy` |
| CPU 高且集中在 punt 流量 | 大量封包送往 CPU（ARP storm、TTL expire、CoPP 丟棄） | `show policy-map control-plane`、`show platform software fed switch active punt cause summary`（Catalyst 9000） |
| `show processes cpu sorted` 5 分鐘平均持續高 | 控制平面過載 → routing protocol hello 遺失 | 找出高 CPU process；`show platform software status control-processor brief`（IOS XE） |
| `%SYS-2-MALLOCFAIL` | 記憶體配置失敗 | `show memory statistics`；可能需升級或 reload（需確認） |
| `%SYS-3-CPUHOG` | 某 process 長時間佔用 CPU | 記錄 process 名稱，查 Bug Search |
| `%SYS-5-RESTART` / `show version` uptime 很短 | 設備重開 | `show version` 看 `Last reload reason`，crashinfo 交 TAC |
| `%SYS-5-CONFIG_I` | 有人修改設定 | 對照事故時間，作為變更證據 |
| 溫度 / 電源 / 風扇告警 | 硬體環境問題 | `show environment all`，必要時 RMA |
