# Wireless：Catalyst 9800（IOS XE）與 AireOS WLC

Wi-Fi 問題也依 OSI 分層，但「鏈路」分成兩段：**client ↔ AP**（802.11）與 **AP ↔ WLC**（CAPWAP）。先確定是「AP 加入不了 WLC」還是「client 連不上 / 連上沒網路」。

## 版本與生命週期（查閱日 2026-12-06）

- **Catalyst 9800**：IOS XE，最新 26.2.x。CLI 與 IOS XE 相同（`terminal length 0`、`show logging`），SKILL.md 的 IOS XE 安全規則全部適用。
- **AireOS**（5520 / 8540 / 3504 / vWLC）：8.10 為最後一個 train，已 end-of-life，**security fix 已於 2025-01-30 結束**，TAC 支援到 2027-01-31。8.10.190.0 是最後排定版本，之後另出 8.10.196.0，TAC 目前推薦 8.10.196.0（Doc 200046）。建議規劃遷移到 9800；查修時先確認是否已在最後 build。

## CLI 差異

| 用途 | 9800（IOS XE） | AireOS |
|---|---|---|
| 關閉分頁 | `terminal length 0` | `config paging disable` |
| Log | `show logging`、`show logging profile wireless filter mac <mac> to-file ...` | `show msglog`、`show traplog` |
| 設定 | `show running-config` | `show run-config`（輸出很長） |
| 時間 | `show clock` | `show time` |
| AP 清單 | `show ap summary` | `show ap summary` |
| Client 細節 | `show wireless client mac-address <mac> detail` | `show client detail <mac>` |
| Debug（client） | `debug wireless mac <mac>`（RA trace，低影響，建議優先） | `debug client <mac>` |
| Debug（AP join） | RA trace + `show wireless stats ap join summary` | `debug capwap events enable` |

**AireOS 的 `config` 指令立即生效**，沒有 `configure terminal` 緩衝；下任何 `config ...` 都要先經使用者確認。存檔 `save config`。

## 分層

### L1：RF / 電源

- AP 不開機或反覆重開：PoE 不足 → 上游 switch `show power inline <if>`（見 osi-layers.md L1）。
- `Regulatory Domain Mismatch`：AP 的國家碼與 WLC 不符，AP 無法 join（AireOS log 會直接寫）。查 `show ap summary`、WLC country 設定。
- RF：干擾、channel、功率 → 9800 `show ap dot11 5ghz summary`；AireOS `show advanced 802.11a summary`。這部分需要現場 site survey，CLI 只能看到概況。

### L2：802.11 / VLAN

- Client 連上但拿不到 IP：WLAN 對應的 VLAN / policy profile 錯、上游 trunk 沒放 VLAN（`show interfaces trunk`）。
- FlexConnect local switching：VLAN 在 AP 那一端的 switch port trunk。
- **Client exclusion**（9800）：`%CLIENT_EXCLUSION_SERVER-5-ADD_TO_EXCLUSIONLIST_REASON_DYNAMIC ... reason:Wrong PSK` 代表 client 的 PSK 4-way handshake 失敗，重複失敗後被暫時排除，期滿自動解除；`%CLIENT_ORCH_LOG-5-ADD_TO_EXCLUSIONLIST_REASON ... IP theft` 代表另一台設備用了相同 IP / MAC。查 `show wireless exclusionlist`、`show wireless stats client delete reasons`、`show wireless client mac-address <mac> detail`、`show wireless device-tracking database ip <ip>`（Doc 218395）。Exclusion 是防暴力猜 PSK 的保護，不建議關閉；從 exclusion list 移除 client 或改 PSK 都要先跟使用者確認。
- **PMK propagation failed**（9800，`%APMGR_TRACE_MESSAGE-3-WLC_EXEC_MSG ... PMK propagation (Bulk|Incremental) failed to destination <AP>`）：WLC 無法把 client 的 PMK cache 同步到其他 AP，影響 802.11r（FT）/ OKC / PMK caching 快速漫遊，client 漫遊時要重跑完整認證（802.1X 時明顯變慢）。PMK cache 只在同一個**自訂 site tag** 的 AP 之間共用，`default-site-tag` 不會同步；client 在不同 site tag 的 AP 之間漫遊也拿不到 cache (community)。查 `show ap tag summary`、`show wireless tag site summary`，看 AP 是否在 default site tag 或被分散到不同 site tag。

### L3/L4：AP ↔ WLC（CAPWAP）

- CAPWAP 用 **UDP 5246（control）/ 5247（data）**，control 走 DTLS。中間防火牆或 ACL 要放行。
- AP 找 WLC 的方式：DHCP option 43（`%CAPWAP-5-DHCP_OPTION_43`）、DNS `CISCO-CAPWAP-CONTROLLER`、L2 broadcast、已記住的 WLC。
- 9800：
  ```
  show ap summary
  show wireless stats ap join summary
  show wireless stats ap history
  show logging | include AP Event:
  ```
  `%CAPWAPAC_SMGR_TRACE_MESSAGE-5-AP_JOIN_DISJOIN`（severity 5，IOS XE System Message Guide 17.15：`AP Event: [chars]`）。原廠範例（Doc 221705、Global Use AP Deployment Guide）：
  ```
  %CAPWAPAC_SMGR_TRACE_MESSAGE-5-AP_JOIN_DISJOIN: Chassis 1 R0/0: wncd: AP Event: AP Name: Wi-Fi7-AP-B2E0 Mac: c414.a26f.b2f0 Session-IP: 20.20.20.52[5272] 20.20.20.11[5246] Disjoined Max Retransmission to AP
  ```
  看 `Disjoined` 後面的 reason。`Disjoined Image Download Success` 是 AP 升級後重開，屬正常流程；`Image Download Failed` 要查 TFTP/SFTP。同一 AP 之後出現 `Joined` 代表已恢復（`Joined` 字樣的原廠出處只有 `show wireless stats ap history` 的 Event 欄位，syslog 範例來自 Cisco Community）。另一種原廠格式（FN63942）：`AP Event: AP Name: X Session-IP: ... CAPWAP DTLS session closed for AP, cause: DTLS handshake error`，沒有 `Disjoined` 與 MAC，常見於 AP/WLC 憑證過期。
- AireOS：`%CAPWAP-3-DTLS_CLOSED_ERR`、`Did not receive the Join response`、`Bad certificate`（常見原因：AP/WLC 時間錯誤導致憑證無效 → `show time`、NTP）。
- AP 授權：`AP Authorization failure` → AireOS `show auth-list`；9800 看 AP join policy / AAA。

### L7：802.1X / RADIUS / DHCP / Web auth

- 9800：`%DOT1X-5-FAIL`、`%SESSION_MGR-5-FAIL` 單一筆是單一 client 失敗；**大量同時出現**才是系統性問題（RADIUS 不可達、憑證過期、EAP timeout）。`show aaa servers`、`test aaa group ...`。
- Client 狀態：`show wireless client mac-address <mac> detail` 看 policy manager state（`Run` 代表完成）。
- Web auth：DNS、redirect ACL、HTTP(S) server（IOS XE 26.2.1 起 factory config 預設關閉 HTTPS server，見 SKILL.md）。

## 參考

- [System Message Guide for Cisco IOS XE 17.15.x](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/17_xe/syslogs/17-15-x/b-system-message-guide-17-15-x.html)（AP_JOIN_DISJOIN severity 與格式）
- [Upgrade Non-Homogeneous EWC Networks (Doc 221705)](https://www.cisco.com/c/en/us/support/docs/wireless/embedded-wireless-controller-on-catalyst-access-points/221705-upgrade-aps-in-non-homogeneous-ewc-netwo.html)（Disjoined log 範例）
- [Cisco Wireless Global Use Access Points Deployment Guide](https://www.cisco.com/c/en/us/td/docs/wireless/access_point/technical-reference/global-use-ap-dg.html)（Disjoined log 範例）
- [Understand and Troubleshoot CAPWAP Keepalives on Catalyst 9800 (Doc 226195, es_mx)](https://www.cisco.com/c/es_mx/support/docs/wireless/wireless-lan-controller-software/226195-understand-and-troubleshoot-capwap.html)（RA trace 中的 Disjoined 範例與 ap history 的 Joined）
- [Field Notice FN63942](https://www.cisco.com/c/en/us/support/docs/field-notices/639/fn63942.html)（`CAPWAP DTLS session closed for AP` 範例）
- [Troubleshoot Catalyst 9800 AP Join or Disjoin (Doc 218396)](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/218396-troubleshoot-catalyst-9800-ap-join-or-di.html)
- [Troubleshoot Catalyst 9800 Client Connectivity (Doc 218395)](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/218395-troubleshoot-catalyst-9800-client-connec.html)（client exclusion、delete reasons、device-tracking 指令）
- [Cisco Community: 9800 802.11r cache not propagated to APs](https://community.cisco.com/t5/wireless/cisco-vwlc-9800-11r-cache-information-not-propagated-from-wlc-to/m-p/4773545)（default site tag 不同步 PMK，改用自訂 site tag；community）
- [Catalyst 9800 Common Troubleshooting (Doc 213970)](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/213970-catalyst-9800-wireless-controllers-commo.html)
- [Understand the AP Join Process with the 9800 (Doc 221056)](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9120axe-access-point/221056-understand-the-ap-join-process-with-the.html)
- [Troubleshoot a Lightweight AP that Fails to Join a WLC (Doc 119286)](https://www.cisco.com/c/en/us/support/docs/wireless/5500-series-wireless-controllers/119286-lap-notjoin-wlc-tshoot.html)
- [Guide to Collect Logs and Debugs from AireOS (Doc 213475)](https://www.cisco.com/c/en/us/support/docs/wireless/wireless-lan-controller-software/213475-guide-to-collect-logs-and-debugs-from-ai.html)
- [TAC Recommended AireOS Builds (Doc 200046)](https://www.cisco.com/c/en/us/support/docs/wireless/wireless-lan-controller-software/200046-tac-recommended-aireos.html)
- [Catalyst 9800 Release Notes, IOS XE 26.2.x](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/26-2/release-notes/rn-26-2-x-9800.html)
