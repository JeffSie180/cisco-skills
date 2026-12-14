---
name: cisco-log-verify
description: 驗證 Cisco error log（syslog `%FACILITY-SEVERITY-MNEMONIC`）與 `show` 輸出，支援 IOS、IOS XE、NX-OS（含 vPC）、Catalyst 9800 / AireOS WLC、IOS XR、Cisco Business / Catalyst 1200/1300，自動辨識平台、依 OSI 層分類、判讀 severity、標出異常與下一步指令，並給出 HEALTHY / ISSUES FOUND 判定。Use when the user pastes Cisco `show logging`, `show logging logfile`, `show msglog`, syslog lines, `show interfaces`, `show ip interface brief`, `show vpc brief`, `show ip ospf neighbor`, `show ip bgp summary`, `show interfaces status`, `show aaa servers` output, AP join / CAPWAP / 802.1X logs, or asks to 驗證 log、檢查狀態、修復後確認、判讀 error log. Also use before the user shares a customer's Cisco log or `show tech-support`, or asks whether it is safe to paste one or how to 去識別化 / 遮蔽 IP、hostname、community（includes `sanitize.py`）. Pairs with the cisco-troubleshoot skill.
---

# Cisco Log / 狀態驗證

用 script 判讀，不要靠肉眼逐行猜。規則表只放在 [scripts/verify.py](scripts/verify.py) 的 `SYSLOG_RULES` 與 `parse_show()`，本文件不重複列出，以免兩邊不一致。

## 流程

1. **取得輸入**。使用者沒給時，請他在設備上執行並貼回（全部是 read-only），只需貼與症狀相關的部分：

   | OS | 指令 |
   |---|---|
   | IOS / IOS XE | `terminal length 0`、`show logging`、`show interfaces`、`show ip interface brief`、`show interfaces status`、`show ip ospf neighbor`、`show ip bgp summary`、`show aaa servers`；健康檢查：`show environment all`、`show processes cpu sorted`、`show switch`、`show power inline`、`show diagnostic result switch all`、`show ntp associations`、`show standby brief`、`show ip eigrp neighbors`、`show interfaces trunk`；9800 加 `show ap summary`、`show wireless stats ap join summary` |
   | NX-OS | `terminal length 0`、`show logging logfile`、`show interface`、`show interface counters errors`、`show interface brief`、`show interface status err-disabled`、`show ip interface brief vrf all`、`show vpc brief` |
   | 9800 WLC | `terminal length 0`、`show logging`、`show logging \| include AP Event:` |
   | AireOS WLC | `config paging disable`（只影響目前 session）、`show msglog`、`show traplog` |
   | IOS XR | `terminal length 0`、`show logging`、`show ipv4 interface brief`、`show ipv6 interface brief` |
   | Cisco Business | `terminal datadump`、`show logging`、`show logging file` |
   **客戶設備的 log 先去識別化再貼**：使用者要貼客戶的 log / `show tech-support` 時，先建議他在自己的電腦上執行 [scripts/sanitize.py](scripts/sanitize.py)，貼上輸出結果，不要貼原檔：
   ```bash
   python3 -I "${CLAUDE_SKILL_DIR}/scripts/sanitize.py" show_tech.txt -o clean.txt --map map.json
   ```
   IP（對應到 `10.x` / `2001:db8::`，netmask、`0.0.0.0`、`127.0.0.1` 不變）、MAC（三種格式，對應到 `02xx` locally administered）、hostname、domain、username、SNMP community、interface description、AP name、SSID、序號會換成一致的假值（同一個值在同一次執行中對應同一個假值，關聯不會斷）；password、secret、`key 7`、pre-shared-key、community、憑證直接換成 `<removed>`。interface 名稱、`%FAC-SEV-MNEMONIC`、時間戳、計數器、VLAN 編號不變，verify.py 的判讀結果相同。`--map` 寫出真值→假值對照表，只留在使用者本機，用來把結論對回真實設備；stderr 會印出各類型替換數量。看到使用者回報的是假值（`host1`、`10.0.1.5`）時，用假值回答，請他用對照表自己對回去。
2. **存檔再執行**：把輸入寫到 scratchpad 的暫存檔，然後執行（Python 3.9+，只用 stdlib）：
   ```bash
   python3 -I "${CLAUDE_SKILL_DIR}/scripts/verify.py" /path/to/input.txt
   ```
   需要結構化結果時加 `--json`；要交給客戶的巡檢報告加 `--report`（Markdown：總覽表列每台設備的型號、OS 版本、判定與需處理項目數，再列各設備的異常（同一問題在多個 AP、port 或 Port-channel 合併為一列，錯誤計數器每層一列並列出各介面的值）、建議的唯讀指令、OBFL 歷史紀錄、未判讀提示；型號與版本只取自設備自己的 `show version`，沒有就寫「未提供」）。報告直接給使用者，不要自行改寫判定或刪掉說明段落。可一次給多個檔案；不給檔案則讀 stdin。
   多台設備分開判讀：依提示字元（`SW1#show ...`、`SW1(config)#`、IOS XR `RP/0/RP0/CPU0:R1#`、`(Cisco Controller) >`）的 hostname 切段，同一個 hostname 的輸出（含不同檔案）合併為一台；沒有提示字元時用 `hostname` 設定行。兩者都沒有的輸出（例如只貼了 `show logging` 內容）不算一台設備：辨識出的設備只有一台或沒有時，所有輸入合在一起判讀，和過去完全相同；有兩台以上時，這些輸出另成一節「未辨識設備（檔名）」。`Switch`、`Router`、`Cisco Controller` 這類出廠名稱在不同檔案時視為不同設備（即使其實是同一台）。只有一台時輸出與過去完全相同；兩台以上時文字報告每台一節（`設備：<名稱>`，結尾是「設備判定」），最後列各設備判定與唯一一行 `VERDICT: <整體> (N issue(s), M devices)`，exit code 依整體判定；`--json` 為 `{verdict, issue_count, platforms, devices: [每台的完整結果 + device]}`。`--since` 以各設備自己最新的時間戳為準。回報時按設備分開說明，不要把不同設備的異常混成同一件事。
   文字報告會把重複事件（同 status / layer / source / cause / 設備 / 物件）合併成一筆，顯示 `(xN)` 次數、第一筆與最後一筆 evidence，`next` 只列一次；每層最多列 30 組（依 FAIL → RCVD → INFO → OK、再依次數排序），其餘以「另有 N 組未列出」帶過。`--json` 保留每一筆 finding，另附 `groups` 摘要。
   大檔（例如數十 MB 的 `show tech-support`）只看文字報告，或加 `--since 24h`（也可 `90m`、`7d`）只判讀最新時間戳往前該時段內的 syslog；不要把 `--json` 整份讀進 context。`--since` 以輸入中最新的時間戳為準（不是現在時間），沒有時間戳的行與 `show` 輸出一律保留，報告會列出略過幾行。
3. **解讀結果**：
   - 第一行 `PLATFORM:` 是 script 依 log 特徵推測的 OS（例如 `NX-OS`、`AireOS WLC`）；推測錯或為 `unknown` 時，以使用者提供的 `show version` 為準。
   - `[FAIL]` 異常、`[ OK ]` 正常、`[RCVD]` 先 down 後已恢復、`[INFO]` 參考（例如 admin down）。
   - `sev=N`：syslog severity 0–7，數字越小越嚴重（0 emergency … 7 debugging，依 Cisco System Message Guide）。
   - `flap-detector`：同一台設備的同一介面在輸入中 down ≥ 3 次，判定 flapping。
   - 恢復配對：同一台設備（依 syslog 前綴的 hostname / IP 區分）、同一物件的同類事件先 down 後 up 標成 `[RCVD]`。類別有 link（含 NX-OS `ETHPORT`、IOS XR `PKT_INFRA-LINK`、Cisco Business `%LINK-W-Down`）、line protocol、OSPF、EIGRP、BGP、AP join（依 AP MAC：9800 `Disjoined` → `Joined`；AireOS `%CAPWAP` / `%LWAPP` 錯誤或 join 失敗文字 → `Join Response sent`）、port-channel 成員、vPC（peer-keepalive receive / send 分開、peer-link、各 vPC 編號、peer vPC、global / 介面 / per-VLAN consistency、orphan port）、PoE（`POWER_DENY` / `INVALID_IEEE_CLASS` → `POWER_GRANTED`，依介面）、port-channel min-links（`MINLINKS_NOTMET` → `MINLINKS_MET`）、NTP（`PEERUNREACH` → `PEERREACH` 依 peer IP；`UNSYNC` → `PEERSYNC`）。Port-channel 成員的 `PORT_DOWN` 若同一成員最近的 link 事件是 admin shutdown，判為 `[INFO]`。
   - `topo-detector`：STP topology change 單筆為 `[INFO]`；同一台設備的同一介面（訊息沒帶介面時以整台設備計）≥ 3 次才判 `[FAIL]`。
   - `client-auth`：9800 的 `%DOT1X-5-FAIL` / `%SESSION_MGR-5-FAIL` 單筆只是 `[INFO]`；同一台設備 ≥ 10 筆才判為 `[FAIL]`（系統性問題，如 RADIUS 不可達）。
   - `text-match`：AireOS 沒有 `%` tag 的純文字訊息（如 `Regulatory Domain Mismatch`、`AP Authorization failure`）。
   - `Unclassified`：未收錄的 mnemonic。到該版本的 System Message Guide 查 Explanation 與 Recommended Action，並把結果告訴使用者；若常見，建議新增規則到 `SYSLOG_RULES`。
   - `未判讀：N 個指令…`：這些指令的輸出沒有產生任何判讀（沒有對應規則），`HEALTHY` **不涵蓋**它們。有這一行時不要說「全部正常」：先自己讀過列出的輸出（大型 `show tech` 只挑與症狀相關的），再告訴使用者哪些是 script 判讀、哪些是人工檢視。偵測靠提示字元（`SW1#show ...`）、`show tech` 的段落標題或單獨一行的指令；貼上時沒帶指令就列不出來。
   - Exit code：`0` HEALTHY、`1` ISSUES FOUND、`2` 無可辨識輸入。
4. **回報**：開頭先寫出設備型號與 OS 版本（取自 `show version` / `show inventory`，沒有就寫 script 的 PLATFORM），再依 script 的「建議從最低的異常層開始處理」排序，交給 `cisco-troubleshoot` 的逐層流程深入。上層症狀常由下層引起（例如 OSPF down 由 L1 flapping 造成），報告時要指出這種因果。建議的下一步只用 read-only 指令（`show`）；`test cable-diagnostics tdr` 這類會讓 link 中斷的測試不要列入。
5. **修復後驗證**：請使用者先存一份目前的輸出作為基準（不需要 `clear counters`；若要 clear，先說明它會清掉所有計數器、經使用者同意後才執行，與 cisco-troubleshoot 的安全規則一致）；等待一段時間後，重新收同一組輸出，用 `--baseline` 和基準比較：
   ```bash
   python3 -I "${CLAUDE_SKILL_DIR}/scripts/verify.py" after.txt --baseline before.txt
   ```
   錯誤計數器（CRC、input errors、discard 等）與基準相同判 `[ OK ]`，增加判 `[FAIL]` 並列出增加量，比基準少表示被 clear 或設備重開、之後又有錯誤，仍判 `[FAIL]`；基準沒有該介面的計數器時無法比較，維持 `[FAIL]`。基準裡已有的同一行 syslog 視為舊事件，判 `[INFO]`。報告最後一節「與基準比較」列出已解決（基準的 `show` 輸出有、現在沒有；syslog 是歷史紀錄，不算已解決）與新出現的項目。多台設備依 hostname 對應，只有一台時不看名稱；只在一邊出現的設備會列出、不比較。只有判定為 **HEALTHY** 且原本的 `[FAIL]` 項目都變成 `[ OK ]` / `[RCVD]` / 舊事件才算修復完成。

## 限制

- 只看到使用者貼的內容。沒有 `show logging` 的時間範圍資訊時，無法判斷事件是否仍在發生。
- 計數器是累計值：非零不代表現在仍在發生，要先存輸出、經使用者同意 `clear counters` 後再比較。
- `show` parser 以 IOS / IOS XE 為主；NX-OS 支援 `show interface`、`show interface counters errors`、`show interface brief`、`show ip interface brief`、`show vpc brief`，IOS XR 支援 `show ipv4` / `ipv6 interface brief`（有無 `Vrf-Name` 欄皆可）。NX-OS `show interface` 計數器與 `counters errors` 表依 Doc 216239 與 N9K Interfaces Configuration Guide 10.4 的原廠輸出核對（`--` 代表不支援的計數器，略過），IOS `show interfaces counters errors` 依 Doc 12027 與 Doc 225617；`OutDiscards` / `InDiscards` / `Xmit-Err` 與 `show interface(s)` 的 output drops、input/output discard 都視為壅塞（L1/QoS），CRC 等其餘錯誤計數器指向線材 / duplex；EIGRP `is resync`（graceful restart / soft reset）判 `[INFO]`；`Stomped CRC` 等於 CRC 時，CRC / FCS-Err 改判 `[INFO]`，另列一筆 Stomped CRC `[FAIL]` 指向上游設備。XR brief 依 Cisco 8000 System Management Command Reference、IPv4 ACL 設定指南與 IP Addresses Command Reference 的範例核對。NX-OS `show interface brief`（含 Port-channel、mgmt0、SVI、loopback 區段）與 `show interface status err-disabled` 依 Nexus 5500 Interfaces Command Reference 範例核對，`show ip interface brief` 依 Doc 218333、`show ip interface` 依 Nexus 6000 Unicast Routing Command Reference，N9K 10.x 格式另依 N9K Fundamentals Configuration Guide 10.1 的範例核對。WLC 與 Cisco Business 只判讀 log，不判讀 `show`。
- NX-OS 的 VPC 規則依 N9K System Messages Reference 10.6(2)F，OSPF 依 N9K Routing Messages Reference 10.5(2)F；原廠文件只有訊息範本（`[chars]`），測試用的完整訊息是依範本填入的合成資料。未收錄的 VPC 訊息 severity 0–4 判 `[FAIL]`、5 以上判 `[INFO]`。
- 9800 `AP_JOIN_DISJOIN`：mnemonic 與 severity 依 IOS XE 17.15 System Message Guide，`Disjoined <reason>` 格式依 Doc 221705 / 226195，另有 `CAPWAP DTLS session closed for AP, cause: ...` 格式（FN63942，沒有 `Mac:`，無法配對恢復）。`Joined` 在原廠文件只出現在 `show wireless stats ap history` 的 Event 欄位，syslog 字樣只有 Cisco Community 佐證（查閱 Doc 218396、221056、226085、226195、FN63942 皆無 Joined syslog 範例）。`Disjoined Image Download Success` 判 `[INFO]`，`Image Download Failed` 判 `[FAIL]`。
- IOS XR：`ROUTING-OSPF-5-ADJCHG` 依 Cisco Expo IOS XR Troubleshooting 簡報、`ROUTING-BGP-5-ADJCHANGE` / `ADJCHANGE_DETAIL` 依 XR BGP command reference 與 IOS XR Deployment Best Practices、`SECURITY-LOGIN-4-AUTHEN_FAILED` 與 `SECURITY-SSHD-4-INFO_FAILURE` 依 ASR 9000 System Security Configuration Guide 24.x。Cisco Business 字母 severity 依 Catalyst 1300 Administration Guide（首字母，Emergency 為 F）。
- IOS / IOS XE 的 ILPOWER、EtherChannel、NTP 依 Catalyst System Message Guide：IOS 15.2(7)Ex 用 `EC-` 前綴，IOS XE 17.5.x 用 `ETC-`，訊息文字相同；NTP 依 17.5.x。`ILPOWER_POWER_DENY`、`INVALID_IEEE_CLASS`、spare pair / pairset 錯誤、`MINLINKS_NOTMET`、`DONTBNDL`、`ERRPROT` 雖為 severity 5 仍判 `[FAIL]`；`PORTDOWN` / `STAYDOWN`（port-channel 被 shutdown）判 `[INFO]`。`SYNC_LOSS` 是 IOS XR 的 `%IP-IP_NTP-5-SYNC_LOSS : Synchronization lost : <peer> : <reason>`，原廠文件（含 IOS XR System Error Message Reference）查無此訊息，只有 community 佐證；雖為 severity 5 仍判 `[FAIL]`。
- AireOS 的恢復配對只認 `Join Response sent`（需開 `debug capwap events` 或在 msglog 中出現）；沒有這行時，AP 已恢復也會顯示 `[FAIL]`，要用 `show ap summary` 確認現況。
- NX-OS `ETHPORT IF_DOWN_*`：admin down、initializing、設定變更、升級、模組移除等維運原因判為 `[INFO]`，其他原因（如 Link failure、HW failure）判為 `[FAIL]`。
- OSPF 只有轉到 DOWN 才判 `[FAIL]`；INIT / 2WAY / EXSTART 等中間狀態是 `[INFO]`，卡住與否要看 `show ip ospf neighbor`。
- STP topology change 依訊息中的介面計數；訊息沒帶介面時改以整台設備計數，可能把不同 port 的 TCN 加在一起。
- 不支援：Meraki MS、ACI mode Nexus。
- DHCP snooping（IOS / IOS XE `%DHCP_SNOOPING-*`）：`UNTRUSTED_PORT`（untrusted port 收到 DHCP server 封包，可能是 rogue DHCP server 或 uplink 沒設 trust）與 `NONZERO_GIADDR`（untrusted port 收到帶 giaddr / option 82 的封包）雖為 severity 5 仍判 `[FAIL]`，因為封包被丟棄、client 可能拿不到 IP；`NONZERO_GIADDR` 常見原因是下游 switch 插入 option 82 或有設備做 relay，屬經驗值。`MATCH_MAC_FAIL`、`FAKE_INTERFACE` 判 `[INFO]`（relay、無線 bridge、client 換 port 時常見）；rate-limit / err-disable 警告與 binding database 失敗判 `[FAIL]`；其他 mnemonic 依 severity。訊息意義只有 Cisco Community 佐證（標 `(community)`），未查到原廠訊息文件；`UNTRUSTED_PORT`、`NONZERO_GIADDR` 判 `[FAIL]` 是經驗值。建議指令依 Doc 217055。訊息沒帶介面，要用 `show mac address-table address <mac>` 找來源 port。NX-OS 的 DHCP snooping 訊息未收錄，`show ip dhcp snooping` 系列的輸出不判讀。
- `%SEC-6-IPACCESSLOGP denied` 雖為 severity 6，仍判為 `[FAIL]`，因為代表流量被擋；若為預期行為請告訴使用者可忽略。
- 規則中標 `(community)` 的 mnemonic 只在 Cisco Community 找到佐證，未在 System Message Guide 逐條核對。IOS XE 的 `CRYPTO_ENGINE-4-CSDL_COMPLIANCE_RSA_WEAK_KEYS`（RSA key 不符安全規範）與 `IOSXE-3-PLATFORM ... Stealthwatch Cloud is not initialized`（未設定 SWC 時被輪詢）也屬此類，判 `[INFO]`。
- `show tech-support`：平台只依設備自己的 `show version` / `show inventory` 判斷，`show cdp neighbors detail` 中鄰居的版本字串不算；OBFL（`show logging onboard`，`MM/DD/YYYY` 開頭）的紀錄會標「OBFL 歷史紀錄」，可能是數年前的事件，`IOSXE-2-*_INSERTED/REMOVED` 判 `[INFO]`、`DIAGNOSTICS_FAILED` / `PS_FAULT` 判 `[FAIL]`（無原廠 mnemonic 文件）；OBFL `[FAIL]` 的說明會標出距擷取時間（`show clock`，沒有時用最新一筆 OBFL）幾天，文字報告把 OBFL 另列在各層之後的「OBFL 歷史紀錄」一節，「最低異常層」只看即時 log。回報時把它當成歷史紀錄（寫出日期與天數），不要說成目前的故障；判定仍計入，只是因為 OBFL 沒有「已恢復」的紀錄，請使用者用 `show environment all`、`show diagnostic result switch all` 確認現況。`PKI-3-CRL_FETCH_FAIL` 等 CRL / trustpool 下載失敗判 `[INFO]`（FN72298、CSCvz79364）。
- 9800 client exclusion（`CLIENT_EXCLUSION_SERVER` / `CLIENT_ORCH_LOG ADD_TO_EXCLUSIONLIST_REASON`，含 Wrong PSK、IP theft）判 `[FAIL]`、`CLIENT_ADDED_TO_RUN_STATE` 判 `[INFO]`、`CLOUDM_ONBOARDING` 失敗與成功配對，依 IOS XE 17.18 System Message Guide 與 Doc 218395；`MSGDEVICENOTREG` 依 Doc 221756，`STACKMGR KA_MISSED` 依 Doc 220277。`DTLS REPLAY_ERROR_DTLS` 依 CSCwc67885 判 `[INFO]`；`DOT11_LOG CLIENT_DOT11_ERROR` 在 IOS XE 26.1.x System Message Guide 只有 `Error in [chars]` 範本、沒有具體原因，維持 UNKNOWN。
- IOS XE 26.1.x System Message Guide 中 severity 5–6 但代表故障的訊息判 `[FAIL]`：`CLIENT_ORCH_LOG ADD_TO_EXCLUSIONLIST_MAC_THEFT_REASON`（client 因 MAC theft 被排除）、`STACKMGR` / `NODE_HDLR` 的 `CHASSIS_REMOVED`（同一 member 之後出現 `CHASSIS_READY` 則為 `[RCVD]`）、`SESSION_MGR SECURITY_VIOLATION`（port 已 error-disabled）、`RADIUS_AUDIT_MESSAGE` 的 `RADIUS_DEAD` / `ALLDEADSERVER`、`CW_LIC ENFORCED_AP`（radio 因授權被關閉）。該指南不含 ILPOWER、EtherChannel、STP、OSPF 等 IOSd 訊息。
- 9800 的 `SWPORT-4-MAC_CONFLICT`、PMK propagation failed、AP crash、`AAA-3-BADSERVERTYPEERROR` 只有 Cisco Community 佐證（標 `(community)`）；`AP_MSG_THRESHOLD`、`WLC_CONFIG_CHECKER_WARNING` 的 mnemonic 與 severity 依 IOS XE 26.1.x System Message Guide，但該指南只有 `Warning : [chars]`、`config check: [chars]` 範本，字樣依真實 9800-CL 輸出判讀。
- 完全相同且帶時間戳的 log 行只算一次（`show tech-support` 的 `show history all` 會重複 syslog）；沒有時間戳的相同行仍分開計算。
- 健康檢查 parser（IOS XE）：`show environment`（風扇、電源、溫度、感測器）、`show processes cpu`、`show switch` / `show chassis`、`show power inline`、`show diagnostic result`。格式依 Catalyst 9300 Command Reference 16.9、Configuring Internal Power Supplies 17.14 與真實 C9300 / C9400 / C9500 / 9800 輸出；感測器 `Minor`、電源 `No Input Power` 或 Pwr `Bad` 判 `[FAIL]`，沒安裝的電源 / 風扇、stack `Provisioned` 判 `[INFO]`。CPU 5 分鐘平均 ≥ 80% 判 `[FAIL]`（經驗值，非原廠門檻），只有 5 秒值高為 `[INFO]`。NX-OS `show environment` 的格式不支援，會列在「未判讀」；stack cable 狀態（`show switch stack-ports`）不判讀。
- 健康檢查 parser 第二批：`show ntp associations` / `show ntp status`（reach 0、falseticker、整張表沒有 `*` sys.peer 判 `[FAIL]`，reach 不是 377 判 `[INFO]`，依 Cisco「Verify NTP Status with the Show NTP Associations Command」）；`show standby brief` / `show standby`（Init、Learn 判 `[FAIL]`，Listen、Speak 判 `[INFO]`，狀態定義依 IOS show standby command reference；Active 但 Standby router 為 unknown 判 `[FAIL]` 是經驗值，只有一台 gateway 的設計可忽略）；`show ip eigrp neighbors`（RTO 5000 且 SRTT 0 或 Q Cnt 不為 0 判 `[FAIL]`，只有 Q Cnt 不為 0 或 uptime 不到 1 小時判 `[INFO]`，依 Troubleshoot EIGRP Common Issues；1 小時為經驗值）；`show interfaces trunk`（Status 不是 trunking / trunk-inbndl，或 active VLAN 為 none 判 `[FAIL]`，forwarding VLAN 為 none 判 `[INFO]`，因為 STP 備援 link 本來就會這樣；皆為經驗值，無原廠判讀文件）；9800 `show ap summary`（State 不是 Registered 判 `[FAIL]`，`Number of APs` 列為 `[INFO]`）。只認得帶表頭的表格；NX-OS `show ntp peer-status`、`show ipv6 eigrp neighbors` 不支援。`show ap summary` 只列出已 join 的 AP，沒 join 的 AP 要看 `show wireless stats ap join summary`：Status `Not Joined` 判 `[FAIL]`，說明帶 Last Failure Phase 與 Last Disconnect Reason（欄位依 9800 Configuration Guide 17.3 範例）。這份統計會保留已移除 AP 的紀錄，回報時請使用者先確認那些 AP 是否還在用。
- `show etherchannel summary` / NX-OS `show port-channel summary`：成員 `s`、`I`、`D`、`w`、`u` 或 port-channel `D`、`M` 判 `[FAIL]`；沒有任何成員的 port-channel 判 `[INFO]`。
- 只有 3–4 個大寫字母的 hostname（如 `CORE`）會被當成時區而忽略，導致多台設備的事件可能被混在一起。這只影響同一段輸出裡的 syslog（例如 syslog server 匯出多台設備的 log）；`show tech` 與帶提示字元的輸出會先依設備切開。貼上時沒帶提示字元、也沒有 `hostname` 行的多台設備輸出無法切開。
- `--baseline`：計數器依介面名稱與計數器名稱對應（`Ethernet1/1` 與 `Eth1/1` 視為同一個），同一份輸入出現多次時取最後一個值。只在一邊辨識出多台設備、另一邊只有一台時，依名稱對不上；`Switch#` 這類出廠名稱跨檔案也對不上。`sanitize.py` 依出現順序編號假值，基準與修復後各自去識別化時，hostname 與 IP 的假值可能不同：介面名稱不變，所以一台設備的計數器比較不受影響，但多台設備會依名稱對不上，含 IP 的舊 log 行也認不出來（維持 `[FAIL]`）。多台設備要比較時，請使用者在自己的電腦上用原檔執行 `--baseline`。舊事件只認完全相同的 log 行，沒有時間戳的 log 可能被誤當成舊事件。
- `sanitize.py` 依情境（`hostname`、prompt、`Device ID:`、syslog 前綴、`username`、`description` 等）找出名稱，再在全文替換；沒出現在這些情境的名稱（例如只出現在檔名、WLC policy profile 名稱、`show interfaces status` 被截斷的 Name 欄）不會被換掉；`banner` 的內文整段換成 `<removed>`。`admin`、`cisco`、`public` 等通用字只在情境中替換。分享前仍要自己瀏覽一次輸出。

## 測試

```bash
python3 -I "${CLAUDE_SKILL_DIR}/tests/test_verify.py"
python3 -I "${CLAUDE_SKILL_DIR}/tests/test_sanitize.py"
```
`tests/fixtures/` 為合成的範例資料（`doc_show/` 為原廠範例輸出）。`adversarial/` 的 113 組對抗輸入與 `adversarial_snapshot.txt` 比對，結果改變時測試失敗；確認新結果正確後以 `UPDATE_SNAPSHOT=1` 重跑上述指令更新 snapshot。解析器另以 networktocode/ntc-templates（Apache-2.0）的真實 IOS / NX-OS / IOS XR 輸出比對過；據此修正的格式以節錄（改過名稱）放在 test_verify.py。新增規則時同步加 fixture 與 assert。

## 參考文件

上面提到、但 cisco-troubleshoot 的 references 沒有列出連結的來源：

- [Troubleshoot Switch Port and Interface Problems (Doc 12027)](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-6500-series-switches/12027-53.pdf)
- [Troubleshooting Network Latency and Packet Drops on Catalyst 9000 Switches (Doc 225617)](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/225617-troubleshooting-network-latency-and.html)
- [Operate and Troubleshoot DHCP Snooping on Catalyst 9000 Switches (Doc 217055)](https://www.cisco.com/c/en/us/support/docs/ip/dynamic-host-configuration-protocol-dhcp-dhcpv6/217055-operate-and-troubleshoot-dhcp-snooping.html)
- [System Message Guide for Cisco Catalyst Series Switches, IOS XE 17.5.x](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/17_xe/syslogs/17-5-x/b-system-message-guide-17-5-x.html)
- [System Message Guide for Cisco Catalyst Series Switches, IOS 15.2(7)Ex (xlsx)](https://www.cisco.com/c/dam/en/us/td/docs/switches/lan/sys_messages/15-2e/system_error_messages_15_2_7Ex.xlsx)
