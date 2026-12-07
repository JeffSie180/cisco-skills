# Cisco Troubleshooting Skills for Claude Code

[![test](https://github.com/JeffSie180/cisco-skills/actions/workflows/test.yml/badge.svg)](https://github.com/JeffSie180/cisco-skills/actions/workflows/test.yml)

兩個 [Claude Code](https://claude.com/claude-code) Agent Skills，用來查修 Cisco switch / router / WLC：

| Skill | 用途 |
|---|---|
| [`cisco-troubleshoot`](.claude/skills/cisco-troubleshoot/SKILL.md) | 依 **OSI 七層** 逐層隔離故障。每層列出 read-only `show` 指令、判讀標準與處置建議，依據 Cisco 原廠文件。 |
| [`cisco-log-verify`](.claude/skills/cisco-log-verify/SKILL.md) | 用 Python script 判讀 syslog（`%FACILITY-SEVERITY-MNEMONIC`）與 `show` 輸出，依 OSI 層分類，給出 **HEALTHY / ISSUES FOUND** 判定與下一步指令。 |

兩者搭配：先用 `cisco-log-verify` 把 log 分類到最低的異常層，再用 `cisco-troubleshoot` 深入；修復後再跑一次 `cisco-log-verify` 確認。

## 範圍

| OS | 查修流程（cisco-troubleshoot） | Log / 狀態驗證（verify.py） |
|---|---|---|
| IOS XE（Catalyst 9000、ISR、C8000） | 完整，含 IOS XE 26.x 行為變更（insecure CLI 預設封鎖、HTTPS server 預設關閉） | syslog + 主要 `show` 指令 |
| IOS（2960-X 等，15.2E） | 同 IOS XE 基準 | 同上 |
| NX-OS（Nexus 3000/9000 standalone） | 差異檔：err-disable、port-channel、**vPC**、L3 指令對照 | syslog（`ETHPORT`、`ETH_PORT_CHANNEL`、`STP`、`PLATFORM`…）+ `show interface`、`show vpc brief` |
| Catalyst 9800 WLC | 無線分層：RF / 802.11 / CAPWAP / 802.1X | AP join/disjoin 配對、client 認證失敗統計 |
| AireOS WLC（8.10，已 EoL） | 同上，含 CLI 對照與生命週期提醒 | `%CAPWAP-*` 與純文字訊息（Regulatory Domain Mismatch、AP Authorization failure…） |
| IOS XR | 簡要：兩段式 commit、指令對照 | syslog（`PKT_INFRA`、`ROUTING`、`SECURITY-LOGIN`）+ `show ipv4 interface brief` |
| Cisco Business 250/350、Catalyst 1200/1300 | CLI 差異、字母 severity | syslog（`%LINK-W-Down`） |

- **不在範圍**：Meraki MS（雲端管理）、ACI mode Nexus（APIC 管理）。
- **不做**：不會連線設備、不會下設定。所有設定變更都需要使用者確認後自行執行。

## 目錄結構

```
.claude-plugin/
├── plugin.json                     # Claude Code plugin manifest（skills 指向 .claude/skills/）
└── marketplace.json                # 讓 repo 本身可當 marketplace 安裝
evals/                              # claude plugin eval 的 eval suite（skill 觸發與回答品質）
.claude/skills/
├── cisco-troubleshoot/
│   ├── SKILL.md                    # 查修流程、安全規則、輸出格式、平台差異、原廠參考文件
│   └── references/
│       ├── osi-layers.md           # IOS / IOS XE 基準：L1–L7 + 系統層
│       ├── nxos.md                 # NX-OS 差異、vPC
│       ├── wireless.md             # Catalyst 9800 與 AireOS WLC
│       ├── iosxr.md                # IOS XR 簡要
│       └── cbs.md                  # Cisco Business / Catalyst 1200/1300
└── cisco-log-verify/
    ├── SKILL.md                    # 驗證流程、結果解讀、限制
    ├── scripts/verify.py           # 判讀 script（Python 3.9+，只用 stdlib）
    └── tests/
        ├── test_verify.py          # assert-based self-test
        └── fixtures/               # 合成範例資料、原廠範例輸出（doc_show/）、對抗輸入與 snapshot
```

## 安裝

**方式 A：以 plugin 安裝（建議）**：在 shell 執行，一步新增 marketplace 並安裝（需 Claude Code 2.1.292 以上）：

```bash
claude plugin install cisco-skills --marketplace JeffSie180/cisco-skills
```

也可以在 Claude Code session 中輸入 `/plugin install cisco-skills --marketplace JeffSie180/cisco-skills`（2.1.275 以上）：確認新增 marketplace 後會開啟 plugin 詳情頁，再在頁面中選擇安裝。較舊版本分兩步：

```bash
claude plugin marketplace add JeffSie180/cisco-skills
```

```bash
claude plugin install cisco-skills@jeffsie180-cisco-skills
```

以 plugin 安裝時 skill 名稱會加上前綴，例如 `/cisco-skills:cisco-log-verify`；之後用 `claude plugin update cisco-skills@jeffsie180-cisco-skills` 更新到最新 commit（重新啟動 Claude Code 後生效），或在 `/plugin` 面板中管理。

**方式 B：只在這個專案使用**：在這個 repo 的根目錄開啟 Claude Code，`.claude/skills/` 會自動載入。

**方式 C：手動複製到個人 skills 目錄**：複製或 symlink 到個人 skills 目錄：

```bash
git clone <this-repo-url> cisco-skills
```

```bash
mkdir -p ~/.claude/skills && ln -s "$PWD/cisco-skills/.claude/skills/cisco-troubleshoot" "$PWD/cisco-skills/.claude/skills/cisco-log-verify" ~/.claude/skills/
```

Skill 會依描述自動觸發，例如貼上 `%LINK-3-UPDOWN` log、說「Gi1/0/5 一直 err-disabled 幫我查」、「vPC peer-link down」或「AP join 不上 9800」。也可以直接輸入 `/cisco-troubleshoot`、`/cisco-log-verify`。已安裝 plugin 時，不要再用方式 B / C 同時載入，以免同一個 skill 出現兩份。

## 單獨使用 verify.py

不經過 Claude 也能直接用：

```bash
python3 .claude/skills/cisco-log-verify/scripts/verify.py show_logging.txt
```

```bash
python3 .claude/skills/cisco-log-verify/scripts/verify.py --json show_logging.txt show_interfaces.txt
```

不給檔案時讀 stdin。Exit code：`0` HEALTHY、`1` ISSUES FOUND、`2` 無可辨識輸入，可用於 script 或 CI。

範例輸出：

```
PLATFORM: IOS / IOS XE
## L1 Physical
[FAIL] show interfaces counters GigabitEthernet1/0/3 — CRC = 1490（先存一份目前輸出，經確認再 clear counters，之後比較是否持續增加；先查 duplex，再換線/SFP）
       evidence: 1532 input errors, 1490 CRC, 0 frame, 0 overrun, 0 ignored
       next: show interfaces GigabitEthernet1/0/3 counters errors
## L3 Network
[FAIL] show ip ospf neighbor GigabitEthernet0/0/1 — OSPF neighbor 10.0.0.2 卡在 EXSTART：常見為 MTU 不一致
       next: show ip ospf interface GigabitEthernet0/0/1

VERDICT: ISSUES FOUND (12 issue(s))
建議從最低的異常層開始處理：L1 Physical
```

標記說明：`[FAIL]` 異常、`[ OK ]` 正常、`[RCVD]` 曾 down 但已恢復、`[INFO]` 參考資訊（例如 admin down、未接線的 port）。

目前可判讀：

- **Syslog**：LINK / LINEPROTO、ILPOWER、transceiver DOM、環境告警、err-disable、STP（BPDU / Root / Loop Guard、PVID / port type 不一致）、MAC flap、port-security、EtherChannel、CDP mismatch、UDLD、storm control、OSPF / OSPFv3 / EIGRP / BGP、重複 IP、HSRP / VRRP、ACL、NAT、登入、AAA、SSH、NTP、DHCP、SNMP、SYS（CPU、記憶體、重開機、設定變更）。
- **NX-OS**：`ETHPORT` link / err-disable / port-channel 成員、`ETH_PORT_CHANNEL`、STP（含 vPC peer-link inconsistency）、`L2FM` MAC move、`PLATFORM` 電源/風扇/溫度、`SYSMGR`、vPC（peer-link、keepalive、vPC up/down、consistency、orphan port，皆可配對恢復）、OSPF `ADJCHANGE` / `NBRSTATE`。
- **無線**：9800 `AP_JOIN_DISJOIN`（依 AP MAC 配對 Joined 恢復；AP 升級造成的 `Disjoined Image Download Success` 不算故障）、`DOT1X` / `SESSION_MGR` FAIL（同一設備 ≥ 10 筆才判異常）；AireOS `CAPWAP` DTLS 錯誤與純文字 join 失敗訊息。
- **IOS XR**：`PKT_INFRA-LINK` / `LINEPROTO`、`ROUTING-OSPF` / `BGP`、`SECURITY-LOGIN`，可解析 `RP/0/RP0/CPU0:` 前綴。
- **Cisco Business**：字母 severity（`F A C E W N I D` 對應 0–7，依 Catalyst 1300 Administration Guide：取 severity 名稱首字母，Emergency 為 F）、`gi1/0/1` 介面名稱。
- **平台辨識**：輸出第一行 `PLATFORM:` 依 log 特徵推測 OS。
- **恢復配對**：同一台設備、同一物件（介面、neighbor、AP、port-channel 成員、vPC peer-keepalive）先 down 後 up，會標成 `[RCVD]`；介面或 port-channel 成員被 admin shutdown 時，line protocol down 與 `PORT_DOWN` 不算故障。支援 syslog server 加上 hostname / IP 前綴的多台設備 log。
- **Flapping**：同一台設備的同一介面 down ≥ 3 次（各 OS 的 link 事件都算）。
- **STP topology change**：單筆為 `[INFO]`；同一介面（或沒帶介面時同一台設備）≥ 3 次才判異常。
- **`show` 指令**：`show interfaces`（狀態與錯誤計數器）、`show interfaces status`、`show interfaces transceiver`（DOM 門檻旗標）、`show ip interface brief`、`show ip ospf neighbor` / `show ipv6 ospf neighbor`、`show ip bgp summary`（含 IPv6 換行、asdot、dynamic neighbor、IOS XR 格式）、`show spanning-tree`、`show aaa servers`；NX-OS `show interface`（含 Stomped CRC）、`show interface counters errors`、`show interface brief`（含 mgmt0 / SVI / loopback）、`show interface status err-disabled`、`show ip interface [brief]`、`show vpc brief`；IOS XR `show ipv4` / `ipv6 interface brief`。

### 驗證方式

除了 [`tests/`](.claude/skills/cisco-log-verify/tests/test_verify.py) 的 fixture 與 29 個 regression case，**IOS / IOS XE 規則**另由 3 個獨立 agent 交叉檢查：

1. 依 Cisco 文件逐條核對 syslog mnemonic 與 severity。
2. 用 34 組對抗輸入測試 false positive / false negative。
3. 依原廠 command reference 與 tech note 審查查修內容。

找到的問題均已修正並加入 regression test。

**多 OS 規則**（NX-OS、9800、AireOS、IOS XR、Cisco Business）另由 3 個獨立 agent 審查：

1. 依 Nexus 9000 10.6(2)F System Messages Reference、Doc 119286、IOS XR Logging Services reference 逐條核對 mnemonic，修正了 NX-OS 例行 `IF_DOWN_*` 原因、PLATFORM / STP / L2FM 的恢復訊息、OSPF 中間狀態、IOS XR LINEPROTO admin down 等誤判。
2. 用 70 組對抗輸入找出 10 個問題（RFC 3339 / RA trace 前綴被當成 hostname、`Vlan 1`、vPC domain ID 不符、巢狀括號、client-auth 以行數而非 client 計數、平台誤判等），全部修正（AireOS AP 與 vPC peer-keepalive 恢復配對為後續補上）。
3. 依原廠文件審查各 OS reference，修正了 2960-X EoL 日期、IOS XR error-disable 與光模組指令、vPC graceful consistency check、Cisco Business TDR 會中斷 link 等內容。

之後再依 N9K System Messages Reference 10.6(2)F 與 Routing Messages Reference 10.5(2)F 原文核對 NX-OS 的 VPC 與 OSPF 訊息，改寫為逐條規則並配對恢復訊息。

9800 `AP_JOIN_DISJOIN` 依 IOS XE 17.15 System Message Guide 與 Doc 221705 的原廠 log 範例核對：實際格式為 `AP Name: X Mac: m Session-IP: ... Disjoined <reason>`，並據此補上 AP 升級的例外。

IOS XR 的 `ROUTING-OSPF` / `ROUTING-BGP` / `SECURITY-LOGIN` / `SECURITY-SSHD`，以及 Cisco Business 的字母 severity，也已找到原廠出處；XR 登入失敗的實際 mnemonic 為 `AUTHEN_FAILED`，並補上 SSH 登入失敗規則。

IOS / IOS XE 的 ILPOWER、EtherChannel、NTP 依 Catalyst System Message Guide（IOS 15.2(7)Ex 與 IOS XE 17.5.x）核對，修正了多個 severity 5 的失敗訊息（PoE class 無效、spare pair 錯誤、min-links 不足、EtherChannel 協定不符）原本只判 `[INFO]` 的問題，並補上 PoE / min-links / NTP 的恢復配對。

最後兩項（NTP `SYNC_LOSS`、9800 `Joined` syslog 字樣）查遍 System Message Guide、IOS XR System Error Message Reference、TAC 文件與 field notice 仍無原廠範例：`SYNC_LOSS` 確認是 IOS XR 訊息，`Joined` 原廠只出現在 `show wireless stats ap history`；兩者維持 community 佐證，並把 Doc 226195、FN63942 的原廠 AP_JOIN_DISJOIN 原文加入 regression test。

NX-OS 計數器與 IOS XR brief 改以原廠範例輸出（`tests/fixtures/doc_show/`）核對：補上 `show interface counters errors` 表、`output error` / `input/output discard`、Stomped CRC（全為 stomped 時改指向上游，Doc 216239），以及 XR 沒有 `Vrf-Name` 欄的 4 欄格式與 `show ipv6 interface brief`（原本完全無法解析）。

`show interface(s) counters errors` 再依 N9K Interfaces Configuration Guide 10.4（5 張表全列，`SQETest-Err` 為 `--`）、IOS Doc 12027 與 Catalyst 9000 Doc 225617 的範例核對：修正含 `--` 的整列被略過、全 0 的表判成 NO INPUT，`OutDiscards` / `Xmit-Err` 改為壅塞說明而非「查 duplex」。

NX-OS `show interface brief` 與 `show ip interface brief` 依 Nexus 5500 Interfaces / Nexus 6000 Unicast Routing command reference 與 Doc 218333 的範例核對：補上 mgmt0、SVI（`Administratively down` 為 INFO、其他原因為 FAIL）、loopback 區段，`show interface status err-disabled`（NX-OS 的 `down ... errDisable` 格式，原本無法解析），`show ip interface` 的 `Interface status:` 格式，以及子介面 `Configuration Incomplete`；N9K 10.x 的 brief 格式另依 N9K Fundamentals Configuration Guide 10.1 的範例確認可正確解析。

真實設備輸出另以 [networktocode/ntc-templates](https://github.com/networktocode/ntc-templates)（Apache-2.0）的 Cisco IOS / NX-OS / IOS XR 測試資料（67 份 `show` 與 `show logging` 輸出，附人工解析的 `.yml`）比對：逐一核對每個介面 / neighbor 是否被判讀、up/down 是否與解析結果一致。up/down 判讀全部一致；補上漏判的 IOS `is reset`、`show interfaces status` 的 `suspended`（EtherChannel 成員未 bundle）、`noOperMem`（NX-OS port-channel 無可用成員）與堆疊交換器的 `connected:` 寫法、`show ip interface brief` 的 `deleted`、XR `BVI` 介面，以及 NX-OS `linkFlapErrDisabled` 格式的 err-disabled 表。未處理：MDS / FCoE 的 `fc`、`vfc` 介面，NX-OS brief 的 Tunnel / nve / mti / pw 區段，`show interface status` 的 SVI 列與 `channelDo` 狀態。

修正項目都已加入 regression test（`tests/fixtures/multi_os_regress/` 與 `RULE_REGRESS`）。

限制：少數 mnemonic 只在 Cisco Community 找到佐證（規則表中標註 `(community)`，如 NTP `SYNC_LOSS`）或原廠文件只有非 syslog 的佐證（9800 `AP_JOIN_DISJOIN` 的 `Joined` 字樣，詳見 cisco-log-verify SKILL.md 的限制）；repo 內的測試資料除 `tests/fixtures/doc_show/` 的原廠範例輸出外皆為合成資料，真實設備輸出只透過上述 ntc-templates 比對（67 份，未附在 repo 中），未涵蓋的指令與平台（例如 9800、Cisco Business）仍未以真實輸出驗證。

## 測試

```bash
python3 -I .claude/skills/cisco-log-verify/tests/test_verify.py
```

上述兩輪對抗輸入與之後補充的案例（第一輪 34 組、第二輪及補充 76 組，共 110 組）放在 `tests/fixtures/adversarial/`，每組的判定與 findings 存成 `tests/fixtures/adversarial_snapshot.txt`；任何規則變動使結果不同時測試會失敗並印出 diff。確認新結果正確後重新產生：

```bash
UPDATE_SNAPSHOT=1 python3 -I .claude/skills/cisco-log-verify/tests/test_verify.py
```

GitHub Actions（`.github/workflows/test.yml`）在每次 push 與 PR 以 Python 3.9 與最新 3.x 執行測試。

`evals/` 是 `claude plugin eval` 的 eval suite，檢查兩個 skill 是否在對的情境觸發、回答是否符合 SKILL.md 的規則（只給 read-only 指令、用對該 OS 的語法），並與沒裝 plugin 的結果比較。每次執行都會實際呼叫模型並產生費用，所以不放進 CI：

```bash
claude plugin eval . --runs 2 --no-publish --allow-tools Bash --max-cost-usd 10
```

新增判讀規則時，請在 `verify.py` 的 `SYSLOG_RULES` 或 `parse_show()` 修改，並同步新增 fixture 與 assert。規則表只放在 script 中，SKILL.md 不重複列出，避免兩邊不一致。

## 原廠參考文件

查閱日 2026-12-06。版本會持續更新，使用前請以 Cisco 官網為準。

- [Cisco IOS XE 26 Release Notes](https://www.cisco.com/c/en/us/support/ios-nx-os-software/ios-xe-26/products-release-notes-list.html)
- [Catalyst 9300 Release Notes, IOS XE 26.1.x](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/26-x/release_notes/ol-26-1-x-9300.html)
- [Catalyst 9300 Release Notes, IOS XE 26.2.x](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/26-2/release_notes/ol-26-2-x-9300.html)
- [System Message Guide for Cisco IOS XE 26.1.x](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/26_xe/syslogs/26-1-x/b-system-message-guide-26-1-x.pdf)
- [Troubleshoot Switch Port and Interface Problems](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-6500-series-switches/12027-53.pdf)（`show interfaces counters errors` 範例）
- [Troubleshooting Network Latency and Packet Drops on Catalyst 9000 Switches (Doc 225617)](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/225617-troubleshooting-network-latency-and.html)（`show interfaces counters errors` 範例）
- [Recover Errdisable Port State on Cisco IOS Platforms](https://www.cisco.com/c/en/us/support/docs/lan-switching/spanning-tree-protocol/69980-errdisable-recovery.html)
- [Nexus 9000 System Messages Reference, 10.6(2)F](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/system-messages/n9k-syslogs-10-6-2-f.html)
- [Nexus 9000 System Routing Messages Reference, 10.5(2)F](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/105x/system-messages/n9k-syslogs-routing-10-5-2-f.html)
- [Troubleshoot vPC Inconsistency Issues on Nexus (Doc 217989)](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/nx-os-software/217989-troubleshoot-vpc-inconsistency-issues-on.html)
- [System Message Guide for Cisco Catalyst Series Switches, IOS XE 17.5.x](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/17_xe/syslogs/17-5-x/b-system-message-guide-17-5-x.html)（ILPOWER、ETC、NTP）
- [System Message Guide for Cisco Catalyst Series Switches, IOS 15.2(7)Ex (xlsx)](https://www.cisco.com/c/dam/en/us/td/docs/switches/lan/sys_messages/15-2e/system_error_messages_15_2_7Ex.xlsx)（ILPOWER、EC）
- [System Message Guide for Cisco IOS XE 17.15.x](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/17_xe/syslogs/17-15-x/b-system-message-guide-17-15-x.html)（AP_JOIN_DISJOIN）
- [Upgrade Non-Homogeneous EWC Networks (Doc 221705)](https://www.cisco.com/c/en/us/support/docs/wireless/embedded-wireless-controller-on-catalyst-access-points/221705-upgrade-aps-in-non-homogeneous-ewc-netwo.html)（AP_JOIN_DISJOIN 範例）
- [Troubleshoot Catalyst 9800 AP Join or Disjoin (Doc 218396)](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/218396-troubleshoot-catalyst-9800-ap-join-or-di.html)
- [Troubleshoot a Lightweight AP that Fails to Join a WLC (Doc 119286)](https://www.cisco.com/c/en/us/support/docs/wireless/5500-series-wireless-controllers/119286-lap-notjoin-wlc-tshoot.html)
- [Cisco 8000 Logging Services Command Reference (IOS XR)](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/system-monitoring/b-system-monitoring-cr-cisco8k/logging_services_commands.html)
- [ASR 9000 System Security Configuration Guide 24.x: Configuring AAA Services](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/24xx/system-security/configuration/guide/b-system-security-cg-asr9000-24xx/configuring-aaa-services.html)（XR 登入失敗 log）
- [IOS XR Deployment Best Practices for OSPF/IS-IS and BGP](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/IOS-XR-Best-Practices/IOSXR-Deployment-BestPractices.html)（XR BGP log）
- [Catalyst 1300 Administration Guide: Administration](https://www.cisco.com/c/en/us/td/docs/switches/campus-lan-switches-access/Catalyst-1200-and-1300-Switches/Administration-Guide/catalyst-1300-admin-guide/administration.html)（字母 severity）
- [Cisco Business 350 CLI Guide: SYSLOG Commands](https://www.cisco.com/c/en/us/td/docs/switches/lan/csbms/CBS_250_350/CLI/cbs-350-cli-/syslog-commands.html)
- 完整清單見各 SKILL.md 與 `references/*.md`。

## 授權

[MIT License](LICENSE)。引用的 Cisco 文件版權屬 Cisco，本 repo 只放連結與自行整理的摘要。

## 免責聲明

本專案與 Cisco Systems, Inc. 無關，也未經其認可。Cisco、IOS、IOS XE、IOS XR、NX-OS、Nexus、Catalyst、AireOS 為 Cisco 的商標。判讀結果僅供參考，不能取代原廠文件或 Cisco TAC。對正式環境設備下任何設定前，請自行確認影響。
