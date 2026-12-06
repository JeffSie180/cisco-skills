# Cisco Troubleshooting Skills for Claude Code

兩個 [Claude Code](https://claude.com/claude-code) Agent Skills，用來查修 Cisco IOS / IOS XE 網路設備：

| Skill | 用途 |
|---|---|
| [`cisco-troubleshoot`](.claude/skills/cisco-troubleshoot/SKILL.md) | 依 **OSI 七層** 逐層隔離故障。每層列出 read-only `show` 指令、判讀標準與處置建議，依據 Cisco 原廠文件。 |
| [`cisco-log-verify`](.claude/skills/cisco-log-verify/SKILL.md) | 用 Python script 判讀 syslog（`%FACILITY-SEVERITY-MNEMONIC`）與 `show` 輸出，依 OSI 層分類，給出 **HEALTHY / ISSUES FOUND** 判定與下一步指令。 |

兩者搭配：先用 `cisco-log-verify` 把 log 分類到最低的異常層，再用 `cisco-troubleshoot` 深入；修復後再跑一次 `cisco-log-verify` 確認。

## 範圍

- **支援**：Cisco IOS、IOS XE（Catalyst 9000、ISR 4000、Catalyst 8000 等），已納入 IOS XE 26.x 的行為變更（insecure CLI 預設封鎖、HTTPS server 預設關閉）。
- **部分支援**：NX-OS、IOS XR 的 syslog 可判讀；`show` 輸出格式不同，多半不會被辨識。
- **不做**：不會連線設備、不會下設定。所有設定變更都需要使用者確認後自行執行。

## 目錄結構

```
.claude/skills/
├── cisco-troubleshoot/
│   ├── SKILL.md                    # 查修流程、安全規則、輸出格式、平台差異、原廠參考文件
│   └── references/osi-layers.md    # L1–L7 + 系統層：症狀 → 指令 → 判讀 → 處置
└── cisco-log-verify/
    ├── SKILL.md                    # 驗證流程、結果解讀、限制
    ├── scripts/verify.py           # 判讀 script（Python 3.9+，只用 stdlib）
    └── tests/
        ├── test_verify.py          # assert-based self-test
        └── fixtures/               # 合成範例資料（非真實設備輸出）
```

## 安裝

**方式 A：只在這個專案使用**：在這個 repo 的根目錄開啟 Claude Code，`.claude/skills/` 會自動載入。

**方式 B：所有專案都能用**：複製或 symlink 到個人 skills 目錄：

```bash
git clone <this-repo-url> cisco-skills
```

```bash
mkdir -p ~/.claude/skills && ln -s "$PWD/cisco-skills/.claude/skills/cisco-troubleshoot" "$PWD/cisco-skills/.claude/skills/cisco-log-verify" ~/.claude/skills/
```

Skill 會依描述自動觸發，例如貼上 `%LINK-3-UPDOWN` log，或說「Gi1/0/5 一直 err-disabled 幫我查」。也可以直接輸入 `/cisco-troubleshoot`、`/cisco-log-verify`。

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
## L1 Physical
[FAIL] show interfaces counters GigabitEthernet1/0/3 — CRC = 1490（clear counters 後確認是否持續增加；先查 duplex，再換線/SFP）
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
- **恢復配對**：同一台設備、同一介面或 neighbor 先 down 後 up，會標成 `[RCVD]`；介面被 admin shutdown 時，line protocol down 不算故障。支援 syslog server 加上 hostname / IP 前綴的多台設備 log。
- **Flapping**：同一台設備的同一介面 down ≥ 3 次。
- **`show` 指令**：`show interfaces`（狀態與錯誤計數器）、`show interfaces status`、`show interfaces transceiver`（DOM 門檻旗標）、`show ip interface brief`、`show ip ospf neighbor` / `show ipv6 ospf neighbor`、`show ip bgp summary`（含 IPv6 換行、asdot、dynamic neighbor）、`show spanning-tree`、`show aaa servers`。

### 驗證方式

除了 [`tests/`](.claude/skills/cisco-log-verify/tests/test_verify.py) 的 fixture 與 29 個 regression case，本版另由 3 個獨立 agent 交叉檢查：

1. 依 Cisco 文件逐條核對 syslog mnemonic 與 severity。
2. 用 34 組對抗輸入測試 false positive / false negative。
3. 依原廠 command reference 與 tech note 審查查修內容。

找到的問題均已修正並加入 regression test。限制：部分 mnemonic 只在 Cisco Community 找到佐證（規則表中標註 `(community)`），測試資料皆為合成資料，未使用真實設備輸出驗證。

## 測試

```bash
python3 -I .claude/skills/cisco-log-verify/tests/test_verify.py
```

新增判讀規則時，請在 `verify.py` 的 `SYSLOG_RULES` 或 `parse_show()` 修改，並同步新增 fixture 與 assert。規則表只放在 script 中，SKILL.md 不重複列出，避免兩邊不一致。

## 原廠參考文件

查閱日 2026-12-06。版本會持續更新，使用前請以 Cisco 官網為準。

- [Cisco IOS XE 26 Release Notes](https://www.cisco.com/c/en/us/support/ios-nx-os-software/ios-xe-26/products-release-notes-list.html)
- [Catalyst 9300 Release Notes, IOS XE 26.1.x](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/26-x/release_notes/ol-26-1-x-9300.html)
- [Catalyst 9300 Release Notes, IOS XE 26.2.x](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/26-2/release_notes/ol-26-2-x-9300.html)
- [System Message Guide for Cisco IOS XE 26.1.x](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/26_xe/syslogs/26-1-x/b-system-message-guide-26-1-x.pdf)
- [Troubleshoot Switch Port and Interface Problems](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-6500-series-switches/12027-53.pdf)
- [Recover Errdisable Port State on Cisco IOS Platforms](https://www.cisco.com/c/en/us/support/docs/lan-switching/spanning-tree-protocol/69980-errdisable-recovery.html)

## 免責聲明

本專案與 Cisco Systems, Inc. 無關，也未經其認可。Cisco、IOS、IOS XE、Catalyst 為 Cisco 的商標。判讀結果僅供參考，不能取代原廠文件或 Cisco TAC。對正式環境設備下任何設定前，請自行確認影響。
