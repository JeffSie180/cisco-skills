# Cisco Troubleshooting Skills for Claude Code

[![test](https://github.com/JeffSie180/cisco-skills/actions/workflows/test.yml/badge.svg)](https://github.com/JeffSie180/cisco-skills/actions/workflows/test.yml)

兩個 [Claude Code](https://claude.com/claude-code) Agent Skills，用來查修 Cisco switch / router / WLC：

| Skill | 用途 |
|---|---|
| [`cisco-troubleshoot`](.claude/skills/cisco-troubleshoot/SKILL.md) | 依 **OSI 七層** 逐層隔離故障，每層列出 read-only `show` 指令、判讀標準與處置建議，依據 Cisco 原廠文件。 |
| [`cisco-log-verify`](.claude/skills/cisco-log-verify/SKILL.md) | 用 Python script 判讀 syslog 與 `show` 輸出，依 OSI 層分類，給出 **HEALTHY / ISSUES FOUND** 判定與下一步指令。 |

用法：先用 `cisco-log-verify` 找出最低的異常層，再用 `cisco-troubleshoot` 深入；修復後再跑一次 `cisco-log-verify` 確認。

## 範圍

| OS | 查修流程 | Log / 狀態驗證 |
|---|---|---|
| IOS XE（Catalyst 9000、ISR、C8000）、IOS 15.2E | 完整，含 IOS XE 26.x 行為變更 | syslog + 主要 `show` 指令 |
| NX-OS（Nexus 3000/9000 standalone） | err-disable、port-channel、**vPC**、L3 | syslog + `show interface`、`show vpc brief` 等 |
| Catalyst 9800 / AireOS WLC | RF / 802.11 / CAPWAP / 802.1X | AP join/disjoin、client 認證失敗 |
| IOS XR | 兩段式 commit、指令對照 | syslog + `show ipv4 interface brief` |
| Cisco Business 250/350、Catalyst 1200/1300 | CLI 差異、字母 severity | syslog |

不支援 Meraki MS、ACI mode Nexus。Skill 不會連線設備、不會下設定，所有變更都由使用者確認後自行執行。

## 安裝

**Plugin（建議，需 Claude Code 2.1.292 以上）**：

```bash
claude plugin install cisco-skills --marketplace JeffSie180/cisco-skills
```

較舊版本先 `claude plugin marketplace add JeffSie180/cisco-skills`，再 `claude plugin install cisco-skills@jeffsie180-cisco-skills`。

**更新**：第三方 marketplace 預設不自動更新。要自動更新，在 Claude Code 輸入 `/plugin`，到 **Marketplaces** 分頁選 `jeffsie180-cisco-skills`，打開 auto-update；之後每次啟動 session 會在背景檢查新版，出現 `Plugin updated` 提示時輸入 `/reload-plugins` 立即套用，否則下次啟動生效。手動更新：

```bash
claude plugin update cisco-skills@jeffsie180-cisco-skills
```

更新後輸入 `/reload-plugins` 或重新啟動 Claude Code。

**不用 plugin**：在這個 repo 根目錄開啟 Claude Code 會自動載入 `.claude/skills/`；或在 repo 根目錄執行下列指令，symlink 到個人 skills 目錄：

```bash
mkdir -p ~/.claude/skills && ln -s "$PWD/.claude/skills/cisco-troubleshoot" "$PWD/.claude/skills/cisco-log-verify" ~/.claude/skills/
```

Plugin 與這兩種方式不要同時用，以免同一個 skill 載入兩份。

## Slash 指令

| | `/cisco-troubleshoot` | `/cisco-log-verify` |
|---|---|---|
| **什麼時候用** | 有故障現象，要找原因 | 手上有 log 或 `show` 輸出，想知道哪裡異常 |
| **你要給的** | 症狀，例如「AP join 不上」 | 貼上輸出，或給檔案路徑 |
| **怎麼做** | 先辨識 OS，再依 OSI 七層逐層隔離 | 執行 `verify.py`，依規則逐筆判讀 |
| **你會得到** | 該下的 `show` 指令、判讀標準、下一步 | 各層的異常與下一步，以及 `HEALTHY` 或 `ISSUES FOUND` 的判定 |

用法範例：

```text
/cisco-troubleshoot Nexus vPC peer-link down，兩台都看得到對方的 keepalive
/cisco-log-verify 幫我判讀 /path/to/show_tech.txt
/cisco-log-verify 客戶的 show tech 要怎麼去識別化再貼上來？
```

以 plugin 安裝時，指令改為 `/cisco-skills:cisco-troubleshoot`、`/cisco-skills:cisco-log-verify`。

不打指令也可以：Skill 會依描述自動觸發，例如貼上 `%LINK-3-UPDOWN` log、「Gi1/0/5 一直 err-disabled」、「vPC peer-link down」、「AP join 不上 9800」。

## 單獨使用 verify.py

只需 Python 3.9+（stdlib），不經過 Claude 也能用：

```bash
python3 .claude/skills/cisco-log-verify/scripts/verify.py --json show_logging.txt show_interfaces.txt
```

不加 `--json` 時輸出文字報告：重複事件合併為一筆並標出次數，每層最多 30 組，完整清單請用 `--json`（另含 `groups` 摘要）。`--since 24h`（或 `90m`、`7d`）只看輸入中最新時間戳往前該時段的 syslog。不給檔案時讀 stdin。`--report` 輸出給客戶的 Markdown 巡檢報告（總覽表、各設備異常與建議的唯讀指令、OBFL 歷史紀錄與未判讀提示；同一問題出現在多個 AP、port 或 Port-channel 時合併為一列並列出位置，錯誤計數器每層一列）。`--baseline before.txt` 和修復前的輸出比較：錯誤計數器沒有增加判 `[ OK ]`、增加判 `[FAIL]` 並列出增加量，基準裡已有的 syslog 判為舊事件，另列已解決與新出現的項目。多台設備（依提示字元或 `hostname` 設定行辨識出兩個以上 hostname）會分開判讀、每台一節，最後一行是整體 `VERDICT`；`--json` 改為 `devices` 清單。Exit code：`0` HEALTHY、`1` ISSUES FOUND、`2` 無可辨識輸入。

```
PLATFORM: IOS / IOS XE
## L1 Physical
[FAIL] show interfaces counters GigabitEthernet1/0/3 — CRC = 1490（先存一份目前輸出，經確認再 clear counters，之後比較是否持續增加；先查 duplex，再換線/SFP）
       next: show interfaces GigabitEthernet1/0/3 counters errors
## L3 Network
[FAIL] show ip ospf neighbor GigabitEthernet0/0/1 — OSPF neighbor 10.0.0.2 卡在 EXSTART：常見為 MTU 不一致
       next: show ip ospf interface GigabitEthernet0/0/1

VERDICT: ISSUES FOUND (12 issue(s))
建議從最低的異常層開始處理：L1 Physical
```

`[FAIL]` 異常、`[ OK ]` 正常、`[RCVD]` 曾 down 但已恢復、`[INFO]` 參考資訊（admin down、未接線的 port 等）。

可判讀的內容：

- **Syslog**：link / line protocol、PoE、光模組、環境告警、err-disable、STP、MAC flap、port-security、DHCP snooping、EtherChannel、UDLD、OSPF / EIGRP / BGP、HSRP / VRRP、登入 / AAA、NTP、DHCP、系統資源與重開機；NX-OS 的 vPC、port-channel、`PLATFORM`；9800 / AireOS 的 AP join 與 802.1X；IOS XR 與 Cisco Business 的格式。
- **`show` 指令**：`show interfaces`（含錯誤計數器）、`show interfaces status`、`counters errors`、`transceiver`、`show ip interface brief`、`show etherchannel summary`、OSPF / BGP neighbor、`show spanning-tree`、`show aaa servers`；健康檢查 `show environment all`、`show processes cpu`、`show switch`、`show power inline`、`show diagnostic result`（IOS XE），以及 `show ntp associations`、`show standby`、`show ip eigrp neighbors`、`show interfaces trunk`、9800 `show ap summary`、`show wireless stats ap join summary`；NX-OS `show interface brief`、`status err-disabled`、`show port-channel summary`、`show vpc brief`；IOS XR `show ipv4/ipv6 interface brief`。
- **事件關聯**：同一設備同一物件先 down 後 up 標成 `[RCVD]`；admin shutdown 不算故障；同一介面 down ≥ 3 次判為 flapping；支援多台設備混在一起的 syslog server log；`show tech-support` 中重複出現的同一則 log（帶時間戳）只算一次。OBFL（`show logging onboard`）的故障會標出距擷取時間幾天，文字報告另列在「OBFL 歷史紀錄」一節，回報時當作歷史紀錄；判定仍計入，因為 OBFL 沒有「已恢復」的紀錄。

- **未判讀提示**：輸出中沒有對應規則的指令會列在「未判讀」（JSON 為 `unparsed`），`HEALTHY` 不涵蓋它們，需人工檢視。

完整規則表在 `verify.py` 的 `SYSLOG_RULES` 與 `parse_show()`。

## 貼客戶 log 前先去識別化

`sanitize.py` 在本機把 log / `show tech-support` 去識別化，再貼給 Claude（Python 3.9+，stdlib）：

```bash
python3 .claude/skills/cisco-log-verify/scripts/sanitize.py show_tech.txt -o clean.txt --map map.json
```

- IP、MAC、hostname、domain、username、SNMP community、interface description、AP name、SSID、序號換成一致的假值（同一次執行中同一個值對應同一個假值），IP 對應到 `10.x` / `2001:db8::`，netmask 與 `0.0.0.0`、`127.0.0.1` 不變。
- password、secret、`key 7`、pre-shared-key、community、憑證換成 `<removed>`。
- interface 名稱、syslog tag、時間戳、計數器、VLAN 不變，`verify.py` 判讀結果與原檔相同。
- `--map` 寫出真值→假值對照表（含真實資料，只留在本機），不加就不寫；stderr 印出各類型替換數量。不給檔案時讀 stdin。

限制：只替換在已知情境（`hostname`、prompt、`Device ID:`、`username`、`description` 等）出現過的名稱；檔名、被截斷的 `show interfaces status` Name 欄等仍可能留有真實名稱（`banner` 內文會整段移除；沒有結尾分隔符的 banner 只移除第一行），分享前請自己看一次。

## 驗證方式

- **原廠文件**：syslog mnemonic 與 severity 逐條對照 Cisco System Message Guide（IOS XE、IOS 15.2E、N9K 10.x、IOS XR、Catalyst 1300）；`show` 解析以原廠範例輸出測試（`tests/fixtures/doc_show/`）。
- **對抗輸入**：113 組刻意設計來打破 parser 的輸入（涵蓋各 OS），結果存成 snapshot，規則變動導致結果不同時測試會失敗。
- **真實設備輸出**：以 [networktocode/ntc-templates](https://github.com/networktocode/ntc-templates)（Apache-2.0）的 67 份 IOS / NX-OS / IOS XR 輸出與其解析結果比對，up/down 判讀全部一致，漏判的格式已修正。另以 7 份真實 `show tech-support`（C9300、C9400、C9500、9800-CL）修正平台誤判（記憶體位址、CDP 鄰居資訊）、重複計數與多種未收錄訊息。
- **Plugin eval**：`evals/` 檢查 skill 是否在對的情境觸發、回答是否遵守 SKILL.md 規則，並與沒裝 plugin 的結果比較。

限制：NTP `SYNC_LOSS` 與 9800 `Joined` 字樣只有 Cisco Community 佐證；9800 只以一份 9800-CL show tech 驗證，NX-OS、AireOS、Cisco Business 尚未以真實 show tech 驗證；9800 `CLIENT_DOT11_ERROR` 在原廠文件只有 `Error in [chars]` 範本，維持 UNKNOWN；MDS / FCoE（`fc`、`vfc`）介面不解析。

## 測試

```bash
python3 -I .claude/skills/cisco-log-verify/tests/test_verify.py
python3 -I .claude/skills/cisco-log-verify/tests/test_sanitize.py
```

規則變動後，確認新結果正確再更新對抗輸入 snapshot：

```bash
UPDATE_SNAPSHOT=1 python3 -I .claude/skills/cisco-log-verify/tests/test_verify.py
```

GitHub Actions 在每次 push 與 PR 以 Python 3.9 與最新 3.x 執行測試。Plugin eval 會實際呼叫模型並產生費用，不放進 CI：

```bash
claude plugin eval . --runs 2 --no-publish --allow-tools Bash --max-cost-usd 10
```

新增規則時在 `verify.py` 修改，並同步加 fixture 與 assert；規則表只放在 script 中，SKILL.md 不重複列出。

## 貢獻

- **回報判讀錯誤**：用 [判讀錯誤回報](https://github.com/JeffSie180/cisco-skills/issues/new?template=misread.yml) issue template，附上平台 / 版本、輸入、verify.py 輸出與預期結果。貼上前先移除 IP、hostname、MAC、username、password。新指令或平台請用 [新指令 / 平台支援請求](https://github.com/JeffSie180/cisco-skills/issues/new?template=feature.yml)。
- **PR 流程**：從 `main` 開 feature branch → 開 PR（依 PR template 勾選：測試通過、新規則有 fixture 與 assert、附來源或標 `(community)`、fixture 不含客戶資料）→ CI 測試與 Claude 自動 review → merge。`main` 要求兩個 `verify` 與 `review` check 都通過；`review` 只有在 Claude 判定沒有必須修正的問題時才會通過，所以開了 auto-merge（`gh pr merge --auto --squash`）的 PR 會在 CI 與 review 都通過後自動 merge。在 PR 或 issue 留言 `@claude` 可再請 Claude 回答或修改。
- **維護者設定**：Claude review（`.github/workflows/claude-review.yml`，使用 `anthropics/claude-code-action@v1`）需要 repo admin 在 Claude Code 執行 `/install-github-app`（安裝 Claude GitHub App 並設定 secret；若它提議新增 workflow 檔可略過，本 repo 已有），或手動安裝 [Claude GitHub App](https://github.com/apps/claude) 後在 repo 新增 `ANTHROPIC_API_KEY` secret（或 Pro / Max 用 `claude setup-token` 產生的 `CLAUDE_CODE_OAUTH_TOKEN`，二擇一）。沒設 secret 時 Claude review 無法運作，`test` workflow 不受影響。來自 fork 的 PR、Dependabot 的 PR 拿不到 secret，Claude review 不會執行，`review` check 會失敗，不會自動 merge：維護者先檢查內容，再自行處理（Dependabot 可另在 repo 的 Dependabot secrets 設同名 secret）。

## 原廠參考文件

主要來源（查閱日 2026-12-06，使用前請以 Cisco 官網為準）：

- [System Message Guide for Cisco IOS XE 26.1.x](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/26_xe/syslogs/26-1-x/b-system-message-guide-26-1-x.pdf)
- [Nexus 9000 System Messages Reference, 10.6(2)F](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/106x/system-messages/n9k-syslogs-10-6-2-f.html)
- [Troubleshoot Switch Port and Interface Problems](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-6500-series-switches/12027-53.pdf)
- [Troubleshoot Catalyst 9800 AP Join or Disjoin (Doc 218396)](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/218396-troubleshoot-catalyst-9800-ap-join-or-di.html)
- [Cisco 8000 Logging Services Command Reference (IOS XR)](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/system-monitoring/b-system-monitoring-cr-cisco8k/logging_services_commands.html)

完整清單見各 SKILL.md 與 `references/*.md`。

## 授權

[MIT License](LICENSE)。引用的 Cisco 文件版權屬 Cisco，本 repo 只放連結與自行整理的摘要。

## 免責聲明

本專案與 Cisco Systems, Inc. 無關，也未經其認可。Cisco、IOS、IOS XE、IOS XR、NX-OS、Nexus、Catalyst、AireOS 為 Cisco 的商標。判讀結果僅供參考，不能取代原廠文件或 Cisco TAC。對正式環境設備下任何設定前，請自行確認影響。
