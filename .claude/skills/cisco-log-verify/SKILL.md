---
name: cisco-log-verify
description: 驗證 Cisco IOS / IOS XE 的 error log（syslog `%FACILITY-SEVERITY-MNEMONIC`）與 `show` 輸出，自動依 OSI 層分類、判讀 severity、標出異常與下一步指令，並給出 HEALTHY / ISSUES FOUND 判定。Use when the user pastes Cisco `show logging`, syslog lines, `show interfaces`, `show ip interface brief`, `show ip ospf neighbor`, `show ip bgp summary`, `show interfaces status`, `show aaa servers` output, or asks to 驗證 log、檢查狀態、修復後確認、判讀 error log. Pairs with the cisco-troubleshoot skill.
---

# Cisco Log / 狀態驗證

用 script 判讀，不要靠肉眼逐行猜。規則表只放在 [scripts/verify.py](scripts/verify.py) 的 `SYSLOG_RULES` 與 `parse_show()`，本文件不重複列出，以免兩邊不一致。

## 流程

1. **取得輸入**。使用者沒給時，請他在設備上執行並貼回（全部是 read-only）：
   ```
   terminal length 0
   show logging
   show interfaces
   show ip interface brief
   show interfaces status
   show ip ospf neighbor
   show ip bgp summary
   show aaa servers
   ```
   只需貼與症狀相關的部分。
2. **存檔再執行**：把輸入寫到 scratchpad 的暫存檔，然後執行（Python 3.9+，只用 stdlib）：
   ```bash
   python3 -I <skill-dir>/scripts/verify.py /path/to/input.txt
   ```
   需要結構化結果時加 `--json`。可一次給多個檔案；不給檔案則讀 stdin。
3. **解讀結果**：
   - `[FAIL]` 異常、`[ OK ]` 正常、`[RCVD]` 先 down 後已恢復、`[INFO]` 參考（例如 admin down）。
   - `sev=N`：syslog severity 0–7，數字越小越嚴重（0 emergency … 7 debugging，依 Cisco System Message Guide）。
   - `flap-detector`：同一台設備的同一介面在輸入中 down ≥ 3 次，判定 flapping。
   - 恢復配對：同一台設備（依 syslog 前綴的 hostname / IP 區分）、同一介面或 neighbor 的 LINK、LINEPROTO、OSPF、EIGRP、BGP 事件，先 down 後 up 標成 `[RCVD]`。
   - `Unclassified`：未收錄的 mnemonic。到該版本的 System Message Guide 查 Explanation 與 Recommended Action，並把結果告訴使用者；若常見，建議新增規則到 `SYSLOG_RULES`。
   - Exit code：`0` HEALTHY、`1` ISSUES FOUND、`2` 無可辨識輸入。
4. **回報**：依 script 的「建議從最低的異常層開始處理」排序，交給 `cisco-troubleshoot` 的逐層流程深入。上層症狀常由下層引起（例如 OSPF down 由 L1 flapping 造成），報告時要指出這種因果。
5. **修復後驗證**：請使用者在 `clear counters` 並等待一段時間後，重新貼同一組輸出，再跑一次 script。只有判定為 **HEALTHY** 且原本的 `[FAIL]` 項目都變成 `[ OK ]` / `[RCVD]` 才算修復完成。計數器類（CRC、runts）要確認是「不再增加」，不是只看一次的數字。

## 限制

- 只看到使用者貼的內容。沒有 `show logging` 的時間範圍資訊時，無法判斷事件是否仍在發生。
- 計數器是累計值：非零不代表現在仍在發生，要 `clear counters` 後比較。
- 欄位 parser 依 IOS / IOS XE 預設格式；NX-OS、IOS XR 的 `show` 輸出可能不被辨識（syslog 部分仍可用）。
- `%SEC-6-IPACCESSLOGP denied` 雖為 severity 6，仍判為 `[FAIL]`，因為代表流量被擋；若為預期行為請告訴使用者可忽略。
- 規則中標 `(community)` 的 mnemonic 只在 Cisco Community 找到佐證，未在 System Message Guide 逐條核對。
- 只有 3–4 個大寫字母的 hostname（如 `CORE`）會被當成時區而忽略，導致多台設備的事件可能被混在一起。

## 測試

```bash
python3 -I <skill-dir>/tests/test_verify.py
```
`tests/fixtures/` 為合成的範例資料（非真實設備輸出）。新增規則時同步加 fixture 與 assert。
