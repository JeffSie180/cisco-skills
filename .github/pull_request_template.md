## 變更內容

<!-- 簡述改了什麼、為什麼；修正判讀錯誤時附上 issue 編號 -->

## Checklist

- [ ] `python3 -I .claude/skills/cisco-log-verify/tests/test_verify.py` 通過
- [ ] 新規則或修正已加 fixture 與 assert（snapshot 有變動時已確認新結果正確才 `UPDATE_SNAPSHOT=1`）
- [ ] 已附來源：Cisco 原廠文件連結，或只有 Cisco Community 佐證時標 `(community)`
- [ ] Fixture 不含客戶資料（IP、hostname、MAC、username、password、序號已替換）
