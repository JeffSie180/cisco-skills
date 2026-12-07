# Cisco Business 250/350、Catalyst 1200/1300

小型網管 switch，作業系統**不是 IOS**，CLI 看起來像 IOS 但指令、log 格式、介面名稱都不同。很多使用者只用 Web UI；CLI 用 console 或 SSH。

## CLI 差異

- 分頁：`terminal datadump`（不是 `terminal length 0`）。
- 介面名稱：`gi1/0/1`、`te1/0/1`、`Po1`（小寫縮寫）。
- 存檔：`write` 或 `copy running-config startup-config`；開機映像 `show bootvar`。
- 版本：`show version`。

## Log

- `show logging`（RAM）、`show logging file`（flash，重開機後仍在）。
- Severity 用**字母**不是數字：取 severity 名稱的首字母，Emergency 例外用 F（Catalyst 1300 Administration Guide，Log Settings）：

| 字母 | F | A | C | E | W | N | I | D |
|---|---|---|---|---|---|---|---|---|
| 數字 | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |

- 範例：
  ```
  01-Jan-2010 05:29:46 :%INIT-I-Startup: Warm Startup
  01-Jan-2010 05:29:00 :%LINK-W-Down:  gi1/0/1
  01-Jan-2010 05:29:10 :%LINK-I-Up:  gi1/0/1
  ```
  日期 2010 年通常代表沒設 NTP / clock，跨設備比對時間前先 `show clock`。

## 分層重點

| 層 | 指令 |
|---|---|
| L1 | `show interfaces status`、`show interfaces counters`、`test cable-diagnostics tdr interface <if>`（**測試時該 port 會 down，需使用者確認**）後用 `show cable-diagnostics tdr` / `show cable-diagnostics cable-length` 看結果 |
| L2 | `show errdisable interfaces`、`show vlan`、`show interfaces switchport <if>`、`show spanning-tree`、`show mac address-table` |
| L3 | `show ip interface`、`show ip route`（L3 功能依機型與模式） |
| L7 | 登入失敗：啟用 `aaa logging login` 後看 `show logging`（Web UI 也有登入失敗計數）；SSH 相關指令依版本 |

查不到 IOS 指令時，先 `?` 看該版本實際可用的指令，不要假設與 IOS 相同。

## 參考

- [Cisco Business 350 CLI Guide: SYSLOG Commands](https://www.cisco.com/c/en/us/td/docs/switches/lan/csbms/CBS_250_350/CLI/cbs-350-cli-/syslog-commands.html)
- [Cisco Business 350 CLI Guide: Ethernet Configuration Commands](https://www.cisco.com/c/en/us/td/docs/switches/lan/csbms/CBS_250_350/CLI/cbs-350-cli-/ethernet-configuration-commands.html)
- [Cisco Business 350 CLI Guide: User Interface Commands](https://www.cisco.com/c/en/us/td/docs/switches/lan/csbms/CBS_250_350/CLI/cbs-350-cli-/user-interface-commands.html)
- [Catalyst 1300 Administration Guide: Administration](https://www.cisco.com/c/en/us/td/docs/switches/campus-lan-switches-access/Catalyst-1200-and-1300-Switches/Administration-Guide/catalyst-1300-admin-guide/administration.html)（Log Settings：字母 severity）
- [Catalyst 1200/1300 CLI Guide: Syslog Commands](https://www.cisco.com/c/en/us/td/docs/switches/campus-lan-switches-access/Catalyst-1200-and-1300-Switches/cli/C1300-cli/syslog-commands.html)
