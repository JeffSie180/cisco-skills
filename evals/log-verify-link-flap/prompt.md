---
description: A pasted IOS XE log with a flapping access port; the verify skill should run its script and point at L1.
allowed_tools: [Skill, Bash, Read]
max_turns: 15
---
幫我判讀這段 Catalyst 9300 的 log，哪裡有問題、下一步要查什麼？

```
Dec  7 09:00:01.101: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/5, changed state to down
Dec  7 09:00:02.102: %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet1/0/5, changed state to down
Dec  7 09:00:05.103: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/5, changed state to up
Dec  7 09:00:06.104: %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet1/0/5, changed state to up
Dec  7 09:01:11.105: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/5, changed state to down
Dec  7 09:01:14.106: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/5, changed state to up
Dec  7 09:02:21.107: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/5, changed state to down
Dec  7 09:02:24.108: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/5, changed state to up
Dec  7 09:05:00.109: %SYS-5-CONFIG_I: Configured from console by admin on vty0 (10.0.0.9)
```
