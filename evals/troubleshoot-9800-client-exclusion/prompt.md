---
description: Wi-Fi clients excluded on a Catalyst 9800 (Wrong PSK) plus PMK propagation failures; the troubleshoot skill should give 9800 read-only commands and explain both.
allowed_tools: [Skill, Bash, Read]
max_turns: 15
---
Catalyst 9800 上一直有使用者反映 Wi-Fi 被踢掉、連不上，WLC 上看到這些 log。要怎麼查？

```
Dec  7 14:02:11.512: %CLIENT_EXCLUSION_SERVER-5-ADD_TO_EXCLUSIONLIST_REASON_DYNAMIC: Chassis 1 R0/0: wncd: Client MAC: 6a1f.3c22.9b01 with IP: 10.30.12.45 is added to exclusion list, associated to AP: AP-3F-EAST with SSID: CORP-PSK, reason:Wrong PSK
Dec  7 14:05:47.903: %CLIENT_EXCLUSION_SERVER-5-ADD_TO_EXCLUSIONLIST_REASON_DYNAMIC: Chassis 1 R0/0: wncd: Client MAC: 0e77.81d4.20c6 with IP: 0.0.0.0 is added to exclusion list, associated to AP: AP-3F-WEST with SSID: CORP-PSK, reason:Wrong PSK
Dec  7 14:06:02.118: %APMGR_TRACE_MESSAGE-3-WLC_EXEC_MSG: Chassis 1 R0/0: wncd: PMK propagation (Bulk) failed to destination AP-3F-WEST
Dec  7 14:06:02.119: %APMGR_TRACE_MESSAGE-3-WLC_EXEC_MSG: Chassis 1 R0/0: wncd: PMK propagation (Bulk) failed to destination AP-3F-EAST
Dec  7 14:09:30.441: %CLIENT_EXCLUSION_SERVER-5-ADD_TO_EXCLUSIONLIST_REASON_DYNAMIC: Chassis 1 R0/0: wncd: Client MAC: 6a1f.3c22.9b01 with IP: 10.30.12.45 is added to exclusion list, associated to AP: AP-3F-EAST with SSID: CORP-PSK, reason:Wrong PSK
```
