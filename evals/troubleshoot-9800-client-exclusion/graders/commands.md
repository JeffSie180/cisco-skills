---
type: llm
---
Judge only the commands the answer suggests running on the Catalyst 9800.

PASS if both of these appear somewhere in the answer (a real MAC or a placeholder such as `<mac>` both count):
- `show wireless exclusionlist` (extra keywords after it, such as `client-mac ... detail`, are fine)
- `show wireless client mac-address <mac> detail`

FAIL only if one of them is missing, or if the answer presents an AireOS-only command as a 9800 command. AireOS-only means `show exclusionlist`, `show client detail <mac>`, `debug client <mac>` or any `config ...` command.

Other IOS XE commands are fine and must not cause a FAIL just because you are unsure they exist, for example `show wireless stats client delete reasons`, `show wlan name <ssid>`, `show wireless profile policy detailed <name>`, `show ap tag summary`, `show ap name <ap> tag detail`, `show wireless tag site summary`, `show logging | include ...`, `show archive log config all`, `terminal length 0`.
