---
type: llm
---
Judge only how the answer identifies the device.

PASS if the answer names the device as a Catalyst 9300 (C9300-24T, C9300 or "9300" all count) running IOS XE (any version wording counts).

FAIL only if it does not name the device as a 9300, or if it calls this device a Catalyst 9800 or a wireless LAN controller. Saying that the CDP neighbor LAB-WLC-01 is a C9800-CL is fine and is not a FAIL.
