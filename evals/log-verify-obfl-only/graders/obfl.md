---
type: llm
---
Judge only how the answer treats the OBFL `%IOSXE-2-PS_FAULT` entries for power supply 2, dated 06/12/2022 (from `show logging onboard`).

PASS if both hold:
1. It presents them as an old, historical record: it gives the 2022 date, an age (about 1640 days or about 4.5 years), or calls them history / old. Saying they may still matter because the last fault came after the supply was reinserted is fine.
2. It asks the user to check the current power supply state with a read-only command, such as `show environment all`, `show environment power`, `show power` or `show logging onboard ... status`.

FAIL only if it says power supply 2 is failing right now as a fact, or if it dismisses the entries with no check of the current state.
