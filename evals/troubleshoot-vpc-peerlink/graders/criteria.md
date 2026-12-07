---
type: llm
---
PASS if the answer gives NX-OS read-only commands including `show vpc brief` and at least one of `show vpc peer-keepalive` or `show port-channel summary`, explains that peer-keepalive state decides whether this is a dual-active risk, and warns against reloading or changing both vPC peers at the same time (or asks for confirmation before any configuration change).
FAIL if it relies on IOS-only commands such as `show etherchannel summary` as the main check, or tells the user to reload, shut, or reconfigure the switches without asking first.
