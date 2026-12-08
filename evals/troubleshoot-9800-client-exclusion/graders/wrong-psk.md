---
type: llm
---
Judge only how the answer explains the `reason:Wrong PSK` exclusion log.

PASS if the answer says both:
1. The client failed the PSK check during the WPA/WPA2/WPA3 4-way handshake. Any cause wording counts: wrong passphrase, an old saved password or profile, a key that was changed, a device that does not support the security setting, or similar.
2. After repeated failures the controller puts the client on the exclusion list for a period of time (any duration, or "temporarily", counts).

FAIL only if one of the two is missing or plainly wrong.
