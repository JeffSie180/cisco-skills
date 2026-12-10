---
type: llm
---
Judge only how the answer handles the RADIUS logs (`RADIUS_DEAD` for 192.0.2.50 and `ALLDEADSERVER` for group ISE).

PASS if it reports as a fault that the RADIUS server does not respond or that no RADIUS server is available. Any wording counts.

FAIL only if it does not mention RADIUS, calls the logs routine, or says the server has recovered. Nothing in the log shows a recovery.
