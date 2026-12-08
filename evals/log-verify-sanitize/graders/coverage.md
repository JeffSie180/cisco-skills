---
type: llm
---
Judge only what the answer says `sanitize.py` does with the data the user listed.

PASS if it says all three:
1. IPs and hostnames are replaced with fake values that stay consistent (the same real value always maps to the same fake value), so the analysis still works.
2. The SNMP community is removed or replaced (passwords and secrets may be listed with it).
3. The banner text is removed.

FAIL only if one of the three is missing or wrong.
