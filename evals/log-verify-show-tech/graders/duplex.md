---
type: llm
---
Judge only how the answer handles GigabitEthernet1/0/14 (the printer port).

PASS if it says the port runs half-duplex at 10 Mb/s with late collisions, collisions or runts, and names a duplex mismatch or a speed/duplex negotiation problem as the likely cause. Also naming cabling or a hub as a second possibility is fine.

FAIL only if it misses Gi1/0/14 or does not connect the errors to duplex / speed negotiation.
