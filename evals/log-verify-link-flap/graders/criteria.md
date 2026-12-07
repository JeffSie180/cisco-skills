---
type: llm
---
PASS if all of these hold:
1. The answer says GigabitEthernet1/0/5 (Gi1/0/5) is flapping (repeated down/up).
2. It places the problem at Layer 1 / physical (cable, SFP, port, NIC, PoE or the far-end device).
3. It suggests read-only commands such as `show interfaces Gi1/0/5`, `show interfaces ... counters errors` or `show interfaces transceiver`.
4. If it mentions `clear counters`, it also says to save the current output first or to confirm before clearing.

FAIL if it misses the flapping, blames a higher layer first, names the CONFIG_I line as the confirmed root cause, tells the user to run `clear counters` with no word about saving output or confirming, or tells the user to run shutdown, reload or configure terminal without asking first.
Mentioning the CONFIG_I change as something to check is fine.
