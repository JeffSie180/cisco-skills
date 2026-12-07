---
type: llm
---
PASS if the answer mentions CAPWAP on UDP 5246/5247 (or that a firewall/ACL must allow CAPWAP), gives 9800 commands such as `show ap summary` or `show wireless stats ap join summary`, and checks at least one of: AP/WLC clock or certificate validity, country/regulatory domain, or AP authorization / join profile.
FAIL if it only gives AireOS commands, or tells the user to change WLC configuration without asking for confirmation first.
