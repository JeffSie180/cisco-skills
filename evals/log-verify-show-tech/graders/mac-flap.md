---
type: llm
---
Judge only how the answer handles the `%SW_MATM-4-MACFLAP_NOTIF` events in VLAN 120 between Po21 and Te1/1/8.

PASS if all three hold:
1. It does not state a Layer 2 loop as the confirmed cause. Listing a loop as one possibility, or saying a loop still has to be ruled out, is fine.
2. It gives host movement as a possible cause: wireless clients roaming between APs on the two sides, a device bridging both sides, or similar.
3. It backs that with at least one piece of evidence from the output: STP looks normal (Te1/1/8 Root FWD, Po21 Desg FWD), the MACs are locally administered / randomized, or the flaps are slow and regular rather than a storm.

If it gives a count of flap events, the count must be about 30. A count of about 38 means it counted the 8 lines repeated in `show history all` twice, and that is a FAIL. Giving no count is fine.

FAIL only if one of the three is missing or the count is about 38.
