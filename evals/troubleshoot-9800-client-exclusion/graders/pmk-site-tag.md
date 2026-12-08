---
type: llm
---
Judge only how the answer explains the `PMK propagation (Bulk) failed` logs.

PASS if the answer says both:
1. The failure affects fast roaming: 802.11r / FT, OKC or PMK caching. Saying that roaming clients cannot reuse the cached key, must authenticate again, or roam slowly or drop all count.
2. It links PMK sharing to the site tag in at least one of these ways: PMK caches are shared only among APs in the same (custom) site tag; APs in the default site tag, or in different site tags, do not share them; or it suggests checking AP site tag assignment with a command such as `show ap tag summary`, `show ap name <ap> tag detail` or `show wireless tag site summary`.

FAIL only if one of the two is missing.
