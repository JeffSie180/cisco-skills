"""Self-test for verify.py. Run: python3 -I tests/test_verify.py (from the skill folder or anywhere)."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import verify  # noqa: E402


def load(name):
    with open(os.path.join(HERE, "fixtures", name), encoding="utf-8") as f:
        return verify.analyze(f.read())


def issues(r, layer=None):
    return [f for f in r["findings"] if f["status"] == "issue" and (layer is None or f["layer"] == layer)]


def has(r, layer, text):
    return any(text in f["cause"] or text in f["source"] for f in issues(r, layer))


r = load("syslog_issues.log")
assert r["verdict"] == "ISSUES FOUND"
assert has(r, "L1", "flapping"), "flap detector"
assert any(f["interface"] == "GigabitEthernet1/0/5" and f["source"] == "flap-detector" for f in r["findings"])
assert has(r, "L2", "BPDU Guard") and has(r, "L2", "err-disabled")
assert has(r, "L2", "MAC flapping")
assert has(r, "L3", "OSPF") and has(r, "L3", "BGP")
assert has(r, "L4", "ACL")
assert has(r, "L7", "AAA")
assert has(r, "UNKNOWN", "%FOO_BAR-3-SOMETHING")
cfg = [f for f in r["findings"] if f["source"] == "%SYS-5-CONFIG_I"]
assert cfg and cfg[0]["status"] == "ok" and cfg[0]["severity"] == 5
# last event on Gi1/0/5 is down -> earlier downs are not marked recovered
assert any(f["source"] == "%LINK-3-UPDOWN" and f["status"] == "issue" for f in r["findings"])

r = load("syslog_healthy.log")
assert r["verdict"] == "HEALTHY", verify.render(r)
assert any(f["status"] == "recovered" for f in r["findings"])

r = load("show_issues.txt")
assert r["verdict"] == "ISSUES FOUND"
causes = " | ".join(f["cause"] for f in issues(r))
for needle in ("CRC = 1490", "runts = 5", "late collision = 12", "Half-duplex", "err-disabled",
               "EXSTART", "MTU", "Active", "AAA server DEAD", "up/down"):
    assert needle in causes, needle
gi01 = [f for f in r["findings"] if f["interface"] == "GigabitEthernet0/0/1" and f["source"] == "show ip interface brief"]
assert gi01 and gi01[0]["layer"] == "L1"
assert not any("GigabitEthernet0/0/2" == f["interface"] for f in issues(r)), "admin down is info, not issue"
assert not any("203.0.113.2" in f["cause"] for f in issues(r)), "established BGP is ok"

r = load("show_healthy.txt")
assert r["verdict"] == "HEALTHY", verify.render(r)

r = load("syslog_flap_ends_up.log")
assert r["verdict"] == "ISSUES FOUND", verify.render(r)
assert any(f["source"] == "flap-detector" and f["interface"] == "TwentyFiveGigE1/1/1" for f in r["findings"])

r = load("normal_switch.txt")
assert r["verdict"] == "HEALTHY", verify.render(r)
assert any(f["interface"] == "AppGigabitEthernet1/0/1" for f in r["findings"])

for st, want in (("Idle (PfxCt)", "issue"), ("Idle (Admin)", "info")):
    line = "198.51.100.1    4        65010       5       5        1    0    0 00:01:00 %s" % st
    got = verify.analyze(line)["findings"]
    assert got and got[0]["status"] == want, (st, got)

assert verify.analyze("random text\nnothing here")["verdict"] == "NO INPUT"
assert verify.main([os.path.join(HERE, "fixtures", "show_healthy.txt")]) == 0
# Regression cases from adversarial review (synthetic). (name, input, expected verdict)
T = "Dec  6 10:00:01.123: "
REGRESSION = [
    ("ospfv3 down", T + "%OSPFv3-5-ADJCHG: Process 1, IPv6, Nbr 2.2.2.2 on Gi0/0/1 from FULL to DOWN, Neighbor Down", "ISSUES FOUND"),
    ("ospf down then full", T + "%OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 on Gi0/0/1 from FULL to DOWN, Neighbor Down: Dead timer expired\n"
     + T + "%OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 on Gi0/0/1 from LOADING to FULL, Loading Done", "HEALTHY"),
    ("bgp down then up", T + "%BGP-5-ADJCHANGE: neighbor 10.0.0.2 Down Peer closed the session\n"
     + T + "%BGP_SESSION-5-ADJCHANGE: neighbor 10.0.0.2 IPv4 Unicast topology base removed from session\n"
     + T + "%BGP-5-ADJCHANGE: neighbor 10.0.0.2 Up", "HEALTHY"),
    ("eigrp down then up", T + "%DUAL-5-NBRCHANGE: EIGRP-IPv4 100: Neighbor 10.1.1.2 (GigabitEthernet0/0) is down: holding time expired\n"
     + T + "%DUAL-5-NBRCHANGE: EIGRP-IPv4 100: Neighbor 10.1.1.2 (GigabitEthernet0/0) is up: new adjacency", "HEALTHY"),
    ("hostname contains up", "Dec  6 10:00:01 core-up-01 1234: %BGP-5-ADJCHANGE: neighbor 10.0.0.2 Down BGP Notification sent", "ISSUES FOUND"),
    ("vrf name contains up", T + "%BGP-5-ADJCHANGE: neighbor 10.0.0.2 vpn vrf INET-UP Down BGP Notification sent", "ISSUES FOUND"),
    ("other device's up does not recover", "Dec  6 10:00:01 sw1 101: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down\n"
     "Dec  6 10:00:05 sw2 202: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to up", "ISSUES FOUND"),
    ("3 devices down once each is not a flap", "\n".join(
        "Dec  6 10:00:0%d 10.1.1.%d 10%d: %%LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to %s" % (t, d, t, st)
        for t, st in ((1, "down"), (9, "up")) for d in (1, 2, 3)), "HEALTHY"),
    ("subinterface up does not recover parent", T + "%LINEPROTO-5-UPDOWN: Line protocol on Interface Port-channel1.100, changed state to down\n"
     + T + "%LINEPROTO-5-UPDOWN: Line protocol on Interface Port-channel1, changed state to up", "ISSUES FOUND"),
    ("admin shutdown", T + "%LINK-5-CHANGED: Interface GigabitEthernet1/0/9, changed state to administratively down\n"
     + T + "%LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet1/0/9, changed state to down", "HEALTHY"),
    ("SFP DOM alarm sev5", T + "%SFF8472-5-THRESHOLD_VIOLATION: Te1/1/1: Rx power low alarm; Operating value: -40.0 dBm", "ISSUES FOUND"),
    ("EC unbundle sev5", T + "%EC-5-UNBUNDLE: Interface Gi1/0/1 left the port-channel Port-channel1", "ISSUES FOUND"),
    ("PoE deny sev5", T + "%ILPOWER-5-ILPOWER_POWER_DENY: Interface Gi1/0/3: inline power denied", "ISSUES FOUND"),
    ("VRRP master sev6", T + "%VRRP-6-STATECHANGE: Vl10 Grp 1 state Backup -> Master", "ISSUES FOUND"),
    ("STP consistency restored", T + "%SPANTREE-2-UNBLOCK_CONSIST_PORT: Unblocking GigabitEthernet1/0/1 on VLAN0010. Port consistency restored.", "HEALTHY"),
    ("privcfg encrypt", T + "%SYS-2-PRIVCFG_ENCRYPT_SUCCESS: Successfully encrypted private config file", "HEALTHY"),
    ("SPAN dest port", "GigabitEthernet1/0/48 is up, line protocol is down (monitoring)", "HEALTHY"),
    ("Po notconnect", "Port-channel1 is down, line protocol is down (notconnect)", "ISSUES FOUND"),
    ("dialer recovers", T + "%LINK-3-UPDOWN: Interface Dialer1, changed state to down\n" + T + "%LINK-3-UPDOWN: Interface Dialer1, changed state to up", "HEALTHY"),
    ("bgp ipv6 wrapped", "2001:DB8:0:12::2\n                4        65002       0       0        1    0    0 never    Active", "ISSUES FOUND"),
    ("bgp asdot", "10.0.0.6        4     65000.10       0       0        1    0    0 never    Idle", "ISSUES FOUND"),
    ("bgp dynamic nbr", "*10.0.0.9       4        65009       0       0        1    0    0 never    Active", "ISSUES FOUND"),
    ("ipv6 ospf nbr", "2.2.2.2           1   EXSTART/DR      00:00:33    6               GigabitEthernet0/0/1", "ISSUES FOUND"),
    ("DOM table low alarm", "Te1/1/1      35.2       3.29      6.5      -2.1     -40.0 --", "ISSUES FOUND"),
    ("DOM table normal", "Te1/1/1      35.2       3.29      6.5      -2.1     -3.0", "NO INPUT"),
    ("status connected only", "Gi1/0/1                      connected    10         a-full a-1000 10/100/1000BaseTX", "HEALTHY"),
    ("status a-half", "Gi1/0/2                      connected    10         a-half  a-100 10/100/1000BaseTX", "ISSUES FOUND"),
    ("aaa up only", "     State: current UP, duration 9000s, previous duration 0s", "HEALTHY"),
    ("stp dispute", "Gi1/0/1             Desg BLK 4         128.1    P2p Dispute", "ISSUES FOUND"),
]
for name, text, want in REGRESSION:
    got = verify.analyze(text)
    assert got["verdict"] == want, (name, want, verify.render(got))

# Multi-OS fixtures: each issues file must be flagged, each normal file must stay HEALTHY.
MULTI_OS = {"nxos": "NX-OS", "wlc9800": "Catalyst 9800", "aireos": "AireOS", "iosxr": "IOS XR", "cbs": "Cisco Business"}
for stem, plat in MULTI_OS.items():
    bad, good = load(stem + "_issues.log"), load(stem + "_normal.log")
    assert bad["verdict"] == "ISSUES FOUND", (stem, verify.render(bad))
    assert good["verdict"] == "HEALTHY", (stem, verify.render(good))
    assert any(plat in p for p in bad["platforms"]) and any(plat in p for p in good["platforms"]), (stem, bad["platforms"])

r = load("nxos_issues.log")
assert any(f["interface"] == "Ethernet1/5" and f["source"] == "flap-detector" for f in r["findings"])
assert has(r, "L2", "error-disabled") and has(r, "L2", "Peer status") and has(r, "L2", "Type-2")
assert has(r, "L1", "環境") and has(r, "L3", "OSPF")
r = load("wlc9800_issues.log")
assert has(r, "L4", "CAPWAP") and any(f["source"] == "client-auth" for f in issues(r))
r = load("aireos_issues.log")
assert has(r, "L4", "DTLS") and has(r, "L1", "regulatory") and has(r, "L7", "authorization")
r = load("iosxr_issues.log")
assert has(r, "L1", "link down") and has(r, "L3", "BGP") and len(issues(r, "L2")) == 1
r = load("cbs_issues.log")
assert any(f["interface"] == "gi1/0/8" and f["source"] == "flap-detector" for f in r["findings"])

# Non-UTF-8 stdin and a missing file must not crash or collide with exit 1.
import subprocess  # noqa: E402
script = os.path.join(HERE, "..", "scripts", "verify.py")
p = subprocess.run([sys.executable, "-I", script], input=b"desc \xa4\xa4\xa4\xe5\n", capture_output=True)
assert p.returncode == 2, p
p = subprocess.run([sys.executable, "-I", script, "/nonexistent/file.txt"], capture_output=True)
assert p.returncode == 2 and b"Traceback" not in p.stderr, p

print("ALL TESTS PASSED")
