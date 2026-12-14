"""Self-test for verify.py. Run: python3 -I tests/test_verify.py (from the skill folder or anywhere)."""
import json
import os
import re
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
    ("status row described as auto", "Gi1/0/1   auto               connected    10         a-full a-1000 10/100/1000BaseTX", "HEALTHY"),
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

# Multi-OS regressions found by the independent adversarial review (synthetic inputs).
MULTI_OS_REGRESS = {
    "c07_vlan_down_up.log": "HEALTHY",                     # CBS "Vlan 1" pairs down/up
    "c08_copy_trap.log": "HEALTHY",                        # CBS %COPY-W-TRAP success is info
    "n15_rfc3339_prefix.log": "HEALTHY",                   # ISO-8601 relay timestamp is not a hostname
    "n19_vpc_domainid_mismatch.txt": "ISSUES FOUND",       # "peer is alive, but domain IDs do not match"
    "n21_show_int_suspended_nested.txt": "ISSUES FOUND",   # nested "(suspended(no LACP PDUs))"
    "w10_ra_trace_rejoin_other_instance.log": "HEALTHY",   # RA trace prefix is not a hostname
    "w11_ra_dot1x_10_two_wncd.log": "ISSUES FOUND",        # 10 clients across two wncd instances
    "w13_5clients_dot1x_plus_sessmgr.log": "HEALTHY",      # 5 clients x (DOT1X + SESSION_MGR) = 5 clients
    "w14_one_client_10_retries.log": "HEALTHY",            # one client retrying is not systemic
    "p02_ios_with_text_pct.log": "HEALTHY",
    "n17_vpc_syslog_peerlink_restore.log": "HEALTHY",     # keepalive RECV_FAIL then RECV_SUCCESS
    "a03_aireos_join_ok.log": "HEALTHY",                  # AP_DEL then Join Response for the same AP
}
for name, want in MULTI_OS_REGRESS.items():
    r = load(os.path.join("multi_os_regress", name))
    assert r["verdict"] == want, (name, want, verify.render(r))
assert not any("Cisco Business" in p for p in load(os.path.join("multi_os_regress", "p02_ios_with_text_pct.log"))["platforms"])

# Rules corrected by the independent mnemonic review (N9K 10.6(2)F, Doc 119286, XR logging reference).
RULE_REGRESS = [
    ("nxos cfg change", "2026 Dec  7 10:00:00 N9K %ETHPORT-5-IF_DOWN_CFG_CHANGE: Interface Ethernet1/1 is down(Config change)", "HEALTHY"),
    ("nxos parent admin", "2026 Dec  7 10:00:00 N9K %ETHPORT-5-IF_DOWN_PARENT_ADMIN_DOWN: Interface Ethernet1/1.10 is down (Parent interface down)", "HEALTHY"),
    ("nxos link failure", "2026 Dec  7 10:00:00 N9K %ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/1 is down (Link failure)", "ISSUES FOUND"),
    ("nxos fan ok", "2026 Dec  7 10:00:00 N9K %PLATFORM-2-FAN_OK: Fan module 1 ok", "HEALTHY"),
    ("nxos temp ok", "2026 Dec  7 10:00:00 N9K %PLATFORM-2-MOD_TEMPOK: Module 1 temperature normal", "HEALTHY"),
    ("nxos ps found", "2026 Dec  7 10:00:00 N9K %PLATFORM-5-PS_FOUND: Power supply 1 found", "HEALTHY"),
    ("nxos ps fail", "2026 Dec  7 10:00:00 N9K %PLATFORM-2-PS_FAIL: Power supply 2 failed or shut down", "ISSUES FOUND"),
    ("stp dispute cleared", "2026 Dec  7 10:00:00 N9K %STP-2-DISPUTE_CLEARED: Dispute resolved for port Ethernet1/1 on VLAN0010.", "HEALTHY"),
    ("stp rootguard cfg", "2026 Dec  7 10:00:00 N9K %STP-2-ROOTGUARD_CONFIG_CHANGE: Root guard enabled on port Ethernet1/1.", "HEALTHY"),
    ("l2fm re-enable", "2026 Dec  7 10:00:00 N9K %L2FM-2-L2FM_MAC_FLAP_RE_ENABLE_LEARN: Re-enabling learning in vlan 10", "HEALTHY"),
    ("ospf 2way detail", "*Dec  7 10:00:00.000: %OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on Gi0/0 from INIT to 2WAY, 2-Way Received", "HEALTHY"),
    ("ospf down", "*Dec  7 10:00:00.000: %OSPF-5-ADJCHG: Process 1, Nbr 2.2.2.2 on Gi0/0 from FULL to DOWN, Neighbor Down: Dead timer expired", "ISSUES FOUND"),
    ("xr lineproto admin", "RP/0/RP0/CPU0:Jun 29 14:05:57.732 : ifmgr[176]: %PKT_INFRA-LINEPROTO-5-UPDOWN : Line protocol on Interface tunnel-te1, changed state to Administratively Down", "HEALTHY"),
    ("aireos go join", "%CAPWAP-3-ERRORLOG: Go join a capwap controller", "HEALTHY"),
    ("aireos cert", "*spamApTask0: Jun 28 11:52:06.536: Peer certificate verification failed 00:cc:fc:13:e5:e0", "ISSUES FOUND"),
    ("9800 dacl", "*Dec  7 10:00:00.000: %SESSION_MGR-5-FAIL: Chassis 1 R0/0: sessmgrd: Authorization failed or unapplied for client (0874.0277.1345) on Interface capwap_90800003 AuditSessionID 1 Failure Reason: ACL Failure", "ISSUES FOUND"),
]
for name, text, want in RULE_REGRESS:
    got = verify.analyze(text)
    assert got["verdict"] == want, (name, want, verify.render(got))

# Recovery pairing: port-channel member admin shutdown, AireOS AP rejoin, vPC peer-keepalive.
N = "2026 Dec  7 10:00:%02d N9K "
PC_DOWN = N % 0 + "%ETH_PORT_CHANNEL-5-PORT_DOWN: port-channel10: Ethernet1/7 is down"
ADMIN = N % 0 + "%ETHPORT-5-IF_DOWN_ADMIN_DOWN: Interface {if} is down (Administratively down)"
LINKFAIL = N % 0 + "%ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/7 is down (Link failure)"
KA = N % 30 + "%VPC-{sev}-PEER_KEEP_ALIVE_{dir}_{res}: In domain 10, vPC peer keep-alive {word}"
AP = "*spamApTask7: Dec 07 10:00:%02d.000: "
DTLS = AP % 0 + "%CAPWAP-3-DTLS_CLOSED_ERR: capwap_ac_sm.c:7095 {mac}: DTLS connection closed forAP 10:10:10:10 (5256)"
JOIN = AP % 30 + "{mac} Join Response sent to 10.10.10.10:5256"
MAC_A, MAC_B = "00:cc:fc:13:e5:e0", "00:cc:fc:13:e5:e1"
PAIRING = [
    ("member admin down after PORT_DOWN", [PC_DOWN, ADMIN.format(**{"if": "Ethernet1/7"})], "HEALTHY"),
    ("member admin down before PORT_DOWN", [ADMIN.format(**{"if": "Ethernet1/7"}), PC_DOWN], "HEALTHY"),
    ("member link failure", [PC_DOWN, LINKFAIL], "ISSUES FOUND"),
    ("other member admin down", [PC_DOWN, ADMIN.format(**{"if": "Ethernet1/8"})], "ISSUES FOUND"),
    ("keepalive fail only", [KA.format(sev=2, dir="RECV", res="FAIL", word="receive has failed")], "ISSUES FOUND"),
    ("keepalive recv fail, send ok", [KA.format(sev=2, dir="RECV", res="FAIL", word="receive has failed"),
                                      KA.format(sev=5, dir="SEND", res="SUCCESS", word="send is successful")], "ISSUES FOUND"),
    ("keepalive recovered", [KA.format(sev=2, dir="RECV", res="FAIL", word="receive has failed"),
                             KA.format(sev=5, dir="RECV", res="SUCCESS", word="receive is successful")], "HEALTHY"),
    ("aireos same AP rejoins", [DTLS.format(mac=MAC_A), JOIN.format(mac=MAC_A)], "HEALTHY"),
    ("aireos other AP joins", [DTLS.format(mac=MAC_A), JOIN.format(mac=MAC_B)], "ISSUES FOUND"),
    ("aireos join then fails", [JOIN.format(mac=MAC_A), DTLS.format(mac=MAC_A)], "ISSUES FOUND"),
]
for name, lines, want in PAIRING:
    got = verify.analyze("\n".join(lines))
    assert got["verdict"] == want, (name, want, verify.render(got))

# STP topology change: one is routine (info); >= TOPO_THRESHOLD on one interface/device is an issue.
TOPO = "*Dec  7 10:00:%02d.000: %%SPANTREE-5-TOPOTRAP: Topology Change Trap for vlan 10 on {if}"
TOPO_RELAY = "Dec  7 10:00:%02d {host} 101: *Dec  7 10:00:%02d.000: %%SPANTREE-5-TOPOTRAP: Topology Change Trap for vlan 10"
def topo(sec, ifn):
    return (TOPO % sec).format(**{"if": ifn})
TOPO_CASES = [
    ("single topo change", [topo(1, "GigabitEthernet1/0/1")], "HEALTHY"),
    ("two on one port", [topo(i, "GigabitEthernet1/0/1") for i in range(2)], "HEALTHY"),
    ("three on one port", [topo(i, "GigabitEthernet1/0/1") for i in range(3)], "ISSUES FOUND"),
    ("three spread over ports", [topo(1, "GigabitEthernet1/0/1"), topo(2, "GigabitEthernet1/0/2"),
                                 topo(3, "GigabitEthernet1/0/3")], "HEALTHY"),
    ("three, no interface, one device", [TOPO_RELAY % (i, i) for i in range(3)], "ISSUES FOUND"),
    ("no interface, three devices", [(TOPO_RELAY % (i, i)).format(host="sw%d" % i) for i in range(3)], "HEALTHY"),
]
for name, lines, want in TOPO_CASES:
    got = verify.analyze("\n".join(l.format(host="sw1") if "{host}" in l else l for l in lines))
    assert got["verdict"] == want, (name, want, verify.render(got))
    if want == "ISSUES FOUND":
        assert [f["source"] for f in issues(got)] == ["topo-detector"], (name, verify.render(got))

# NX-OS vPC and OSPF syslog, message text from the N9K System Messages Reference 10.6(2)F (VPC)
# and the N9K Routing Messages Reference 10.5(2)F (OSPF). Synthetic values, doc wording.
def nx(*msgs):
    return "\n".join("2026 Dec  7 10:00:%02d N9K-1 %s" % (i, m) for i, m in enumerate(msgs))
NX_DOC = [
    ("peer-link down", nx("%VPC-3-VPC_PEER_LINK_DOWN: VPC Peer-link is down"), "ISSUES FOUND"),
    ("peer-link down then up", nx("%VPC-3-VPC_PEER_LINK_DOWN: VPC Peer-link is down",
                                  "%VPC-5-VPC_PEER_LINK_UP: vPC Peer-link is up"), "HEALTHY"),
    ("susp all then peer-link up", nx("%VPC-2-VPC_SUSP_ALL_VPC: Peer-link going down, suspending all vPCs on secondary.",
                                      "%VPC-5-VPC_PEER_LINK_UP: vPC Peer-link is up"), "HEALTHY"),
    ("vpc down", nx("%VPC-5-VPC_DOWN: vPC 20 is down (Peer-link is down)"), "ISSUES FOUND"),
    ("vpc down then up", nx("%VPC-5-VPC_DOWN: vPC 20 is down (Peer-link is down)", "%VPC-5-VPC_UP: vPC 20 is up"), "HEALTHY"),
    ("vpc 20 down, vpc 21 up", nx("%VPC-5-VPC_DOWN: vPC 20 is down (Peer-link is down)", "%VPC-5-VPC_UP: vPC 21 is up"), "ISSUES FOUND"),
    ("peer vpc down then up", nx("%VPC-6-PEER_VPC_DOWN: Peer vPC 20 is down (vPC peer down)", "%VPC-6-PEER_VPC_UP: Peer vPC 20 is up"), "HEALTHY"),
    ("global consistency fixed", nx("%VPC-3-GLOBAL_CONSISTENCY_FAILED: In domain 10, global configuration is not consistent (STP Mode inconsistent)",
                                    "%VPC-5-GLOBAL_CONSISTENCY_SUCCESS: In domain 10, global configuration is consistent"), "HEALTHY"),
    ("global consistency failed", nx("%VPC-3-GLOBAL_CONSISTENCY_FAILED: In domain 10, global configuration is not consistent (STP Mode inconsistent)"), "ISSUES FOUND"),
    ("intf consistency fixed", nx("%VPC-3-INTF_CONSISTENCY_FAILED: In domain 10, VPC 20 configuration is not consistent (Compatibility check failed)",
                                  "%VPC-5-INTF_CONSISTENCY_SUCCESS: In domain 10, vPC 20 configuration is consistent"), "HEALTHY"),
    ("per-vlan fixed", nx("%VPC-4-VPC_PER_VLAN_CONSISTENCY_FAILED: Global consistency check for vPC failed for few vlans",
                          "%VPC-6-VPC_PER_VLAN_CONSISTENCY_PASSED: Global Consistency check for vPC passed for all vlans"), "HEALTHY"),
    ("orphan suspended", nx("%VPC-5-ORPHANPORT_SUSPEND: Orphan-port Ethernet1/9 is suspended"), "ISSUES FOUND"),
    ("orphan resumed", nx("%VPC-5-ORPHANPORT_SUSPEND: Orphan-port Ethernet1/9 is suspended",
                          "%VPC-5-ORPHANPORT_RESUME: Orphan-port Ethernet1/9 is removed from suspended"), "HEALTHY"),
    ("peer unreachable", nx("%VPC-3-PEER_UNREACHABLE: Remote Switch Unreachable"), "ISSUES FOUND"),
    ("role change only", nx("%VPC-4-VPC_ROLE_CHANGE: In domain 10, VPC role status has changed to Primary"), "HEALTHY"),
    ("keepalive status", nx("%VPC-5-PEER_KEEP_ALIVE_STATUS: In domain 10, peer keep-alive status changed to peer-alive"), "HEALTHY"),
    ("ospf nbrstate 2way", nx("%OSPF-5-NBRSTATE: Process 1, Nbr 10.1.1.2 on Ethernet1/3 from INIT to 2WAY, 2-Way received"), "HEALTHY"),
    ("ospf nbrstate down", nx("%OSPF-5-NBRSTATE: Process 1, Nbr 10.1.1.2 on Ethernet1/3 from FULL to DOWN, Dead timer expired"), "ISSUES FOUND"),
    ("ospf adjchange down then full", nx("%OSPF-5-ADJCHANGE: ospf-1 [7264] Nbr 10.1.1.2 on Ethernet1/3 went DOWN",
                                         "%OSPF-5-ADJCHANGE: ospf-1 [7264] Nbr 10.1.1.2 on Ethernet1/3 went FULL"), "HEALTHY"),
    ("ospf bfd down only", nx("%OSPF-5-BFD_DOWN: BFD state Down for 10.1.1.2 on Ethernet1/3 (area 0.0.0.0) BFD code 3"), "HEALTHY"),
]
for name, text, want in NX_DOC:
    got = verify.analyze(text)
    assert got["verdict"] == want, (name, want, verify.render(got))

# 9800 AP_JOIN_DISJOIN. Disjoined lines are verbatim from Cisco Doc 221705 and the Global Use AP deployment guide;
# the Joined line follows the same layout (Joined wording is community-sourced).
DOC_DL_OK = ("*Feb 1 17:07:00.720: %CAPWAPAC_SMGR_TRACE_MESSAGE-5-AP_JOIN_DISJOIN: Chassis 1 R0/0: wncd: AP Event: "
             "AP Name: AP-POD-2-2 Mac: 2c5a.0f40.6920 Session-IP: 172.16.4.33[5248] 172.16.4.26[5246] Disjoined Image Download Success")
DOC_DL_FAIL = ("*Feb 1 20:29:14.108: %CAPWAPAC_SMGR_TRACE_MESSAGE-5-AP_JOIN_DISJOIN: Chassis 1 R0/0: wncd: AP Event: "
               "AP Name: AP-9117 Mac: 0cd0.f897.ade0 Session-IP: 172.16.4.34[5248] 172.16.4.26[5246] Disjoined Image Download Failed")
DOC_RETX = ("*Oct 21 22:05:31.027: %CAPWAPAC_SMGR_TRACE_MESSAGE-5-AP_JOIN_DISJOIN: Chassis 1 R0/0: wncd: AP Event: "
            "AP Name: Wi-Fi7-AP-B2E0 Mac: c414.a26f.b2f0 Session-IP: 20.20.20.52[5272] 20.20.20.11[5246] Disjoined Max Retransmission to AP")
def joined(mac):
    return ("*Oct 21 22:07:00.000: %%CAPWAPAC_SMGR_TRACE_MESSAGE-5-AP_JOIN_DISJOIN: Chassis 1 R0/0: wncd: AP Event: "
            "AP Name: Wi-Fi7-AP-B2E0 Mac: %s Session-IP: 20.20.20.52[5272] 20.20.20.11[5246] Joined" % mac)
AP_DOC = [
    ("image download success", [DOC_DL_OK], "HEALTHY"),
    ("image download failed", [DOC_DL_FAIL], "ISSUES FOUND"),
    ("max retransmission", [DOC_RETX], "ISSUES FOUND"),
    ("max retransmission then joined", [DOC_RETX, joined("c414.a26f.b2f0")], "HEALTHY"),
    ("other AP joined", [DOC_RETX, joined("c414.a26f.b2f1")], "ISSUES FOUND"),
]
for name, lines, want in AP_DOC:
    got = verify.analyze("\n".join(lines))
    assert got["verdict"] == want, (name, want, verify.render(got))
# Verbatim from Doc 226195 (RA trace prefix) and FN63942 (no Mac field, no "Disjoined").
DOC_DTLS_CLOSE = ("2026/07/19 14:31:16.842250177 {wncd_x_R0-2}{2}: [errmsg] [16638]: (note): "
                  "%CAPWAPAC_SMGR_TRACE_MESSAGE-5-AP_JOIN_DISJOIN: R0/2: wncd: AP Event: AP Name: AP12 Mac: 889c.ad26.ea00 "
                  "Session-IP: 192.168.100.123[5272] 10.105.60.132[5246] Disjoined DTLS close alert from peer")
FN_DTLS_ERR = (".Jan  1 00:01:05.633: %CAPWAPAC_SMGR_TRACE_MESSAGE-5-AP_JOIN_DISJOIN: Chassis 1 R0/0: wncd: AP Event: "
               "AP Name: sangudla-3802I Session-IP:x.x.x.x[5272] CAPWAP DTLS session closed for AP, cause: DTLS handshake error")
r = verify.analyze(DOC_DTLS_CLOSE)
assert r["verdict"] == "ISSUES FOUND" and issues(r)[0]["object"] == "889c.ad26.ea00", verify.render(r)
assert verify.analyze("\n".join([DOC_DTLS_CLOSE, joined("889c.ad26.ea00")]))["verdict"] == "HEALTHY"
assert verify.analyze(FN_DTLS_ERR)["verdict"] == "ISSUES FOUND"
r = verify.analyze(DOC_RETX)
assert r["platforms"] == ["Catalyst 9800 WLC (IOS XE)"] and issues(r)[0]["object"] == "c414.a26f.b2f0", verify.render(r)
assert issues(verify.analyze(DOC_DL_FAIL))[0]["layer"] == "SYS"

# IOS XR and Cisco Business lines from Cisco docs (line-wrapped doc text joined to one line; the OSPF lines come from
# PDF slide text where "Nbr 10.x" lost its space in extraction, restored here).
XR_OSPF_EXSTART = ("RP/0/RP1/CPU0:Jan 23 14:16:20.446 : ospf[307]: %ROUTING-OSPF-5-ADJCHG : Process 66, Nbr 10.10.66.227 on "
                   "GigabitEthernet0/0/0/9.4000 in area 0 from EXSTART to DOWN, Neighbor Down: too many DBD retransmissions")
XR_OSPF_DEAD = ("RP/0/RP1/CPU0:Jan 23 14:20:00.985 : ospf[307]: %ROUTING-OSPF-5-ADJCHG : Process 66, Nbr 10.10.66.155 on "
                "GigabitEthernet0/1/0/8 in area 0 from FULL to DOWN, Neighbor Down: dead timer expired")
XR_OSPF_FULL = ("RP/0/RP1/CPU0:Jan 23 14:21:00.000 : ospf[307]: %ROUTING-OSPF-5-ADJCHG : Process 66, Nbr 10.10.66.155 on "
                "GigabitEthernet0/1/0/8 in area 0 from LOADING to FULL, Loading Done")
XR_BGP_UP = ("RP/0/0/CPU0:Jan 28 22:01:36.356 : bgp[1056]: %ROUTING-BGP-5-ADJCHANGE : neighbor 10.10.10.4 Up "
             "(VRF: default) (AS: 4) WARNING: Graceful Maintenance is Active")
XR_BGP_MAXPFX = ("%ROUTING-BGP-5-ADJCHANGE_DETAIL : neighbor 10.10.10.10 Down - BGP Notification received, maximum number "
                 "of prefixes reached (VRF: default; AFI/SAFI: 1/1, 1/128, 2/4, 2/128, 1/133, 2/133) (AS: 65000)")
XR_LOGIN_FAIL = ("RP/0/RP0/CPU0:Jul 18 14:36:39.789 UTC: exec[65957]: %SECURITY-LOGIN-4-AUTHEN_FAILED : Failed authentication "
                 "attempt by user lab  from 'console' on 'con0_RP0_CPU0'")
XR_SSH_FAIL = ("RP/0/RP0/CPU0:Jul 18 14:38:17.596 UTC: SSHD_[66072]: %SECURITY-SSHD-4-INFO_FAILURE : Failed authentication "
               "attempt by user lab  from '192.168.122.1' on 'vty0")
# synthetic: same layout as XR_BGP_UP with a Down reason
XR_BGP_DOWN = "RP/0/0/CPU0:Jan 28 22:00:00.000 : bgp[1056]: %ROUTING-BGP-5-ADJCHANGE : neighbor 10.10.10.4 Down - Hold timer expired (VRF: default) (AS: 4)"
XR_DOC = [
    ("xr ospf exstart down", [XR_OSPF_EXSTART], "ISSUES FOUND"),
    ("xr ospf dead then full", [XR_OSPF_DEAD, XR_OSPF_FULL], "HEALTHY"),
    ("xr bgp up", [XR_BGP_UP], "HEALTHY"),
    ("xr bgp down then up", [XR_BGP_DOWN, XR_BGP_UP], "HEALTHY"),
    ("xr bgp max prefix", [XR_BGP_MAXPFX], "ISSUES FOUND"),
    ("xr login failed", [XR_LOGIN_FAIL], "ISSUES FOUND"),
    ("xr ssh failed", [XR_SSH_FAIL], "ISSUES FOUND"),
]
for name, lines, want in XR_DOC:
    got = verify.analyze("\n".join(lines))
    assert got["verdict"] == want, (name, want, verify.render(got))
assert issues(verify.analyze(XR_OSPF_EXSTART))[0]["object"] == "10.10.66.227"
assert "登入失敗" in issues(verify.analyze(XR_LOGIN_FAIL))[0]["cause"]
assert "SSH 登入失敗" in issues(verify.analyze(XR_SSH_FAIL))[0]["cause"]

# Cisco Business letter severity (Catalyst 1300 Administration Guide): first letter, Emergency = F.
for letter, sev in zip("FACEWNID", range(8)):
    r = verify.analyze("01-Jan-2010 05:29:46 :%%TEST-%s-Probe: gi1/0/1" % letter)
    f = r["findings"][0]
    assert f["severity"] == sev and f["source"] == "%%TEST-%s-Probe" % letter, (letter, f)
assert verify.analyze("01-Jan-2010 05:29:46 :%INIT-I-InitCompleted: Initialization task is completed")["verdict"] != "ISSUES FOUND"

# IOS / IOS XE ILPOWER, EtherChannel and NTP, message text from the Catalyst System Message Guide IOS 15.2(7)Ex
# (EC- prefix) and IOS XE 17.5.x (ETC- prefix, NTP). Doc wording with [chars]/[dec] filled in; values synthetic.
def ios(*msgs):
    return "\n".join("Dec  7 10:00:%02d: %s" % (i, m) for i, m in enumerate(msgs))
DENY = "%ILPOWER-5-ILPOWER_POWER_DENY: Interface Gi1/0/3: inline power denied. Reason: insufficient power"
GRANTED = "%ILPOWER-5-POWER_GRANTED: Interface Gi1/0/3: Power granted"
NOTMET = "%ETC-5-MINLINKS_NOTMET: Port-channel Po1 is down bundled ports 1 doesn't meet min-links"
UNREACH = "%NTP-4-PEERUNREACH: Peer 10.1.1.1 is unreachable"
IOS_DOC = [
    ("poe deny", ios(DENY), "ISSUES FOUND"),
    ("poe deny then granted", ios(DENY, GRANTED), "HEALTHY"),
    ("poe deny, other port granted", ios(DENY, GRANTED.replace("1/0/3", "1/0/4")), "ISSUES FOUND"),
    ("poe invalid class", ios("%ILPOWER-5-INVALID_IEEE_CLASS: Interface Gi1/0/3: has detected invalid IEEE class: 7 device. Power denied"), "ISSUES FOUND"),
    ("poe spare pair short", ios("%ILPOWER-5-DET_SHORT_SPARE_PAIR: Interface Gi1/0/3: spare pair short detected"), "ISSUES FOUND"),
    ("poe routine", ios("%ILPOWER-7-DETECT: Interface Gi1/0/3: Power Device detected: IEEE PD", GRANTED,
                        "%ILPOWER-5-IEEE_DISCONNECT: Interface Gi1/0/3: PD removed"), "HEALTHY"),
    ("ec unbundle (IOS)", ios("%EC-5-UNBUNDLE: Interface Gi1/0/1 left the port-channel Port-channel1"), "ISSUES FOUND"),
    ("etc unbundle then bundle (XE)", ios("%ETC-5-UNBUNDLE: Interface Gi1/0/1 left the port-channel Port-channel1",
                                          "%ETC-5-BUNDLE: Interface Gi1/0/1 joined port-channel Port-channel1"), "HEALTHY"),
    ("ec dontbndl", ios("%EC-5-DONTBNDL: Gi1/0/1 suspended: incompatible remote port with Gi1/0/2"), "ISSUES FOUND"),
    ("ec protocol mismatch", ios("%EC-5-ERRPROT: Channel protocol mismatch for interface Gi1/0/1 in group 1: "
                                 "the interface can not be added to the channel group"), "ISSUES FOUND"),
    ("min-links not met", ios(NOTMET), "ISSUES FOUND"),
    ("min-links met again", ios(NOTMET, "%ETC-5-MINLINKS_MET: Port-channel Po1 is up as its bundled ports 2 meets min-links"), "HEALTHY"),
    ("port-channel admin down", ios("%EC-5-PORTDOWN: Shutting down Gi1/0/2 as its port-channel is admin-down"), "HEALTHY"),
    ("ec compatible", ios("%EC-5-COMPATIBLE: Gi1/0/1 is compatible with port-channel members"), "HEALTHY"),
    ("ntp peer unreachable", ios(UNREACH), "ISSUES FOUND"),
    ("ntp peer reachable again", ios(UNREACH, "%NTP-6-PEERREACH: Peer 10.1.1.1 is reachable"), "HEALTHY"),
    ("ntp other peer reachable", ios(UNREACH, "%NTP-6-PEERREACH: Peer 10.1.1.2 is reachable"), "ISSUES FOUND"),
    ("ntp unsync then peersync", ios("%NTP-4-UNSYNC: NTP sync is lost", "%NTP-5-PEERSYNC: NTP synced to peer 10.1.1.1"), "HEALTHY"),
    ("ntp unsync", ios("%NTP-4-UNSYNC: NTP sync is lost"), "ISSUES FOUND"),
    ("ntp restart", ios("%NTP-6-RESTART: NTP process starts"), "HEALTHY"),
]
for name, text, want in IOS_DOC:
    got = verify.analyze(text)
    assert got["verdict"] == want, (name, want, verify.render(got))
assert issues(verify.analyze(ios(UNREACH)))[0]["object"] == "10.1.1.1"
# IOS XR SYNC_LOSS layout from Cisco Community posts (no Cisco doc lists it): sev 5 but still a sync loss.
r = verify.analyze("RP/0/RSP0/CPU0:Dec  7 10:00:00.000 : ntpd[262]: %IP-IP_NTP-5-SYNC_LOSS : Synchronization lost : "
                   "10.1.1.1 : System clock selection failed")
assert r["verdict"] == "ISSUES FOUND" and "(community)" in issues(r)[0]["cause"] and "IOS XR" in r["platforms"], verify.render(r)
assert "(community)" not in "".join(f["cause"] for f in verify.analyze(ios(DENY, NOTMET, UNREACH))["findings"])

# show output copied verbatim from Cisco docs (fixtures/doc_show/): N9K Doc 216239 (show interface, counters errors,
# Stomped CRC); Cisco 8000 System Management CR, IPv4 ACL config guide and IP Addresses CR (show ipv4/ipv6 interface brief).
def doc(name):
    return load(os.path.join("doc_show", name))
def causes(r, status="issue"):
    return sorted((f["interface"], f["cause"].split(" ")[0]) for f in r["findings"] if f["status"] == status)

r = doc("n9k_216239_show_int_crc.txt")
assert r["platforms"] == ["NX-OS"] and r["verdict"] == "ISSUES FOUND", verify.render(r)
assert causes(r) == [("Ethernet1/1", "CRC"), ("Ethernet1/1", "giants"), ("Ethernet1/1", "input")], causes(r)
r = doc("n9k_216239_show_int_stomped.txt")  # every CRC is stomped: upstream problem, not this port
assert [f["source"] for f in issues(r)] == ["Stomped CRC"], verify.render(r)
assert causes(r, "info") == [("Ethernet1/1", "CRC"), ("Ethernet1/1", "input")], causes(r, "info")
r = doc("n9k_216239_counters_errors_crc.txt")
assert causes(r) == [("Eth1/1", "Align-Err"), ("Eth1/1", "FCS-Err"), ("Eth1/1", "Rcv-Err")], causes(r)
r = doc("n9k_216239_counters_errors_stomped.txt")
assert [f["source"] for f in issues(r)] == ["Stomped CRC"] and len(causes(r, "info")) == 3, verify.render(r)
# synthetic: only part of the CRC is stomped, so local CRC remains an issue
part = open(os.path.join(HERE, "fixtures", "doc_show", "n9k_216239_show_int_stomped.txt")).read() \
    .replace("1832838019 Stomped CRC", "1000 Stomped CRC")
assert ("Ethernet1/1", "CRC") in causes(verify.analyze(part))
# synthetic: NX-OS TX errors and discards, IOS output errors
r = verify.analyze("Ethernet1/2 is up\n    0 input with dribble  5 input discard\n"
                   "    3 output error  0 collision  0 deferred  0 late collision\n"
                   "    0 lost carrier  0 no carrier  0 babble  9 output discard")
assert causes(r) == [("Ethernet1/2", "input"), ("Ethernet1/2", "output"), ("Ethernet1/2", "output")], causes(r)
r = verify.analyze("GigabitEthernet1/0/1 is up, line protocol is up (connected)\n"
                   "     4 output errors, 0 collisions, 1 interface resets")
assert causes(r) == [("GigabitEthernet1/0/1", "output")], causes(r)
# synthetic: IOS counters (not errors) table must not be read as errors
assert verify.analyze("Port   InOctets  InUcastPkts\nGi1/0/1   12345   100")["verdict"] == "NO INPUT"
# counters errors from N9K Interfaces CG 10.4 (all 5 tables, "--" for SQETest-Err), IOS Doc 12027, C9K Doc 225617
r = doc("n9k_104_counters_errors_full.txt")
assert r["verdict"] == "HEALTHY" and len(by := [f for f in r["findings"] if f["status"] == "ok"]) == 5, verify.render(r)
assert any("Giants" in f["cause"] for f in by)  # the row with "--" is still read
for name in ("ios_12027_counters_errors_if.txt", "c9k_225617_counters_errors.txt"):
    r = doc(name)
    assert r["verdict"] == "HEALTHY" and r["findings"] and not issues(r), (name, verify.render(r))
r = doc("ios_12027_counters_errors.txt")
assert r["issue_count"] == 12 and causes(r, "ok") == [("Fa7/47", "Align-Err/FCS-Err/Xmit-Err/Rcv-Err/UnderSize/OutDiscards"),
                                                      ("Fa8/7", "Align-Err/FCS-Err/Xmit-Err/Rcv-Err/UnderSize/OutDiscards")]
od = [f for f in issues(r) if f["cause"].startswith("OutDiscards")]
assert len(od) == 6 and all(f["layer"] == "L1/QoS" and "壅塞" in f["cause"] for f in od), verify.render(r)
assert [f["layer"] for f in issues(r) if f["interface"] == "Fa8/3"] == ["L1", "L1"]  # Align-Err / Rcv-Err: cabling

r = doc("xr_8k_sysmgmt_ipv4_brief.txt")  # 4 columns, no Vrf-Name
assert r["platforms"] == ["IOS XR"] and r["verdict"] == "HEALTHY" and len(r["findings"]) == 3, verify.render(r)
r = doc("xr_8k_acl_ipv4_brief_vrf.txt")  # Vrf-Name column, "HundredGigE 0/0/0/0" with a space
assert r["platforms"] == ["IOS XR"] and [f["interface"] for f in r["findings"]] == ["HundredGigE0/0/0/0", "HundredGigE0/0/0/1"]
r = doc("xr_8k_ipv6_brief_linklocal.txt")
assert len(issues(r)) == 8 and all(f["cause"] == "Down/Down" for f in issues(r)), verify.render(r)
assert {f["source"] for f in r["findings"]} == {"show ipv6 interface brief"}
assert sorted(f["interface"] for f in r["findings"] if f["cause"] == "Shutdown") == ["Bundle-Ether10", "Bundle-Ether1905"]

# NX-OS brief layouts from Cisco docs: Nexus 5500 Interfaces CR (show interface brief, status err-disabled),
# N9K Doc 218333 (show ip interface brief), Nexus 6000 Unicast Routing CR (show ip interface).
def by_status(r):
    return {st: sorted(f["interface"] for f in r["findings"] if f["status"] == st) for st in ("ok", "info", "issue")}
r = doc("n5500_cr_show_int_brief_full.txt")
b = by_status(r)
assert r["platforms"] == ["NX-OS"] and r["verdict"] == "HEALTHY", verify.render(r)
assert {"Po10", "Po4000", "mgmt0", "Eth1/1", "Eth2/5"} <= set(b["ok"]) and "Vlan1" in b["info"], b
assert len(r["findings"]) == 46 + 2 + 1 + 1, len(r["findings"])  # every Ethernet, Po, mgmt0 and SVI row
r = doc("n5500_cr_show_int_brief_fex.txt")
b = by_status(r)
assert b["issue"] == ["Eth1/5.2"] and issues(r)[0]["layer"] == "L3", verify.render(r)
assert {"Po100", "mgmt0", "Vlan1", "Vlan100", "Lo10", "Eth1/19", "Eth100/1/15"} <= set(b["ok"]), b
r = doc("n9k_101_fund_show_int_brief.txt")  # N9K 10.1 Fundamentals CG: tab-separated, "routed" mode, "auto(D)"
b = by_status(r)
assert r["platforms"] == ["NX-OS"] and r["verdict"] == "HEALTHY", verify.render(r)
assert b["ok"] == ["Eth1/1", "Eth1/3"] and len(b["info"]) == 8 and "Eth1/10" in b["info"], b
r = doc("n5500_cr_show_int_status_errdis.txt")
assert r["platforms"] == ["NX-OS"] and len(issues(r, "L2")) == 19 and "BPDUGuard" in issues(r)[0]["cause"], verify.render(r)
r = doc("n9k_218333_show_ip_int_brief.txt")
assert r["platforms"] == ["NX-OS"] and by_status(r)["ok"] == ["Vlan10"], verify.render(r)
r = doc("n6k_cr_show_ip_int.txt")
assert [(f["interface"], f["layer"], f["source"]) for f in issues(r)] == [("Ethernet1/5", "L1", "show ip interface")]
# synthetic rows in the same layouts: SVI down for a non-admin reason, mgmt0 down, loopback shutdown
r = verify.analyze("Port   VRF          Status IP Address                              Speed    MTU\n"
                   "mgmt0  --           down   192.168.10.37                           auto     1500\n"
                   "Interface Secondary VLAN(Type)                    Status Reason\n"
                   "Vlan20    --                                      down   VLAN/BD is down\n"
                   "Interface     Status     Description\n"
                   "Lo1           down       --")
assert by_status(r) == {"ok": [], "info": ["Lo1"], "issue": ["Vlan20", "mgmt0"]}, by_status(r)

# Audit fixes: an all-up IOS ip brief is HEALTHY (was NO INPUT); a description containing a status word must not
# override the Status column; IOS XR admin down ("line protocol is administratively down") is read.
r = verify.analyze("Interface              IP-Address      OK? Method Status                Protocol\n"
                   "GigabitEthernet0/0     10.0.0.1        YES manual up                    up")
assert r["verdict"] == "HEALTHY" and by_status(r)["ok"] == ["GigabitEthernet0/0"], verify.render(r)
r = verify.analyze("Port      Name               Status       Vlan       Duplex  Speed Type\n"
                   "Gi1/0/5   was err-disabled   connected    1          a-full a-1000 10/100/1000BaseTX\n"
                   "Gi1/0/6   srv connected      notconnect   1            auto   auto 10/100/1000BaseTX\n"
                   "Gi1/0/7   uplink             err-disabled 1            auto   auto 10/100/1000BaseTX")
assert by_status(r) == {"ok": ["Gi1/0/5"], "info": ["Gi1/0/6"], "issue": ["Gi1/0/7"]}, by_status(r)
r = verify.analyze("HundredGigE0/0/0/1 is administratively down, line protocol is administratively down")
assert by_status(r)["info"] == ["HundredGigE0/0/0/1"] and r["verdict"] == "HEALTHY", verify.render(r)

# Second audit: EIGRP resync (graceful restart / soft reset) is not a neighbor down; drops and discards from
# show interface get the same congestion advice as the counters errors table, CRC keeps the cabling advice.
r = verify.analyze("R1 %DUAL-5-NBRCHANGE: EIGRP-IPv4 100: Neighbor 10.1.1.2 (GigabitEthernet0/1) is resync: "
                   "peer graceful-restart")
assert r["verdict"] == "HEALTHY" and r["findings"][0]["status"] == "info", verify.render(r)
r = verify.analyze("GigabitEthernet1/0/1 is up, line protocol is up (connected)\n"
                   "  Input queue: 0/2000/0/0 (size/max/drops/flushes); Total output drops: 1234\n"
                   "     85 input errors, 85 CRC, 0 frame, 0 overrun, 0 ignored\n"
                   "Ethernet1/2 is up\n    0 lost carrier  0 no carrier  0 babble  9 output discard")
adv = {f["cause"].split(" ")[0]: ("壅塞" in f["cause"], f["layer"]) for f in issues(r)}
assert adv == {"output": (True, "L1/QoS"), "input": (False, "L1"), "CRC": (False, "L1")}, adv

# Port-channel member events must stay linear: 20000 used to take ~11 s (O(n^2) rescan), now ~0.4 s.
import time  # noqa: E402
pc = "\n".join("SW1 %%ETH_PORT_CHANNEL-5-PORT_DOWN: port-channel1: Ethernet1/%d is down" % (i % 48 + 1)
               for i in range(20000)) + "\nSW1 %ETHPORT-5-IF_DOWN_ADMIN_DOWN: Interface Ethernet1/1 is down (Administratively down)"
t0 = time.time()
r = verify.analyze(pc)
assert time.time() - t0 < 5, "pcmember resolution is slow again: %.1f s" % (time.time() - t0)
assert sum(f["status"] == "info" and f["object"] == "Ethernet1/1" for f in r["findings"]) == 418, verify.render(r)[:500]

# Real-device lines that used to be missed, found by comparing against the parsed ground truth of
# networktocode/ntc-templates (Apache-2.0) test data; short excerpts, interface names and descriptions changed.
r = verify.analyze(
    "GigabitEthernet0/0 is reset, line protocol is down (notconnect)\n"                       # IOS show interfaces
    "Gi1/0/7   Trunk Example      suspended    trunk      a-full a-1000 1000BaseSX SFP\n"      # IOS status: LACP member
    "Gi1/0/19  No Description     notconnect:    1         a-full  a-100 10/100/1000BaseTX\n"  # IOS stack, trailing colon
    "Gi1/0/20  No Description     connected:     1         a-full  a-100 10/100/1000BaseTX\n"
    "Po10          --                 noOperMem 1         auto    auto    --\n"              # NX-OS status
    "Ethernet0/0.100            unassigned      YES NVRAM  deleted               down\n"      # IOS ip brief
    "Eth2         --                 linkFlapErr        linkFlapErrDisabled\n"               # NX-OS status err-disabled
    "Eth3         --                 err-disabled       Error disabled\n")
got = {f["object"]: (f["status"], f["layer"]) for f in r["findings"]}
assert got == {"GigabitEthernet0/0": ("issue", "L1"), "Gi1/0/7": ("issue", "L2"), "Gi1/0/19": ("info", "L1"),
               "Gi1/0/20": ("ok", "L1"), "Po10": ("issue", "L2"), "Ethernet0/0.100": ("info", "L3"),
               "Eth2": ("issue", "L2"), "Eth3": ("issue", "L2")}, verify.render(r)
r = verify.analyze("Interface                      IP-Address      Status          Protocol Vrf-Name\n"
                   "BVI10                          192.0.2.1       Up              Up       red\n")   # IOS XR BVI
assert [(f["object"], f["status"]) for f in r["findings"]] == [("BVI10", "ok")], verify.render(r)

# C9300 show tech (real device, names changed): show history all repeats the syslog, so the same timestamped
# line counts once; RSA weak-key and Stealthwatch messages are info (community); etherchannel summary rows.
mf = "Dec  7 03:57:48.519: %SW_MATM-4-MACFLAP_NOTIF: Host 0200.5e00.0001 in vlan 20 is flapping between port Po21 and port Te1/1/8"
r = verify.analyze("\n".join([mf, "CMD: 'show version' 11:21:26 GMT Mon Dec 7 2026", mf]))
assert r["issue_count"] == 1, verify.render(r)
# MAC hex "fa16" (e.g. OpenStack fa16.3e..) is not FastEthernet fa16: the real interface is reported.
r = verify.analyze(mf.replace("0200.5e00.0001", "fa16.3e00.0001") + "\n"
                   "Dec  7 03:58:00.000: %SESSION_MGR-5-FAIL: Switch 1 R0/0: sessmgrd: Authorization failed or unapplied "
                   "for client (0200.fa16.0002) on Interface Gi1/0/5 AuditSessionID 0A0000000000000000000001\n")
assert [f["interface"] for f in r["findings"]] == ["Po21", "Gi1/0/5"], verify.render(r)
r = verify.analyze("%LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down\n" * 2)
assert r["issue_count"] == 2, verify.render(r)  # no timestamp: may be two events, keep both
r = verify.analyze(
    "Dec  6 06:17:04.181: %CRYPTO_ENGINE-4-CSDL_COMPLIANCE_RSA_WEAK_KEYS: RSA keypair SW1 is in violation of Cisco security compliance guidelines\n"
    "Dec  7 02:08:39.684: %IOSXE-3-PLATFORM: Switch 1 R0/0: fed: Stealthwatch Cloud is not initialized.Please configure to use this CLI\n")
assert r["verdict"] == "HEALTHY" and all("(community)" in f["cause"] for f in r["findings"]), verify.render(r)
r = verify.analyze("21     Po21(SU)        LACP        Te1/1/3(P)      Te1/1/4(P)\n"
                   "22     Po22(SD)         -\n"
                   "23     Po23(SU)        LACP        Gi1/0/1(P)      Gi1/0/2(s)\n"
                   "                                   Gi1/0/4(I)\n"
                   "1     Po1(SU)     Eth      LACP      Eth1/1(P)    Eth1/2(D)\n")      # NX-OS show port-channel summary
assert [(f["object"], f["status"]) for f in r["findings"]] == [
    ("Po21", "ok"), ("Po22", "info"), ("Po23", "issue"), ("Po1", "issue")], verify.render(r)
assert "Gi1/0/2 suspended" in r["findings"][2]["cause"] and "Gi1/0/4 stand-alone" in r["findings"][2]["cause"]

# Six real show techs (C9300/C9400/C9500, 9800-CL; names and addresses changed). show cdp neighbors detail
# carries the neighbors' banners: they must not set the platform.
r = verify.analyze("Cisco IOS XE Software, Version 17.12.04\n"
                   "Platform: cisco C9800-CL,  Capabilities: Router IGMP\n"
                   " description Lab-C9800-Uplink\n"
                   "Cisco Nexus Operating System (NX-OS) Software, Version 6.0(2)A7(2)\n"
                   "Primary Cisco Controller Name                   : WLC_A\n"
                   "Product Name: Cisco Controller  Product Version: 7.0.220.0\n")
assert r["platforms"] == ["IOS XE"], r["platforms"]
assert "Catalyst 9800 WLC (IOS XE)" in verify.analyze("cisco C9800-CL (VXE) processor (revision VXE) with 28749389K")["platforms"]
r = verify.analyze(
    "07/20/2026 13:15:41 %IOSXE-2-DIAGNOSTICS_FAILED :  >254 LAST  Diagnostics Thermal failed\n"
    "01/06/2026 09:13:34 %IOSXE-2-TRANSCEIVER_INSERTED :  186  : LAST :  Transceiver module inserted in TenGigabitEthernet1/3/0/8\n"
    "Mar 16 13:51:00 TPE: %PKI-3-CRL_FETCH_FAIL: CRL fetch for trustpoint DNAC-CA failed\n"
    "Dec  4 13:49:20.794 CST: %AAA-3-BADSERVERTYPEERROR: Cannot process accounting server type tacacs+ (UNKNOWN)\n"
    "Dec  4 13:39:09.966 CST: %APMGR_TRACE_MESSAGE-3-WLC_EXEC_MSG: Chassis 1 R0/0: wncd: % Error: 0200.5e00.0a01  PMK propagation (Bulk) failed to destination 0200.5e00.0a02\n"
    "Dec  4 13:37:22.100 CST: %SWPORT-4-MAC_CONFLICT: Chassis 1 F0: cpp_cp_svr: Dynamic mac 0200.5E00.0002 from GigabitEthernet2 conflict with WlClient\n")
got = [(f["status"], f["layer"]) for f in r["findings"]]
assert got == [("issue", "L1"), ("info", "L1"), ("info", "L7"), ("issue", "L7"), ("issue", "L2"), ("issue", "L2")], got
assert r["findings"][0]["cause"].startswith("OBFL 歷史紀錄（07/20/2026"), r["findings"][0]["cause"]
q = "Dec  4 13:4%d:00.000 CST: %%CAPWAPAC_SMGR_TRACE_MESSAGE-4-AP_MSG_THRESHOLD: Chassis 1 R0/0: wncd: Warning : Mac: 0200.5e00.0a01 Session-IP: 10.0.0.5[5256] 10.0.0.1[5246] Capwap messages are queued for %s"
r = verify.analyze(q % (1, "longer than 3 seconds, turning on client throttling") + "\n" + q % (2, "less than 1 seconds, turning off client throttling"))
assert [f["status"] for f in r["findings"]] == ["recovered", "ok"], verify.render(r)
r = verify.analyze("Port-channel22 is down, line protocol is down (notconnect)\n22     Po22(SD)         -\n")
assert [f["status"] for f in r["findings"]] == ["info", "info"], verify.render(r)  # no member: unused, not a fault
# A down Po with members is judged once, by show etherchannel summary (it names the members); show interfaces
# alone still reports it, and an err-disabled Po stays its own problem.
PO23 = "Port-channel23 is down, line protocol is down (notconnect)\n"
EC23 = "23     Po23(SD)        LACP        Gi1/0/5(D)      Gi1/0/6(D)\n"
r = verify.analyze(PO23 + EC23)
assert [(f["source"], f["status"]) for f in r["findings"]] == [
    ("show interfaces", "info"), ("show etherchannel summary", "issue")] and r["issue_count"] == 1, verify.render(r)
assert "Gi1/0/5 down" in r["findings"][1]["cause"] and "etherchannel" in r["findings"][0]["cause"], r
assert verify.analyze(PO23)["issue_count"] == 1
r = verify.analyze("Port-channel23 is down, line protocol is down (err-disabled)\n" + EC23)
assert r["issue_count"] == 2, verify.render(r)

# 9800 messages left UNKNOWN on a real 9800-CL show tech, now classified (17.18 System Message Guide, Docs 218395,
# 221756, 220277, 222539, CSCwc67885; values made up). DOT11_LOG CLIENT_DOT11_ERROR stays UNKNOWN: the 26.1.x guide only says "Error in [chars]".
w = "Dec  4 13:%02d:00.000 CST: %%%s: Chassis 1 R0/0: wncd: %s"
r = verify.analyze("\n".join([
    w % (1, "CLIENT_EXCLUSION_SERVER-5-ADD_TO_EXCLUSIONLIST_REASON_DYNAMIC", "Client MAC: 0200.5e00.0001 was added to exclusion list associated with AP Name:AP-01, BSSID:MAC: 0200.5e00.0a01, reason:Wrong PSK"),
    w % (2, "CLIENT_ORCH_LOG-5-ADD_TO_EXCLUSIONLIST_REASON", "Client MAC: 0200.5e00.0002 with IP: 192.0.2.20 was added to exclusion list, legit Client MAC: 0200.5e00.0003, IP: 192.0.2.20, reason: IP address theft"),
    w % (3, "CLIENT_ORCH_LOG-6-CLIENT_ADDED_TO_RUN_STATE", "Username entry (u1) joined with ssid (CORP) for device with MAC: 0200.5e00.0001 on channel (132)"),
    w % (4, "CLOUDM_ONBOARDING_DRAGONFLY-3-CLOUDM_ONBOARDING_HTTPCON_ERROR", "cloud token request failed with HTTP connection error: unknown."),
    w % (5, "CLOUDM_ONBOARDING_DRAGONFLY-6-CLOUDM_ONBOARDING_SUCCESS", "Successfully received access token response"),
    w % (6, "IOSXE_EWLC_LICENSE-2-MSGDEVICENOTREG", "Unregistered 9800-CL can only be used in lab."),
    w % (7, "STACKMGR-6-KA_MISSED", "Keepalive missed for 2 times for Chassis 2"),
    w % (8, "PLATFORM-4-ELEMENT_WARNING", "2/RP/0: limited space - copy files out of flash: directory. flash: value 86% (9719 MB) exceeds warning level 70% (7893 MB)."),
    w % (9, "PUNT_INJECT-5-DROP_PUNT_CAUSE", "punt policer drops packets, cause: subnet-bcast (0x3c) from Vlan2000 src ip: 192.0.2.10"),
    w % (10, "DMI-5-AUTH_PASSED", "User 'admin' authenticated successfully from 192.0.2.10:9219  for netconf over ssh."),
    w % (11, "CW_LIC-5-AP_AIR_STATE", "AP with mac address 0200.5e00.0a01 has moved to AIR state"),
    "Dec  4 13:12:00.000 CST: %SYS-6-LOGOUT: User admin has exited tty session 1(192.0.2.10)",
    w % (13, "DTLS-3-REPLAY_ERROR_DTLS", "DTLS anti-replay error, src_port: 5256, dst_port: 5246")]))
got = [(f["status"], f["layer"]) for f in r["findings"]]
assert got == [("issue", "L2"), ("issue", "L2"), ("info", "L2"), ("recovered", "L7"), ("ok", "L7"), ("issue", "SYS"),
               ("issue", "SYS"), ("issue", "SYS"), ("info", "L3"), ("ok", "L7"), ("info", "SYS"), ("info", "L7"),
               ("info", "L4")], got
assert "theft" in r["findings"][1]["cause"] and "Wrong PSK" in r["findings"][0]["cause"]

# Severity 5-6 messages that are faults (IOS XE 26.1.x System Message Guide): each alone must not read as HEALTHY.
with open(os.path.join(HERE, "fixtures", "adversarial", "113_smg26_low_sev_faults.txt"), encoding="utf-8") as fh:
    low = fh.read()
r = verify.analyze(low)
assert [(f["status"], f["layer"]) for f in r["findings"]] == [
    ("issue", "L2"), ("recovered", "SYS"), ("issue", "SYS"), ("ok", "SYS"), ("issue", "L2"), ("issue", "L7"),
    ("issue", "L7"), ("ok", "L7"), ("issue", "SYS")], verify.render(r)
assert "MAC theft" in r["findings"][0]["cause"] and r["findings"][4]["interface"] == "GigabitEthernet1/0/5"
for line, f in zip(low.splitlines(), r["findings"]):
    assert f["status"] == "ok" or verify.analyze(line)["verdict"] == "ISSUES FOUND", line

# OBFL failures keep the verdict (a fault is logged once and may still be live); the cause gives the age vs. the
# capture time (show clock, else the newest OBFL entry).
ob = "%s 10:00:00 %%IOSXE-2-DIAGNOSTICS_FAILED: R0/0: Diagnostics failed on module 1"
r = verify.analyze("\n".join(["*11:21:26.123 TPE Mon Dec 7 2026", ob % "03/01/2024", ob % "11/30/2026"]))
assert r["issue_count"] == 2 and [f["cause"].count("距擷取時間 %s 天" % d) for f, d in zip(r["findings"], (1011, 7))] == [1, 1], verify.render(r)
r = verify.analyze("\n".join([ob % "03/01/2024", ob % "11/30/2026"]))  # no show clock: newest OBFL is the reference
assert "距擷取時間 1004 天" in r["findings"][0]["cause"] and "距擷取時間 0 天" in r["findings"][1]["cause"], verify.render(r)
r = verify.analyze(ob % "13/45/2026")  # bad date: no crash, no age
assert r["issue_count"] == 1 and "距擷取時間" not in r["findings"][0]["cause"], verify.render(r)
# Every "next" command shown to users is read-only: no debug / config / clear / reload / shutdown.
bad = [c for r in verify.SYSLOG_RULES for c in r[6]
       if re.match(r"(debug|config|conf|clear|reload|shutdown|no |test )", c)]
assert not bad, bad

# Text report: OBFL goes in its own section after the layers; a live issue still sets the lowest layer.
link = "Dec  7 03:00:00.000: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down"
out = verify.render(verify.analyze("\n".join([ob % "03/01/2024", link])))
assert out.index("## L1 Physical") < out.index("## OBFL 歷史紀錄") < out.index("VERDICT"), out
assert "DIAGNOSTICS" not in out[:out.index("## OBFL")] and "最低的異常層開始處理：L1 Physical" in out, out
out = verify.render(verify.analyze(ob % "03/01/2024"))
assert "VERDICT: ISSUES FOUND" in out and "異常只出現在 OBFL 歷史紀錄" in out and "最低的異常層" not in out, out

# C9300 show tech: a memory-map hex address contains "C9800" and must not flag a 9800 WLC; a real model still does.
r = verify.analyze("Cisco IOS XE Software, Version 17.09.05\n"
                   " 0x73FAF6C98000  0x73FAF6C986D7        1752  IData  R/W    libred_app_comm.so_data\n")
assert r["platforms"] == ["IOS XE"], r["platforms"]
assert "Catalyst 9800 WLC (IOS XE)" in verify.analyze("cisco C9800-40-K9 (X86) processor")["platforms"]

# Text report groups repeated events; JSON keeps every finding plus a groups summary.
bpdu = "Dec  7 03:%02d:%02d.000: %%SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port %s with BPDU Guard enabled. Disabling port."
r = verify.analyze("\n".join(bpdu % (i // 60, i % 60, "GigabitEthernet1/0/1") for i in range(50)))
assert len(r["findings"]) == 50 and r["issue_count"] == 50
assert [(g["object"], g["count"]) for g in r["groups"]] == [("GigabitEthernet1/0/1", 50)], r["groups"]
out = verify.render(r)
assert "(x50)" in out and "first: Dec  7 03:00:00" in out and "last:  Dec  7 03:00:49" in out, out
assert out.count("next:") == len(r["findings"][0]["next"]) and "VERDICT: ISSUES FOUND (50 issue(s))" in out, out
n = verify.MAX_GROUPS + 5
r = verify.analyze("\n".join(bpdu % (0, 0, "GigabitEthernet1/0/%d" % i) for i in range(1, n + 1)))
out = verify.render(r)
assert len(r["groups"]) == n and out.count("[FAIL]") == verify.MAX_GROUPS and "另有 5 組（5 筆）未列出" in out, out
assert "evidence:" in out and "(x" not in out, out  # single findings print as before

# --since: window ends at the newest timestamp in the input, not the wall clock.
def since(text, window="24h"):
    r = verify.analyze(text, verify.duration(window))
    return sorted(f["object"] for f in r["findings"]), r["since_skipped"]
up = "%%LINK-3-UPDOWN: Interface %s, changed state to down"
for old, new in [("Dec  5 03:00:00.519 CST: ", "Dec  7 03:57:48.519 CST: "),   # IOS XE with time zone
                 ("*Mar  1 00:01:02.345: ", "*Mar  2 01:01:02.345: "),           # clock never set
                 ("2026 Dec  5 03:00:00 sw1 ", "2026 Dec  7 03:57:48 sw1 "),     # NX-OS, year in front
                 ("12/05/2026 03:00:00 ", "12/07/2026 03:57:48 "),               # OBFL
                 ("000012: Dec  5 03:00:00: ", "000013: Dec  7 03:57:48: ")]:    # sequence number in front
    got = since(old + up % "Gi1/0/1" + "\n" + new + up % "Gi1/0/2")
    assert got == (["Gi1/0/2"], 1), (old, got)
assert since("Dec  6 04:00:00: " + up % "Gi1/0/1" + "\nDec  7 03:00:00: " + up % "Gi1/0/2") == (["Gi1/0/1", "Gi1/0/2"], 0)
assert since("Dec  6 04:00:00: " + up % "Gi1/0/1" + "\nDec  7 03:00:00: " + up % "Gi1/0/2", "90m") == (["Gi1/0/2"], 1)
# Dec -> Jan rollover: Jan is the newer year; a lone Mar next to Dec is an older event, not next year.
assert since("Dec 31 23:30:00: " + up % "Gi1/0/1" + "\nJan  1 00:10:00: " + up % "Gi1/0/2" + "\nDec 29 00:00:00: " + up % "Gi1/0/3") \
    == (["Gi1/0/1", "Gi1/0/2"], 1)
assert since("Mar 12 10:00:00: " + up % "Gi1/0/1" + "\nDec  7 03:00:00: " + up % "Gi1/0/2") == (["Gi1/0/2"], 1)
# No timestamp and show output are always kept.
got = since("Dec  1 00:00:00: " + up % "Gi1/0/1" + "\nDec  7 00:00:00: " + up % "Gi1/0/2" + "\n" + up % "Gi1/0/3"
            + "\nGigabitEthernet1/0/4 is up, line protocol is up (connected)")
assert got == (["Gi1/0/2", "Gi1/0/3", "GigabitEthernet1/0/4"], 1), got
assert "since_skipped" not in verify.analyze(up % "Gi1/0/1")
assert "--since: 略過 1 行" in verify.render(verify.analyze("Dec  1 00:00:00: " + up % "Gi1/0/1" + "\nDec  7 00:00:00: " + up % "Gi1/0/2", verify.duration("1d")))
for bad in ("24", "1w", "h", "-1h"):
    try:
        verify.duration(bad)
        raise AssertionError(bad)
    except verify.argparse.ArgumentTypeError:
        pass

# Adversarial inputs (fixtures/adversarial/, written to break the parser across all OSes) against a snapshot of
# verdict, platforms and each finding's status/layer/source/interface (cause wording is left out on purpose).
# After an intended change: UPDATE_SNAPSHOT=1 python3 -I tests/test_verify.py, then review the snapshot diff.
ADV = os.path.join(HERE, "fixtures", "adversarial")
SNAP = os.path.join(HERE, "fixtures", "adversarial_snapshot.txt")
def snapshot_line(name):
    with open(os.path.join(ADV, name), encoding="utf-8") as fh:
        r = verify.analyze(fh.read())
    rows = ["%s %s %s %s" % (f["status"], f["layer"], f["source"], f["interface"] or "-") for f in r["findings"]]
    return "\n".join(["== %s | %s (%d) | %s" % (name, r["verdict"], r["issue_count"], ", ".join(r["platforms"]) or "unknown")]
                     + ["   " + x for x in rows])
snap = "\n".join(snapshot_line(n) for n in sorted(os.listdir(ADV))) + "\n"
if os.environ.get("UPDATE_SNAPSHOT"):
    with open(SNAP, "w", encoding="utf-8") as fh:
        fh.write(snap)
with open(SNAP, encoding="utf-8") as fh:
    want = fh.read()
if snap != want:
    import difflib  # noqa: E402
    sys.exit("adversarial snapshot changed:\n" + "".join(list(difflib.unified_diff(
        want.splitlines(True), snap.splitlines(True), "snapshot", "now"))[:80]))

# Health commands: show environment / processes cpu / switch / power inline / diagnostic result.
r = load("health_issues.txt")
got = sorted({(f["source"].replace("show ", ""), f["object"], f["cause"].split("：")[0] if "environment" not in f["source"]
               else f["cause"]) for f in issues(r)})
assert got == sorted([
    ("environment", "Switch 1 FAN 2", "風扇：FAULTY"), ("environment", "", "溫度狀態：YELLOW"),
    ("environment", "PSU 1A", "電源：No Input Power"), ("environment", "PSU 2A", "電源：OK，Sys Pwr Good / PoE Pwr Bad"),
    ("environment", "Temp: Inlet (Switch1-R0)", "感測器：Minor"),
    ("environment", "PS2", "電源：faulty"), ("environment", "PS3", "電源：active，風扇 fail"),
    ("environment", "FM1", "風扇：fail"), ("environment", "", "Fantray：fail"), ("environment", "", "環境告警數：Major = 2"),
    ("processes cpu", "", "CPU 5 秒 99%、5 分鐘平均 97%"),
    ("switch", "Switch 2", "Stack member 狀態 Removed"), ("switch", "Switch 3", "Stack member 狀態 V-Mismatch"),
    ("power inline", "Gi1/0/2", "PoE 狀態 faulty"), ("power inline", "Gi1/0/3", "PoE 狀態 power-deny"),
    ("diagnostic result", "switch 1 module 1", "診斷結果 MINOR ERROR"),
    ("diagnostic result", "switch 1 module 1", "診斷項目 TestGoldPktLoopback 失敗"),
    ("diagnostic result", "switch 1 module 1", "診斷項目 TestThermal 失敗")]), got
assert r["unparsed"] == [], r["unparsed"]
r = load("health_normal.txt")
assert r["verdict"] == "HEALTHY" and r["unparsed"] == [], verify.render(r)
assert sum("Ready" in f["cause"] for f in r["findings"]) == 3, "show chassis ends with an IP"
assert any(f["status"] == "info" and "尖峰" in f["cause"] for f in r["findings"])

# NTP / HSRP / EIGRP / trunk / AP summary.
r = load("health2_issues.txt")
got = sorted({(f["source"].replace("show ", ""), f["object"], f["cause"].split("：")[0].split("（")[0]) for f in issues(r)})
assert got == sorted([
    ("ntp associations", "192.0.2.10", "NTP server 無回應"), ("ntp associations", "192.0.2.11", "NTP falseticker"),
    ("ntp associations", "", "沒有 sys.peer"), ("ntp status", "", "NTP 未同步"),
    ("standby", "Vl10 group 10", "HSRP Active，但沒有 Standby router"), ("standby", "Vl20 group 20", "HSRP Init"),
    ("standby", "Vlan40 group 40", "HSRP Active，但沒有 Standby router"),
    ("ip eigrp neighbors", "10.1.2.2", "EIGRP 鄰居不回 ACK"),
    ("interfaces trunk", "Gi1/0/2", "Trunk 狀態 other"), ("interfaces trunk", "Po1", "Trunk 上 allowed 的 VLAN 都不存在或未啟用"),
    ("ap summary", "AP-LAB-02", "AP 狀態 Downloading"), ("wireless stats ap join summary", "AP-LAB-04", "AP Not Joined，最後失敗 Join")]), got
nj = [f for f in issues(r) if f["object"] == "AP-LAB-04"][0]
assert "DTLS close alert from peer" in nj["cause"] and "show wireless stats ap mac 0011.2233.5504 join detailed" in nj["next"], nj
info = " | ".join(f["cause"] for f in r["findings"] if f["status"] == "info")
for needle in ("reach 17", "uptime 00:03:05", "沒有 VLAN 在 forwarding", "已 join 的 AP：3 台", "有 join 紀錄的 AP：4 台"):
    assert needle in info, needle
assert r["unparsed"] == [], r["unparsed"]
r = load("health2_normal.txt")
assert r["verdict"] == "HEALTHY" and r["unparsed"] == [], verify.render(r)
assert any("Listen" in f["cause"] and f["status"] == "info" for f in r["findings"])
r = verify.analyze("SW1#show vrrp\nVlan10 - Group 10\n  State is Master\n")
assert not r["findings"] and r["unparsed"] == ["show vrrp"], "VRRP blocks are not HSRP"
assert not verify.analyze("WLC#show ap image\nNumber of APs: 3\n")["findings"], "AP count belongs to show ap summary"
# a trunk table row must not be read by the other table parsers, and NTP without a table header is not judged
assert not verify.analyze("Gi1/0/1     on               802.1q         other         1\n")["findings"]

# Commands whose output gave no finding are named, so HEALTHY is not read as "everything was checked".
IFUP = "GigabitEthernet1/0/1 is up, line protocol is up (connected)\n"
for text, want in [
    ("SW1#show interfaces\n" + IFUP + "SW1#show vrrp brief\nVl10  10  100  3609  Y  Init\n", ["show vrrp brief"]),
    ("SW1#show ntp status\nClock is unsynchronized\n", []),                    # parsed since health parsers part 2
    ("------------------ show vrf ------------------\n\nx\n------------------ show interfaces ------------------\n" + IFUP, ["show vrf"]),
    ("show standby brief\nVl10  10  100 P Init\n", ["show standby brief"]),
    ("RP/0/RP0/CPU0:R1#show bfd session\nx\n(Cisco Controller) >show ap summary\nx\n", ["show bfd session", "show ap summary"]),
    ("SW1#sh ntp stat\nx\nSW1#sh ntp stat\nx\n", ["sh ntp stat"]),               # abbreviated, listed once
    ("SW1#show logging\n%SYS-5-CONFIG_I: Configured from console\nSW1#show running-config\nhostname SW1\n", []),
    ("SW1#show interfaces\n" + IFUP, []), ("SW1#show spanning-tree\nVLAN0001\n", []),  # silent when healthy
    ("Switch#   Role    Mac Address     Priority Version  State\n", []),           # table header, not a prompt
]:
    got = verify.analyze(text)["unparsed"]
    assert got == want, (text, got)
out = verify.render(verify.analyze("SW1#show interfaces\n" + IFUP + "SW1#show ntp status\nx\n"))
assert "VERDICT: HEALTHY" in out and "未判讀：1 個指令" in out and "show ntp status" in out, out
assert "未判讀" not in verify.render(verify.analyze("SW1#show interfaces\n" + IFUP))
out = verify.render(verify.analyze("".join("SW1#show platform p%d\nx\n" % i for i in range(20)) + "SW1#show ntp status\nx\n"))
assert "未判讀：21 個指令" in out and "需人工檢視：show ntp status" in out and "完整清單" in out, out

# Several devices: each is judged on its own output only.
PO_DOWN = "Port-channel1 is down, line protocol is down (notconnect)\n"
sw1 = "SW1#show interfaces\n" + PO_DOWN + "SW1#show etherchannel summary\n1      Po1(SD)         LACP\n"
sw2 = "SW2#show interfaces\n" + PO_DOWN
assert verify.analyze(sw1 + sw2)["issue_count"] == 0, "the bug: SW1's empty Po1 hid SW2's down Po1"
r = verify.analyze_all([("", sw1 + sw2)])
assert [(d["device"], d["issue_count"]) for d in r["devices"]] == [("SW1", 0), ("SW2", 1)], r
assert r["verdict"] == "ISSUES FOUND" and r["issue_count"] == 1
DOWN = "*Mar  1 00:0%d:00: %%LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down\n"
three = "".join("SW%d#show logging\n" % i + DOWN % i for i in range(1, 4))
assert any(f["source"] == "flap-detector" for f in verify.analyze(three)["findings"])
r = verify.analyze_all([("", three)])
assert len(r["devices"]) == 3 and not any(f["source"] == "flap-detector" for d in r["devices"] for f in d["findings"])
# one device: exactly the single-device result, whatever the prompt form
same = "SW1#show interfaces\n" + IFUP + "SW1(config)#do show ip interface brief\nSW1#terminal length 0\n"
assert verify.analyze_all([("", same)]) == verify.analyze(same)
assert "devices" not in verify.analyze_all([("a", sw2), ("b", sw2.replace("SW2#", "SW2(config)#"))]), "same host"
xr = "RP/0/RP0/CPU0:R1#show logging\nx\nRP/0/RSP1/CPU0:R1#show version\nx\n"
assert "devices" not in verify.analyze_all([("", xr)]), "XR node prefix is not the hostname"
r = verify.analyze_all([("a", "Switch#show interfaces\n" + IFUP), ("b", "Switch#show interfaces\n" + IFUP)])
assert [d["device"] for d in r["devices"]] == ["Switch", "Switch (2)"], "factory hostname: two devices"
# output with no prompt and no hostname line names no device: alone or with one named device it is that device
po22 = ("a", "Port-channel22 is down, line protocol is down (notconnect)\n"), ("b", "22     Po22(SD)        LACP\n")
r = verify.analyze_all(list(po22))
assert "devices" not in r and r == verify.analyze("\n".join(t for _, t in po22)) and r["issue_count"] == 0, r
DN = "%LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down\n"
r = verify.analyze_all([("log1", DN * 2), ("log2", DN * 2)])
assert "devices" not in r and any(f["source"] == "flap-detector" for f in r["findings"]), "two logs of one switch"
assert "devices" not in verify.analyze_all([("core1", IFUP), ("core2", "hostname EDGE7\n" + IFUP)])
r = verify.analyze_all([("x", IFUP), ("a", "hostname EDGE7\n" + IFUP), ("b", "SW9#show interfaces\n" + IFUP), ("y", IFUP)])
assert [d["device"] for d in r["devices"]] == ["EDGE7", "SW9", "未辨識設備（x、y）"], [d["device"] for d in r["devices"]]
# a synthetic multi-host fixture: per device, the same issues as one joined run (no cross-device state in it)
key = lambda f: (f["source"], f["status"], f["cause"], f["object"], f["interface"])
with open(os.path.join(HERE, "fixtures", "health_issues.txt"), encoding="utf-8") as fh:
    t = fh.read()
r = verify.analyze_all([("", t)])
assert len(r["devices"]) == 2 and sorted(key(f) for d in r["devices"] for f in d["findings"] if f["status"] == "issue") \
    == sorted(key(f) for f in verify.analyze(t)["findings"] if f["status"] == "issue")
out = verify.render(verify.analyze_all([("", sw1 + sw2)]))
assert len(re.findall(r"^VERDICT: ", out, re.M)) == 1 and out.count("VERDICT: ") == 1, out
assert out.endswith("VERDICT: ISSUES FOUND (1 issue(s), 2 devices)") and "設備：SW2" in out, out

# --baseline: error counters are cumulative, so the after capture is judged on what changed since the baseline.
def caps(host, crc, log=""):
    """IOS show interfaces for Gi1/0/1..n with the given CRC values (None: interface not in the capture)."""
    out = []
    for i, c in enumerate(crc, 1):
        if c is not None:
            out += ["%s#show interfaces GigabitEthernet1/0/%d" % (host, i),
                    "GigabitEthernet1/0/%d is up, line protocol is up (connected)" % i,
                    "     %d input errors, %d CRC, 0 frame, 0 overrun, 0 ignored" % (c, c)]
    return "\n".join(out + ([log] if log else []))
def cmp(before, after):
    return verify.compare(verify.analyze_all([("a", after)]), verify.analyze_all([("b", before)]))
def crc_status(r, ifn):
    return {f["status"] for f in r["findings"] if f.get("counter") == "CRC" and f["interface"] == ifn}
LINK = "Dec  7 10:00:00: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/9, changed state to down"
LINK2 = "Dec  8 09:00:00: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/8, changed state to down"
r = cmp(caps("SW1", [10, 0, 7, None, 3], LINK), caps("SW1", [10, 5, 4, 2, 0], LINK + "\n" + LINK2))
assert crc_status(r, "GigabitEthernet1/0/1") == {"ok"}                      # unchanged
assert crc_status(r, "GigabitEthernet1/0/2") == {"issue"}                   # 0 -> 5, interface was covered
assert crc_status(r, "GigabitEthernet1/0/3") == {"issue"}                   # 7 -> 4: cleared, then new errors
assert crc_status(r, "GigabitEthernet1/0/4") == {"issue"}                   # not in the baseline
causes_ = " ".join(f["cause"] for f in r["findings"])
assert "基準 0 → 現在 5（+5）" in causes_ and "比基準 7 少" in causes_ and "無法比較" in causes_, causes_
old = [f for f in r["findings"] if "1/0/9" in f["interface"] and f["source"].startswith("%LINK")]
new = [f for f in r["findings"] if "1/0/8" in f["interface"] and f["source"].startswith("%LINK")]
assert old[0]["status"] == "info" and new[0]["status"] == "issue", (old, new)  # same log line in the baseline is old
b = r["baseline"]
assert [f["object"] for f in b["resolved"]] == ["GigabitEthernet1/0/5"] * 2, b   # CRC and input errors back to 0
assert (b["counters_flat"], b["counters_up"], b["counters_uncompared"]) == (2, 4, 2), b
assert [f["object"] for f in b["new"]] == ["GigabitEthernet1/0/8"], b["new"]
assert "## 與基準比較" in verify.render(r)
# Without the baseline, every non-zero counter is an issue; with an unchanged one the verdict is HEALTHY.
assert verify.analyze_all([("a", caps("SW1", [10]))])["verdict"] == "ISSUES FOUND"
assert cmp(caps("SW1", [10]), caps("SW1", [10]))["verdict"] == "HEALTHY"
# A port that flapped before the fix: the same down/up lines still in the buffer are old, so no flapping.
FLAP = "\n".join("Dec  7 10:0%d:0%d: %%LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to %s" % (i, j, st)
                 for i in range(3) for j, st in enumerate(("down", "up")))
assert any(f["source"] == "flap-detector" for f in verify.analyze(FLAP)["findings"])
r = cmp(FLAP, FLAP)
assert r["verdict"] == "HEALTHY" and not any(f["source"] == "flap-detector" for f in r["findings"]), r
r = cmp(FLAP, FLAP + "\n" + FLAP.replace("Dec  7", "Dec  8"))  # flapped again after the fix
assert ["down 3 次" in f["cause"] for f in r["findings"] if f["source"] == "flap-detector"] == [True], r
# Two devices: matched by name; one improved, one did not; a device only in the baseline is named.
r = cmp(caps("SW1", [10]) + "\n" + caps("SW2", [10]) + "\n" + caps("SW3", [1]),
        caps("SW1", [10]) + "\n" + caps("SW2", [12]))
assert [(d["device"], d["verdict"]) for d in r["devices"]] == [("SW1", "HEALTHY"), ("SW2", "ISSUES FOUND")], r
assert r["verdict"] == "ISSUES FOUND" and r["issue_count"] == 2 and r["baseline_only"] == ["SW3"], r
r = cmp(caps("SW1", [1]) + "\n" + caps("SW2", [1]), caps("SW1", [1]) + "\n" + caps("SW9", [1]))
assert r["devices"][1]["baseline"] == {"missing": True} and r["devices"][1]["verdict"] == "ISSUES FOUND", r

# device_info: from show version only; a neighbor's version in show cdp neighbors detail does not count.
SHOWVER = ("Cisco IOS XE Software, Version 17.15.06\n"
           "cisco C9300-24T (X86) processor with 1336440K/6147K bytes of memory.\n")
CDP = "Version :\nCisco IOS Software [Dublin], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.12.4, RELEASE\n"
assert verify.device_info(SHOWVER + CDP) == ("C9300-24T", "17.15.06")
assert verify.device_info(CDP) == ("", "")
assert verify.device_info(CDP + SHOWVER) == ("C9300-24T", "17.15.06")  # a neighbor's version printed first
assert verify.device_info("  NXOS: version 10.4(3)\n  cisco Nexus9000 C93180YC-FX Chassis\n") == \
    ("Nexus9000 C93180YC-FX", "10.4(3)")

# --report: Markdown for the customer, one row per device, caveats kept, table cells escaped.
md = verify.render_report(cmp(caps("SW1", [10]) + "\n" + caps("SW2", [1]),
                              caps("SW1", [10]) + "\n" + caps("SW2", [3]) + "\n" + SHOWVER))
assert md.startswith("# 網路設備巡檢報告") and "| SW1 | 未提供 | 未提供 | 正常（已判讀部分） | 0 | 0 |" in md, md
assert "| SW2 | C9300-24T | 17.15.06 | 需處理 | 1 | 2 |" in md and "### 與基準比較" in md, md
assert "GigabitEthernet1/0/1（input errors：基準 1 → 現在 3（+2），仍在增加、CRC：基準 1 → 現在 3（+2），仍在增加）" in md, md
assert "累計值" not in md  # a baseline was given
md = verify.render_report(verify.analyze_all([("a", caps("SW1", [10]) + "\n" + "Dec  7 10:00:00: %SYS-2-MALLOCFAIL: a|b")]))
assert "累計值" in md and "未判讀：" not in md and verify._md("a|b") == "a\\|b", md
# The same problem at many places is one row: APs, MACFLAP ports, Port-channels, and every error counter.
r = load("report_merge.txt")
r["device"] = "LAB-SW1"
md = verify.render_report(r)
rows = [l for l in md.splitlines() if re.match(r"\| L\d", l)]
assert len(rows) == 5 and "| LAB-SW1 | C9300-24T | 17.15.06 | 需處理 | 5 |" in md, md
assert "| Po31（Gi1/0/12 down）、Po32（Gi1/0/14 down） | 2 | Port-channel 部分成員未 bundle | `show etherchannel <介面> detail`" in md, md
assert "GigabitEthernet1/0/7（input errors 12、CRC 9）、GigabitEthernet1/0/8（input errors 4、CRC 4） | 2 個介面" in md, md
assert "`show interfaces <介面> counters errors`" in md and "clear counters，" not in md, md
assert "| Gi1/0/1、Gi1/0/3 | 2 |" in md and "0000.5e00.5301、0000.5e00.5302、0000.5e00.5303 | 4 |" in md, md
# Engineer-only tags stay in the rules (CI review) but not in the customer report; OBFL date said once.
assert not re.search(r"community|經驗值|（）|，）|；）", md), md
assert "- 07/20/2026：硬體診斷失敗" in md and "用下列指令" not in md, md
assert verify._plain("a（CBS，community 佐證）") == "a（CBS）" and verify._plain("x（經驗值）；y (community)") == "x；y"
# DHCP snooping (fixtures/dhcp_snooping.log): one line per mnemonic, each with its own cause, none in UNKNOWN.
# Message text from real Catalyst 9000 logs, or Doc 217055 for the sev 4 lines; MACs synthetic.
want = [("issue", "rogue DHCP"), ("issue", "option 82"), ("info", "chaddr"), ("info", "binding"),
        ("issue", "err-disable"), ("issue", "err-disable"), ("issue", "database"), ("info", "severity 6")]
got = load("dhcp_snooping.log")["findings"]
assert len(got) == len(want), got
for f, (status, word) in zip(got, want):
    assert (f["layer"], f["status"]) == ("L2", status) and word in f["cause"], f
# Fixes that loosen snooping are named with their risk, never as a bare command to run.
assert all("先確認" in f["cause"] for f in got[:2]) and not any("ip dhcp snooping information option" in f["cause"] for f in got)

# Non-UTF-8 stdin and a missing file must not crash or collide with exit 1.
import subprocess  # noqa: E402
script = os.path.join(HERE, "..", "scripts", "verify.py")
p = subprocess.run([sys.executable, "-I", script], input=b"desc \xa4\xa4\xa4\xe5\n", capture_output=True)
assert p.returncode == 2, p
import tempfile  # noqa: E402
with tempfile.TemporaryDirectory() as d:
    paths = []
    for name, text in (("a.log", sw1), ("b.log", sw2)):
        paths.append(os.path.join(d, name))
        with open(paths[-1], "w", encoding="utf-8") as fh:
            fh.write(text)
    p = subprocess.run([sys.executable, "-I", script] + paths, capture_output=True, text=True)
    assert p.returncode == 1 and len(re.findall(r"^VERDICT: ", p.stdout, re.M)) == 1, p
    p = subprocess.run([sys.executable, "-I", script, "--json"] + paths, capture_output=True, text=True)
    assert [d["device"] for d in json.loads(p.stdout)["devices"]] == ["SW1", "SW2"], p.stdout
    with open(paths[0], "w", encoding="utf-8") as fh:
        fh.write(caps("SW1", [10]))
    p = subprocess.run([sys.executable, "-I", script, paths[0], "--baseline", paths[0]], capture_output=True, text=True)
    assert p.returncode == 0 and "與基準相同" in p.stdout, p                  # unchanged counter: HEALTHY
    p = subprocess.run([sys.executable, "-I", script, "--report", paths[0]], capture_output=True, text=True)
    assert p.returncode == 1 and p.stdout.startswith("# 網路設備巡檢報告"), p
# fixtures/baseline_before.txt -> baseline_after.txt: SW1 fixed (CRC flat, old flapping lines, Gi1/0/3 back up),
# SW2 still taking CRC errors.
fx = lambda n: os.path.join(HERE, "fixtures", n)
p = subprocess.run([sys.executable, "-I", script, "--json", fx("baseline_after.txt"), "--baseline", fx("baseline_before.txt")],
                   capture_output=True, text=True)
r = json.loads(p.stdout)
assert p.returncode == 1 and [(d["device"], d["verdict"]) for d in r["devices"]] == \
    [("SW1", "HEALTHY"), ("SW2", "ISSUES FOUND")], p.stdout[:500]
assert [f["object"] for f in r["devices"][0]["baseline"]["resolved"]] == ["GigabitEthernet1/0/3"], r["devices"][0]["baseline"]
assert any("基準 40 → 現在 95（+55）" in f["cause"] for f in r["devices"][1]["findings"])
p = subprocess.run([sys.executable, "-I", script, "--report", fx("baseline_after.txt"), "--baseline", fx("baseline_before.txt")],
                   capture_output=True, text=True)
assert "| SW1 | C9300-24T | 17.15.06 | 正常（已判讀部分） | 0 | 0 |" in p.stdout and "### 與基準比較" in p.stdout, p.stdout
p = subprocess.run([sys.executable, "-I", script, "/nonexistent/file.txt"], capture_output=True)
assert p.returncode == 2 and b"Traceback" not in p.stderr, p

print("ALL TESTS PASSED")
