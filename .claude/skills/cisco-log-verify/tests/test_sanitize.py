"""Self-test for sanitize.py. Run: python3 -I tests/test_sanitize.py (from the skill folder or anywhere).
All inputs are synthetic (fictional names, documentation IP ranges)."""
import glob
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import sanitize  # noqa: E402
import verify  # noqa: E402

MIXED = """\
acme-core-01#show logging
Dec  6 10:00:01.123 acme-core-01: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/5, changed state to down
Dec  6 10:00:02.123 acme-core-01: %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet1/0/5, changed state to down
Dec  6 10:00:05.123 acme-core-01: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/5, changed state to up
Dec  6 10:00:09.123 acme-core-01: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/5, changed state to down
Dec  6 10:00:12.123 acme-core-01: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/5, changed state to up
Dec  6 10:01:00.123 acme-core-01: %OSPF-5-ADJCHG: Process 1, Nbr 198.51.100.2 on Vlan2168 from FULL to DOWN, Neighbor Down: Dead timer expired
Dec  6 10:02:00.123 acme-core-01: %BGP-5-ADJCHANGE: neighbor 203.0.113.9 Down Peer closed the session
Dec  6 10:03:00.123 acme-core-01: %SW_MATM-4-MACFLAP_NOTIF: Host 00c1.64aa.0001 in vlan 20 is flapping between port Te1/1/8 and port Po21
Dec  6 10:04:00.123 acme-core-01: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: jdoe] [Source: 192.0.2.50] [localport: 22]
Dec  6 10:04:05.123 acme-core-01: %SSH-5-SSH2_USERAUTH: User 'jdoe' authentication for SSH2 Session from 192.0.2.50 (tty = 0) using crypto cipher 'aes256-ctr', hmac 'hmac-sha2-256' Succeeded
Dec  6 10:05:00.123 acme-core-01: %SYS-5-CONFIG_I: Configured from console by jdoe on vty0 (192.0.2.50)
Dec  6 10:06:00.123 acme-core-01: %SYS-6-LOGOUT: User jdoe has exited tty session 1(192.0.2.50)
Dec  6 10:07:00.123 acme-core-01: %PARSER-5-CFGLOG_LOGGEDCMD: User:jdoe  logged command:username ops2 secret 0 Hunter2pass
Dec  6 10:08:00.123 acme-core-01: %FOO_BAR-3-SOMETHING: unknown thing
acme-core-01#show interfaces GigabitEthernet1/0/3
GigabitEthernet1/0/3 is up, line protocol is up (connected)
  Hardware is Gigabit Ethernet, address is 00c1.64aa.0003 (bia 00c1.64aa.0003)
  Description: to acme-dist-02 uplink
  Internet address is 198.51.100.1/30
     5 minute input rate 0 bits/sec, 0 packets/sec
     1490 input errors, 1490 CRC, 0 frame, 0 overrun, 0 ignored
     0 output errors, 0 collisions, 0 interface resets
acme-core-01#show ip ospf neighbor

Neighbor ID     Pri   State           Dead Time   Address         Interface
198.51.100.2      1   EXSTART/DR      00:00:35    198.51.100.2    Vlan2168
172.16.5.5        1   FULL/BDR        00:00:33    172.16.5.6      Port-channel21
acme-core-01#show ip bgp summary
BGP router identifier 172.16.0.1, local AS number 65010
Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
203.0.113.9     4        65020       5       5        1    0    0 00:01:00 Idle
2001:db9:abcd::2
                4        65030     100     100        1    0    0 1d02h          5
acme-core-01#show cdp neighbors detail
-------------------------
Device ID: acme-dist-02.acme-lab.net(FDO1234ABCD)
Entry address(es):
  IP address: 198.51.100.6
  IPv6 address: fe80::2c1:64ff:feaa:4  (link-local)
Platform: cisco C9300-48P,  Capabilities: Router Switch IGMP
Interface: TenGigabitEthernet1/1/8,  Port ID (outgoing port): Te1/1/1
acme-core-01#show running-config
hostname acme-core-01
ip domain name acme-lab.net
enable secret 9 $9$abcdefghijklmn$abcdefghijklmnopqrstuvwxyz0123456789ABCDEF
username jdoe privilege 15 password 0 PlainPass123
snmp-server community AcmeRO99 RO
snmp-server host 192.0.2.10 version 2c AcmeRO99
tacacs-server host 192.0.2.20 key 7 0822455D0A16
radius server ISE-1
 address ipv4 192.0.2.21 auth-port 1812 acct-port 1813
 key 0 RadiusKey99
crypto isakmp key IsakmpKey77 address 203.0.113.50
 pre-shared-key ExamplePSK1
interface GigabitEthernet1/0/3
 description to acme-dist-02 uplink
 ip address 198.51.100.1 255.255.255.252
 ipv6 address 2001:db9:abcd::1/64
router ospf 1
 network 198.51.100.0 0.0.0.3 area 0
ip route 0.0.0.0 0.0.0.0 198.51.100.2
logging host 255.255.255.255
ntp server 127.0.0.1
crypto pki certificate chain TP-self-signed-1234
 certificate self-signed 01
  30820330 30820218 A0030201 02020101 300D0609 2A864886 F70D0101 05050030
  31312F30 2D060355 04031326 494F532D 53656C66 2D536967 6E65642D 43657274
  \tquit
-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIUSecretLookingBase64==
-----END CERTIFICATE-----
"""

clean, counts = sanitize.sanitize(MIXED)
maps = {k: dict(v) for k, v in sanitize.maps.items()}  # sanitize() resets it on the next call

# --- secrets removed, not mapped ---
for secret in ("abcdefghijklmn", "PlainPass123", "AcmeRO99", "0822455D0A16", "RadiusKey99", "IsakmpKey77",
               "ExamplePSK1", "Hunter2pass", "30820330", "MIIBszCCAVmgAwIBAgIU"):
    assert secret not in clean, secret
for kept in ("enable secret <removed>", "password <removed>", "snmp-server community <removed>", " key <removed>",
             "tacacs-server host 10.", "crypto isakmp key <removed>", "pre-shared-key <removed>",
             "logged command:username user", "certificate self-signed 01\n   <removed>\n"):
    assert kept in clean, (kept, clean)
assert clean.count("<removed>") >= 10 and counts["secrets"] >= 10, counts
assert "quit" in clean and "BEGIN CERTIFICATE" not in clean

# --- banners: free text dropped, delimiters kept, config after the banner still processed ---
b, _ = sanitize.sanitize("banner motd ^C\nAcme Corp NOC call 02-5555-0100\n  Authorized use only ^C\n"
                         "banner login #Acme Lab#\nhostname core-sw-7\n")
assert "Acme" not in b and "5555" not in b and "core-sw-7" not in b, b
assert b.startswith("banner motd ^C\n<removed>\n^C\nbanner login #<removed>#\nhostname host"), b
b, _ = sanitize.sanitize("banner exec %Acme\ninterface Gi1/0/1\n")  # never closed: keep the rest
assert "Acme" not in b and "interface Gi1/0/1" in b, b
# "%" / "#" delimiters: a syslog line or a prompt is not the closing delimiter, and nothing after them is lost
b, _ = sanitize.sanitize("banner motd %\nAcme NOC\nhostname r1\n%LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down\nsw1#\n")
assert b.startswith("banner motd %<removed>%\n") and "%LINK-3-UPDOWN: Interface Gi1/0/1" in b, b  # no close: line only
assert "hostname host" in b and b.rstrip().endswith("#"), b
b, _ = sanitize.sanitize("banner login #\nAcme Lab\nsw1#show clock\nend of notice #\nhostname r1\n")
assert "Acme" not in b and "sw1" not in b and "hostname host" in b and b.count("<removed>") == 1, b

# --- IPv4: mapped to 10.x, masks / well-known values kept, last octet kept ---
for real in ("198.51.100.1", "198.51.100.2", "203.0.113.9", "172.16.5.5", "192.0.2.50", "172.16.0.1"):
    assert real not in clean, real
    assert maps["ipv4"][real].startswith("10.") and maps["ipv4"][real].endswith("." + real.split(".")[-1])
assert maps["ipv4"]["198.51.100.1"].rsplit(".", 1)[0] == maps["ipv4"]["198.51.100.2"].rsplit(".", 1)[0], "same /24"
for kept in ("255.255.255.252", "0.0.0.3", "ip route 0.0.0.0 0.0.0.0 ", "255.255.255.255", "127.0.0.1"):
    assert kept in clean, kept
assert sanitize.sanitize("a 10.0.1.5 b 192.0.2.1")[0] == "a 10.0.2.5 b 10.0.3.1", "a fake never reuses a real /24"

# --- IPv6: 2001:db8::/32, link-local stays fe80::, ::1 kept, timestamps untouched ---
assert "2001:db9" not in clean and "2001:db8:" in clean
assert "fe80::2c1" not in clean and re.search(r"fe80::\w+\s+\(link-local\)", clean)
assert sanitize.sanitize("ping ::1 at 10:00:01 and ::")[0] == "ping ::1 at 10:00:01 and ::"

# --- MAC: all three forms, same MAC -> same fake regardless of format, locally administered, format kept ---
m, _ = sanitize.sanitize("A 00c1.64aa.0009 B 00:C1:64:AA:00:09 C 00-c1-64-aa-00-09 D ffff.ffff.ffff E 0100.0ccc.cccc\n")
a, b, c = re.match(r"A (\S+) B (\S+) C (\S+)", m).groups()
assert re.fullmatch(r"02[0-9a-f]{2}\.[0-9a-f]{4}\.[0-9a-f]{4}", a), a
assert re.fullmatch(r"02(:[0-9A-F]{2}){5}", b) and re.fullmatch(r"02(-[0-9a-f]{2}){5}", c), (b, c)
assert a.replace(".", "") == b.replace(":", "").lower() == c.replace("-", ""), "one MAC, one fake"
assert "ffff.ffff.ffff" in m and "0100.0ccc.cccc" in m, "broadcast / multicast kept"
assert "00c1.64aa" not in clean

# --- names: hostname (prompt, hostname, syslog prefix, CDP), domain, user, AP, SSID, serial, description ---
h = maps["host"]["acme-core-01"]
assert "acme-core-01" not in clean and clean.startswith(h + "#show logging") and "hostname %s\n" % h in clean
assert "Dec  6 10:00:01.123 %s: %%LINK" % h in clean
d = maps["domain"]["acme-lab.net"]
assert "Device ID: %s.%s(%s)" % (maps["host"]["acme-dist-02"], d, maps["serial"]["FDO1234ABCD"]) in clean
assert "ip domain name %s" % d in clean and "acme" not in clean.lower(), [l for l in clean.splitlines() if "acme" in l.lower()]
u = maps["user"]["jdoe"]
for ctx in ("[user: %s]", "User '%s'", "by %s on vty0", "User %s has exited", "User:%s ", "username %s privilege"):
    assert ctx % u in clean, ctx
assert "jdoe" not in clean and "ops2" not in clean
assert "AcmeRO99" not in clean and maps["community"]["AcmeRO99"] in clean  # snmp-server host keeps a mapped value
assert "description %s" % maps["desc"]["to acme-dist-02 uplink"] in clean
assert "Description: %s" % maps["desc"]["to acme-dist-02 uplink"] in clean

wl, _ = sanitize.sanitize(
    "AP Name: AP-LOBBY-7, MAC: 00c1.64aa.00a0 Disjoined\nAP Name:AP-ROOF-2 joined\n"
    "wlan ACME-CORP 3 ACME-CORP\n ssid AcmeGuest\nclient joined ssid (AcmeGuest)\nSN: FOC22334455\n"
    "System Serial Number   : FOC99887766\nProcessor board ID FOC11223344\nserial number: JAE556677\n")
for real in ("AP-LOBBY-7", "AP-ROOF-2", "ACME-CORP", "AcmeGuest", "FOC22334455", "FOC99887766", "FOC11223344",
             "JAE556677"):
    assert real not in wl, (real, wl)
assert "AP Name: ap1," in wl and "AP Name:ap2 " in wl and "ssid (ssid" in wl

hdr, _ = sanitize.sanitize("! Last configuration change at 13:19:07 UTC Wed Nov 18 2026 by jsmith\n"
                           "ip ftp username jsmith\nsnmp-server user opsv3 GRP v3 auth sha AuthPw1 priv aes 128 PrivPw1\n")
assert "jsmith" not in hdr and "opsv3" not in hdr and "AuthPw1" not in hdr and "PrivPw1" not in hdr, hdr

glued, _ = sanitize.sanitize("hostname core-sw-7\nUsing bootflash:core-sw-7_crashinfo_RP\nSN: FOC1111AAAA\n"
                             "subject-name CN=C9500-48Y4C_FOC1111AAAA_sdn\nDevice ID: dist-9.lab-acme.net\n"
                             "dist-9.lab-acme.netTwe1/0/24  120 R S\nTwe1/0/7  To core-sw-7-1 connected\n")
for real in ("core-sw-7", "FOC1111AAAA", "dist-9", "lab-acme"):
    assert real not in glued, (real, glued)

# --- consistency: same value maps the same everywhere; fresh mapping per run ---
assert clean.count(maps["ipv4"]["198.51.100.2"]) >= 4
again, _ = sanitize.sanitize(MIXED)
assert again == clean, "deterministic"

# --- verify.py reads the sanitized text the same way ---
def sig(r):
    fs = r["findings"]
    return (r["verdict"], r["issue_count"], r["platforms"],
            sorted((f["layer"], f["status"], f["source"], f["severity"] or -1, f["interface"]) for f in fs),
            len({f["host"] for f in fs}), len({f["object"] for f in fs}))


orig, san = verify.analyze(MIXED), verify.analyze(clean)
assert orig["verdict"] == "ISSUES FOUND" and orig["issue_count"] >= 5, verify.render(orig)
assert sig(orig) == sig(san), (sig(orig), sig(san))
for p in sorted(glob.glob(os.path.join(HERE, "fixtures", "**", "*.*"), recursive=True)):
    if p.endswith("snapshot.txt"):  # verify's rendered output, not device input
        continue
    with open(p, encoding="utf-8") as f:
        t = f.read()
    assert sig(verify.analyze(t)) == sig(verify.analyze(sanitize.sanitize(t)[0])), p

# --- CLI: files, non-UTF-8 bytes, CRLF kept, -o, --map, stderr summary ---
with tempfile.TemporaryDirectory() as tmp:
    src, out, mp = (os.path.join(tmp, n) for n in ("in.txt", "out.txt", "map.json"))
    with open(src, "wb") as f:
        f.write(b"hostname lab-sw-9\r\nip address 192.0.2.77 255.255.255.0\r\nbad byte \xff\xfe here\r\n")
    assert sanitize.main([src, "-o", out, "--map", mp]) == 0
    with open(out, "rb") as f:
        data = f.read()
    assert data.count(b"\r\n") == 3 and b"lab-sw-9" not in data and b"192.0.2.77" not in data, data
    assert b"255.255.255.0" in data and "�".encode() in data
    with open(mp, encoding="utf-8") as f:
        mapping = json.load(f)
    assert mapping["host"]["lab-sw-9"] == "host1" and mapping["ipv4"]["192.0.2.77"].startswith("10.")

print("ALL TESTS PASSED")
