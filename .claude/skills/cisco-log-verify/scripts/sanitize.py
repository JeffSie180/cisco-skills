#!/usr/bin/env python3
"""Anonymize Cisco syslog / show output before sharing it, keeping it readable by verify.py.

  python3 -I sanitize.py show_tech.txt -o clean.txt [--map map.json]
  cat log.txt | python3 -I sanitize.py > clean.txt

Same real value -> same fake value within one run (IPs, MACs, hostnames, users, ...), so correlations
survive. Secrets (passwords, keys, communities, certificates) are replaced by <removed>, not mapped.
--map writes the real -> fake table so findings can be translated back; it contains the real values.
"""
import argparse
import ipaddress
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python -I does not add the script dir
import verify  # noqa: E402  reuse its syslog-prefix hostname logic so the same tokens stay one device

FAKE = {"host": "host{}", "domain": "domain{}.example", "user": "user{}", "ap": "ap{}", "ssid": "ssid{}",
        "serial": "SN{:07d}", "community": "community{}", "desc": "desc{}"}
# Values found in a context are also replaced wherever else they appear, if at least this long and not COMMON.
MIN_GLOBAL = {"host": 2, "user": 4, "community": 4, "desc": 6}  # others: 3
# Generic words that are not identifying and would break other text (e.g. NX-OS "admin state is up").
COMMON = {"switch", "router", "ap", "wlc", "controller", "localhost", "admin", "cisco", "default", "none", "unknown",
          "console", "root", "user", "system", "local", "test", "any", "all", "enable", "vty", "kernel", "n/a",
          "public", "private"}

TLD = r"com|net|org|edu|gov|mil|int|local|lan|corp|home|internal|intra|io|tw|cn|jp|hk|sg|kr|uk|de|us|info|biz"
# (category, regex with one group = the value). Used to collect values and to replace them in place.
CONTEXT = [(c, re.compile(rx, re.I)) for c, rx in [
    ("host", r"^\s*(?:hostname|switchname)\s+([A-Za-z][\w.-]*)\s*$"),
    ("host", r"^(?:RP/\S+?:)?([A-Za-z][\w.-]*)(?:\([\w-]*\))?[#>]\s?(?:[a-z]|$)"),  # prompt HOST#show, HOST(config-if)#, HOST>
    ("host", r"\b(?:Device ID|System Name):\s*([A-Za-z][\w-]*)"),
    ("domain", r"\bDevice ID:\s*[A-Za-z][\w-]*\.([\w.-]+?)(?=\(|\s|$)"),
    ("serial", r"\bDevice ID:\s*\S+?\((\w+)\)"),  # NX-OS: sw1(FOC12345678)
    ("domain", r"\bdomain[ -](?:name|list)\s+(?:vrf\s+\S+\s+)?([A-Za-z0-9][\w-]*(?:\.[\w-]+)+)"),
    ("user", r"(?:^\s*(?:ip \S+ (?:client )?)?|command:)(?:username|snmp-server user)(?:\s+|\s*:\s*)([^\s:]+)"),
    ("user", r"^! (?:Last configuration change|NVRAM config last updated) at .* by (\S+)"),
    ("user", r"\bUser '([^']+)'"),
    ("user", r"\[user: ([^\]]+)\]"),
    ("user", r"\bUser (\S+) has exited"),
    ("user", r"(?-i:\bUser:)([^\s,\]]+)"),
    ("user", r"\bby (\S+) on (?:vty|tty|console|line)"),
    ("user", r"(?<![\w.+-])([\w.+-]+)@(?!(?:openssh\.com|libssh\.org|cisco\.com)\b)(?=[\w-]+(?:\.[\w-]+)*\.(?:%s)\b)" % TLD),
    ("community", r"\bsnmp-server community (\S+)"),
    ("community", r"\bsnmp-server host \S+(?: (?:informs|traps|version \S+|vrf \S+|auth|noauth|priv))* "
                  r"(?!(?:informs|traps|version|vrf|auth|noauth|priv)\b)(\S+)"),
    ("desc", r"^\s*description(?:\s*:\s*|\s+)(.+)$"),  # config line and show interfaces "Description: X"
    ("ap", r"\bAP Name\s*:\s*([^\s,]+)"),
    ("ssid", r"\bssid\s*\(([^)]+)\)"),
    ("ssid", r"^\s*ssid\s+([^\s:]\S*)\s*$"),
    ("ssid", r"^\s*wlan \S+ \d+ (\S+)"),  # 9800: wlan <profile> <id> <ssid>
    ("ssid", r"^\s*wlan (\S+) \d+ \S+"),
    ("serial", r"\bSN:\s*([A-Za-z0-9]{5,})"),
    ("serial", r"\bserial\s*(?:number|num|no\.?)\s*(?:is\s+)?[:=]?\s*([A-Za-z0-9][\w-]{4,})"),
    ("serial", r"\bProcessor board ID (\w{5,})"),
]]

# Keep the keyword, drop everything after it: "enable secret <removed>", "... logged command:username x secret <removed>".
SECRET = re.compile(r"(?i)((?<![\w-])(?:password|secret|key-string|pre-shared-key|wpa-psk|set-key|community"
                    r"|authentication-key|message-digest-key|key(?=\s+\d\s))|^\s*key|(?:tacacs|radius|isakmp)\S*\s.*?\bkey"
                    r"|(?<![\w-])auth(?=\s+(?:md5|sha)))(?![\w-])\s+\S.*")
# banner motd ^C ... ^C (IOS shows the delimiter as ^C) or #...# (NX-OS): free text with names, phone numbers.
BANNER = re.compile(r"^(\s*banner\s+(?:motd|login|exec|incoming|prompt-timeout|slip-ppp)\s+)(\^C|\S)(.*)$", re.I)
PROMPTISH = re.compile(r"^[\w.-]+(?:\([\w-]*\))?[#>]")


def banner_end(line, delim):
    """Closing line of a multi-line banner: ends with the delimiter and is not a syslog line or CLI prompt
    (a "%" or "#" delimiter must not close on "%LINK-3-UPDOWN ..." or "sw1#")."""
    body = line.rstrip()
    if delim == "^C":
        return "^C" in body
    return body.endswith(delim) and not verify.match_tag(body) and not (body != delim and PROMPTISH.match(body))
CERT_HEX = re.compile(r"^\s*[0-9A-Fa-f]{8}(?:\s+[0-9A-Fa-f]{2,8})*\s*$")
# A trailing/leading ":" is allowed when it is punctuation ("aa:bb:cc:dd:ee:ff: Join ..."), not another hex group.
MAC = re.compile(r"(?<![\w.-])(?<![0-9A-Fa-f]:)(?:[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}|[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}"
                 r"(?:\1[0-9A-Fa-f]{2}){4})(?![\w-]|[:.][0-9A-Fa-f])")
IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)")
IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:.])")
FQDN = re.compile(r"(?<![\w.-])((?:[A-Za-z0-9](?:[\w-]*[A-Za-z0-9])?\.)+(?:%s))(?![\w.-])" % TLD, re.I)

maps = {}       # category -> {real: fake}; written by --map
_nets = {}      # internal: real /24 or /64 -> index, plus the last index used ("v4", "v6")
_real24 = set()  # internal: /24s present in the input, never used as fakes (so a fake never looks like a real IP)
ANSI = re.compile(r"\x1b(?:\[[0-9;?]*[A-Za-z]|\([A-Z0-9])")  # terminal colors in captured sessions


def fake(cat, real):
    m = maps.setdefault(cat, {})
    if real not in m:
        m[real] = FAKE[cat].format(len(m) + 1)
    return m[real]


def keep(cat, val):
    return val == "<removed>" or not re.search(r"[A-Za-z0-9]", val) or (
        cat not in ("user", "community") and val.lower() in COMMON)


def add_host(name):
    """sw1.corp.com -> host sw1 + domain corp.com."""
    host, _, dom = name.partition(".")
    if not keep("host", host):
        fake("host", host)
    if "." in dom:
        fake("domain", dom)


def collect(lines):
    for raw in lines:
        line = SECRET.sub(r"\1 <removed>", raw)  # never collect a password as a "user" etc.
        _real24.update(int(ipaddress.IPv4Address(ip)) >> 8 for ip in IPV4.findall(line) if _is_v4(ip))
        for cat, rx in CONTEXT:
            for m in rx.finditer(raw if cat == "community" else line):
                v = m.group(1).strip()
                if cat == "host":
                    add_host(v)
                elif v and not keep(cat, v):
                    fake(cat, v)
        t = verify.match_tag(line)
        if t:
            for tok in verify._host(line[:t[3]]).split():
                if re.fullmatch(r"[A-Za-z][\w.-]*", tok):
                    add_host(tok)


def map_mac(m):
    s = m.group(0)
    h = re.sub(r"[^0-9a-fA-F]", "", s).lower()
    if int(h[:2], 16) & 1 or h == "0" * 12:  # multicast / broadcast (CDP, STP) and all-zero: not identifying
        return s
    f = fake_mac(h)
    f = "%s.%s.%s" % (f[:4], f[4:8], f[8:]) if "." in s else m.group(1).join(f[i:i + 2] for i in range(0, 12, 2))
    return f.upper() if re.search(r"[A-F]", s) else f


def fake_mac(h):
    m = maps.setdefault("mac", {})
    if h not in m:
        m[h] = "02%010x" % (len(m) + 1)  # locally administered unicast
    return m[h]


def map_ipv4(m):
    s = m.group(0)
    if not _is_v4(s):
        return s
    ip = ipaddress.IPv4Address(s)
    v = int(ip)
    if ip.is_loopback or ip.is_multicast or not (v & (v + 1)) or not ((v ^ 0xFFFFFFFF) & ((v ^ 0xFFFFFFFF) + 1)):
        return s  # 127/8, 224/4, contiguous masks/wildcards incl. 0.0.0.0 and 255.255.255.255
    m4 = maps.setdefault("ipv4", {})
    if s not in m4:
        # Map each /24 to its own 10.a.b.0/24 and keep the last octet: subnets and /30 pairs stay recognizable.
        # shortcut: more than 65535 distinct /24s would wrap and collide; fine for any single capture.
        n = _nets.get(("v4", v >> 8))
        if n is None:
            n = _nets.get("v4", 0) + 1
            while (0x0A0000 | (n & 0xFFFF)) in _real24:
                n += 1
            _nets["v4"] = _nets[("v4", v >> 8)] = n
        n &= 0xFFFF
        m4[s] = "10.%d.%d.%d" % (n >> 8, n & 0xFF, v & 0xFF)
    return m4[s]


def _is_v4(s):
    try:
        ipaddress.IPv4Address(s)
        return True
    except ValueError:
        return False


def map_ipv6(m):
    s = m.group(0)
    if "::" not in s and s.count(":") != 7:
        return s  # timestamps like 10:00:01
    try:
        ip = ipaddress.IPv6Address(s)
    except ValueError:
        return s
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        return s
    m6 = maps.setdefault("ipv6", {})
    k = ip.compressed
    if k not in m6:
        v = int(ip)
        host = 0 if not v & (2 ** 64 - 1) else len(m6) + 1  # keep prefixes (2001:x:y::) as prefixes
        if ip.is_link_local:
            m6[k] = str(ipaddress.IPv6Address((0xFE80 << 112) | host))
        else:
            if ("v6", v >> 64) not in _nets:
                _nets["v6"] = _nets[("v6", v >> 64)] = _nets.get("v6", 0) + 1
            p = _nets[("v6", v >> 64)] & 0xFFFF
            m6[k] = str(ipaddress.IPv6Address((0x20010DB8 << 96) | (p << 64) | host))
    return m6[k]


def map_fqdn(m):
    s = m.group(1)
    low = s.lower()
    if low == "cisco.com" or low.endswith(".cisco.com"):
        return s
    if s in maps.get("domain", {}):
        return fake("domain", s)
    host, _, dom = s.partition(".")
    if dom in maps.get("domain", {}) or dom.count(".") >= 1:
        return (host if keep("host", host) else fake("host", host)) + "." + fake("domain", dom)
    return fake("domain", s)


def sub_group(rx, cat, line):
    def rep(m):
        v = m.group(1).strip()
        if not v or keep(cat, v):
            return m.group(0)
        if cat == "host":  # may be an FQDN; map label by label like add_host
            h, _, d = v.partition(".")
            f = fake("host", h) + ("." + fake("domain", d) if "." in d else "." + d if d else "")
        else:
            f = fake(cat, v)
        a, b = m.start(1) - m.start(), m.start(1) - m.start() + len(v)
        return m.group(0)[:a] + f + m.group(0)[b:]
    return rx.sub(rep, line)


def global_names():
    names = {}
    for cat in FAKE:
        for real, f in maps.get(cat, {}).items():
            if len(real) >= MIN_GLOBAL.get(cat, 3) and not real.isdigit() and not keep("host", real):
                names.setdefault(real, f)
    if not names:
        return None, names
    # "_" and "-" count as separators so HOST_crashinfo, CN=PID_SERIAL_x and HOST-1 are caught (longest name
    # first keeps "Lab-Core" whole); a domain may run into the next column (show cdp neighbors: "sw1.corp.comTe1/1").
    doms = maps.get("domain", {})
    alt = "|".join(re.escape(n) + ("" if n in doms else "(?![A-Za-z0-9])")
                   for n in sorted(names, key=len, reverse=True))
    return re.compile(r"(?<![A-Za-z0-9])(?:%s)" % alt), names


def sanitize(text):
    """Return (sanitized_text, counts). Resets the mapping, so one call = one consistent run."""
    maps.clear()
    _nets.clear()
    _real24.clear()
    lines = ANSI.sub("", text).splitlines(True)
    collect(l.rstrip("\r\n") for l in lines)
    names_rx, names = global_names()
    out, secrets, cert, banner = [], 0, None, None  # cert: None, "pem" or "hex"; banner: its delimiter
    for i, line in enumerate(lines):
        body = line.rstrip("\r\n")
        end = line[len(body):]
        if banner:  # drop banner text up to the closing delimiter
            if banner_end(body, banner):
                out.append(banner + end)
                banner = None
            continue
        m = BANNER.match(body)
        if m:
            secrets += 1
            # one-line banner, or no closing delimiter within 200 lines (cut capture): only this line's text goes
            if m.group(2) in m.group(3) or not any(banner_end(l, m.group(2)) for l in lines[i + 1:i + 201]):
                out.append(m.group(1) + m.group(2) + "<removed>" + m.group(2) + end)
            else:
                out.append(m.group(1) + m.group(2) + end)
                out.append("<removed>" + end)
                banner = m.group(2)
            continue
        if cert == "pem" or "-----BEGIN" in body:
            if cert != "pem":
                out.append(body[:body.index("-----BEGIN")] + "<removed>" + end)
                secrets += 1
            cert = None if "-----END" in body else "pem"
            continue
        if cert == "hex" and CERT_HEX.match(body):
            continue
        cert = None
        if re.match(r"^\s*certificate\s", body):
            cert = "hex"
            out.append(body + end)
            out.append(re.match(r"\s*", body).group(0) + "  <removed>" + end)
            secrets += 1
            continue
        body, n = SECRET.subn(r"\1 <removed>", body)
        secrets += n
        for cat, rx in CONTEXT:
            body = sub_group(rx, cat, body)
        body = MAC.sub(map_mac, body)
        body = IPV6.sub(map_ipv6, body)
        body = IPV4.sub(map_ipv4, body)
        body = FQDN.sub(map_fqdn, body)
        if names_rx:
            body = names_rx.sub(lambda m: names[m.group(0)], body)
        out.append(body + end)
    counts = {c: len(v) for c, v in maps.items() if v}
    counts["secrets"] = secrets
    return "".join(out), counts


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("-o", "--output", help="write here instead of stdout")
    ap.add_argument("--map", help="write the real -> fake mapping as JSON (contains real values: keep private)")
    a = ap.parse_args(argv)
    try:
        if a.files:
            parts = []
            for p in a.files:
                with open(p, "rb") as f:
                    t = f.read().decode("utf-8", "replace")
                parts.append(t if t.endswith("\n") or not t else t + "\n")
            text = "".join(parts)
        else:
            text = sys.stdin.buffer.read().decode("utf-8", "replace")
    except OSError as e:
        print("cannot read input: %s" % e, file=sys.stderr)
        return 2
    clean, counts = sanitize(text)
    if a.output:
        with open(a.output, "w", encoding="utf-8", newline="") as f:
            f.write(clean)
    else:
        sys.stdout.buffer.write(clean.encode("utf-8"))
    if a.map:
        with open(a.map, "w", encoding="utf-8") as f:
            json.dump(maps, f, ensure_ascii=False, indent=2)
    print("sanitized: " + ", ".join("%s=%d" % kv for kv in counts.items()), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
