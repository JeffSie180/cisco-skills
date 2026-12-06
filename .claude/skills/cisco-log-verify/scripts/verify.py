#!/usr/bin/env python3
"""Classify Cisco IOS / IOS XE syslog and `show` output by OSI layer and give a verdict.

Usage:
  python3 verify.py <file> [<file> ...]      # or read stdin when no file is given
  python3 verify.py --json <file>
Exit code: 0 = HEALTHY, 1 = ISSUES FOUND, 2 = no recognizable input.
Python 3.9 compatible, stdlib only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter

# Syslog severity 0-7 (smaller = more serious), per Cisco System Message Guide.
SEVERITY = {0: "emergency", 1: "alert", 2: "critical", 3: "error",
            4: "warning", 5: "notification", 6: "informational", 7: "debugging"}

# %FACILITY[-SUBFACILITY]-SEVERITY-MNEMONIC
SYSLOG_RE = re.compile(r"%([A-Z][A-Za-z0-9_]*(?:-[A-Z][A-Za-z0-9_]*)*)-([0-7])-([A-Z0-9_]+)")

# One rule table for syslog: (facility regex, mnemonic regex, optional text regex,
# layer, status, cause, next commands). First match wins. status: "issue" | "ok" | "info".
# Text regexes are searched only in the message after the %TAG (hostnames/VRF names never match).
# Mnemonics marked (community) were checked only against Cisco Community posts, not the System Message Guide.
SYSLOG_RULES = [
    # L1
    (r"LINK", r"UPDOWN", r"changed state to up", "L1", "ok", "Link 已恢復 up", []),
    (r"LINK", r"UPDOWN", r"changed state to administratively down", "L1", "info", "介面被 shutdown（確認是否刻意）", []),
    (r"LINK", r"UPDOWN", r"changed state to down", "L1", "issue",
     "實體 link down：cable、SFP、對端關機或 shutdown",
     ["show interfaces {if}", "show interfaces transceiver detail", "show interfaces status"]),
    (r"LINEPROTO", r"UPDOWN", r"changed state to up", "L2", "ok", "Line protocol 已恢復 up", []),
    (r"LINEPROTO", r"UPDOWN", r"changed state to down", "L2", "issue",
     "Line protocol down：L1 訊號或 L2 keepalive/encapsulation 問題",
     ["show interfaces {if}", "show interfaces {if} switchport"]),
    (r"LINK", r"CHANGED", r"administratively down", "L1", "info", "介面被 shutdown（確認是否刻意）", []),
    (r"ILPOWER", r"\w*DENY", None, "L1", "issue", "PoE 拒絕供電（功率預算不足或 PD 異常）(community)",
     ["show power inline", "show power inline {if} detail"]),
    (r"ILPOWER", r".*", None, "L1", "issue", "PoE 供電異常或預算不足", ["show power inline"]),
    (r"SFF8472", r"THRESHOLD_VIOLATION", r"alarm|warning", "L1", "issue",
     "SFP DOM 超出門檻（光功率/溫度/電壓）：清潔接頭、檢查光纖與距離",
     ["show interfaces {if} transceiver detail"]),
    (r"(GBIC_SECURITY|SFF8472|TRANSCEIVER|PHY)", r".*", None, "L1", "issue",
     "Transceiver/SFP 異常（不支援型號、DOM 告警或硬體錯誤）",
     ["show interfaces transceiver detail", "show inventory"]),
    (r"(ENVMON|CMAN_THERMAL|PLATFORM[_-]ENV|ENVIRONMENT)", r".*", None, "L1", "issue",
     "環境告警：溫度、風扇或電源", ["show environment all"]),
    # L2
    (r"PM", r"ERR_DISABLE", None, "L2", "issue",
     "Port 進入 err-disabled（原因見 log 中的 cause）",
     ["show interfaces status err-disabled", "show errdisable recovery"]),
    (r"PM", r"ERR_RECOVER", None, "L2", "info", "嘗試從 err-disabled 自動恢復（確認之後 port 是否真的 up）",
     ["show interfaces status err-disabled"]),
    (r"SPANTREE", r"BLOCK_BPDUGUARD", None, "L2", "issue",
     "BPDU Guard 觸發：PortFast port 收到 BPDU（可能接了 switch）",
     ["show spanning-tree interface {if} detail", "show cdp neighbors {if}"]),
    (r"SPANTREE", r"(ROOTGUARD|LOOPGUARD)_UNBLOCK|UNBLOCK_CONSIST", None, "L2", "ok",
     "STP 阻擋解除（Root/Loop Guard 或 port consistency 恢復）", []),
    (r"SPANTREE", r"ROOTGUARD|LOOPGUARD|RECV_PVID_ERR|BLOCK_PVID|RX_1QPVIDERR|RX_BLKPORTPVID|TX_BLKPORTPVID"
     r"|BLOCK_PORT_TYPE|RECV_1Q_NON_TRUNK", None, "L2", "issue",
     "STP 保護機制觸發（Root/Loop Guard、PVID 或 port type 不一致）",
     ["show spanning-tree inconsistentports", "show spanning-tree vlan <id>"]),
    (r"SPANTREE", r"TOPOTRAP|TOPO_CHANGE", None, "L2", "issue", "STP topology change",
     ["show spanning-tree detail | include ieee|occurr|from"]),
    (r"SW_MATM", r"MACFLAP", None, "L2", "issue",
     "MAC flapping：同一 MAC 在多個 port 間跳動，疑似 L2 loop",
     ["show mac address-table address <mac>", "show spanning-tree"]),
    (r"PORT_SECURITY", r".*", None, "L2", "issue", "Port-security 違規",
     ["show port-security interface {if}"]),
    (r"(EC|ETC|LACP|PAGP)", r"CANNOT_BUNDLE|L3DONTBNDL|UNSUITABLE", None, "L2", "issue",
     "EtherChannel 成員無法加入 bundle（兩端參數或協定不一致）", ["show etherchannel summary", "show etherchannel detail"]),
    (r"(EC|ETC|LACP|PAGP)", r"UNBUNDLE", None, "L2", "issue", "EtherChannel 成員離開 bundle (community)",
     ["show etherchannel summary", "show interfaces {if}"]),
    (r"(EC|ETC|LACP|PAGP)", r"BUNDLE", None, "L2", "ok", "EtherChannel 成員加入 bundle", []),
    (r"(EC|ETC|LACP|PAGP)", r".*", None, "L2", "issue", "EtherChannel 成員異常或設定不一致",
     ["show etherchannel summary", "show etherchannel detail"]),
    (r"CDP", r"NATIVE_VLAN_MISMATCH", None, "L2", "issue", "Native VLAN 兩端不一致",
     ["show interfaces trunk"]),
    (r"CDP", r"DUPLEX_MISMATCH", None, "L1", "issue", "Duplex mismatch（會造成 CRC/runts/late collision）",
     ["show interfaces {if} | include duplex"]),
    (r"UDLD", r".*", None, "L2", "issue", "UDLD 偵測單向鏈路（光纖 Tx/Rx 異常）",
     ["show udld {if}", "show interfaces transceiver detail"]),
    (r"STORM_CONTROL", r".*", None, "L2", "issue", "Storm control 觸發：broadcast/multicast 風暴",
     ["show storm-control", "show spanning-tree"]),
    (r"DTP", r".*", None, "L2", "issue", "DTP 協商問題", ["show interfaces {if} switchport"]),
    # L3
    (r"OSPF(?:v3|V3)?", r"ADJCHG", r"to FULL", "L3", "ok", "OSPF adjacency 建立完成 (FULL)", []),
    (r"OSPF(?:v3|V3)?", r"ADJCHG", None, "L3", "issue", "OSPF adjacency 中斷或未完成",
     ["show ip ospf neighbor", "show ip ospf interface {if}"]),
    (r"OSPF(?:v3|V3)?", r"ERRRCV|BADAUTH|NOVALIDKEY", None, "L3", "issue",
     "OSPF 參數/認證不一致", ["show ip ospf interface {if}"]),
    (r"DUAL", r"NBRCHANGE", r"\) is up\b", "L3", "ok", "EIGRP neighbor up", []),
    (r"DUAL", r"NBRCHANGE", None, "L3", "issue", "EIGRP neighbor down",
     ["show ip eigrp neighbors", "show ip eigrp interfaces"]),
    (r"BGP(?:_SESSION)?", r"ADJCHANGE", r"neighbor \S+(?: vpn vrf \S+)? Up\b", "L3", "ok", "BGP session Up", []),
    (r"BGP(?:_SESSION)?", r"ADJCHANGE|NOTIFICATION", None, "L3", "issue",
     "BGP session down 或收到 NOTIFICATION",
     ["show ip bgp summary", "show ip bgp neighbors <ip> | include Last reset"]),
    (r"IP", r"DUPADDR", None, "L3", "issue", "重複 IP 位址",
     ["show ip arp <ip>", "show mac address-table address <mac>"]),
    (r"(HSRP|HSRP_ENGINE|VRRP)", r"STATE", r"Active|Master", "L3", "issue",
     "FHRP 角色切換（確認是否預期，或兩台皆 Active）", ["show standby brief", "show vrrp brief"]),
    (r"(HSRP|HSRP_ENGINE|VRRP)", r".*", None, "L3", "issue", "FHRP 狀態變化",
     ["show standby brief", "show vrrp brief"]),
    # L4
    (r"SEC", r"IPACCESSLOG", r"denied", "L4", "issue", "流量被 ACL deny",
     ["show access-lists", "show ip interface {if} | include access list"]),
    (r"SEC", r"IPACCESSLOG", r"permitted", "L4", "ok", "ACL permit 記錄", []),
    (r"SEC", r"IPACCESSLOG", None, "L4", "info", "ACL log 訊息（非 permit/deny，如 rate-limit 摘要）", []),
    (r"(IPNAT|NAT)", r".*", None, "L4", "issue", "NAT 轉譯異常或 pool 耗盡",
     ["show ip nat statistics", "show ip nat translations"]),
    # L5-L7
    (r"SEC_LOGIN", r"LOGIN_FAILED", None, "L7", "issue", "登入失敗（帳密錯誤或暴力嘗試）",
     ["show login failures", "show users"]),
    (r"SEC_LOGIN", r"LOGIN_SUCCESS", None, "L7", "ok", "登入成功", []),
    (r"(RADIUS|TACACS|AAA)", r"\w*ALIVE", None, "L7", "ok", "AAA server 恢復可達", []),
    (r"(RADIUS|TACACS|AAA)", r".*", None, "L7", "issue", "AAA server 不可達或認證失敗",
     ["show aaa servers"]),
    (r"SSH", r".*", None, "L7", "issue", "SSH 錯誤", ["show ip ssh", "show line vty 0 4"]),
    (r"(?:IP_)?NTP", r"\w*(SYNC_LOSS|UNREACH|UNSYNC)", None, "L7", "issue", "NTP 失去同步或 peer 不可達 (community)",
     ["show ntp associations", "show ntp status"]),
    (r"(?:IP_)?NTP", r".*", None, "L7", "issue", "NTP 同步問題", ["show ntp associations", "show ntp status"]),
    (r"DHCPD", r".*", None, "L7", "issue", "DHCP server 衝突或異常",
     ["show ip dhcp conflict", "show ip dhcp pool"]),
    (r"SNMP", r"AUTHFAIL", None, "L7", "issue", "SNMP 認證失敗", ["show snmp"]),
    # System (cross-layer)
    (r"SYS", r"CONFIG_I", None, "SYS", "ok", "設定被修改（變更紀錄，對照事故時間）",
     ["show archive log config all"]),
    (r"SYS", r"PRIVCFG_ENCRYPT_SUCCESS", None, "SYS", "ok", "Private config 加密完成（開機例行）", []),
    (r"SYS", r"MALLOCFAIL", None, "SYS", "issue", "記憶體配置失敗", ["show memory statistics"]),
    (r"SYS", r"CPUHOG", None, "SYS", "issue", "Process 長時間佔用 CPU", ["show processes cpu sorted"]),
    (r"SYS", r"RESTART|RELOAD", None, "SYS", "issue", "設備重新啟動",
     ["show version | include reason|uptime"]),
]
# Facility is matched whole; mnemonic as a prefix (MACFLAP matches MACFLAP_NOTIF).
# Catch-all rules (mnemonic ".*") only flag sev 0-4; sev >= 5 there is routine (session up, PoE granted...).
SYSLOG_RULES = [(re.compile(r"^(?:%s)$" % f), re.compile(r"^(?:%s)" % m),
                 re.compile(t, re.I) if t else None, lay, st, cause, cmds, m == r".*")
                for f, m, t, lay, st, cause, cmds in SYSLOG_RULES]

IF_NAME = re.compile(
    r"\b((?:App)?(?:TenGigabit|TwentyFiveGig|FortyGigabit|HundredGig|FiveGigabit|TwoGigabit|Gigabit|Fast)?Ethernet"
    r"\d+(?:/\d+)*(?:\.\d+)?"
    r"|(?:TwentyFiveGigE|FortyGigE|HundredGigE|FourHundredGigE)\d+(?:/\d+)*(?:\.\d+)?"
    r"|(?:Twe|Te|Tw|Fo|Hu|Gi|Fa|Ap|Po|Vl|Tu|Lo)\d+(?:/\d+)*(?:\.\d+)?"
    r"|Port-channel\d+(?:\.\d+)?|Vlan\d+|Tunnel\d+|Loopback\d+|Serial\d+(?:/\d+)*(?::\d+)?"
    r"|(?:Dialer|Cellular|BDI|Virtual-Access|Multilink)\d+(?:/\d+)*(?:\.\d+)?)\b")

FLAP_THRESHOLD = 3  # >= N down events on one interface in the input = flapping


def _iface(text):
    m = IF_NAME.search(text)
    return m.group(1) if m else ""


def finding(layer, status, source, cause, cmds, evidence, severity=None, iface="", host="", obj=""):
    return {"layer": layer, "status": status, "source": source, "severity": severity,
            "interface": iface, "host": host, "object": obj or iface, "cause": cause,
            "next": [c.replace("{if}", iface or "<if>") for c in cmds], "evidence": evidence.strip()}


# Tokens in the prefix before %TAG that are time/sequence noise, not a device name.
_PREFIX_NOISE = re.compile(r"^(?:<\d+>)?[*.]?(?:\d+(?::\d+)+(?:\.\d+)?:?|\d+:?|[A-Z][a-z]{2}|[A-Z]{3,4}:?)$")
NEIGHBOR = re.compile(r"\b(?:Nbr|[Nn]eighbor)\s+([0-9A-Fa-f.:]+[0-9A-Fa-f])")


def _host(prefix):
    # shortcut: an all-caps 3-4 letter hostname is taken as a time zone and ignored; fine for typical names.
    return " ".join(t for t in prefix.split() if not _PREFIX_NOISE.match(t))


def parse_syslog(line):
    m = SYSLOG_RE.search(line)
    if not m:
        return None
    fac, sev, mnem = m.group(1), int(m.group(2)), m.group(3)
    tag = "%%%s-%d-%s" % (fac, sev, mnem)
    msg = line[m.end():]
    iface = _iface(msg)
    nm = NEIGHBOR.search(msg)
    host, obj = _host(line[:m.start()]), (nm.group(1) if nm else iface)
    parts = fac.split("-")
    for frx, mrx, trx, layer, status, cause, cmds, catchall in SYSLOG_RULES:
        # Facility may carry a sub-facility (PLATFORM-ENV, IP-IP_NTP); match the whole, first or last part.
        if (frx.match(fac) or frx.match(parts[0]) or frx.match(parts[-1])) and mrx.match(mnem) \
                and (trx is None or trx.search(msg)):
            if catchall and sev >= 5:
                status, cause, cmds = "info", "%s 相關訊息（severity %d，通常為例行事件）" % (fac, sev), []
            return finding(layer, status, tag, cause, cmds, line, sev, iface, host, obj)
    status = "issue" if sev <= 4 else "info"
    return finding("UNKNOWN", status, tag, "未收錄的訊息：依 System Message Guide 查 %s" % tag,
                   [], line, sev, iface, host, obj)


# --- `show` output checks -------------------------------------------------------------

SHOW_IF_HDR = re.compile(r"^(\S+) is (up|down|administratively down)(?: \(([^)]+)\))?, line protocol is (up|down)(?: \(([^)]+)\))?")
COUNTER_RES = [
    (re.compile(r"(\d+) input errors, (\d+) CRC"), ("input errors", "CRC")),
    (re.compile(r"(\d+) runts, (\d+) giants"), ("runts", "giants")),
    (re.compile(r"(\d+) late collision"), ("late collision",)),
    (re.compile(r"Total output drops: (\d+)"), ("output drops",)),
]
IP_BRIEF = re.compile(r"^(\S+)\s+(\S+)\s+(YES|NO)\s+(\S+)\s+(up|down|administratively down)\s+(up|down)\s*$")
# Address column is the neighbor IP (IPv4 OSPF) or the Interface ID (show ipv6 ospf neighbor).
OSPF_NBR = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+\d+\s+([A-Z0-9]+)/\s*(\S*)\s+\S+\s+(\d+\.\d+\.\d+\.\d+|\d+)\s+(\S+)")
BGP_ADDR = r"\*?(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+:[0-9a-fA-F:]*)"
# V AS(asplain or asdot) MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd
BGP_COLS = r"\s+4\s+[\d.]+(?:\s+\d+){5}\s+\S+\s+(\S+(?: \([^)]*\))?)\s*$"
BGP_SUM = re.compile(r"^" + BGP_ADDR + BGP_COLS)
BGP_ADDR_ONLY = re.compile(r"^" + BGP_ADDR + r"$")  # long IPv6 neighbor: counters wrap to the next line
BGP_WRAPPED = re.compile(r"^" + BGP_COLS.lstrip("\\s+"))
STATUS_ROW = re.compile(r"^(\S+)\s.*?\b(connected|notconnect|err-disabled|disabled|monitoring)\b\s+(\S+)\s+(\S+)\s+(\S+)")
DOM_ROW = re.compile(r"^(\S+)(?:\s+-?\d+(?:\.\d+)?){4,}.*?(?:^|\s)(\+\+|--|\+|-)(?:\s|$)")
DUPLEX_HALF = re.compile(r"Half-duplex", re.I)


def parse_show(lines):
    out = []
    current_if = ""
    bgp_pending = ""
    for raw in lines:
        line = raw.rstrip()
        s = line.strip()
        if not s or SYSLOG_RE.search(line):
            continue
        m = SHOW_IF_HDR.match(s)
        if m:
            current_if, st, st_note, proto, proto_note = m.groups()
            notes = " ".join(x for x in (st_note, proto_note) if x)
            if "monitoring" in notes:
                out.append(finding("L2", "info", "show interfaces", "SPAN destination port（monitoring）", [], s, iface=current_if))
            elif "err-disabled" in notes:
                out.append(finding("L2", "issue", "show interfaces", "介面 err-disabled",
                                   ["show interfaces status err-disabled", "show errdisable recovery"], s, iface=current_if))
            elif st == "administratively down":
                out.append(finding("L1", "info", "show interfaces", "介面被 shutdown（確認是否刻意）", [], s, iface=current_if))
            elif "notconnect" in notes and current_if.lower().startswith(("port-channel", "po")):
                out.append(finding("L2", "issue", "show interfaces", "Port-channel down：所有成員皆未連線",
                                   ["show etherchannel summary"], s, iface=current_if))
            elif "notconnect" in notes:
                out.append(finding("L1", "info", "show interfaces", "notconnect（未接線的 port；若是受影響的 port 再往 L1 查）",
                                   [], s, iface=current_if))
            elif st == "down":
                out.append(finding("L1", "issue", "show interfaces", "實體 link down",
                                   ["show interfaces status", "show interfaces transceiver detail"], s, iface=current_if))
            elif proto == "down":
                out.append(finding("L2", "issue", "show interfaces", "up/down：L2 keepalive/encapsulation 或對端設定不符",
                                   ["show interfaces {if} switchport", "show cdp neighbors {if} detail"], s, iface=current_if))
            else:
                out.append(finding("L1", "ok", "show interfaces", "介面 up/up", [], s, iface=current_if))
            continue
        if re.match(r"^\S+ is \S", s) and IF_NAME.match(s):
            current_if = ""  # unrecognized header (e.g. "is deleted"): stop attributing counters
        for rx, names in COUNTER_RES:
            cm = rx.search(s)
            if cm:
                for name, val in zip(names, cm.groups()):
                    if int(val) > 0:
                        layer = "L1" if name != "output drops" else "L1/QoS"
                        out.append(finding(layer, "issue", "show interfaces counters",
                                           "%s = %s（clear counters 後確認是否持續增加；先查 duplex，再換線/SFP）" % (name, val),
                                           ["show interfaces {if} counters errors", "show interfaces {if} | include duplex"],
                                           s, iface=current_if))
        if DUPLEX_HALF.search(s) and current_if:
            out.append(finding("L1", "issue", "show interfaces", "Half-duplex：確認是否 duplex mismatch",
                               ["show interfaces {if} | include duplex"], s, iface=current_if))
        m = IP_BRIEF.match(s)
        if m:
            ifn, ip, _, _, st, proto = m.groups()
            if st == "administratively down":
                out.append(finding("L3", "info", "show ip interface brief", "介面 shutdown", [], s, iface=ifn))
            elif st == "down" and ip == "unassigned":
                out.append(finding("L1", "info", "show ip interface brief", "down/down 且無 IP（多半是未使用的 port）", [], s, iface=ifn))
            elif st == "down" or proto == "down":
                lay = "L1" if st == "down" else "L2"
                out.append(finding(lay, "issue", "show ip interface brief", "%s/%s：往 %s 查" % (st, proto, lay),
                                   ["show interfaces {if}"], s, iface=ifn))
            continue
        m = OSPF_NBR.match(s)
        if m:
            rid, state, role, addr, ifn = m.groups()
            if state in ("FULL", "2WAY"):
                out.append(finding("L3", "ok", "show ip ospf neighbor", "OSPF neighbor %s %s" % (rid, state), [], s, iface=ifn))
            else:
                hint = {"INIT": "只收到單向 hello（單向鏈路或 ACL）",
                        "EXSTART": "常見為 MTU 不一致", "EXCHANGE": "常見為 MTU 不一致",
                        "DOWN": "未收到 hello", "ATTEMPT": "NBMA 未收到回應",
                        "LOADING": "LSA 交換卡住"}.get(state, "adjacency 未完成")
                out.append(finding("L3", "issue", "show ip ospf neighbor", "OSPF neighbor %s 卡在 %s：%s" % (rid, state, hint),
                                   ["show ip ospf interface {if}"], s, iface=ifn))
            continue
        m = BGP_SUM.match(s)
        if not m and bgp_pending:
            w = BGP_WRAPPED.match(s)
            m = w and (bgp_pending, w.group(1))
        bgp_pending = ""
        if not m and BGP_ADDR_ONLY.match(s):
            bgp_pending = BGP_ADDR_ONLY.match(s).group(1)
            continue
        if m:
            nbr, st = m if isinstance(m, tuple) else m.groups()
            if st == "Idle (Admin)":
                out.append(finding("L3", "info", "show ip bgp summary", "BGP %s 被 shutdown（Idle (Admin)）" % nbr, [], s))
            elif st.isdigit():
                out.append(finding("L3", "ok", "show ip bgp summary", "BGP %s Established（%s prefixes）" % (nbr, st), [], s))
            else:
                out.append(finding("L3", "issue", "show ip bgp summary", "BGP %s 狀態 %s：session 未建立" % (nbr, st),
                                   ["show ip bgp neighbors %s | include Last reset|BGP state" % nbr,
                                    "show tcp brief | include %s" % nbr], s))
            continue
        m = STATUS_ROW.match(s)
        if m and IF_NAME.match(m.group(1)):
            ifn, st, _, duplex, _ = m.groups()
            if st == "err-disabled":
                out.append(finding("L2", "issue", "show interfaces status", "Port err-disabled",
                                   ["show interfaces status err-disabled", "show errdisable recovery"], s, iface=ifn))
            elif "half" in duplex:
                out.append(finding("L1", "issue", "show interfaces status", "Duplex %s：確認是否 duplex mismatch" % duplex,
                                   ["show interfaces {if} | include duplex"], s, iface=ifn))
            elif st == "connected":
                out.append(finding("L1", "ok", "show interfaces status", "connected", [], s, iface=ifn))
            else:
                out.append(finding("L1", "info", "show interfaces status", st, [], s, iface=ifn))
            continue
        m = DOM_ROW.match(s)
        if m and IF_NAME.match(m.group(1)):
            lvl = {"++": "high alarm", "--": "low alarm", "+": "high warning", "-": "low warning"}[m.group(2)]
            out.append(finding("L1", "issue", "show interfaces transceiver", "SFP DOM %s：清潔接頭、檢查光纖、距離與 SFP" % lvl,
                               ["show interfaces {if} transceiver detail"], s, iface=m.group(1)))
            continue
        if re.search(r"\bBKN\*?\b|\*(ROOT|LOOP|TYPE|PVID)_Inc|\bDispute\b", s):
            out.append(finding("L2", "issue", "show spanning-tree", "STP port broken/inconsistent",
                               ["show spanning-tree inconsistentports"], s, iface=_iface(s)))
        if re.search(r"State: current DEAD", s):
            out.append(finding("L7", "issue", "show aaa servers", "AAA server DEAD", ["show aaa servers"], s))
        elif re.search(r"State: current UP", s):
            out.append(finding("L7", "ok", "show aaa servers", "AAA server UP", [], s))
    return out


def flap_findings(findings):
    downs = Counter((f["host"], f["interface"]) for f in findings
                    if f["source"].startswith("%LINK-") and "UPDOWN" in f["source"]
                    and f["status"] in ("issue", "recovered") and f["interface"])
    return [finding("L1", "issue", "flap-detector",
                    "介面 flapping：輸入中 down %d 次（cable/SFP/對端；可能觸發 link-flap err-disable）" % n,
                    ["show interfaces {if}", "show interfaces transceiver detail", "show logging | include {if}"],
                    "%s%s down x%d" % (host + " " if host else "", ifn, n), iface=ifn, host=host)
            for (host, ifn), n in downs.items() if n >= FLAP_THRESHOLD]


# Event families whose "down" is cleared by a later "up" for the same device + object.
PAIRED = re.compile(r"^%(LINK|LINEPROTO|OSPF(?:v3|V3)?|DUAL|BGP(?:_SESSION)?)-\d-(UPDOWN|ADJCHG|NBRCHANGE|ADJCHANGE)$")


def resolve_recovered(findings):
    """A down followed later by up (same device, family, interface/neighbor) is marked recovered.
    LINEPROTO down on an interface whose last LINK event is an admin shutdown is info."""
    last, admin = {}, set()
    for i, f in enumerate(findings):
        pm = PAIRED.match(f["source"])
        if pm and f["object"]:
            last[(f["host"], pm.group(1).split("_")[0].upper(), f["object"])] = i
        if f["source"].startswith("%LINK-") and f["interface"]:
            key = (f["host"], f["interface"])
            admin.add(key) if "administratively down" in f["evidence"] else admin.discard(key)
    for i, f in enumerate(findings):
        pm = PAIRED.match(f["source"])
        if f["status"] != "issue" or not pm or not f["object"]:
            continue
        if pm.group(1) == "LINEPROTO" and (f["host"], f["interface"]) in admin:
            f["status"], f["cause"], f["next"] = "info", "介面被 shutdown，line protocol 隨之 down", []
            continue
        j = last[(f["host"], pm.group(1).split("_")[0].upper(), f["object"])]
        if j != i and findings[j]["status"] == "ok":
            f["status"] = "recovered"
    return findings


def analyze(text):
    lines = text.splitlines()
    findings = [f for f in (parse_syslog(l) for l in lines) if f]
    findings = resolve_recovered(findings)
    findings += flap_findings(findings)
    findings += parse_show(lines)
    issues = [f for f in findings if f["status"] == "issue"]
    verdict = "NO INPUT" if not findings else ("ISSUES FOUND" if issues else "HEALTHY")
    return {"verdict": verdict, "issue_count": len(issues), "findings": findings}


LAYER_ORDER = ["L1", "L1/QoS", "L2", "L3", "L4", "L7", "SYS", "UNKNOWN"]
LAYER_NAME = {"L1": "L1 Physical", "L1/QoS": "L1 Physical / QoS", "L2": "L2 Data Link", "L3": "L3 Network",
              "L4": "L4 Transport", "L7": "L5-L7 Application", "SYS": "System (cross-layer)", "UNKNOWN": "Unclassified"}


def render(result):
    out = []
    by_layer = {}
    for f in result["findings"]:
        by_layer.setdefault(f["layer"], []).append(f)
    lowest = None
    for lay in LAYER_ORDER:
        fs = by_layer.get(lay)
        if not fs:
            continue
        out.append("## %s" % LAYER_NAME[lay])
        for f in fs:
            sev = " sev=%d(%s)" % (f["severity"], SEVERITY[f["severity"]]) if f["severity"] is not None else ""
            mark = {"issue": "[FAIL]", "ok": "[ OK ]", "recovered": "[RCVD]", "info": "[INFO]"}[f["status"]]
            where = " ".join(x for x in (f["host"], f["object"]) if x)
            out.append("%s %s %s%s — %s" % (mark, f["source"], where, sev, f["cause"]))
            out.append("       evidence: %s" % f["evidence"][:200])
            for c in f["next"]:
                out.append("       next: %s" % c)
            if f["status"] == "issue" and lowest is None and lay != "UNKNOWN":
                lowest = lay
        out.append("")
    out.append("VERDICT: %s (%d issue(s))" % (result["verdict"], result["issue_count"]))
    if lowest:
        out.append("建議從最低的異常層開始處理：%s" % LAYER_NAME[lowest])
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.files:
            text = "\n".join(open(p, encoding="utf-8", errors="replace").read() for p in a.files)
        else:
            text = sys.stdin.buffer.read().decode("utf-8", "replace")
    except OSError as e:
        print("cannot read input: %s" % e, file=sys.stderr)
        return 2  # keep exit 1 reserved for ISSUES FOUND
    result = analyze(text)
    print(json.dumps(result, ensure_ascii=False, indent=2) if a.json else render(result))
    return {"HEALTHY": 0, "ISSUES FOUND": 1}.get(result["verdict"], 2)


if __name__ == "__main__":
    sys.exit(main())
