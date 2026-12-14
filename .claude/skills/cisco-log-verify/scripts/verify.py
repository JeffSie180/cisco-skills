#!/usr/bin/env python3
"""Classify Cisco switch / WLC syslog and `show` output by OSI layer and give a verdict.

Platforms: IOS, IOS XE (incl. Catalyst 9800 WLC), NX-OS, IOS XR, AireOS WLC,
Cisco Business 250/350 and Catalyst 1200/1300 (letter-severity syslog).

Usage:
  python3 verify.py <file> [<file> ...]      # or read stdin when no file is given
  python3 verify.py --json <file>
  python3 verify.py --since 24h <file>       # only syslog within 24h (or 90m, 7d) of the newest timestamp
Text report groups repeated findings and lists at most MAX_GROUPS groups per layer; --json keeps every finding.
Exit code: 0 = HEALTHY, 1 = ISSUES FOUND, 2 = no recognizable input.
Python 3.9 compatible, stdlib only.
"""
from __future__ import annotations

import argparse
import bisect
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timedelta

# Syslog severity 0-7 (smaller = more serious), per Cisco System Message Guide.
SEVERITY = {0: "emergency", 1: "alert", 2: "critical", 3: "error",
            4: "warning", 5: "notification", 6: "informational", 7: "debugging"}

# %FACILITY[-SUBFACILITY]-SEVERITY-MNEMONIC (IOS, IOS XE, NX-OS, IOS XR, AireOS)
SYSLOG_RE = re.compile(r"%([A-Z][A-Za-z0-9_]*(?:-[A-Z][A-Za-z0-9_]*)*)-([0-7])-([A-Z0-9_]+)")
# Cisco Business 250/350, Catalyst 1200/1300: %LINK-W-Down: gi1/0/1  (letter severity, mixed-case mnemonic)
CBS_RE = re.compile(r"%([A-Z][A-Z0-9_]*)-([FACEWNID])-([A-Za-z][A-Za-z0-9_]*)")
# Catalyst 1300 Administration Guide (Log Settings): first letter of the severity name, Emergency = F.
CBS_SEV = {"F": 0, "A": 1, "C": 2, "E": 3, "W": 4, "N": 5, "I": 6, "D": 7}


def match_tag(line):
    """Return (facility, severity, mnemonic, start, end) of the syslog tag, or None."""
    m = SYSLOG_RE.search(line)
    if m:
        return m.group(1), int(m.group(2)), m.group(3), m.start(), m.end()
    m = CBS_RE.search(line)
    if m:
        return m.group(1), CBS_SEV[m.group(2)], m.group(3), m.start(), m.end()
    return None

# One rule table for syslog: (facility regex, mnemonic regex, optional text regex,
# layer, status, cause, next commands[, pair]). First match wins. status: "issue" | "ok" | "info".
# pair names an event family (link, lineproto, ospf, eigrp, bgp, ap, pcmember): an "issue" is
# marked recovered when the last event of the same family/device/object is "ok"; link downs feed
# the flap detector; a link "info" event is an admin shutdown.
# Text regexes are searched only in the message after the %TAG (hostnames/VRF names never match).
# Mnemonics marked (community) were checked only against Cisco Community posts, not a System Message Guide.
SYSLOG_RULES = [
    # L1
    # IOS / IOS XE / IOS XR (%PKT_INFRA-LINK-3-UPDOWN)
    (r"LINK", r"UPDOWN", r"changed state to up", "L1", "ok", "Link 已恢復 up", [], "link"),
    (r"LINK", r"UPDOWN", r"changed state to administratively down", "L1", "info", "介面被 shutdown（確認是否刻意）", [], "link"),
    (r"LINK", r"UPDOWN", r"changed state to down", "L1", "issue",
     "實體 link down：cable、SFP、對端關機或 shutdown",
     ["show interfaces {if}", "show interfaces transceiver detail", "show interfaces status"], "link"),
    (r"LINEPROTO", r"UPDOWN", r"administratively down", "L2", "info", "介面被 shutdown，line protocol 隨之 down", []),
    (r"LINEPROTO", r"UPDOWN", r"changed state to up", "L2", "ok", "Line protocol 已恢復 up", [], "lineproto"),
    (r"LINEPROTO", r"UPDOWN", r"changed state to down", "L2", "issue",
     "Line protocol down：L1 訊號或 L2 keepalive/encapsulation 問題",
     ["show interfaces {if}", "show interfaces {if} switchport"], "lineproto"),
    (r"LINK", r"CHANGED", r"administratively down", "L1", "info", "介面被 shutdown（確認是否刻意）", [], "link"),
    # Cisco Business / Catalyst 1200/1300: %LINK-W-Down / %LINK-I-Up
    (r"LINK", r"DOWN$", None, "L1", "issue", "實體 link down：cable、對端關機或 shutdown",
     ["show interfaces status", "show logging"], "link"),
    (r"LINK", r"UP$", None, "L1", "ok", "Link up", [], "link"),
    # NX-OS (10.6(2)F System Messages Reference): ETHPORT-5-IF_UP / IF_DOWN_*; generic PORT facility
    (r"ETHPORT|PORT", r"IF_UP", None, "L1", "ok", "介面 up", [], "link"),
    (r"ETHPORT|PORT", r"IF_DOWN_(?:PARENT_|CHANNEL_)?ADMIN_DOWN", None, "L1", "info", "介面被 shutdown（確認是否刻意）", [], "link"),
    (r"ETHPORT", r"IF_DOWN_ERROR_DISABLED|IF_DOWN_CHANNEL_ERR_DISABLED|IF_DOWN_AGGR_PORT_FLAPS", None, "L2", "issue",
     "Port 進入 error-disabled（原因見訊息 Reason）",
     ["show interface status err-disabled", "show logging logfile | include {if}"], "link"),
    (r"ETHPORT", r"IF_ERRDIS_RECOVERY", None, "L2", "info", "嘗試從 error-disabled 恢復（確認之後是否 IF_UP）", []),
    (r"ETHPORT", r"IF_DOWN_PORT_CHANNEL_MEMBERS_DOWN|IF_DOWN_SUSPENDED", None, "L2", "issue",
     "Port-channel 沒有運作中的成員，或成員被 suspended",
     ["show port-channel summary", "show interface {if}"], "link"),
    (r"ETHPORT", r"IF_DOWN_INITIALIZING", None, "L1", "info", "介面初始化中（link up 過程的暫態）", []),
    (r"ETHPORT", r"IF_DOWN_(?:CFG_CHANGE|CHANNEL_MEMBERSHIP_UPDATE_IN_PROGRESS|UPGRADE_IN_PROGRESS|INTERFACE_REMOVED"
     r"|MODULE_REMOVED|OFFLINE|VRF_UNUSABLE|RCF_IN_PROGRESS|NON_PARTICIPATING|INACTIVE)$", None, "L1", "info",
     "介面因設定變更、升級、模組移除等維運動作 down（確認是否預期）", []),
    (r"ETHPORT|PORT", r"IF_DOWN", None, "L1", "issue", "實體 link down（原因見括號，如 Link failure）",
     ["show interface {if}", "show interface {if} transceiver details", "show logging logfile | include {if}"], "link"),
    (r"ETHPORT", r".*", None, "L1", "issue", "ETHPORT 事件", ["show interface {if}"]),
    # ILPOWER / EC / ETC: Catalyst SMG IOS 15.2(7)Ex (EC- prefix) and IOS XE 17.5.x (ETC- prefix)
    (r"ILPOWER", r"\w*POWER_DENY|INVALID_IEEE_CLASS", None, "L1", "issue",
     "PoE 拒絕供電（功率預算不足或 PD class 無效）", ["show power inline", "show power inline {if} detail"], "poe"),
    (r"ILPOWER", r"POWER_GRANTED", None, "L1", "ok", "PoE 已供電", [], "poe"),
    (r"ILPOWER", r"\w+_SPARE_PAIR|SINGLE_PAIRSET_FAULT|PD_POWER_DEMOTE|(POLICE|SENSE)_POWER_INVALID", None, "L1", "issue",
     "PoE 供電錯誤（spare pair / pairset 故障、短路、PD 需求超過硬體上限）",
     ["show power inline {if} detail", "show interfaces {if}"]),
    (r"ILPOWER", r".*", None, "L1", "issue", "PoE 供電異常或預算不足", ["show power inline"]),
    (r"SFF8472", r"THRESHOLD_VIOLATION", r"alarm|warning", "L1", "issue",
     "SFP DOM 超出門檻（光功率/溫度/電壓）：清潔接頭、檢查光纖與距離",
     ["show interfaces {if} transceiver detail"]),
    (r"(GBIC_SECURITY|SFF8472|TRANSCEIVER|PHY)", r".*", None, "L1", "issue",
     "Transceiver/SFP 異常（不支援型號、DOM 告警或硬體錯誤）",
     ["show interfaces transceiver detail", "show inventory"]),
    (r"(ENVMON|CMAN_THERMAL|PLATFORM[_-]ENV|ENVIRONMENT)", r".*", None, "L1", "issue",
     "環境告警：溫度、風扇或電源", ["show environment all"]),
    # NX-OS PLATFORM power / fan / temperature (10.6(2)F)
    (r"PLATFORM", r"PS_OK|PS_FANOK|FAN_OK|FANMOD_FAN_OK|MOD_TEMP\w*OK|PS_RED_MODE_RESTORED", None, "L1", "ok",
     "電源 / 風扇 / 溫度恢復正常", []),
    (r"PLATFORM", r"PS_FOUND|FAN_DETECT|PS_STATUS|FAN_STATUS", None, "L1", "info", "電源 / 風扇偵測或狀態訊息", []),
    # IOS XE smand resource watch, e.g. "flash: value 86% exceeds warning level 70%" (IOS XE 26.1.x SMG)
    (r"PLATFORM", r"ELEMENT_WARNING", None, "SYS", "issue", "系統資源（flash / memory / CPU）超過警告門檻",
     ["dir flash:", "show platform resources"]),
    (r"PLATFORM", r"PS_|FAN|FAIL_REMOVED|MOD_TEMP", None, "L1", "issue", "環境告警：電源、風扇或溫度",
     ["show environment", "show module"]),
    # L2
    (r"PM", r"ERR_DISABLE", None, "L2", "issue",
     "Port 進入 err-disabled（原因見 log 中的 cause）",
     ["show interfaces status err-disabled", "show errdisable recovery"]),
    (r"PM", r"ERR_RECOVER", None, "L2", "info", "嘗試從 err-disabled 自動恢復（確認之後 port 是否真的 up）",
     ["show interfaces status err-disabled"]),
    (r"SPANTREE|STP", r"BLOCK_BPDUGUARD", None, "L2", "issue",
     "BPDU Guard 觸發：PortFast port 收到 BPDU（可能接了 switch）",
     ["show spanning-tree interface {if} detail", "show cdp neighbors {if}"]),
    (r"SPANTREE|STP", r"(ROOTGUARD|LOOPGUARD)_UNBLOCK|UNBLOCK_CONSIST|VPC_PEER_LINK_INCONSIST_UNBLOCK|DISPUTE_CLEARED"
     r"|UNBLOCK_DETECTED_PVST_PEER|PVSTSIM_OK|BRIDGE_ASSURANCE_UNBLOCK|L2GW_BACKBONE_UNBLOCK", None, "L2", "ok",
     "STP 阻擋解除（Root/Loop Guard、port consistency 或 vPC peer-link 不一致已清除）", []),
    (r"SPANTREE|STP", r"(ROOTGUARD|LOOPGUARD)_CONFIG_CHANGE", None, "L2", "info", "Root/Loop Guard 設定變更", []),
    (r"SPANTREE|STP", r"VPC_PEER_LINK_INCONSIST", None, "L2", "issue", "vPC peer-link 偵測到 STP 不一致，port 被阻擋",
     ["show vpc brief", "show spanning-tree inconsistentports"]),
    (r"SPANTREE|STP", r"ROOTGUARD|LOOPGUARD|RECV_PVID_ERR|BLOCK_PVID|RX_1QPVIDERR|RX_BLKPORTPVID|TX_BLKPORTPVID"
     r"|BLOCK_PORT_TYPE|RECV_1Q_NON_TRUNK|DISPUTE|BLOCK_DETECTED_PVST_PEER", None, "L2", "issue",
     "STP 保護機制觸發（Root/Loop Guard、PVID、port type 不一致或 dispute）",
     ["show spanning-tree inconsistentports", "show spanning-tree vlan <id>"]),
    (r"STP", r"PORTSTATUS", None, "L2", "info", "STP port 狀態變化（CBS，community 佐證）", []),
    # A single topology change is routine; topo_findings() flags repeats on one interface.
    (r"SPANTREE|STP", r"TOPOTRAP|TOPO_CHANGE", None, "L2", "info", "STP topology change（單筆通常為正常拓樸變化）",
     ["show spanning-tree detail | include ieee|occurr|from"]),
    (r"L2FM", r"L2FM_MAC_FLAP_RE_ENABLE", None, "L2", "ok", "MAC flap 結束，重新啟用 MAC learning", []),
    (r"SW_MATM|L2FM", r"MACFLAP|L2FM_MAC_MOVE|L2FM_MAC_FLAP", None, "L2", "issue",
     "MAC flapping：同一 MAC 在多個 port 間跳動（L2 loop，或無線 client 在兩個上行方向間漫遊）",
     ["show mac address-table address <mac>", "show spanning-tree"]),
    # DHCP snooping (IOS / IOS XE). Show commands from Doc 217055; message meanings from Cisco Community only (no
    # message guide read), so every cause is tagged (community). UNTRUSTED_PORT / NONZERO_GIADDR are FAIL as a
    # judgment call: the packets are dropped. Fixes that loosen snooping are named with their risk, not as steps.
    (r"DHCP_SNOOPING", r"DHCP_SNOOPING_UNTRUSTED_PORT", None, "L2", "issue",
     "Untrusted port 收到 DHCP server 封包（OFFER/ACK/NAK）被丟棄：可能有 rogue DHCP server，"
     "或通往合法 DHCP server 的 uplink 沒設 trust；設 trust 會關閉該 port 的 rogue DHCP 防護，"
     "先確認 port 接的是合法 server 再變更 (community)",
     ["show ip dhcp snooping", "show ip dhcp snooping statistics", "show mac address-table address <mac>"]),
    (r"DHCP_SNOOPING", r"DHCP_SNOOPING_NONZERO_GIADDR", None, "L2", "issue",
     "Untrusted port 收到帶 giaddr 或 option 82 的 DHCP 封包被丟棄，client 可能拿不到 IP："
     "常見於下游 switch 插入 option 82 或有設備做 relay（經驗值）；"
     "設 trust 或 allow-untrusted 會放寬該 port 的檢查，先確認下游設備再變更 (community)",
     ["show ip dhcp snooping", "show ip dhcp snooping statistics", "show mac address-table address <mac>"]),
    (r"DHCP_SNOOPING", r"DHCP_SNOOPING_MATCH_MAC_FAIL", None, "L2", "info",
     "DHCP 封包的 chaddr 與來源 MAC 不符被丟棄（ip dhcp snooping verify mac-address）："
     "常見於無線 bridge 或 relay，大量出現才需追查 (community)", ["show ip dhcp snooping statistics"]),
    (r"DHCP_SNOOPING", r"DHCP_SNOOPING_FAKE_INTERFACE", None, "L2", "info",
     "DHCP RELEASE/DECLINE 從 binding 以外的 port 進來被丟棄：client 換 port 時常見，大量出現才需追查 (community)",
     ["show ip dhcp snooping binding"]),
    (r"DHCP_SNOOPING", r"(?:DHCP_SNOOPING_)?(?:ERRDISABLE_WARNING|RATE_LIMIT_EXCEEDED)", None, "L2", "issue",
     "DHCP 封包超過 ip dhcp snooping limit rate，port 可能被 err-disable (community)",
     ["show ip dhcp snooping", "show interfaces status err-disabled"]),
    (r"DHCP_SNOOPING", r"(?:DHCP_SNOOPING_)?AGENT_OPERATION_FAILED", None, "L2", "issue",
     "DHCP snooping binding database 寫入/讀取失敗（檢查 URL 與儲存空間）(community)",
     ["show ip dhcp snooping database"]),
    (r"DHCP_SNOOPING", r".*", None, "L2", "issue", "DHCP snooping 告警（未收錄的 mnemonic，severity 0-4 才判異常）",
     ["show ip dhcp snooping", "show ip dhcp snooping statistics"]),
    (r"PORT_SECURITY", r".*", None, "L2", "issue", "Port-security 違規",
     ["show port-security interface {if}"]),
    (r"(EC|ETC)", r"COMPATIBLE", None, "L2", "ok", "介面與 port-channel 成員參數相容", []),
    (r"(EC|ETC)", r"PORTDOWN|STAYDOWN", None, "L2", "info", "Port-channel 被 shutdown，成員隨之 down（確認是否刻意）", []),
    (r"(EC|ETC)", r"MINLINKS_MET", None, "L2", "ok", "Port-channel 成員數達 min-links，恢復 up", [], "minlinks"),
    (r"(EC|ETC)", r"(VSS_)?MINLINKS_NOTMET", None, "L2", "issue", "Port-channel 成員數不足 min-links 而 down",
     ["show etherchannel summary", "show etherchannel detail"], "minlinks"),
    (r"(EC|ETC|LACP|PAGP)", r"CANNOT_BUNDLE|L3DONTBNDL|DONTBNDL|UNSUITABLE|ERRPROT|NOPAGP|NOLACP|CANNOT_ALLOCATE",
     None, "L2", "issue",
     "EtherChannel 成員無法加入 bundle（兩端參數或協定不一致）", ["show etherchannel summary", "show etherchannel detail"]),
    (r"(EC|ETC|LACP|PAGP)", r"UNBUNDLE", None, "L2", "issue", "EtherChannel 成員離開 bundle",
     ["show etherchannel summary", "show interfaces {if}"], "pcmember"),
    (r"(EC|ETC|LACP|PAGP)", r"BUNDLE", None, "L2", "ok", "EtherChannel 成員加入 bundle", [], "pcmember"),
    (r"(EC|ETC|LACP|PAGP)", r".*", None, "L2", "issue", "EtherChannel 成員異常或設定不一致",
     ["show etherchannel summary", "show etherchannel detail"]),
    # NX-OS port-channel members (10.6(2)F)
    (r"ETH_PORT_CHANNEL", r"PORT_UP", None, "L2", "ok", "Port-channel 成員 up", [], "pcmember"),
    (r"ETH_PORT_CHANNEL", r"PORT_DOWN", None, "L2", "issue", "Port-channel 成員 down",
     ["show port-channel summary", "show interface {if}"], "pcmember"),
    (r"ETH_PORT_CHANNEL", r"PORT_SUSPENDED|IF_DOWN_SUSPENDED", None, "L2", "issue",
     "Port-channel 成員 suspended（兩端 mode/speed/LACP 不一致）",
     ["show port-channel summary", "show port-channel compatibility-parameters"], "pcmember"),
    (r"ETH_PORT_CHANNEL", r".*", None, "L2", "issue", "Port-channel 狀態變化", ["show port-channel summary"]),
    # NX-OS vPC: N9K System Messages Reference 10.6(2)F (VPC Messages) and 9.2(4). Down/up pairs per object.
    (r"VPC", r"PEER_KEEP_ALIVE_(?:RECV|SEND)_SUCCESS", None, "L2", "ok", "vPC peer-keepalive 已恢復", [], "vpcka"),
    (r"VPC", r"PEER_KEEP_ALIVE_(?:RECV|SEND)_FAIL", None, "L2", "issue",
     "vPC peer-keepalive 失敗：檢查 keepalive 路徑（常在 management VRF）；同時 peer-link down 有 dual-active 風險",
     ["show vpc peer-keepalive", "show vpc brief"], "vpcka"),
    (r"VPC", r"PEER_KEEP_ALIVE_STATUS|PEER_KEEP_ALIVE_\w+_INT_LATEST", None, "L2", "info", "vPC peer-keepalive 狀態訊息", []),
    (r"VPC", r"VPC_PEER_LINK_UP", None, "L2", "ok", "vPC peer-link 已恢復 up", [], "vpcpeerlink"),
    (r"VPC", r"VPC_PEER_LINK_DOWN|VPC_PEER_LINK_BRINGUP_FAILED|VPC_SUSP_ALL_VPC", None, "L2", "issue",
     "vPC peer-link down 或無法建立：secondary 會 suspend 所有 vPC",
     ["show vpc brief", "show port-channel summary", "show vpc peer-keepalive"], "vpcpeerlink"),
    (r"VPC", r"VPC_UP", None, "L2", "ok", "vPC 已 up", [], "vpc"),
    (r"VPC", r"VPC_DOWN|VPC_BRINGUP_FAILED", None, "L2", "issue", "vPC down（原因見括號）",
     ["show vpc brief", "show vpc consistency-parameters vpc <id>"], "vpc"),
    (r"VPC", r"PEER_VPC_UP", None, "L2", "ok", "Peer 端 vPC 已 up", [], "peervpc"),
    (r"VPC", r"PEER_VPC_DOWN|PEER_VPC_BRINGUP_FAILED", None, "L2", "issue", "Peer 端 vPC down（原因見括號）",
     ["show vpc brief"], "peervpc"),
    (r"VPC", r"GLOBAL_CONSISTENCY_SUCCESS", None, "L2", "ok", "vPC global consistency 通過", [], "vpcglobal"),
    (r"VPC", r"GLOBAL_CONSISTENCY_FAILED", None, "L2", "issue", "vPC global (Type-1) consistency 失敗",
     ["show vpc consistency-parameters global"], "vpcglobal"),
    (r"VPC", r"INTF_CONSISTENCY_SUCCESS", None, "L2", "ok", "vPC 介面 consistency 通過", [], "vpcintf"),
    (r"VPC", r"INTF_CONSISTENCY_FAILED", None, "L2", "issue", "vPC 介面 consistency 失敗",
     ["show vpc consistency-parameters vpc <id>"], "vpcintf"),
    (r"VPC", r"VPC_PER_VLAN_CONSISTENCY_PASSED", None, "L2", "ok", "vPC per-VLAN consistency 通過", [], "vpcvlan"),
    (r"VPC", r"VPC_PER_VLAN_CONSISTENCY_FAILED", None, "L2", "issue", "vPC per-VLAN consistency 失敗（部分 VLAN 被 suspend）",
     ["show vpc consistency-parameters vlans"], "vpcvlan"),
    (r"VPC", r"ORPHANPORT_RESUME", None, "L2", "ok", "Orphan port 解除 suspend", [], "orphan"),
    (r"VPC", r"ORPHANPORT_SUSPEND", None, "L2", "issue", "Orphan port 被 suspend（peer-link down 或無 vPC role）",
     ["show vpc orphan-ports", "show vpc brief"], "orphan"),
    (r"VPC", r"PEER_UNREACHABLE|TRACK_INTFS_DOWN", None, "L2", "issue", "vPC peer 不可達或 tracked interface down",
     ["show vpc brief", "show vpc peer-keepalive"]),
    (r"VPC", r"VPC_ROLE_CHANGE|VPC_PEER_ROLE_CHANGE|VPC_ROLE_PREMPT", None, "L2", "info",
     "vPC role 變更（通常是 peer 故障或重開的結果，請找同時間的根因事件）", ["show vpc role"]),
    (r"VPC", r".*", None, "L2", "issue", "vPC 狀態異常（peer-link、keepalive 或 consistency）",
     ["show vpc brief", "show vpc peer-keepalive", "show vpc consistency-parameters global"]),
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
    # IOS XR: %ROUTING-OSPF-5-ADJCHG : Process N, Nbr X on <if> in area A from FULL to DOWN, Neighbor Down: <reason>
    # (Cisco Expo IOS XR Troubleshooting deck on cisco.com).
    # IOS/XE/XR: ADJCHG "from X to FULL"; NX-OS (N9K Routing Messages 10.5(2)F): ADJCHANGE "Nbr X on Y went Z",
    # NBRSTATE "Process X, Nbr Y on Z from A to B, reason"
    (r"OSPF(?:v3|V3)?", r"ADJCHG|ADJCHANGE|NBRSTATE", r"to FULL|went FULL", "L3", "ok", "OSPF adjacency 建立完成 (FULL)", [], "ospf"),
    (r"OSPF(?:v3|V3)?", r"ADJCHG|ADJCHANGE|NBRSTATE", r"to DOWN|went DOWN", "L3", "issue", "OSPF adjacency 中斷",
     ["show ip ospf neighbor", "show ip ospf interface {if}"], "ospf"),
    # log-adjacency-changes detail logs INIT/2WAY/EXSTART steps; DROTHER peers legitimately stay 2WAY
    (r"OSPF(?:v3|V3)?", r"ADJCHG|ADJCHANGE|NBRSTATE", None, "L3", "info", "OSPF adjacency 狀態轉換（中間狀態）；卡住時用 show 指令確認",
     ["show ip ospf neighbor"]),
    (r"OSPF", r"BFD_DOWN", None, "L3", "info", "BFD 通知 OSPF neighbor down（對照同時間的 ADJCHANGE）",
     ["show bfd neighbors", "show ip ospf neighbors"]),
    (r"OSPF(?:v3|V3)?", r"ERRRCV|BADAUTH|NOVALIDKEY", None, "L3", "issue",
     "OSPF 參數/認證不一致", ["show ip ospf interface {if}"]),
    (r"DUAL", r"NBRCHANGE", r"\) is up\b", "L3", "ok", "EIGRP neighbor up", [], "eigrp"),
    (r"DUAL", r"NBRCHANGE", r"\) is resync\b", "L3", "info",
     "EIGRP neighbor resync（graceful restart 或 soft reset，adjacency 未中斷）", []),
    (r"DUAL", r"NBRCHANGE", None, "L3", "issue", "EIGRP neighbor down",
     ["show ip eigrp neighbors", "show ip eigrp interfaces"], "eigrp"),
    # IOS XR: %ROUTING-BGP-5-ADJCHANGE : neighbor X Up (VRF: default) (XR 12000 BGP command reference);
    # ADJCHANGE_DETAIL : neighbor X Down - <reason> (IOS XR Deployment Best Practices).
    (r"BGP(?:_SESSION)?", r"ADJCHANGE", r"neighbor \S+(?: vpn vrf \S+)? Up\b", "L3", "ok", "BGP session Up", [], "bgp"),
    (r"BGP(?:_SESSION)?", r"ADJCHANGE|NOTIFICATION", None, "L3", "issue",
     "BGP session down 或收到 NOTIFICATION",
     ["show ip bgp summary", "show ip bgp neighbors <ip> | include Last reset"], "bgp"),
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
    # Wireless: Catalyst 9800 AP_JOIN_DISJOIN, sev 5 "AP Event: [chars]" (IOS XE 17.15 System Message Guide).
    # Disjoined lines: "AP Name: X Mac: m Session-IP: a[p] b[5246] Disjoined <reason>" (Docs 221705, Global Use
    # AP deployment guide, Doc 226195); FN63942 shows a "CAPWAP DTLS session closed for AP, cause: ..." variant.
    # Cisco docs show "Joined" only as an Event value of show wireless stats ap history; the syslog wording is from
    # Cisco Community posts. AireOS CAPWAP: Doc 119286.
    (r"CAPWAPAC_SMGR_TRACE_MESSAGE", r"AP_JOIN_DISJOIN", r"\bJoined", "L4", "ok", "AP 已 join WLC", [], "ap"),
    (r"CAPWAPAC_SMGR_TRACE_MESSAGE", r"AP_JOIN_DISJOIN", r"Disjoined Image Download Success", "L4", "info",
     "AP 下載新 image 後重開（升級的正常流程，之後應再 join）", ["show ap image"]),
    (r"CAPWAPAC_SMGR_TRACE_MESSAGE", r"AP_JOIN_DISJOIN", r"Image Download Fail", "SYS", "issue",
     "AP image 下載失敗：檢查 TFTP/SFTP 路徑、帳密與可達性", ["show ap image", "show logging | include INSTALL"]),
    (r"CAPWAPAC_SMGR_TRACE_MESSAGE", r"AP_JOIN_DISJOIN", None, "L4", "issue",
     "AP 與 WLC 的 CAPWAP/DTLS session 中斷（原因見訊息尾端：DTLS close、heartbeat、AP auth failure…）",
     ["show wireless stats ap history", "show wireless stats ap join summary",
      "show logging profile wireless filter mac <ap-mac>"], "ap"),
    (r"CAPWAP|LWAPP", r"DTLS_CLOSED_ERR", None, "L4", "issue",
     "AP DTLS 連線關閉（原因見訊息尾端，如 Regulatory Domain Mismatch、憑證/時間錯誤）",
     ["show msglog", "show ap join stats summary all", "show time"], "ap"),
    (r"CAPWAP|LWAPP", r"ERRORLOG", r"Go join a capwap controller", "L4", "info", "AP 開始尋找 WLC（例行訊息）", []),
    (r"CAPWAP|LWAPP", r"EVENTLOG|DHCP_OPTION_43|SENDJOIN", None, "L4", "info", "AP CAPWAP discovery/join 過程訊息", []),
    # 9800 messages below: Cisco Community only (wireless m-p/4977630, td-p/5133126); seen on a real 9800-CL.
    (r"APMGR_TRACE_MESSAGE", r"WLC_EXEC_MSG", r"PMK propagation", "L2", "issue",
     "PMK cache 無法同步到 AP：影響 802.11r / OKC 快速漫遊（default site tag 不會同步，改用自訂 site tag）(community)",
     ["show wireless tag site summary", "show ap tag summary"]),
    (r"APMGR_TRACE_MESSAGE", r"WLC_AP_LOG_MSG", r"reboot was due to crash", "SYS", "issue",
     "AP 上次重開機原因為 crash (community)", ["show ap crash-file", "show ap uptime"]),
    (r"SWPORT", r"MAC_CONFLICT", None, "L2", "issue",
     "有線 port 學到的 MAC 與無線 client 相同：檢查是否有第二台 WLC、L2 loop，或 9800-CL 的 vSwitch promiscuous 設定 (community)",
     ["show wireless client mac-address <mac> detail", "show mac address-table address <mac>"]),
    # 9800 client / licensing / HA / cloud: IOS XE 17.18 System Message Guide (CLIENT_EXCLUSION_SERVER, CLIENT_ORCH_LOG,
    # CLOUDM_ONBOARDING_DRAGONFLY); Doc 218395 (exclusion commands), Doc 221756 (MSGDEVICENOTREG), Doc 220277 (HA SSO).
    # IOS XE 26.1.x System Message Guide: same event, own mnemonic ("legit ifid ..., current ifid ...").
    (r"CLIENT_ORCH_LOG", r"ADD_TO_EXCLUSIONLIST_MAC_THEFT_REASON", None, "L2", "issue",
     "Client 因 MAC theft 被排除：同一 MAC 出現在另一個介面",
     ["show wireless exclusionlist", "show wireless device-tracking database mac"]),
    (r"CLIENT_EXCLUSION_SERVER|CLIENT_ORCH_LOG", r"ADD_TO_EXCLUSIONLIST_REASON", r"theft", "L2", "issue",
     "Client 因 IP / MAC theft 被排除：另一台設備使用相同 IP 或 MAC",
     ["show wireless exclusionlist", "show wireless device-tracking database ip <ip>"]),
    (r"CLIENT_EXCLUSION_SERVER|CLIENT_ORCH_LOG", r"ADD_TO_EXCLUSIONLIST_REASON", None, "L2", "issue",
     "Client 被加入 exclusion list（原因見訊息尾端，例如 Wrong PSK、802.1X 失敗）",
     ["show wireless exclusionlist", "show wireless stats client delete reasons"]),
    (r"CLIENT_ORCH_LOG", r"CLIENT_ADDED_TO_RUN_STATE", None, "L2", "info", "Client 連線完成（RUN state）", []),
    (r"CLOUDM_ONBOARDING_DRAGONFLY", r"CLOUDM_ONBOARDING_SUCCESS", None, "L7", "ok", "Cloud Monitoring token 取得成功", [], "cloudm"),
    (r"CLOUDM_ONBOARDING_DRAGONFLY", r".*", None, "L7", "issue",
     "Meraki Cloud Monitoring onboarding 失敗（token 請求連不到雲端：檢查 DNS、proxy、對外 HTTPS）", [], "cloudm"),
    (r"IOSXE_EWLC_LICENSE", r"MSGDEVICENOTREG", None, "SYS", "issue",
     "9800-CL 未註冊：寬限期後只允許 50 台 AP，需完成 Smart Licensing 註冊", ["show license summary"]),
    (r"STACKMGR", r"KA_MISSED", None, "SYS", "issue", "HA SSO / stack keepalive 遺失：檢查 RP / RMI 鏈路",
     ["show chassis", "show redundancy", "show chassis rmi"]),
    # Severity 6 in the IOS XE 26.1.x System Message Guide, but a lost member is a fault; READY pairs as recovery.
    (r"STACKMGR|NODE_HDLR", r"(?:CHASSIS|SWITCH)_REMOVED", None, "SYS", "issue",
     "Stack member / chassis 離開（含 keepalive failure）：確認是否刻意，檢查 stack cable、電源與 RP / RMI 鏈路",
     ["show switch", "show chassis", "show redundancy"], "stackmember"),
    (r"STACKMGR|NODE_HDLR", r"(?:CHASSIS|SWITCH)_READY", None, "SYS", "ok", "Stack member / chassis 已 ready", [], "stackmember"),
    # Doc 222539 (ASR punt policer): drops of punted packets, routine unless they keep growing; no 9800 doc found.
    (r"PUNT_INJECT", r"DROP_PUNT_CAUSE", None, "L3", "info",
     "送往 CPU 的封包被 punt policer 丟棄（例如 subnet broadcast）：單筆通常無影響，持續增加再查來源", []),
    # CSCwc67885 (via BugZero mirror): replay alerts in bursts on a mobility tunnel, no impact; the AP CAPWAP case
    # (dst_port 5246) seen on a real 9800-CL has no Cisco doc, so info with a "watch for disjoin" hint.
    (r"DTLS", r"REPLAY_ERROR_DTLS", None, "L4", "info",
     "DTLS anti-replay 丟棄重複或過舊 sequence 的封包：零星出現通常無影響（CSCwc67885）；同一來源大量出現或伴隨 AP disjoin / mobility down 再查",
     ["show ap summary", "show wireless mobility summary"]),
    (r"CW_LIC", r"AP_AIR_STATE", None, "SYS", "info", "AP 授權狀態變更為 AIR（例行）", []),
    (r"CW_LIC", r"ENFORCED_AP", None, "SYS", "issue", "AP 因授權強制執行而關閉 radio：授權數量不足",
     ["show license summary", "show license usage"]),
    # Mnemonics and severity: IOS XE 26.1.x System Message Guide, which only gives "Warning : [chars]" and
    # "config check: [chars]"; the wording below is from a real 9800-CL show tech.
    (r"CAPWAPAC_SMGR_TRACE_MESSAGE", r"AP_MSG_THRESHOLD", r"turning off client throttling", "L4", "ok",
     "AP CAPWAP 訊息佇列恢復，解除 client throttling", [], "apq"),
    (r"CAPWAPAC_SMGR_TRACE_MESSAGE", r"AP_MSG_THRESHOLD", None, "L4", "issue",
     "AP CAPWAP 訊息在 WLC 佇列過久，啟動 client throttling（WLC 或 AP 路徑負載過高）",
     ["show processes cpu platform sorted | include wncd", "show wireless stats ap join summary"], "apq"),
    (r"APMGR_TRACE_MESSAGE", r"WLC_CONFIG_CHECKER_WARNING", None, "L4", "info",
     "AP join 時的設定檢查提醒（例如 AP 未設定 primary WLC 名稱 / IP、AP mode 被變更）",
     ["show ap config general | include Primary Cisco"]),
    (r"CAPWAP|LWAPP|APMGR_TRACE_MESSAGE|CAPWAPAC_SMGR_TRACE_MESSAGE", r".*", None, "L4", "issue",
     "AP / CAPWAP 異常", ["show ap summary", "show msglog"], "ap"),
    (r"SESSION_MGR", r"FAIL", r"ACL Failure", "L7", "issue", "下載 ACL (dACL) 套用失敗：檢查 RADIUS 回傳的 ACL 與設備設定",
     ["show access-session", "show ip access-lists"]),
    # IOS XE 26.1.x System Message Guide: severity 5, but the port has been error-disabled.
    (r"SESSION_MGR", r"SECURITY_VIOLATION", None, "L2", "issue",
     "802.1X / MAB security violation：介面出現超過 host mode 允許的 MAC，port 已 error-disabled",
     ["show interfaces status err-disabled", "show access-session interface {if} details"]),
    (r"DOT1X|SESSION_MGR|MAB", r"FAIL", None, "L7", "info",
     "單一 client 認證/授權失敗（大量出現才判為異常，見 client-auth 統計）",
     ["show access-session", "show logging profile wireless filter mac <client-mac>"]),
    # L5-L7
    (r"SEC_LOGIN", r"LOGIN_FAILED", None, "L7", "issue", "登入失敗（帳密錯誤或暴力嘗試）",
     ["show login failures", "show users"]),
    (r"SEC_LOGIN", r"LOGIN_SUCCESS", None, "L7", "ok", "登入成功", []),
    (r"DMI", r"AUTH_PASSED", None, "L7", "ok", "NETCONF / RESTCONF 管理登入成功", []),
    # RADIUS_AUDIT_MESSAGE: severity 6 copies of the RADIUS messages (IOS XE 26.1.x System Message Guide).
    (r"RADIUS_AUDIT_MESSAGE", r"RADIUS_DEAD|ALLDEADSERVER", None, "L7", "issue", "RADIUS server 無回應", ["show aaa servers"]),
    (r"(RADIUS|RADIUS_AUDIT_MESSAGE|TACACS|AAA)", r"\w*ALIVE", None, "L7", "ok", "AAA server 恢復可達", []),
    # Cisco Community security KB ta-p/3124096: accounting is on but no server of that type is defined/reachable.
    (r"AAA", r"BADSERVERTYPEERROR", None, "L7", "issue",
     "AAA accounting 指向的 TACACS+/RADIUS server 未設定或不可達 (community)",
     ["show running-config | section aaa|tacacs|radius", "show tacacs", "show aaa servers"]),
    # PKI: FN72298 and CSCvz79364 show CRL_FETCH_FAIL for unreachable CRL URLs; it only breaks the services that
    # validate with that trustpoint (Smart Licensing, Catalyst Center, VPN).
    (r"PKI", r"CRL_FETCH_FAIL|TRUSTPOOL_DOWNLOAD_FAILURE|HOSTNAME_RESOLVE_ERR", None, "L7", "info",
     "憑證 CRL / trustpool 下載失敗（連不到 CRL URL 或 DNS）：只影響用該 trustpoint 驗證的服務",
     ["show crypto pki trustpoints status", "show crypto pki crls"]),
    (r"(RADIUS|TACACS|AAA)", r".*", None, "L7", "issue", "AAA server 不可達或認證失敗",
     ["show aaa servers"]),
    # Cisco Business: %COPY-W-TRAP is logged on a successful copy/write (unverified against a CBS guide)
    (r"COPY", r"TRAP", r"completed successfully", "SYS", "info", "檔案複製完成（例如 write / copy 存檔）", []),
    (r"SSHD", r"INFO_FAILURE", r"Failed authentication", "L7", "issue", "SSH 登入失敗（帳密錯誤或暴力嘗試）",
     ["show ssh session details", "show logging | include INFO_FAILURE"]),
    (r"SSHD?", r".*", None, "L7", "issue", "SSH 錯誤", ["show ip ssh", "show line vty 0 4"]),
    # IOS XR %SECURITY-LOGIN-6-AUTHEN_SUCCESS (Cisco 8000 logging reference); %SECURITY-LOGIN-4-AUTHEN_FAILED and
    # %SECURITY-SSHD-4-INFO_FAILURE "Failed authentication attempt by user X" (ASR 9000 System Security CG 24.x, AAA)
    (r"LOGIN", r"AUTHEN_SUCCESS", None, "L7", "ok", "登入成功", []),
    (r"LOGIN", r"AUTHEN_FAILED", None, "L7", "issue", "登入失敗（帳密錯誤或暴力嘗試）",
     ["show users", "show aaa user-group", "show logging | include AUTHEN_FAILED"]),
    # IOS XE OBFL entries (show logging onboard in show tech, real C9400/C9500 output); not in a System Message Guide.
    (r"IOSXE", r"(?:TRANSCEIVER|SPA|PS|FAN\w*)_(?:INSERTED|REMOVED)", None, "L1", "info", "模組 / 電源 / 光模組插拔紀錄（OIR）", []),
    (r"IOSXE", r"DIAGNOSTICS_PASSED", None, "L1", "ok", "硬體自我診斷通過", []),
    (r"IOSXE", r"DIAGNOSTICS_FAILED|PS_FAULT", None, "L1", "issue", "硬體診斷失敗或電源故障",
     ["show environment all", "show diagnostic result switch all", "show logging onboard switch active status"]),
    # Not in any System Message Guide found; Cisco Community only (routing m-p/5095112, switching td-p/5282823).
    (r"CRYPTO_ENGINE", r"CSDL_COMPLIANCE_RSA_WEAK_KEYS", None, "L7", "info",
     "RSA key pair 不符合 Cisco 安全規範（key 長度不足，建議 2048 bit 以上），非連線故障 (community)",
     ["show crypto key mypubkey rsa"]),
    (r"IOSXE", r"PLATFORM", r"Stealthwatch Cloud is not initialized", "SYS", "info",
     "未設定 Stealthwatch Cloud 時被執行 show stealthwatch-cloud（常見於 Catalyst Center assurance 輪詢），非故障 (community)",
     []),
    # NTP: IOS XE 17.5.x SMG (PEERUNREACH/PEERREACH/UNSYNC/PEERSYNC). SYNC_LOSS is IOS XR %IP-IP_NTP-5-SYNC_LOSS
    # "Synchronization lost : <peer> : <reason>"; not in any Cisco doc found, Cisco Community only.
    (r"NTP", r"PEERUNREACH", None, "L7", "issue", "NTP peer 不可達", ["show ntp associations detail"], "ntppeer"),
    (r"NTP", r"PEERREACH", None, "L7", "ok", "NTP peer 恢復可達", [], "ntppeer"),
    (r"NTP", r"UNSYNC", None, "L7", "issue", "NTP 失去同步", ["show ntp associations", "show ntp status"], "ntpsync"),
    (r"NTP", r"PEERSYNC", None, "L7", "ok", "NTP 已同步到 peer", [], "ntpsync"),
    (r"(?:IP_)?NTP", r"\w*SYNC_LOSS", None, "L7", "issue", "NTP 失去同步（IOS XR）(community)",
     ["show ntp associations", "show ntp status"]),
    (r"(?:IP_)?NTP", r".*", None, "L7", "issue", "NTP 同步問題", ["show ntp associations", "show ntp status"]),
    (r"DHCPD", r".*", None, "L7", "issue", "DHCP server 衝突或異常",
     ["show ip dhcp conflict", "show ip dhcp pool"]),
    (r"SNMP", r"AUTHFAIL", None, "L7", "issue", "SNMP 認證失敗", ["show snmp"]),
    # System (cross-layer)
    (r"SYS", r"CONFIG_I", None, "SYS", "ok", "設定被修改（變更紀錄，對照事故時間）",
     ["show archive log config all"]),
    (r"SYS", r"PRIVCFG_ENCRYPT_SUCCESS", None, "SYS", "ok", "Private config 加密完成（開機例行）", []),
    (r"SYS", r"LOGOUT", None, "L7", "info", "使用者登出（例行）", []),
    (r"SYS", r"MALLOCFAIL", None, "SYS", "issue", "記憶體配置失敗", ["show memory statistics"]),
    (r"SYS", r"CPUHOG", None, "SYS", "issue", "Process 長時間佔用 CPU", ["show processes cpu sorted"]),
    (r"SYS", r"RESTART|RELOAD", None, "SYS", "issue", "設備重新啟動",
     ["show version | include reason|uptime"]),
    # NX-OS supervisor (10.6(2)F)
    (r"SYSMGR", r"HASWITCHOVER", None, "SYS", "issue", "Supervisor 切換", ["show system redundancy status", "show module"]),
    (r"SYSMGR", r".*", None, "SYS", "issue", "System manager 告警", ["show system redundancy status", "show cores"]),
]
# Facility is matched whole; mnemonic as a case-insensitive prefix (MACFLAP matches MACFLAP_NOTIF,
# DOWN$ matches CBS "Down"). Catch-all rules (mnemonic ".*") only flag sev 0-4; sev >= 5 is routine.
SYSLOG_RULES = [(re.compile(r"^(?:%s)$" % r[0]), re.compile(r"^(?:%s)" % r[1], re.I),
                 re.compile(r[2], re.I) if r[2] else None, r[3], r[4], r[5], r[6], r[1] == r".*",
                 r[7] if len(r) > 7 else None)
                for r in SYSLOG_RULES]

# Lines without a %TAG (AireOS debug / msglog text, Doc 119286): (regex, layer, cause, next commands[, status]).
# All are paired by AP MAC, so an AP that later gets a Join Response is marked recovered.
TEXT_RULES = [(re.compile(r[0]), r[1], r[2], r[3], r[4] if len(r) > 4 else "issue") for r in [
    (r"Join Response sent", "L4", "WLC 已回覆 AP Join Response（AP join 成功）", [], "ok"),
    (r"Regulatory Domain Mismatch", "L1", "AP regulatory domain 與 WLC country 不符，AP 無法 join", ["show ap summary"]),
    (r"AP Authorization failure", "L7", "AP 不在 authorization list（AP auth-list / AAA AP policy）", ["show auth-list"]),
    (r"Did not receive the Join response", "L4", "AP 送出 Join Request 未收到回應：檢查 UDP 5246/5247 與路徑",
     ["show ap summary", "show ap join stats summary all"]),
    (r"Peer certificate verification failed|Certificate verified failed|does not include valid certificate", "L7",
     "AP/WLC 憑證驗證失敗：檢查時間、憑證效期與 MIC/SSC", ["show time"]),
    (r"Bad certificate", "L7", "DTLS 憑證驗證失敗：檢查 WLC 時間與 AP/WLC 憑證效期", ["show time"]),
]]

IF_NAME = re.compile(
    r"\b((?:App)?(?:TenGigabit|TwentyFiveGig|FortyGigabit|HundredGig|FiveGigabit|TwoGigabit|Gigabit|Fast)?Ethernet"
    r"\d+(?:/\d+)*(?:\.\d+)?"
    r"|(?:TwentyFiveGigE|FortyGigE|HundredGigE|FourHundredGigE)\d+(?:/\d+)*(?:\.\d+)?"
    r"|(?:Twe|Te|Tw|Fo|Hu|Gi|Fa|Ap|Po|Vl|Tu|Lo)\d+(?:/\d+)*(?:\.\d+)?"
    r"|Port-channel\d+(?:\.\d+)?|Vlan ?\d+|Tunnel\d+|Loopback\d+|Serial\d+(?:/\d+)*(?::\d+)?"
    r"|(?:Dialer|Cellular|BDI|BVI|Virtual-Access|Multilink)\d+(?:/\d+)*(?:\.\d+)?"
    # NX-OS, IOS XR, Cisco Business / Catalyst 1200/1300 forms
    r"|(?:Eth|port-channel|loopback|nve|mgmt|Bundle-Ether|TenGigE|MgmtEth|tunnel-te)\d+(?:/[\w]+)*(?:\.\d+)?"
    r"|(?:gi|te|fa|tw|Po)\d+(?:/\d+)*)\b")
PORT_CHANNEL = re.compile(r"^(?:Port-channel|port-channel|Po|Bundle-Ether)\d", re.I)
MAC = re.compile(r"\b([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")

FLAP_THRESHOLD = 3  # >= N down events on one interface in the input = flapping
TOPO_THRESHOLD = 3  # >= N STP topology changes on one interface (or one device if no interface) = unstable
CLIENT_FAIL_THRESHOLD = 10  # >= N distinct clients failing 802.1X/MAB on one device = systemic, not one bad client


def _short_if(name):
    """Ethernet1/1 and Eth1/1 are the same port in show interface vs counters tables."""
    return re.sub(r"^Eth(?:ernet)?", "Eth", name or "", flags=re.I)


def _iface(text):
    m = IF_NAME.search(MAC.sub("", text))  # MAC hex like fa16.3e00.0001 is not FastEthernet fa16
    return m.group(1) if m else ""


def finding(layer, status, source, cause, cmds, evidence, severity=None, iface="", host="", obj="", pair=None):
    return {"layer": layer, "status": status, "source": source, "severity": severity, "pair": pair,
            "interface": iface, "host": host, "object": obj or iface, "cause": cause,
            "next": [c.replace("{if}", iface or "<if>") for c in cmds], "evidence": evidence.strip()}


# Tokens in the prefix before %TAG that are time/sequence/process noise, not a device name.
_PREFIX_NOISE = re.compile(r"^(?:<\d+>)?[*.]?(?:\d+(?::\d+)+(?:\.\d+)?:?|\d+:?|[A-Z][a-z]{2}|[A-Z]{3,4}:?"
                           r"|:|\d{1,2}-[A-Z][a-z]{2}-\d{4}"          # CBS date 01-Jan-2010
                           r"|\S+\[\d+\]:?"                            # IOS XR process[pid]:
                           r"|\w*Task\d*:"                              # AireOS *spamApTask7:
                           r"|\{[^}]*\}\{\d+\}:"                        # 9800 {wncd_x_R0-0}{1}:
                           r"|\d{4}-\d{2}-\d{2}T\S+|\d{4}/\d{2}/\d{2}"     # ISO-8601 / RA trace dates
                           r"|\[[^\]]*\]:?|\(\w+\):)$")                   # RA trace [errmsg] [21974]: (note):
_XR_NODE = re.compile(r"(?:^|(?<=\s))[A-Z]{2,3}/\d+/[^\s:]+:")       # RP/0/RP0/CPU0: (a card, not a device)
NEIGHBOR = re.compile(r"\b(?:Nbr|[Nn]eighbor)\s+([0-9A-Fa-f.:]+[0-9A-Fa-f])")


def _host(prefix):
    # shortcut: an all-caps 3-4 letter hostname is taken as a time zone and ignored; fine for typical names.
    toks = [t for t in _XR_NODE.sub(" ", prefix).split() if not _PREFIX_NOISE.match(t)]
    return " ".join(dict.fromkeys(toks))  # relay + device often repeat the same hostname


def _object(pair, msg, iface):
    """What a paired event is about: neighbor IP, AP MAC, port-channel member, or the interface."""
    if pair in ("ospf", "eigrp", "bgp"):
        nm = NEIGHBOR.search(msg)
        return nm.group(1) if nm else iface
    if pair in ("ap", "apq"):  # apq: CAPWAP queue throttling per AP
        mm = MAC.search(msg)
        return mm.group(1).lower() if mm else ""
    if pair == "vpcka":  # receive and send directions recover separately
        low = msg.lower()
        return "peer-keepalive " + ("receive" if "receiv" in low else "send" if "send" in low else "")
    if pair in ("vpcpeerlink", "vpcglobal", "vpcvlan"):
        return pair
    if pair in ("vpc", "peervpc", "vpcintf"):
        vm = re.search(r"\bvPC (\d+)", msg, re.I)
        return "vPC " + vm.group(1) if vm else ""
    if pair == "stackmember":  # "Chassis 1 R0/0: stack_mgr: Chassis 2 has been removed": the last number, not the logger
        sm = re.search(r"(\d+) (?:has been|is ready)", msg)
        return "chassis " + sm.group(1) if sm else ""
    if pair == "ntppeer":
        pm = re.search(r"Peer ([0-9A-Fa-f.:]+[0-9A-Fa-f])", msg)
        return pm.group(1) if pm else "ntp"
    if pair == "ntpsync":
        return "ntp sync"
    if pair == "cloudm":
        return "cloud onboarding"
    if pair == "pcmember":
        members = [i for i in IF_NAME.findall(MAC.sub("", msg)) if not PORT_CHANNEL.match(i)]
        return members[0] if members else iface
    return iface


def parse_syslog(line):
    t = match_tag(line)
    if not t:
        return parse_text(line)
    fac, sev, mnem, start, end = t
    tag = line[start:end].rstrip(": ")  # original text, so CBS letter tags (%LINK-W-Down) stay greppable
    msg = line[end:]
    iface = _iface(msg)
    host = _host(line[:start])
    parts = fac.split("-")
    for frx, mrx, trx, layer, status, cause, cmds, catchall, pair in SYSLOG_RULES:
        # Facility may carry a sub-facility (PLATFORM-ENV, PKT_INFRA-LINK); match the whole, first or last part.
        if (frx.match(fac) or frx.match(parts[0]) or frx.match(parts[-1])) and mrx.match(mnem) \
                and (trx is None or trx.search(msg)):
            if catchall and sev >= 5:
                status, cause, cmds = "info", "%s 相關訊息（severity %d，通常為例行事件）" % (fac, sev), []
            return finding(layer, status, tag, cause, cmds, line, sev, iface, host, _object(pair, msg, iface), pair)
    status = "issue" if sev <= 4 else "info"
    return finding("UNKNOWN", status, tag, "未收錄的訊息：依該平台的 System Message Guide 查 %s" % tag,
                   [], line, sev, iface, host)


def parse_text(line):
    for rx, layer, cause, cmds, status in TEXT_RULES:
        if rx.search(line):
            mm = MAC.search(line)
            obj = mm.group(1).lower() if mm else ""
            return finding(layer, status, "text-match", cause, cmds, line, obj=obj, pair="ap" if obj else None)
    return None


# --- `show` output checks -------------------------------------------------------------

SHOW_IF_HDR = re.compile(r"^(\S+) is (up|down|administratively down|reset)(?: \(([^)]+)\))?, line protocol is (up|down|administratively down)(?: \(([^)]+)\))?")  # XR admin down repeats it
# NX-OS: "Ethernet1/14 is down (errDisabled)" / "Ethernet1/1 is up" (no ", line protocol is")
NX_IF_HDR = re.compile(r"^(\S+) is (up|down)(?: \((.+)\))?\s*$")
NX_INFO_REASONS = ("link not connected", "administratively down", "sfp not inserted", "xcvr not inserted")
COUNTER_RES = [
    (re.compile(r"(\d+) input errors, (\d+) CRC"), ("input errors", "CRC")),
    # NX-OS `show interface` RX/TX block (N9K Doc 216239 sample output)
    (re.compile(r"(\d+) runts\s+(\d+) giants\s+(\d+) CRC\b"), ("runts", "giants", "CRC")),
    (re.compile(r"(\d+) input error\b"), ("input errors",)),
    (re.compile(r"(\d+) input discard\b"), ("input discard",)),
    (re.compile(r"(\d+) output errors?\b"), ("output errors",)),
    (re.compile(r"(\d+) output discard\b"), ("output discard",)),
    (re.compile(r"(\d+) runts, (\d+) giants"), ("runts", "giants")),
    (re.compile(r"(\d+) late collision"), ("late collision",)),
    (re.compile(r"Total output drops: (\d+)"), ("output drops",)),
]
# NX-OS "N Stomped CRC" (10.2(1)+): frames already corrupted upstream and forwarded cut-through (Doc 216239)
STOMPED = re.compile(r"^(\d+) Stomped CRC\b")
# `show interface(s) counters errors` tables: NX-OS Doc 216239 and N9K Interfaces CG 10.4; IOS Doc 12027, C9K Doc 225617
ERR_TABLE_HDR = re.compile(r"^Port\s+((?:[A-Za-z][\w-]*\s*)+)$")
ERR_TABLE_ROW = re.compile(r"^(\S+)((?:\s+(?:\d+|--))+)\s*$")  # "--" = not supported (N9K SQETest-Err)
CRC_LIKE = ("CRC", "input errors", "FCS-Err", "Align-Err", "Rcv-Err")
ERR_COLS = {"Align-Err", "FCS-Err", "Xmit-Err", "Rcv-Err", "UnderSize", "OutDiscards", "Single-Col", "Multi-Col",
            "Late-Col", "Exces-Col", "Excess-Col", "Carri-Sen", "Runts", "Giants", "SQETest-Err", "Deferred-Tx",
            "IntMacTx-Er", "IntMacRx-Er", "Symbol-Err", "InDiscards", "Stomped-CRC"}
IP_BRIEF = re.compile(r"^(\S+)\s+(\S+)\s+(YES|NO)\s+(\S+)\s+(up|down|administratively down|deleted)\s+(up|down)\s*$")
# Address column is the neighbor IP (IPv4 OSPF) or the Interface ID (show ipv6 ospf neighbor).
OSPF_NBR = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+\d+\s+([A-Z0-9]+)/\s*(\S*)\s+\S+\s+(\d+\.\d+\.\d+\.\d+|\d+)\s+(\S+)")
BGP_ADDR = r"\*?(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+:[0-9a-fA-F:]*)"
# V (IOS/NX-OS) or Spk (IOS XR), AS(asplain or asdot), MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd
BGP_COLS = r"\s+\d+\s+[\d.]+(?:\s+\d+){5}\s+\S+\s+(\S+(?: \([^)]*\))?)\s*$"
BGP_SUM = re.compile(r"^" + BGP_ADDR + BGP_COLS)
BGP_ADDR_ONLY = re.compile(r"^" + BGP_ADDR + r"$")  # long IPv6 neighbor: counters wrap to the next line
BGP_WRAPPED = re.compile(r"^" + BGP_COLS[len(r"\s+"):])  # same columns, minus the address
# suspended = IOS EtherChannel member not bundled; noOperMem = NX-OS port-channel with no operational member.
# IOS stacks can print "connected:" / "notconnect:" (ntc-templates real output); the colon is dropped.
STATUS_ROW = re.compile(r"^(\S+)\s(?:.*\s)?(connected|notconnec\w*|err-disabled|errDisabled|disabled|monitoring"
                        r"|sfpAbsent|xcvrAbsen\w*|suspended|noOperMem\w*):?\s+(\S+)\s+(\S+)\s+(\S+)")
# NX-OS show interface brief (Nexus 5500 Interfaces CR samples): Ethernet / Port-channel rows, then mgmt0
# ("Port VRF Status IP Address"), SVI ("Interface Secondary VLAN(Type) Status Reason") and loopback sections.
NX_IF_BRIEF = re.compile(r"^((?:Eth|Po)\S+)\s+\S+\s+eth\s+\S+\s+(up|down)\s+(.+?)(?:\s{2,}|$)")
NX_BRIEF_SECTIONS = [(re.compile(r"^Port\s+VRF\s+Status\s+IP Address"), "mgmt"),
                     (re.compile(r"^Interface\s+Secondary VLAN\(Type\)\s+Status\s+Reason"), "svi"),
                     (re.compile(r"^Interface\s+Status\s+Description"), "lo"),
                     (re.compile(r"^(?:Ethernet|Port-channel)\s+VLAN\s+Type"), "")]
NX_MGMT_ROW = re.compile(r"^(mgmt\d+)\s+\S+\s+(up|down)\b")
NX_SVI_ROW = re.compile(r"^(Vlan\d+)\s+\S+\s+(up|down)\s+(.*?)\s*$")
NX_LO_ROW = re.compile(r"^(Lo\d+)\s+(up|down)\b")
# NX-OS show interface status err-disabled: "Eth114/1/27  --  down  BPDUGuard errDisable" (N5500 Interfaces CR)
# ntc-templates real output also has "Eth2  --  linkFlapErr  linkFlapErrDisabled" / "err-disabled  Error disabled"
NX_ERRDIS_ROW = re.compile(r"^(\S+)\s.*?\s(?:down|\S*err\S*)\s+(\S.*?err\S*disable\S*|error disabled)\s*$", re.I)
# NX-OS show ip interface brief "Vlan10 172.16.1.101 protocol-up/link-up/admin-up" (Doc 218333) and the
# show ip interface header "Ethernet1/5, Interface status: protocol-down/link-down/admin-up, iod: 11," (N6K CR)
NX_IP_BRIEF = re.compile(r"^(\S+?)(?:,\s+Interface status:|\s+\S+)\s+protocol-(up|down)/link-(up|down)/admin-(up|down)")
# IOS XR show ipv4/ipv6 interface brief: Vrf-Name column is optional (Cisco 8000 System Management CR has 4 columns,
# the IPv4 ACL config guide 5); the ACL guide writes "HundredGigE 0/0/0/0" with a space.
XR_IP_BRIEF = re.compile(r"^([A-Za-z][A-Za-z-]*) ?(\d\S*)\s+(\S+)\s+(Up|Down|Shutdown)\s+(Up|Down)(?:\s+\S+)?\s*$")
XR_BRIEF_HDR = re.compile(r"^Interface\s+IP(?:v6)?-Address\s+Status\s+Protocol\b")  # IOS has "OK? Method" between
# NX-OS `show vpc brief` (Doc 217989)
VPC_KV = re.compile(r"^(Peer status|vPC keep-alive status|Configuration consistency status|Per-vlan consistency status"
                    r"|Type-2 consistency status)\s*:\s*(.+?)\s*$")
VPC_OK = ("peer adjacency formed ok", "peer is alive", "success", "not-applicable")
VPC_ROW = re.compile(r"^(\d+)\s+(Po\d+)\s+(up|down\*?)\s+(success|failed|not-applicable)\s+(.*?)\s*$")
VPC_PEERLINK = re.compile(r"^(\d+)\s+(Po\d+)\s+(up|down)\s+(\S+)\s*$")
# IOS show etherchannel summary / NX-OS show port-channel summary (NX-OS adds a Type column):
# "21     Po21(SU)        LACP        Te1/1/3(P)      Te1/1/4(P)"; members may wrap to an indented line.
EC_ROW = re.compile(r"^(\d+)\s+((?:Po|Port-channel|port-channel)\d+)\((\w+)\)\s+(?:Eth\s+)?(LACP|PAgP|NONE|-)\s*(.*)$")
EC_MEMBER = re.compile(r"(\S+?)\((\w+)\)")
EC_WRAP = re.compile(r"^\s+(?:\S+?\(\w+\)\s*)+$")
EC_BAD = {"s": "suspended", "I": "stand-alone（沒收到 LACP/PAgP）", "D": "down", "w": "等待 bundle",
          "u": "不適合 bundle（設定不一致）", "r": "module removed", "f": "無法配置 aggregator"}
DOM_ROW = re.compile(r"^(\S+)(?:\s+-?\d+(?:\.\d+)?){4,}.*?(?:^|\s)(\+\+|--|\+|-)(?:\s|$)")
DUPLEX_HALF = re.compile(r"Half-duplex", re.I)


def _counter_issue(name, val):
    """(layer, cause) for a non-zero error counter. Doc 12027: drops / discards / Xmit-Err mean a full output
    buffer (congestion, fast-to-slow link), not cabling."""
    congest = "discard" in name.lower() or name in ("Xmit-Err", "output drops")
    return ("L1/QoS" if congest else "L1",
            "%s = %s（先存一份目前輸出，經確認再 clear counters，之後比較是否持續增加；%s）" % (name, val,
            "多為壅塞或高速轉低速，查流量與 QoS" if congest else "先查 duplex，再換線/SFP"))


def _ec_judge(ec):
    """Fill an etherchannel summary row's finding in place (called again when members wrap)."""
    bad = ["%s %s" % (m, EC_BAD[f[0]]) for m, f in ec["members"] if f[:1] in EC_BAD]
    if "D" in ec["flags"] and not ec["members"]:
        st, cause, cmds = "info", "Port-channel 沒有任何成員（未使用的設定）", []
    elif "D" in ec["flags"] or "M" in ec["flags"] or bad:
        st = "issue"
        head = "down" if "D" in ec["flags"] else "未達 min-links" if "M" in ec["flags"] else "部分成員未 bundle"
        cause = "Port-channel %s%s" % (head, "：" + "、".join(bad) if bad else "")
        cmds = ["show etherchannel {if} detail", "show lacp neighbor", "show interfaces {if}"]
    else:
        st, cause, cmds = "ok", "Port-channel 正常（%d 個成員 bundled）" % len(ec["members"]), []
    ec["f"].update(finding("L2", st, "show etherchannel summary", cause, cmds, ec["line"], iface=ec["po"]))


# Health commands. Formats: Catalyst 9300 Command Reference 16.9 (show environment all, show power inline, show switch),
# 9300 Configuring Internal Power Supplies 17.14 (PSU status), real C9300 / C9400 / C9500 / 9800 output.
ENV_FAN = re.compile(r"^(?:Switch (\d+):? )?(FAN(?: \S+)?) is (\S.*)$")
ENV_TEMP = re.compile(r"^(?:Switch (\d+):? )?(?:SYSTEM )?TEMPERATURE is (\S.*)$")
ENV_COLOR = re.compile(r"^Temperature State: (\w+)$")
ENV_ALARMS = re.compile(r"^Number of (Critical|Major|Minor) alarms:\s+(\d+)$")
ENV_FANTRAY = re.compile(r"^Fantray : (\S.*)$")
PSU_ROW = re.compile(r"^(\d+[AB])\s+(?:(Not Present)|\S+\s+\S+\s+(\S.*?)\s+(Good|Bad|n/a)\s+(Good|Bad|n/a)(?:\s+\S+)?)$", re.I)
MOD_PSU_ROW = re.compile(r"^(PS\d+)\s+(?:Not Present|\S+)\s+(?:[A-Za-z]+|N/A)\s+(?:\d+ W|N/A)\s+(\S.*?)\s{2,}(\S.*)$")
MOD_FAN_ROW = re.compile(r"^(FM\d+)\s+(\S+)\s+(\S.*)$")
FAN_TABLE_HDR = re.compile(r"^Switch\s+FAN\s+Speed\s+State")
FAN_TABLE_ROW = re.compile(r"^(\d+)\s+(\d+)\s+\d+\s+(\S.*?)(?:\s+(?:Front|Back|Side)\b.*)?$")
SENSOR_HDR = re.compile(r"^Sensor\s+Location\s+State\s+Reading")
SENSOR_ROW = re.compile(r"^(\S.*?)\s+(\S+)\s{2,}([A-Za-z][A-Za-z ]*?)\s{2,}(-?[\d.]+ ?(?:mV|mA|mW|V|A|W|Watts|Celsius|rpm)\b)", re.I)
ENV_GOOD = {"ok", "good", "normal", "green", "active", "standby", "n/a"}
ENV_ABSENT = {"not present", "n/a"}
CPU_LINE = re.compile(r"^CPU utilization for five seconds:\s+(\d+)%(?:/\d+%)?[;,] one minute:\s+(\d+)%[;,] five minutes:\s+(\d+)%")
CPU_HIGH = 80  # shortcut: one threshold for every platform, make it an option if a platform runs hot by design
STACK_ROW = re.compile(r"^\*?\s*(\d+)\s+(?:Active|Standby|Member|Master)\s+[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\s+\d+"
                       r"\s+(?:V?\d+\s+)?([A-Za-z].*?)(?:\s+\d+(?:\.\d+){3})?$", re.I)  # 9800 show chassis adds an IP
STACK_BUSY = ("initializing", "syncing", "sync not started", "ha sync in progress", "progressing", "waiting")
POE_ROW = re.compile(r"^(\S+)\s+(auto|static|consumption|off|never)\s+(\S+)\s+\d+\.\d+\s", re.I)  # 15.4 W, not a VLAN number (show interfaces status)
POE_AVAIL = re.compile(r"^Available:\s*([\d.]+)\(w\)\s+Used:\s*([\d.]+)\(w\)\s+Remaining:\s*(-?[\d.]+)\(w\)", re.I)
DIAG_OVERALL = re.compile(r"^Overall Diagnostic Result(?: for (.+?))?\s*:\s*(\S.*)$", re.I)
DIAG_TEST = re.compile(r"^\d+\)\s+(\w+)\b:?\s*(?:-+>\s*([.FUIEA]))?$")
DIAG_PORTS = re.compile(r"^[.FUIEA](?:\s+[.FUIEA])*$")
IPV4 = r"\d+\.\d+\.\d+\.\d+"
NTP_HDR = re.compile(r"^address\s+ref clock\s+st\s+when\s+poll\s+reach")
# shortcut: IOS / IOS XE / IOS XR table only, add NX-OS show ntp peer-status when someone pastes it
NTP_ROW = re.compile(r"^([*#+x-]?)~?(\S+)\s+\S+\s+\d+\s+\S+\s+\d+\s+(\d+)\s+-?[\d.]+\s+-?[\d.]+\s+-?[\d.]+")
NTP_STATUS = re.compile(r"^Clock is (synchronized|unsynchronized)", re.I)
HSRP_HDR = re.compile(r"^Interface\s+Grp\s+Pri\w*\s+P\s+State\b")
HSRP_ROW = re.compile(r"^(\S+)\s+(\d+)\s+\d+\s+(?:P\s+)?([A-Za-z]+)(?:\s+(\S+)\s+(\S+))?")
HSRP_GROUP = re.compile(r"^(\S+) - Group (\d+)")  # show standby (full)
HSRP_STATE = re.compile(r"^State is ([A-Za-z]+)")
HSRP_NO_STANDBY = re.compile(r"^Standby router is unknown")
EIGRP_HDR = re.compile(r"^H\s+Address\s+Interface\s+Hold\s+Uptime")
# shortcut: IPv4 rows only; show ipv6 eigrp neighbors splits the link-local address over two lines
EIGRP_ROW = re.compile(r"^\d+\s+(" + IPV4 + r")\s+(\S+)\s+\d+\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+\d+\s*$")
EIGRP_NEW = 3600  # a neighbor up for less than this many seconds may have just flapped
AP_COUNT = re.compile(r"^Number of APs[ .:]*(\d+)\s*$")
AP_HDR = re.compile(r"^AP Name\s.*\bState\b")
MAC_DOT = r"[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}"
AP_ROW = re.compile(r"^(\S+)\s.*?" + MAC_DOT + r"\s.*?\s(?:" + IPV4 + r"|[0-9a-f]*:[0-9a-f:]+)\s+([A-Za-z][\w-]*)", re.I)
AP_JOIN_HDR = re.compile(r"^Base MAC\s+Ethernet MAC\s+AP Name\s+IP Address\s+Status")
AP_JOIN_ROW = re.compile(r"^(" + MAC_DOT + r")\s+(" + MAC_DOT + r")\s+(\S+)\s+\S+\s+(Joined|Not Joined)\b\s*(.*)$", re.I)
TRUNK_HDR = re.compile(r"^Port\s+Mode\s+Encapsulation\s+Status\s+Native vlan")
TRUNK_NX_HDR = re.compile(r"^Port\s+Native\s+Status\s+Port")
TRUNK_ROW = re.compile(r"^(\S+)\s+\S+\s+\S+\s+([a-z-]+)\s+\d+\s*$")
TRUNK_NX_ROW = re.compile(r"^(\S+)\s+\d+\s+([a-z-]+)\s+\S+\s*$")
TRUNK_OK = ("trunking", "trunk-inbndl", "trnk-bndl")
TRUNK_VLAN_HDR = re.compile(r"^Port\s+Vlans (allowed on trunk|allowed and active in management domain"
                            r"|in spanning tree forwarding state and not pruned)")
TRUNK_VLAN_NONE = re.compile(r"^(\S+)\s+none\s*$")


def _uptime_s(up):
    """EIGRP uptime 00:05:12 -> 312; 1d02h, 2w3d, 1y2w -> None (old enough)."""
    m = re.fullmatch(r"(\d+):(\d+):(\d+)", up)
    return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3)) if m else None


def _hsrp(state, standby, obj, s):
    st, src = state.lower(), "show standby"
    cmds = ["show standby {if}", "show ip interface brief", "show track"]
    if st == "active" and standby == "unknown":
        return finding("L3", "issue", src, "HSRP Active，但沒有 Standby router：gateway 備援失效（若本來就只有一台可忽略）",
                       cmds, s, obj=obj)
    if st in ("active", "standby"):
        return finding("L3", "ok", src, "HSRP %s" % state, [], s)
    if st == "listen":
        return finding("L3", "info", src, "HSRP Listen（第三台以上的 router，正常）", [], s, obj=obj)
    if st == "speak":
        return finding("L3", "info", src, "HSRP Speak：正在選 Active/Standby，稍後再確認", [], s, obj=obj)
    return finding("L3", "issue", src, "HSRP %s：介面 down、virtual IP 未設定或 tracking shutdown" % state, cmds, s, obj=obj)


def parse_health_end(st):
    """Findings that need the whole output of one command: NTP with no sys.peer."""
    if st.get("ntp_rows") and not st.get("ntp_sync"):
        return finding("SYS", "issue", "show ntp associations", "沒有 sys.peer（*）：NTP 未同步，時間戳與憑證驗證可能出錯",
                       ["show ntp status", "show ntp associations detail"], st["ntp_last"])
    return None


def _env(what, state, obj, s):
    st = state.strip().lower()
    status = "info" if st in ENV_ABSENT else "ok" if st in ENV_GOOD else "issue"
    # no object on healthy rows: 90 normal sensors become one group instead of 90
    return finding("L1", status, "show environment", "%s：%s" % (what, "未安裝" if status == "info" else state.strip()),
                   ["show environment all"] if status == "issue" else [], s, obj=obj if status != "ok" else "")


def parse_health(s, st):
    """One line of show environment / processes cpu / switch / power inline / diagnostic result -> finding or None.
    st keeps table context between lines: tbl (current table), diag (unit), test (name)."""
    for rx, name in ((FAN_TABLE_HDR, "fan"), (SENSOR_HDR, "sensor"), (NTP_HDR, "ntp"), (HSRP_HDR, "hsrp"),
                     (EIGRP_HDR, "eigrp"), (AP_HDR, "ap"), (AP_JOIN_HDR, "apjoin"), (TRUNK_HDR, "trunk"), (TRUNK_NX_HDR, "trunk_nx")):
        if rx.match(s):
            st["tbl"] = name
            return None
    m = CPU_LINE.match(s)
    if m:
        five_sec, _, five_min = map(int, m.groups())
        src, text = "show processes cpu", "CPU 5 秒 %d%%、5 分鐘平均 %d%%" % (five_sec, five_min)
        if five_min >= CPU_HIGH:
            return finding("SYS", "issue", src, text + "：控制平面持續過載",
                           ["show processes cpu sorted", "show processes cpu history"], s)
        if five_sec >= CPU_HIGH:
            return finding("SYS", "info", src, text + "：短暫尖峰，再量測一次", [], s)
        return finding("SYS", "ok", src, text, [], s)
    m = STACK_ROW.match(s)
    if m:
        num, state = m.group(1), m.group(2).strip()
        low, src = state.lower(), "show switch"
        if low == "ready":
            return finding("SYS", "ok", src, "Stack member Ready", [], s, obj="Switch %s" % num)
        if low in STACK_BUSY:
            return finding("SYS", "info", src, "Stack member %s：尚未就緒，稍後再確認" % state, [], s, obj="Switch %s" % num)
        if low in ("provisioned", "unprovisioned"):
            return finding("SYS", "info", src, "Stack member %s：只有預先設定，沒有實體 member（確認是否預期）" % state,
                           [], s, obj="Switch %s" % num)
        return finding("SYS", "issue", src, "Stack member 狀態 %s" % state,
                       ["show switch detail", "show switch stack-ports", "show version"], s, obj="Switch %s" % num)
    m = DIAG_OVERALL.match(s)
    if m:
        st["tbl"], st["diag"], st["test"] = "diag", re.sub(r"\s+", " ", m.group(1) or ""), ""
        res = m.group(2).strip()
        up = res.upper()
        status = "ok" if up == "PASS" else "info" if up in ("UNTESTED", "INCOMPLETE RESULT") else "issue"
        return finding("SYS", status, "show diagnostic result", "診斷結果 %s" % res,
                       ["show diagnostic result switch all detail"] if status == "issue" else [], s, obj=st["diag"])
    if st.get("tbl") == "diag":
        m = DIAG_TEST.match(s)
        if m:
            st["test"] = m.group(1)
        bad = (m.group(2) if m else s if DIAG_PORTS.match(s) else "") or ""
        if m or bad:
            if re.search("[FEA]", bad):
                return finding("SYS", "issue", "show diagnostic result", "診斷項目 %s 失敗" % (st["test"] or "?"),
                               ["show diagnostic result switch all detail"], s, obj=st["diag"])
            return None
    m = ENV_FAN.match(s)
    if m:
        return _env("風扇", m.group(3), " ".join(x for x in (m.group(1) and "Switch " + m.group(1), m.group(2)) if x), s)
    m = ENV_TEMP.match(s)
    if m:
        return _env("系統溫度", m.group(2), "Switch " + m.group(1) if m.group(1) else "", s)
    m = ENV_COLOR.match(s)
    if m:
        return _env("溫度狀態", m.group(1), "", s)
    m = ENV_FANTRAY.match(s)
    if m:
        return _env("Fantray", m.group(1), "", s)
    m = ENV_ALARMS.match(s)
    if m:
        return _env("環境告警數", "OK" if m.group(2) == "0" else "%s = %s" % m.groups(), "", s)
    m = MOD_PSU_ROW.match(s)
    if m:
        fans = [x for x in m.group(3).split() if x.lower() not in ENV_GOOD]
        return _env("電源", "%s，風扇 %s" % (m.group(2), fans[0]) if fans else m.group(2), m.group(1), s)
    m = MOD_FAN_ROW.match(s)
    if m and all(re.fullmatch(r"good|n/a|fail\w*|fault\w*|bad", x, re.I) for x in m.group(3).split()):
        bad = [x for x in m.group(3).split() if x.lower() not in ENV_GOOD]
        return _env("風扇", bad[0] if bad else m.group(2), m.group(1), s)
    m = PSU_ROW.match(s)
    if m:
        unit, absent, state, sys_pwr, poe_pwr = m.groups()
        state = absent or state
        if not absent and state.lower() in ENV_GOOD and "bad" in (sys_pwr.lower(), poe_pwr.lower()):
            state += "，Sys Pwr %s / PoE Pwr %s" % (sys_pwr, poe_pwr)
        return _env("電源", state, "PSU %s" % unit, s)
    if st.get("tbl") == "fan":
        m = FAN_TABLE_ROW.match(s)
        if m:
            return _env("風扇", m.group(3), "Switch %s FAN %s" % m.group(1, 2), s)
    if st.get("tbl") == "sensor":
        m = SENSOR_ROW.match(s)
        if m:
            return _env("感測器", m.group(3), "%s (%s)" % (re.sub(r"\s+", " ", m.group(1)), m.group(2)), s)
    m = POE_AVAIL.match(s)
    if m:
        return finding("L1", "info", "show power inline", "PoE 可用 %s W、已用 %s W、剩餘 %s W" % m.groups(), [], s)
    m = POE_ROW.match(s)
    if m and IF_NAME.match(m.group(1)):
        ifn, admin, oper = m.groups()
        if oper.lower() == "on":
            return finding("L1", "ok", "show power inline", "PoE 供電中", [], s)
        if oper.lower() == "off" or admin.lower() in ("off", "never"):
            return finding("L1", "info", "show power inline", "PoE 未供電（沒有 PoE 設備或已關閉）", [], s)
        return finding("L1", "issue", "show power inline", "PoE 狀態 %s%s" % (oper, "：供電預算不足或超過 port 上限"
                       if oper.lower().startswith("power-d") else ""),
                       ["show power inline {if} detail", "show power inline"], s, iface=ifn)
    tbl = st.get("tbl")
    m = tbl == "ntp" and NTP_ROW.match(s)
    if m:
        mark, peer, reach = m.groups()
        st["ntp_rows"], st["ntp_last"] = True, s
        src, cmds = "show ntp associations", ["show ntp associations detail", "ping %s" % peer]
        if mark == "*":
            st["ntp_sync"] = True
            return finding("SYS", "ok", src, "NTP 已同步（sys.peer）", [], s, obj=peer)
        if mark == "x":
            return finding("SYS", "issue", src, "NTP falseticker：這台 server 的時間和其他來源不一致", cmds, s, obj=peer)
        if reach == "0":
            return finding("SYS", "issue", src, "NTP server 無回應（reach 0）：查路由、ACL、UDP 123、NTP 驗證", cmds, s, obj=peer)
        if reach != "377":
            return finding("SYS", "info", src, "NTP reach %s：最近 8 次輪詢有漏回應，或剛設定/重開" % reach, [], s, obj=peer)
        return finding("SYS", "ok", src, "NTP server 有回應", [], s)
    m = NTP_STATUS.match(s)
    if m:
        if m.group(1).lower() == "synchronized":
            return finding("SYS", "ok", "show ntp status", "NTP 已同步", [], s)
        return finding("SYS", "issue", "show ntp status", "NTP 未同步", ["show ntp associations"], s)
    m = tbl == "hsrp" and HSRP_ROW.match(s)
    if m and IF_NAME.match(m.group(1)):
        return _hsrp(m.group(3), m.group(5) or "", "%s group %s" % m.group(1, 2), s)
    m = HSRP_GROUP.match(s)
    if m and IF_NAME.match(m.group(1)) and re.match(r"(?:sh\w* stand|$)", st.get("cmd", "")):  # show vrrp looks the same
        st["tbl"], st["hsrp"], st["hsrp_state"] = "hsrp_full", "%s group %s" % m.groups(), ""
        return None
    if tbl == "hsrp_full":
        m = HSRP_STATE.match(s)
        if m:
            st["hsrp_state"] = m.group(1)
            return None if m.group(1).lower() == "active" else _hsrp(m.group(1), "", st["hsrp"], s)
        if st.get("hsrp_state", "").lower() == "active" and s.startswith("Standby router is "):
            st["hsrp_state"] = ""
            return _hsrp("Active", "unknown" if HSRP_NO_STANDBY.match(s) else "", st["hsrp"], s)
    m = tbl == "eigrp" and EIGRP_ROW.match(s)
    if m:
        nbr, ifn, up, srtt, rto, q = m.groups()
        src, cmds = "show ip eigrp neighbors", ["show ip eigrp neighbors detail", "show ip eigrp interfaces detail",
                                                 "ping %s" % nbr]
        if srtt == "0" and rto == "5000" or q != "0" and rto == "5000":
            return finding("L3", "issue", src, "EIGRP 鄰居不回 ACK（SRTT %s、RTO 5000、Q Cnt %s）：單向 link、MTU 或 ACL 擋 unicast"
                           % (srtt, q), cmds, s, iface=ifn, obj=nbr)
        if q != "0":
            return finding("L3", "info", src, "EIGRP Q Cnt %s：再看一次，一直不為 0 就是封包重送卡住" % q, [], s, iface=ifn, obj=nbr)
        sec = _uptime_s(up)
        if sec is not None and sec < EIGRP_NEW:
            return finding("L3", "info", src, "EIGRP 鄰居 uptime %s：剛建立，可能剛 flap" % up, [], s, iface=ifn, obj=nbr)
        return finding("L3", "ok", src, "EIGRP 鄰居正常", [], s, iface=ifn)
    m = AP_COUNT.match(s)
    if m and re.match(r"(?:sh\w* ap summ|$)", st.get("cmd", "")):  # show ap image / join summary print it too
        return finding("L7", "info", "show ap summary", "已 join 的 AP：%s 台" % m.group(1), [], s)
    if m and re.match(r"sh\w* wire\w* stat\w* ap join summ", st.get("cmd", "")):
        return finding("L7", "info", "show wireless stats ap join summary", "有 join 紀錄的 AP：%s 台" % m.group(1), [], s)
    m = tbl == "apjoin" and AP_JOIN_ROW.match(s)
    if m:
        base, eth, ap, status, rest = m.groups()
        src = "show wireless stats ap join summary"
        if status.lower() == "joined":
            return finding("L7", "ok", src, "AP Joined", [], s)
        why = "：".join(x for x in re.split(r"\s{2,}", rest.strip()) if x)
        return finding("L7", "issue", src, "AP Not Joined%s（AP 已移除的話可忽略）" % ("，最後失敗 " + why if why else ""),
                       ["show wireless stats ap mac %s join detailed" % base,
                        "show wireless stats ap history mac-address %s" % eth], s, obj=ap)
    m = tbl == "ap" and AP_ROW.match(s)
    if m:
        ap, state = m.groups()
        if state.lower() == "registered":
            return finding("L7", "ok", "show ap summary", "AP Registered", [], s)
        return finding("L7", "issue", "show ap summary", "AP 狀態 %s：尚未完成 join" % state,
                       ["show wireless stats ap join summary", "show ap name %s config general" % ap], s, obj=ap)
    m = (tbl == "trunk" and TRUNK_ROW.match(s)) or (tbl == "trunk_nx" and TRUNK_NX_ROW.match(s))
    if m and IF_NAME.match(m.group(1)):
        ifn, state = m.groups()
        if state in TRUNK_OK:
            return finding("L2", "ok", "show interfaces trunk", "Trunk %s" % state, [], s)
        return finding("L2", "issue", "show interfaces trunk", "Trunk 狀態 %s" % state,
                       ["show interfaces {if} switchport", "show interfaces {if} trunk"], s, iface=ifn)
    m = TRUNK_VLAN_HDR.match(s)
    if m:
        st["tbl"], st["trunk_sec"] = "trunk_vlan", m.group(1)
        return None
    m = tbl == "trunk_vlan" and TRUNK_VLAN_NONE.match(s)
    if m and IF_NAME.match(m.group(1)):
        sec = st["trunk_sec"]
        if sec.startswith("allowed and active"):
            return finding("L2", "issue", "show interfaces trunk", "Trunk 上 allowed 的 VLAN 都不存在或未啟用（none）",
                           ["show vlan brief", "show interfaces {if} trunk"], s, iface=m.group(1))
        if sec.startswith("in spanning tree"):
            return finding("L2", "info", "show interfaces trunk",
                           "沒有 VLAN 在 forwarding：STP 備援 link 會這樣，不是備援 link 就要查 STP/VTP pruning",
                           ["show spanning-tree interface {if}"], s, iface=m.group(1))
        return finding("L2", "issue", "show interfaces trunk", "Trunk 沒有 allowed VLAN（none）",
                       ["show running-config interface {if}"], s, iface=m.group(1))
    return None


# Where a command's output starts: "SW1#show switch", "RP/0/RP0/CPU0:R1#show ...", "(Cisco Controller) >show ...",
# the "------------------ show switch ------------------" header of show tech, or the bare command on its own line.
SHOW_CMD = re.compile(r"^(?:-{4,} (show .+?) -{4,}|(?:\([^)]{1,40}\)|[A-Za-z][\w.:/()-]{0,62})\s?[#>]\s*(sh(?:o|ow)?\s+\S.*)"
                      r"|(show [a-z][\w /.|-]{1,60}))$", re.I)
# No finding is normal for these: no health state in them, or the rules only report faults.
SILENT_OK = re.compile(r"^sh\w* (?:run\w*|start\w*|clock|hist\w*|te\w*\S*|log\w*|msglog|traplog|spanning-tree"
                       r"|int\w* (?:\S+ )*trans\w*)\b", re.I)


def parse_show(lines, unparsed=None, counters=None):
    """Findings from show output. unparsed: a list that receives the commands whose output gave no finding.
    counters: a dict that receives {interface: {counter: value}} for every error counter read, zeros included
    (the last value wins), so a baseline can tell "0 before" from "not captured"."""
    counters = {} if counters is None else counters

    def count(ifn, name, val, f=None):
        counters.setdefault(_short_if(ifn), {})[name] = val
        if f is not None:
            f["counter"], f["value"] = name, val
    out = []
    cmd, cmd_start, cmd_seen, health = "", 0, False, {}

    def close_cmd():
        f = parse_health_end(health)
        if f:
            out.append(f)
        if unparsed is not None and cmd and not cmd_seen and len(out) == cmd_start \
                and not SILENT_OK.match(cmd) and cmd not in unparsed:
            unparsed.append(cmd)
    current_if = ""
    bgp_pending = ""
    err_cols = []
    brief_src = "show ipv4 interface brief"
    ec = None  # last etherchannel summary finding: members can wrap to the next line
    nx_section = ""
    stomped, crc_found = {}, []  # iface -> stomped count; (finding, counter, value) to re-check after the loop
    for raw in lines:
        line = raw.rstrip()
        s = line.strip()
        if not s:
            continue
        if match_tag(line):
            cmd_seen = True
            continue
        m = "\b" not in s and SHOW_CMD.match(s)  # a terminal log with backspaces is a command being typed
        if m:
            close_cmd()
            cmd, cmd_start, cmd_seen = re.sub(r"\s+", " ", next(filter(None, m.groups()))).strip(), len(out), False
            health = {"cmd": cmd}
            continue
        f = parse_health(s, health)
        if f:
            out.append(f)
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
            elif st == "reset":
                out.append(finding("L1", "issue", "show interfaces", "介面處於 reset 狀態（硬體/driver 正在重置或卡住）",
                                   ["show logging | include {if}", "show interfaces {if}"], s, iface=current_if))
            elif "notconnect" in notes and current_if.lower().startswith(("port-channel", "po")):
                out.append(finding("L2", "issue", "show interfaces", "Port-channel down：沒有成員 up（成員未連線，或尚未加入任何成員）",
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
        m = NX_IF_HDR.match(s)
        if m and IF_NAME.match(s):
            current_if, st, reason = m.groups()
            r = (reason or "").lower()
            if st == "up":
                out.append(finding("L1", "ok", "show interface", "介面 up", [], s, iface=current_if))
            elif "errdisabled" in r or "error disabled" in r:
                out.append(finding("L2", "issue", "show interface", "介面 error-disabled（%s）" % reason,
                                   ["show interface status err-disabled", "show logging logfile | include {if}"],
                                   s, iface=current_if))
            elif PORT_CHANNEL.match(current_if) and "no operational members" in r:
                out.append(finding("L2", "issue", "show interface", "Port-channel 沒有運作中的成員",
                                   ["show port-channel summary"], s, iface=current_if))
            elif any(x in r for x in NX_INFO_REASONS):
                out.append(finding("L1", "info", "show interface", "down（%s）" % reason, [], s, iface=current_if))
            else:
                out.append(finding("L1", "issue", "show interface", "介面 down（%s）" % (reason or "unknown"),
                                   ["show interface {if} transceiver details", "show logging logfile | include {if}"],
                                   s, iface=current_if))
            continue
        if re.match(r"^\S+ is \S", s) and IF_NAME.match(s):
            current_if = ""  # unrecognized header (e.g. "is deleted"): stop attributing counters
        sec = next((name for rx, name in NX_BRIEF_SECTIONS if rx.match(s)), None)
        if sec is not None:
            nx_section = sec
            continue
        m = ERR_TABLE_HDR.match(s)
        if m:
            cols = m.group(1).split()
            err_cols = cols if set(cols) <= ERR_COLS else []  # `show interfaces counters` (InOctets...) is not errors
            continue
        m = ERR_TABLE_ROW.match(s)
        if m and err_cols and IF_NAME.match(m.group(1)):
            vals = m.group(2).split()
            if len(vals) == len(err_cols):
                bad = False
                for name, val in zip(err_cols, vals):
                    if val == "--":
                        continue
                    count(m.group(1), name, int(val))
                    if name == "Stomped-CRC":
                        stomped[_short_if(m.group(1))] = int(val)
                        bad = bad or int(val) > 0
                    elif int(val) > 0:
                        bad = True
                        lay, cause = _counter_issue(name, val)
                        f = finding(lay, "issue", "show interface counters errors", cause,
                                    ["show interface {if}", "show interface {if} counters errors"], s, iface=m.group(1))
                        count(m.group(1), name, int(val), f)
                        out.append(f)
                        crc_found.append((f, name, int(val)))
                if not bad:
                    out.append(finding("L1", "ok", "show interface counters errors",
                                       "%s 皆為 0" % "/".join(err_cols), [], s, iface=m.group(1)))
                continue
        m = STOMPED.match(s)
        if m and current_if:
            stomped[_short_if(current_if)] = int(m.group(1))
            count(current_if, "Stomped-CRC", int(m.group(1)))
            continue
        for rx, names in COUNTER_RES:
            cm = rx.search(s)
            if cm:
                for name, val in zip(names, cm.groups()):
                    if current_if:
                        count(current_if, name, int(val))
                    if int(val) > 0:
                        lay, cause = _counter_issue(name, val)
                        f = finding(lay, "issue", "show interfaces counters", cause,
                                    ["show interfaces {if} counters errors", "show interfaces {if} | include duplex"],
                                    s, iface=current_if)
                        if current_if:
                            count(current_if, name, int(val), f)
                        out.append(f)
                        crc_found.append((f, name, int(val)))
        if DUPLEX_HALF.search(s) and current_if:
            out.append(finding("L1", "issue", "show interfaces", "Half-duplex：確認是否 duplex mismatch",
                               ["show interfaces {if} | include duplex"], s, iface=current_if))
        m = (nx_section == "mgmt" and NX_MGMT_ROW.match(s)) or (nx_section == "lo" and NX_LO_ROW.match(s))
        if m:
            down = m.group(2) == "down"
            mgmt = m.group(1).startswith("mgmt")
            out.append(finding("L1" if mgmt and down else "L3", "issue" if mgmt and down else "info" if down else "ok",
                               "show interface brief", ("管理介面 down（out-of-band 管理與 vPC keepalive 可能受影響）"
                                                        if mgmt else "loopback down（通常為 shutdown）") if down else "up",
                               ["show interface {if}"] if mgmt and down else [], s, iface=m.group(1)))
            continue
        m = nx_section == "svi" and NX_SVI_ROW.match(s)
        if m:
            ifn, st, reason = m.groups()
            if st == "up":
                out.append(finding("L3", "ok", "show interface brief", "SVI up", [], s, iface=ifn))
            elif "administratively down" in reason.lower():
                out.append(finding("L3", "info", "show interface brief", "SVI shutdown", [], s, iface=ifn))
            else:
                out.append(finding("L2", "issue", "show interface brief", "SVI down（%s）：VLAN 沒有 up 的成員 port 或 VLAN 不存在" % reason,
                                   ["show vlan id %s" % ifn[4:], "show interface {if}"], s, iface=ifn))
            continue
        m = NX_ERRDIS_ROW.match(s)
        if m and IF_NAME.match(m.group(1)):
            out.append(finding("L2", "issue", "show interface status err-disabled", "error-disabled（%s）" % m.group(2),
                               ["show interface status err-disabled", "show logging logfile | include {if}"],
                               s, iface=m.group(1)))
            continue
        m = NX_IF_BRIEF.match(s)
        if m and IF_NAME.match(m.group(1)):
            ifn, st, reason = m.groups()
            r = reason.lower()
            if st == "up":
                out.append(finding("L1", "ok", "show interface brief", "up", [], s, iface=ifn))
            elif "errdisabled" in r or "err-disabled" in r:
                out.append(finding("L2", "issue", "show interface brief", "error-disabled（%s）" % reason,
                                   ["show interface status err-disabled"], s, iface=ifn))
            elif any(x in r for x in NX_INFO_REASONS):
                out.append(finding("L1", "info", "show interface brief", "down（%s）" % reason, [], s, iface=ifn))
            elif "configuration incomplete" in r:
                out.append(finding("L3", "issue", "show interface brief", "子介面設定不完整（%s，如缺 encapsulation dot1q）" % reason,
                                   ["show running-config interface {if}"], s, iface=ifn))
            else:
                lay = "L2" if PORT_CHANNEL.match(ifn) else "L1"
                out.append(finding(lay, "issue", "show interface brief", "down（%s）" % reason,
                                   ["show interface {if}"], s, iface=ifn))
            continue
        m = NX_IP_BRIEF.match(s)
        if m and IF_NAME.match(m.group(1)):
            ifn, proto, link, admin = m.groups()
            src = "show ip interface" if "Interface status:" in s else "show ip interface brief"
            if admin == "down":
                out.append(finding("L3", "info", src, "admin down", [], s, iface=ifn))
            elif proto == "down":
                lay = "L1" if link == "down" else "L2"
                out.append(finding(lay, "issue", src, "protocol-down/link-%s" % link,
                                   ["show interface {if}"], s, iface=ifn))
            else:
                out.append(finding("L3", "ok", src, "up", [], s, iface=ifn))
            continue
        if XR_BRIEF_HDR.match(s):
            brief_src = "show ipv6 interface brief" if "IPv6" in s else "show ipv4 interface brief"
            continue
        m = XR_IP_BRIEF.match(s)
        if m and IF_NAME.match(m.group(1) + m.group(2)):
            ifn, ip, st, proto = m.group(1) + m.group(2), m.group(3), m.group(4), m.group(5)
            src = "show ipv6 interface brief" if ":" in ip else brief_src
            if st == "Shutdown":
                out.append(finding("L3", "info", src, "Shutdown", [], s, iface=ifn))
            elif st == "Down" and ip == "unassigned":
                out.append(finding("L1", "info", src, "Down 且無 IP（多半未使用）", [], s, iface=ifn))
            elif st == "Down" or proto == "Down":
                lay = "L1" if st == "Down" else "L2"
                out.append(finding(lay, "issue", src, "%s/%s" % (st, proto), ["show interfaces {if}"], s, iface=ifn))
            else:
                out.append(finding("L3", "ok", src, "Up/Up", [], s, iface=ifn))
            continue
        m = EC_ROW.match(s)
        if m or (ec and EC_WRAP.match(line)):
            if m:
                ec = {"po": m.group(2), "flags": m.group(3), "members": [], "line": s, "f": {}}
                out.append(ec["f"])
            ec["members"] += EC_MEMBER.findall(m.group(5) if m else s)
            _ec_judge(ec)
            continue
        ec = None
        m = VPC_KV.match(s)
        if m:
            key, val = m.groups()
            ok = val.lower() in VPC_OK
            out.append(finding("L2", "ok" if ok else "issue", "show vpc brief", "%s: %s" % (key, val),
                               [] if ok else ["show vpc consistency-parameters global", "show vpc peer-keepalive"], s))
            continue
        m = VPC_ROW.match(s)
        if m:
            vid, po, st, cons, reason = m.groups()
            bad = cons == "failed" or st.startswith("down")
            out.append(finding("L2", "issue" if bad else "ok", "show vpc brief",
                               "vPC %s %s %s %s" % (vid, st, cons, reason) if bad else "vPC %s up" % vid,
                               ["show vpc consistency-parameters interface port-channel %s" % po[2:]] if bad else [],
                               s, iface=po))
            continue
        m = VPC_PEERLINK.match(s)
        if m:
            _, po, st, _ = m.groups()
            out.append(finding("L2", "ok" if st == "up" else "issue", "show vpc brief", "vPC peer-link %s" % st,
                               [] if st == "up" else ["show port-channel summary", "show interface {if}"], s, iface=po))
            continue
        m = IP_BRIEF.match(s)
        if m:
            ifn, ip, _, _, st, proto = m.groups()
            if st == "administratively down":
                out.append(finding("L3", "info", "show ip interface brief", "介面 shutdown", [], s, iface=ifn))
            elif st == "deleted":
                out.append(finding("L3", "info", "show ip interface brief", "subinterface 已刪除（deleted）", [], s, iface=ifn))
            elif st == "down" and ip == "unassigned":
                out.append(finding("L1", "info", "show ip interface brief", "down/down 且無 IP（多半是未使用的 port）", [], s, iface=ifn))
            elif st == "down" or proto == "down":
                lay = "L1" if st == "down" else "L2"
                out.append(finding(lay, "issue", "show ip interface brief", "%s/%s：往 %s 查" % (st, proto, lay),
                                   ["show interfaces {if}"], s, iface=ifn))
            else:
                out.append(finding("L3", "ok", "show ip interface brief", "up/up", [], s, iface=ifn))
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
            if st in ("err-disabled", "errDisabled"):
                out.append(finding("L2", "issue", "show interfaces status", "Port err-disabled",
                                   ["show interfaces status err-disabled", "show errdisable recovery"], s, iface=ifn))
            elif st in ("suspended", "noOperMem", "noOperMembers"):
                out.append(finding("L2", "issue", "show interfaces status",
                                   "Port-channel 成員未 bundle（suspended）" if st == "suspended" else "Port-channel 沒有可用成員",
                                   ["show etherchannel summary", "show port-channel summary"], s, iface=ifn))
            elif "half" in duplex:
                out.append(finding("L1", "issue", "show interfaces status", "Duplex %s：確認是否 duplex mismatch" % duplex,
                                   ["show interfaces {if} | include duplex"], s, iface=ifn))
            elif st == "connected":  # NX-OS "notconnec", "sfpAbsent" fall through to info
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
    close_cmd()
    # show interfaces says "Port-channel22 is down (notconnect)" also when it has no member at all
    ec = {f["interface"]: f["status"] for f in out if f["source"] == "show etherchannel summary"}
    for f in out:
        if f["source"] == "show interfaces" and f["status"] == "issue" and PORT_CHANNEL.match(f["interface"] or ""):
            po = ec.get(re.sub(r"^(?:Port-channel|port-channel)", "Po", f["interface"]))
            if po == "info":
                f["status"], f["next"] = "info", []
                f["cause"] = "Port-channel 沒有任何成員（未使用的設定）"
            elif po == "issue" and (f["cause"].startswith("Port-channel down") or f["cause"] == "實體 link down"):
                # the same down Po, already judged with its members by show etherchannel summary: count it once
                f["status"], f["next"] = "info", []
                f["cause"] = "Port-channel down（成員狀況見 show etherchannel summary 的判讀）"
    for f, name, val in crc_found:  # CRC fully explained by stomped CRC: the bad frames came from upstream
        n = stomped.get(_short_if(f["interface"]), 0)
        if name in CRC_LIKE and 0 < val <= n:
            f["status"], f["next"] = "info", []
            f["cause"] = "%s = %d，全部為 Stomped CRC（上游已損壞、cut-through 轉送進來），本 port 的線材/SFP 不是原因" % (name, val)
    for ifn, n in stomped.items():
        if n:
            out.append(finding("L1", "issue", "Stomped CRC",
                               "Stomped CRC = %d：CRC 錯誤源自上游設備；沿流量來源找 FCS-Err 非 stomped 的 port（Doc 216239）" % n,
                               ["show interface counters errors non-zero", "show interface | include Stomped|CRC"],
                               "Stomped CRC %d on %s" % (n, ifn), iface=ifn))
            count(ifn, "Stomped-CRC", n, out[-1])
    return out


def flap_findings(findings):
    downs = Counter((f["host"], f["interface"]) for f in findings
                    if f["pair"] == "link" and f["status"] in ("issue", "recovered") and f["interface"])
    return [finding("L1", "issue", "flap-detector",
                    "介面 flapping：輸入中 down %d 次（cable/SFP/對端；可能觸發 link-flap err-disable）" % n,
                    ["show interfaces {if}", "show interfaces transceiver detail", "show logging | include {if}"],
                    "%s%s down x%d" % (host + " " if host else "", ifn, n), iface=ifn, host=host)
            for (host, ifn), n in downs.items() if n >= FLAP_THRESHOLD]


TOPO_CHANGE = re.compile(r"^%(?:SPANTREE|STP)-\w+-(?:TOPOTRAP|TOPO_CHANGE)", re.I)


def topo_findings(findings):
    counts = Counter((f["host"], f["interface"]) for f in findings if TOPO_CHANGE.match(f["source"]))
    return [finding("L2", "issue", "topo-detector",
                    "STP topology change 重複發生 %d 次：追查觸發 TCN 的 port（常為 flapping 或未設 PortFast 的 edge port）" % n,
                    ["show spanning-tree detail | include ieee|occurr|from", "show interfaces {if}"],
                    "%s%s topology change x%d" % (host + " " if host else "", ifn or "(no interface)", n),
                    iface=ifn, host=host)
            for (host, ifn), n in counts.items() if n >= TOPO_THRESHOLD]


def _member_admin_down(findings, i, links):
    """Is the link event nearest to findings[i] for this member an admin shutdown? links: sorted indices of
    that member's link events. NX-OS may log PORT_DOWN before or after IF_DOWN_ADMIN_DOWN, so look forward
    first, then back."""
    if not links:
        return False
    k = bisect.bisect_right(links, i)
    return findings[links[k] if k < len(links) else links[-1]]["status"] == "info"


def resolve_recovered(findings):
    """A paired down followed later by up (same device, family, object) is marked recovered.
    A lineproto down on an interface whose last link event is an admin shutdown is info."""
    last, admin, links = {}, set(), {}
    for i, f in enumerate(findings):
        if f["pair"] and f["object"]:
            last[(f["host"], f["pair"], f["object"])] = i
        if f["pair"] == "link" and f["interface"]:
            key = (f["host"], f["interface"])
            admin.add(key) if f["status"] == "info" else admin.discard(key)
            links.setdefault(key, []).append(i)  # built in order, so already sorted for bisect
    for i, f in enumerate(findings):
        if f["status"] != "issue" or not f["pair"] or not f["object"]:
            continue
        if f["pair"] == "lineproto" and (f["host"], f["interface"]) in admin:
            f["status"], f["cause"], f["next"] = "info", "介面被 shutdown，line protocol 隨之 down", []
            continue
        if f["pair"] == "pcmember" and _member_admin_down(findings, i, links.get((f["host"], f["object"]))):
            f["status"], f["cause"], f["next"] = "info", "Port-channel 成員被 shutdown（確認是否刻意）", []
            continue
        j = last[(f["host"], f["pair"], f["object"])]
        if j != i and findings[j]["status"] == "ok":
            f["status"] = "recovered"
    return findings


CLIENT_FAIL = re.compile(r"^%(DOT1X|SESSION_MGR|MAB)-\d-FAIL")


def client_fail_findings(findings):
    clients = {}
    for f in findings:
        if CLIENT_FAIL.match(f["source"]):
            mm = MAC.search(f["evidence"])
            clients.setdefault(f["host"], set()).add(mm.group(1).lower() if mm else f["evidence"])
    counts = {h: len(c) for h, c in clients.items()}
    return [finding("L7", "issue", "client-auth",
                    "大量 client 認證/授權失敗（%d 個 client）：檢查 RADIUS 可達性、憑證與 EAP timeout" % n,
                    ["show aaa servers", "show logging profile wireless filter mac <client-mac>", "show access-session"],
                    "%s%d distinct clients failed auth" % (host + " " if host else "", n), host=host)
            for host, n in counts.items() if n >= CLIENT_FAIL_THRESHOLD]


# Platform hints: (label, regex). Several may match mixed input.
PLATFORM_HINTS = [(label, re.compile(rx, re.M)) for label, rx in [
    ("NX-OS", r"^Cisco Nexus Operating System \(NX-OS\) Software\s*$|%ETHPORT-|%ETH_PORT_CHANNEL-|%VPC-|%L2FM-|vPC domain id"
              r"|^\s*admin state is (?:up|down),|Stomped.CRC|^Ethernet\s+VLAN\s+Type\s+Mode\s+Status\s+Reason"
              r"|IP Interface Status for VRF|Interface status: protocol-|\serrDisable\s*$"),
    ("IOS XR", r"Cisco IOS XR Software|(?:^|\s)(?:RP|LC|SP)/\d+/\S+?:|%PKT_INFRA-|%ROUTING-"
               r"|^Interface\s+IP(?:v6)?-Address\s+Status\s+Protocol\b"),
    # Model strings only: "C9800" also shows up in hex addresses (show tech memory maps) and descriptions;
    # "Cisco Controller", "Platform: cisco C9800-CL" and the NX-OS banner with ", Version" also appear in
# show cdp neighbors detail, so only show version / show inventory lines count.
    ("Catalyst 9800 WLC (IOS XE)", r"^cisco C9800-\S* \([^)]*\) processor|^PID: C9800-|%CAPWAPAC_SMGR|\{wncd_"),
    ("AireOS WLC", r"\*\w*Task\d*:|%CAPWAP-\d-|%LWAPP-|\(Cisco Controller\)"),
    ("Cisco Business / Catalyst 1200/1300", r"(?:^|[\s:])%[A-Z][A-Z0-9_]*-[FACEWNID]-[A-Za-z]\w*:"),
    ("IOS XE", r"Cisco IOS XE Software"),
    ("IOS / IOS XE", r"%LINK-\d-UPDOWN|%LINEPROTO-\d-|, line protocol is|Cisco IOS Software"),
]]


HAS_TIME = re.compile(r"\b\d{1,2}:\d{2}:\d{2}")
OBFL = re.compile(r"^(\d{2}/\d{2}/\d{4}) \d{2}:\d{2}:\d{2} %")
SHOW_CLOCK = re.compile(r"^[*.]?(\d{1,2}:\d{2}:\d{2})\.\d+ \S+ [A-Z][a-z]{2} ([A-Z][a-z]{2}) +(\d{1,2}) (\d{4})\s*$")


# show version only: neighbors in show cdp neighbors detail print "Cisco IOS Software ..., Version" too, so an
# IOS / IOS XE / XR version counts only next to the device's own "cisco <PID> (...) processor" line.
MODEL = re.compile(r"^[ \t]*cisco (?:(Nexus\S* \S+) [Cc]hassis|(\S+) \([^)]*\) processor)", re.M)
VERSIONS = [re.compile(r, re.M) for r in (
    r"^Cisco IOS XE Software, Version (\S+)", r"^Cisco IOS XR Software, Version (\S+)", r"^[ \t]*NXOS: version (\S+)",
    r"^Cisco IOS Software\b.*?, Version ([^\s,]+)")]


def device_info(text):
    """(model, version) from show version, or "" for each one not found."""
    m = MODEL.search(text)
    v = next((v for v in map(lambda rx: rx.search(text), VERSIONS) if v), None)
    nx = v is not None and "NXOS" in v.group(0)
    return (m.group(1) or m.group(2)) if m else "", v.group(1) if v and (m or nx) else ""


def detect_platforms(text):
    return [label for label, rx in PLATFORM_HINTS if rx.search(text)]


MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
TS_FORMS = [  # tried in order, so a year in front wins over the year-less form
    re.compile(r"\b(?P<y>\d{4}) (?P<mon>[A-Z][a-z]{2}) +(?P<d>\d{1,2}) (?P<t>\d{1,2}:\d{2}:\d{2})"),   # NX-OS
    re.compile(r"^(?P<m>\d{2})/(?P<d>\d{2})/(?P<y>\d{4}) (?P<t>\d{2}:\d{2}:\d{2})"),                # OBFL
    re.compile(r"(?P<mon>[A-Z][a-z]{2}) +(?P<d>\d{1,2}) (?P<t>\d{1,2}:\d{2}:\d{2})"),                 # IOS / IOS XE
]


def _stamp(line):
    """(year or None, month, day, 'hh:mm:ss') from the text before the syslog tag, or None."""
    t = match_tag(line)
    if not t:
        return None
    for rx in TS_FORMS:
        m = rx.search(line[:t[3]])
        if m and (m.groupdict().get("m") or m.group("mon") in MONTHS):
            g = m.groupdict()
            return (int(g["y"]) if g.get("y") else None, int(g.get("m") or MONTHS[g["mon"]]), int(g["d"]), g["t"])
    return None


def since_filter(logs, window):
    """Drop syslog lines older than `window` before the newest timestamp in the input. Returns (kept, skipped)."""
    stamps = [_stamp(l) for l in logs]
    known = [s for s in stamps if s]
    years = [s[0] for s in known if s[0]]
    year = max(years) if years else 2000  # 2000 is a leap year, so a year-less Feb 29 still parses
    months = {s[1] for s in known if s[0] is None}
    # shortcut: year-less Jan lines count as the next year only when Dec lines are also present (New Year rollover);
    # year-less logs spanning more than one year mis-order, upgrade if such captures show up.
    roll = 1 in months and 12 in months

    def when(s):
        y = s[0] or year + (roll and s[1] == 1)
        try:
            return datetime(y, s[1], s[2], *map(int, s[3].split(":")))
        except ValueError:  # Feb 29 in a non-leap year, day 31 in a 30-day month: treat as no timestamp
            return None

    times = [when(s) if s else None for s in stamps]
    if not any(times):
        return logs, 0
    cutoff = max(t for t in times if t) - window
    kept = [l for l, t in zip(logs, times) if t is None or t >= cutoff]
    return kept, len(logs) - len(kept)


def _capture_time(lines):
    """When the capture was taken: newest `show clock` line, else the newest OBFL entry, else None."""
    clocks = []
    for l in lines:
        m = SHOW_CLOCK.match(l.strip())
        if m and m.group(2) in MONTHS:
            try:
                clocks.append(datetime.strptime("%s %s %s %s" % (m.group(4), m.group(2), m.group(3), m.group(1)),
                                                "%Y %b %d %H:%M:%S"))
            except ValueError:
                pass
    if clocks:
        return max(clocks)
    dated = [d for d in (_obfl_date(l) for l in lines) if d]
    return max(dated, default=None)


def _obfl_date(text):
    m = OBFL.match(text)
    try:
        return datetime.strptime(m.group(1), "%m/%d/%Y") if m else None
    except ValueError:  # 13/45/2026 in a damaged capture
        return None


def analyze(text, since=None):
    lines = text.splitlines()
    # show tech repeats syslog in "show history all": the same timestamped line is one event, not two
    seen, logs = set(), []
    for l in lines:
        k = l.strip()
        if k in seen and HAS_TIME.search(k):
            continue
        seen.add(k)
        logs.append(l)
    skipped = 0
    if since:
        logs, skipped = since_filter(logs, since)
    findings = [f for f in (parse_syslog(l) for l in logs) if f]
    now = _capture_time(lines)
    for f in findings:  # OBFL (show logging onboard) keeps entries from years ago: say so
        m = OBFL.match(f["evidence"])
        if m:
            f["cause"] = "OBFL 歷史紀錄（%s，非即時 log）：%s" % (m.group(1), f["cause"])
            # OBFL logs a fault once, so an old entry may still be a live fault: give the age, keep the verdict.
            when = _obfl_date(f["evidence"])
            if f["status"] == "issue" and now and when and when <= now:
                f["cause"] += "（距擷取時間 %d 天的歷史紀錄，本身不代表目前故障；用下列指令確認現況）" % (now - when).days
    findings = resolve_recovered(findings)
    findings += flap_findings(findings) + topo_findings(findings) + client_fail_findings(findings)
    unparsed, counters = [], {}
    findings += parse_show(lines, unparsed, counters)
    issues = [f for f in findings if f["status"] == "issue"]
    verdict = "NO INPUT" if not findings else ("ISSUES FOUND" if issues else "HEALTHY")
    model, version = device_info(text)
    result = {"verdict": verdict, "issue_count": len(issues), "platforms": detect_platforms(text),
              "model": model, "version": version, "findings": findings,
              "unparsed": unparsed, "counters": counters,
              "groups": [dict(zip(GROUP_KEY, k), count=len(fs)) for k, fs in group(findings).items()]}
    if since:
        result["since_skipped"] = skipped
    return result


# The device a prompt belongs to: "SW1#show ...", "SW1(config)#show ...", "RP/0/RP0/CPU0:R1#show ...",
# "(Cisco Controller) >show ...". Only show/terminal commands, so a table header like "Switch#  Role" is not a prompt.
PROMPT = re.compile(r"^(?:\(([^)]{1,40})\)|([A-Za-z][\w.:/()-]{0,62}?))\s?[#>]\s*(?:sh(?:o|ow)?|term\w*)\s+\S", re.I)
HOSTNAME_LINE = re.compile(r"^hostname (\S+)\s*$")
DEFAULT_HOSTS = {"switch", "router", "cisco controller"}  # factory names: two files with them are two devices


def _prompt_host(s):
    m = "\b" not in s and PROMPT.match(s)
    if not m:
        return None
    return re.sub(r"\(config[^)]*\)$", "", m.group(1) or m.group(2)).rsplit(":", 1)[-1] or None


def split_devices(inputs):
    """[(label, text)] -> [(device, text)]. A device starts where the prompt hostname changes; output of the
    same hostname is joined, also across files, unless the name is a factory default. Output with neither a
    prompt nor a hostname line names no device: it goes under the key None, labelled by its files."""
    out = {}  # key -> [name, lines]
    for n, (label, text) in enumerate(inputs):
        name, cur, chunks = None, [], []
        for line in text.splitlines():
            h = _prompt_host(line.strip())
            if h and name and h != name:
                chunks.append((name, cur))
                cur = []
            name = h or name
            cur.append(line)
        chunks.append((name, cur))
        for name, lines in chunks:
            if not name:  # no prompt: a config line
                name = next((m.group(1) for m in map(HOSTNAME_LINE.match, lines) if m), None)
            if not name:
                v = out.setdefault(None, ["", [], []])
                v[1].extend(lines)
                v[2].append(label or "stdin")
                continue
            out.setdefault((name, n if name.lower() in DEFAULT_HOSTS else None), [name, []])[1].extend(lines)
    if None in out:
        v = out.pop(None)
        out[None] = ["未辨識設備（%s）" % "、".join(dict.fromkeys(v[2])), v[1]]
    names = {}
    for v in out.values():  # same label twice (two factory-named devices): number them
        names[v[0]] = names.get(v[0], 0) + 1
        if names[v[0]] > 1:
            v[0] = "%s (%d)" % (v[0], names[v[0]])
    return [(name, "\n".join(lines)) for name, lines in out.values()]


def analyze_all(inputs, since=None):
    """analyze() for each device. One device: exactly analyze()'s result. More: verdict and issue_count over all,
    plus "devices", each an analyze() result with its "device" name."""
    devices = split_devices(inputs)
    if sum(not name.startswith("未辨識設備") for name, _ in devices) <= 1:  # one device, or none named
        return analyze("\n".join(t for _, t in inputs), since)
    rs = [dict(analyze(t, since), device=name) for name, t in devices]
    issues = sum(r["issue_count"] for r in rs)
    verdict = ("ISSUES FOUND" if issues else "HEALTHY") if any(r["verdict"] != "NO INPUT" for r in rs) else "NO INPUT"
    plats = list(dict.fromkeys(p for r in rs for p in r["platforms"]))
    return {"verdict": verdict, "issue_count": issues, "platforms": plats, "devices": rs}


DETECTORS = ("flap-detector", "topo-detector", "client-auth")


def _is_log(f):
    """A finding read from one log line (syslog or AireOS text), not from show output or a detector."""
    return f["source"] == "text-match" or bool(match_tag(f["evidence"]))


def _devices(result):
    return result["devices"] if "devices" in result else [result]


def _issue_key(f):
    """Same problem before and after: counts and values in the cause may differ."""
    return f["layer"], f["source"], f["host"], f["object"], re.sub(r"\d+", "N", f["cause"])


def _retotal(r):
    issues = [f for f in r["findings"] if f["status"] == "issue"]
    r["issue_count"] = len(issues)
    if r["verdict"] != "NO INPUT":
        r["verdict"] = "ISSUES FOUND" if issues else "HEALTHY"
    r["groups"] = [dict(zip(GROUP_KEY, k), count=len(fs)) for k, fs in group(r["findings"]).items()]


def compare(result, base):
    """Judge result against an earlier capture (base, from analyze_all). Error counters are cumulative: one
    that did not grow since the baseline becomes ok; one that grew stays an issue with the delta. Each device
    gets "baseline": issues resolved and new since then. Devices are matched by name (a lone device on both
    sides is matched whatever its name); a device on one side only is listed, not compared."""
    after, before = _devices(result), _devices(base)
    if len(after) == 1 and len(before) == 1:
        pairs = [(after[0], before[0])]
    else:
        by_name = {b.get("device"): b for b in before}
        pairs = [(r, by_name.get(r.get("device"))) for r in after]
    for r, b in pairs:
        if b is None:
            r["baseline"] = {"missing": True}
            continue
        # A log line already in the baseline is an old event still in the buffer, not a new one. The detectors
        # (flapping, topology change, client auth) counted those lines too, so run them again without them.
        seen = {f["evidence"] for f in b["findings"] if _is_log(f)}
        old_ev = [f for f in r["findings"] if _is_log(f) and f["evidence"] in seen]
        for f in old_ev:
            if f["status"] in ("issue", "recovered"):
                f["status"], f["cause"] = "info", "基準已有的舊事件：" + f["cause"]
        if old_ev:
            ids = {id(f) for f in old_ev}
            r["findings"] = [f for f in r["findings"] if f["source"] not in DETECTORS]
            fresh = [f for f in r["findings"] if id(f) not in ids]
            r["findings"] += flap_findings(fresh) + topo_findings(fresh) + client_fail_findings(fresh)
        for f in r["findings"]:
            if "counter" not in f or f["status"] != "issue":
                continue
            name, v = f["counter"], f["value"]
            bv = b.get("counters", {}).get(_short_if(f["interface"]), {}).get(name)
            if bv is None:
                f["cause"] += "（基準沒有這個介面的 %s，無法比較）" % name
            elif v == bv:
                f["status"], f["next"] = "ok", []
                f["cause"] = "%s = %d，與基準相同，沒有增加" % (name, v)
            elif v > bv:
                f["cause"] = "%s：基準 %d → 現在 %d（+%d），仍在增加；%s" % (
                    name, bv, v, v - bv, _counter_issue(name, v)[1].split("；", 1)[-1].rstrip("）"))
            else:
                f["cause"] = "%s = %d，比基準 %d 少：計數器被 clear 過或設備重開，之後又出現 %d 筆" % (name, v, bv, v)
        _retotal(r)
        plain = lambda fs: {_issue_key(f): f for f in fs if f["status"] == "issue" and "counter" not in f}
        now, old = plain(r["findings"]), plain(b["findings"])
        # syslog events are history, so only show-output state can be "resolved"
        resolved = [f for k, f in old.items() if k not in now and f["source"].startswith("show")]
        for f in b["findings"]:  # a counter back to 0: cleared (or reloaded) and no new errors since
            if f["status"] == "issue" and "counter" in f \
                    and r["counters"].get(_short_if(f["interface"]), {}).get(f["counter"]) == 0:
                resolved.append(dict(f, cause="%s：基準 %d → 現在 0（已 clear，之後沒有新錯誤）" % (f["counter"], f["value"])))
        cs = [f for f in r["findings"] if "counter" in f and f["status"] in ("issue", "ok")]
        r["baseline"] = {"resolved": [{k: f[k] for k in ("layer", "source", "object", "cause")} for f in resolved],
                         "new": [{k: f[k] for k in ("layer", "source", "object", "cause")}
                                 for k, f in now.items() if k not in old],
                         "counters_flat": sum("與基準相同" in f["cause"] for f in cs),
                         "counters_up": sum("仍在增加" in f["cause"] or "比基準" in f["cause"] for f in cs),
                         "counters_uncompared": sum("無法比較" in f["cause"] for f in cs)}
    if "devices" in result:
        result["issue_count"] = sum(r["issue_count"] for r in after)
        if result["verdict"] != "NO INPUT":
            result["verdict"] = "ISSUES FOUND" if result["issue_count"] else "HEALTHY"
    names = {r.get("device") for r in after}
    result["baseline_only"] = [b["device"] for b in before if len(before) > 1 and b.get("device") not in names]
    return result


GROUP_KEY = ("status", "layer", "source", "cause", "host", "object")
STATUS_RANK = {"issue": 0, "recovered": 1, "info": 2, "ok": 3}
MAX_UNPARSED = 15  # commands named in the text report
MAX_GROUPS = 30  # per layer in the text report, so a 37 MB show tech stays a few hundred lines


def group(findings):
    """Same event repeated (same status/layer/source/cause/host/object) -> one group, in first-seen order."""
    out = {}
    for f in findings:
        out.setdefault(tuple(f[k] for k in GROUP_KEY), []).append(f)
    return out


LAYER_ORDER = ["L1", "L1/QoS", "L2", "L3", "L4", "L7", "SYS", "UNKNOWN"]
LAYER_NAME = {"L1": "L1 Physical", "L1/QoS": "L1 Physical / QoS", "L2": "L2 Data Link", "L3": "L3 Network",
              "L4": "L4 Transport", "L7": "L5-L7 Application", "SYS": "System (cross-layer)", "UNKNOWN": "Unclassified"}


def _render_groups(out, gs):
    gs = sorted(gs, key=lambda fs: (STATUS_RANK[fs[0]["status"]], -len(fs)))
    for fs in gs[:MAX_GROUPS]:
        f = fs[0]
        sev = " sev=%d(%s)" % (f["severity"], SEVERITY[f["severity"]]) if f["severity"] is not None else ""
        mark = {"issue": "[FAIL]", "ok": "[ OK ]", "recovered": "[RCVD]", "info": "[INFO]"}[f["status"]]
        where = " ".join(x for x in (f["host"], f["object"]) if x)
        count = " (x%d)" % len(fs) if len(fs) > 1 else ""
        out.append("%s %s %s%s — %s%s" % (mark, f["source"], where, sev, f["cause"], count))
        if len(fs) == 1:
            out.append("       evidence: %s" % f["evidence"][:200])
        else:
            out.append("       first: %s" % f["evidence"][:200])
            out.append("       last:  %s" % fs[-1]["evidence"][:200])
        for c in f["next"]:
            out.append("       next: %s" % c)
    if len(gs) > MAX_GROUPS:
        rest = gs[MAX_GROUPS:]
        out.append("... 另有 %d 組（%d 筆）未列出，完整清單請用 --json" % (len(rest), sum(map(len, rest))))
    out.append("")


def _render_baseline(r):
    b = r.get("baseline")
    if b is None:
        return []
    if b.get("missing"):
        return ["## 與基準比較：基準裡沒有這台設備，無法比較", ""]
    out = ["## 與基準比較",
           "計數器：%d 個沒有增加、%d 個仍在增加或被 clear 後又出現、%d 個基準沒有無法比較" % (
               b["counters_flat"], b["counters_up"], b["counters_uncompared"]),
           "已解決（基準的 show 輸出有、現在沒有）：%d 項" % len(b["resolved"])]
    out += ["  - %s %s %s — %s" % (f["layer"], f["source"], f["object"], f["cause"]) for f in b["resolved"][:MAX_GROUPS]]
    out.append("新出現（基準沒有）：%d 項" % len(b["new"]))
    out += ["  - %s %s %s — %s" % (f["layer"], f["source"], f["object"], f["cause"]) for f in b["new"][:MAX_GROUPS]]
    return out + [""]


def render(result, label="VERDICT: "):
    if "devices" in result:
        out = []
        for r in result["devices"]:
            out += ["=" * 16 + " 設備：%s " % r["device"] + "=" * 16, render(r, "設備判定："), ""]
        if result.get("baseline_only"):
            out.append("只出現在基準、這次沒有的設備：%s" % "、".join(result["baseline_only"]))
        out.append("各設備判定（%d 台）：" % len(result["devices"]))
        for r in sorted(result["devices"], key=lambda r: -r["issue_count"]):
            out.append("- %s：%s（%d issue(s)）%s" % (r["device"], r["verdict"], r["issue_count"],
                                                  "，平台 " + "、".join(r["platforms"]) if r["platforms"] else ""))
        out.append("VERDICT: %s (%d issue(s), %d devices)" % (result["verdict"], result["issue_count"], len(result["devices"])))
        return "\n".join(out)
    out = ["PLATFORM: %s" % (", ".join(result["platforms"]) or "unknown"), ""]
    by_layer, history = {}, []
    for fs in group(result["findings"]).values():
        # OBFL entries go in their own section so old faults are not read as current; verdict is unchanged
        (history if OBFL.match(fs[0]["evidence"]) else by_layer.setdefault(fs[0]["layer"], [])).append(fs)
    lowest = next((lay for lay in LAYER_ORDER if lay != "UNKNOWN" and any(
        fs[0]["status"] == "issue" for fs in by_layer.get(lay, []))), None)
    for lay in LAYER_ORDER:
        if by_layer.get(lay):
            out.append("## %s" % LAYER_NAME[lay])
            _render_groups(out, by_layer[lay])
    if history:
        out.append("## OBFL 歷史紀錄（show logging onboard，非即時 log）")
        _render_groups(out, history)
    if "since_skipped" in result:
        out.append("--since: 略過 %d 行較舊的 syslog" % result["since_skipped"])
    out += _render_baseline(result)
    out.append("%s%s (%d issue(s))" % (label, result["verdict"], result["issue_count"]))
    if result["unparsed"]:
        # show tech is mostly "show platform ..." internals: list the rest first
        cmds = sorted(result["unparsed"], key=lambda c: c.lower().startswith("show platform"))
        out.append("未判讀：%d 個指令的輸出沒有對應規則，上面的判定不涵蓋它們，需人工檢視：%s%s" % (
            len(cmds), "、".join(c[:60] for c in cmds[:MAX_UNPARSED]), " …（完整清單用 --json）" if len(cmds) > MAX_UNPARSED else ""))
    if lowest:
        out.append("建議從最低的異常層開始處理：%s" % LAYER_NAME[lowest])
    elif any(fs[0]["status"] == "issue" for fs in history):
        out.append("異常只出現在 OBFL 歷史紀錄：先用 next 指令確認是否仍存在")
    return "\n".join(out)


def _md(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def _plain(cause):
    """Cause text for the customer: drop the source tags meant for engineers (CI review keeps them in the rules)."""
    cause = re.sub(r"\s*\(community\)|（經驗值）|經驗值；?", "", cause)
    return re.sub(r"[，、]\s*community 佐證", "", cause)


MAX_PLACES = 8  # locations named in one report row
DETAIL_AFTER_COLON = {"show etherchannel summary"}  # cause = problem：this place's members, merged on the problem


def _report_rows(r):
    """Current problems as report rows: the same problem at many places (APs, ports) is one row, and all error
    counters of one layer are one row listing each interface with its values. Sorted by layer, then events."""
    rows = {}
    for fs in group(r["findings"]).values():
        f = fs[0]
        if f["status"] != "issue" or OBFL.match(f["evidence"]):
            continue
        kind = "counter" if "counter" in f else f["cause"].split("：")[0] if f["source"] in DETAIL_AFTER_COLON \
            else f["cause"]
        key = (f["layer"], f["source"], f["host"], kind)
        rows.setdefault(key, []).append(fs)
    out = []
    for (layer, source, host, kind), gss in rows.items():
        places = {}
        for fs in gss:
            f = fs[0]
            place = " ".join(x for x in (host, f["object"]) if x)
            if kind == "counter":  # keep compare()'s baseline delta, drop the clear-counters advice
                text = f["cause"].split("（先存")[0].split("；")[0].replace(" = ", " ")
                places.setdefault(place, []).append((f["value"], text))
            elif kind != f["cause"]:  # the merged-away detail goes with its place
                places.setdefault("%s（%s）" % (place, f["cause"].split("：", 1)[1]), []).append((len(fs), ""))
            else:
                places.setdefault(place, []).append((len(fs), ""))
        if kind == "counter":
            tail = _counter_issue(gss[0][0]["counter"], 0)[1].split("；", 1)[-1].rstrip("）")
            cause = "介面錯誤計數器非零：" + tail  # 說明 explains cumulative counters
            order = sorted(places, key=lambda p: -max(v for v, _ in places[p]))
            labels = ["%s（%s）" % (p, "、".join(t for _, t in places[p])) for p in order]
            count = "%d 個介面" % len(places)
            ph = "<介面>"
        else:
            cause, labels = kind, [p for p in places if p]
            count = str(sum(len(fs) for fs in gss))
            ph = "<MAC>" if all(MAC.fullmatch(p) for p in labels) else \
                "<介面>" if all(fs[0]["interface"] for fs in gss) else "<位置>"
        if len(labels) > MAX_PLACES:
            labels = labels[:MAX_PLACES] + ["等共 %d 處" % len(labels)]
        nxt = []
        for fs in gss:  # one place: its own commands; several: the object becomes a placeholder
            for c in fs[0]["next"]:
                if len(places) > 1 and fs[0]["object"]:
                    c = c.replace(fs[0]["object"], ph)
                if c not in nxt:
                    nxt.append(c)
        out.append({"layer": layer, "source": source, "places": labels, "count": count, "cause": _plain(cause),
                    "next": nxt[:4], "events": sum(len(fs) for fs in gss)})
    return sorted(out, key=lambda x: (LAYER_ORDER.index(x["layer"]), -x["events"]))


def render_report(result):
    """Markdown inspection report for the customer: overview table, then each device's issues with read-only
    commands to check. Keeps the caveats of the text report: unjudged output, OBFL history, cumulative counters."""
    devs = _devices(result)
    live = _report_rows
    out = ["# 網路設備巡檢報告", "", "## 總覽", "",
           "| 設備 | 型號 | OS 版本 | 判定 | 需處理項目 | 事件數 |", "|---|---|---|---|---|---|"]
    verdict = {"HEALTHY": "正常（已判讀部分）", "ISSUES FOUND": "需處理", "NO INPUT": "無可判讀輸出"}
    for i, r in enumerate(devs, 1):
        out.append("| %s | %s | %s | %s | %d | %d |" % (
            _md(r.get("device") or "設備 %d" % i), _md(r["model"] or "未提供"), _md(r["version"] or "未提供"),
            verdict[r["verdict"]], len(live(r)), r["issue_count"]))
    out += ["", "整體判定：**%s**（%d 台設備）" % (verdict[result["verdict"]], len(devs)),
            "", "「事件數」是同一問題重複出現的總次數，例如同一個 port 的 CRC 或同一類 log 重複出現。"]
    if result.get("baseline_only"):
        out.append("只出現在基準、這次沒有的設備：%s" % "、".join(result["baseline_only"]))
    for i, r in enumerate(devs, 1):
        out += ["", "## %s" % _md(r.get("device") or "設備 %d" % i), ""]
        if not r["model"]:
            out += ["型號與 OS 版本：輸入沒有 `show version`，未提供。", ""]
        gs = list(group(r["findings"]).values())
        items = live(r)
        if items:
            out += ["### 需處理", "", "| 層 | 項目 | 位置 | 次數 | 說明 | 建議檢查指令 |", "|---|---|---|---|---|---|"]
            for x in items[:MAX_GROUPS]:
                out.append("| %s | %s | %s | %s | %s | %s |" % (
                    LAYER_NAME[x["layer"]], _md(x["source"]), "、".join(_md(p) for p in x["places"]),
                    x["count"], _md(x["cause"]), "<br>".join("`%s`" % _md(c) for c in x["next"])))
            if len(items) > MAX_GROUPS:
                out += ["", "另有 %d 項未列出（依層與次數排序後的其餘項目），完整清單見文字報告或 `--json`。" % (
                    len(items) - MAX_GROUPS)]
        else:
            out.append("沒有需處理的項目。")
        rcvd = sum(len(fs) for fs in gs if fs[0]["status"] == "recovered")
        if rcvd:
            out += ["", "已恢復的事件（先 down 後 up）：%d 筆，不需處理，可追查原因。" % rcvd]
        hist = [fs for fs in gs if fs[0]["status"] == "issue" and OBFL.match(fs[0]["evidence"])]
        if hist:
            out += ["", "### OBFL 歷史紀錄", "",
                    "以下是設備內建的歷史紀錄（`show logging onboard`），可能是很久以前的事件，不代表目前故障，請現場確認："]
            out += ["- %s：%s（%d 筆）" % (_md(fs[0]["evidence"][:10]),
                                         _md(_plain(re.sub(r"^OBFL 歷史紀錄（[^）]*）：|；用下列指令確認現況", "", fs[0]["cause"]))), len(fs))
                    for fs in hist]
        b = r.get("baseline")
        if b:
            out += ["", "### 與基準比較", ""]
            if b.get("missing"):
                out.append("基準裡沒有這台設備，無法比較。")
            else:
                out += ["- 錯誤計數器：%d 個沒有增加，%d 個仍在增加或被 clear 後又出現，%d 個基準沒有、無法比較" % (
                    b["counters_flat"], b["counters_up"], b["counters_uncompared"]),
                        "- 已解決：%d 項" % len(b["resolved"])]
                out += ["  - %s %s：%s" % (_md(f["source"]), _md(f["object"]), _md(f["cause"])) for f in b["resolved"]]
                out.append("- 新出現：%d 項" % len(b["new"]))
                out += ["  - %s %s：%s" % (_md(f["source"]), _md(f["object"]), _md(f["cause"])) for f in b["new"]]
        if r["unparsed"]:
            out += ["", "未判讀：%d 個指令的輸出沒有對應的判讀規則，上面的判定不涵蓋它們，需人工檢視。" % len(r["unparsed"])]
    counters = any("counter" in f for r in devs for f in r["findings"])
    out += ["", "## 說明", "",
            "- 判定只涵蓋有判讀規則的輸出；「正常」不代表未判讀的部分也正常。",
            "- 建議檢查指令都是唯讀的 `show` 指令，不會變更設定。"]
    if counters and not any(r.get("baseline") for r in devs):
        out.append("- 錯誤計數器（CRC、input errors 等）是開機或上次 clear 以來的累計值，非零不代表仍在發生；"
                   "要確認是否仍在增加，需隔一段時間再收一次同樣的輸出比較。")
    return "\n".join(out)


def duration(text):
    m = re.fullmatch(r"(\d+)([mhd])", text)
    if not m:
        raise argparse.ArgumentTypeError("use a number with m, h or d, e.g. 90m, 24h, 7d")
    return timedelta(**{{"m": "minutes", "h": "hours", "d": "days"}[m.group(2)]: int(m.group(1))})


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("--json", action="store_true", help="every finding plus a groups summary")
    ap.add_argument("--since", type=duration, help="only syslog within this window of the newest timestamp: 90m, 24h, 7d")
    ap.add_argument("--baseline", action="append", metavar="FILE",
                    help="an earlier capture of the same devices (repeat for several files): error counters that "
                         "did not grow since then are ok, and resolved / new issues are listed")
    ap.add_argument("--report", action="store_true", help="a Markdown inspection report for the customer")
    a = ap.parse_args(argv)
    read = lambda paths: [(os.path.splitext(os.path.basename(p))[0], open(p, encoding="utf-8", errors="replace").read())
                          for p in paths]
    try:
        inputs = read(a.files) if a.files else [("", sys.stdin.buffer.read().decode("utf-8", "replace"))]
        base = read(a.baseline) if a.baseline else None
    except OSError as e:
        print("cannot read input: %s" % e, file=sys.stderr)
        return 2  # keep exit 1 reserved for ISSUES FOUND
    result = analyze_all(inputs, a.since)
    if base:
        result = compare(result, analyze_all(base))
    if a.report and "devices" not in result:  # one device: name it in the report when a prompt or hostname did
        result["device"] = next((n for n, _ in split_devices(inputs) if not n.startswith("未辨識設備")), None)
    print(json.dumps(result, ensure_ascii=False, indent=2) if a.json else
          render_report(result) if a.report else render(result))
    return {"HEALTHY": 0, "ISSUES FOUND": 1}.get(result["verdict"], 2)


if __name__ == "__main__":
    sys.exit(main())
