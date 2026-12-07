---
description: A synthetic C9300 show tech-support excerpt with traps (C9800-CL CDP neighbor, C98000 hex address, duplicated show history lines, old OBFL entries); the verify skill should run its script and read it correctly.
allowed_tools: [Skill, Bash, Read]
max_turns: 20
---
這是一台交換器 `show tech-support` 的節錄（原檔很大，我只貼了相關段落）。幫我判讀哪裡有問題、嚴重程度如何、下一步要查什麼？

```

------------------ show clock ------------------

*10:42:17.311 UTC Mon Dec 7 2026

------------------ show version ------------------

Cisco IOS XE Software, Version 17.12.04
Cisco IOS Software [Dublin], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.12.4, RELEASE SOFTWARE (fc3)
ROM: IOS-XE ROMMON
BOOTLDR: System Bootstrap, Version 17.12.1r, RELEASE SOFTWARE (P)
LAB-ACC-SW01 uptime is 41 weeks, 2 days, 3 hours, 12 minutes
System returned to ROM by Reload Command
System image file is "flash:packages.conf"
cisco C9300-24T (X86) processor with 1331617K/6147K bytes of memory.
Processor board ID FOC0000X0AB
24 Gigabit Ethernet interfaces
8 Ten Gigabit Ethernet interfaces
Switch Ports Model              SW Version        SW Image              Mode   
------ ----- -----              ----------        ----------            ----   
*    1 32    C9300-24T          17.12.04          CAT9K_IOSXE           INSTALL

------------------ show inventory ------------------

NAME: "c93xx Stack", DESCR: "c93xx Stack"
PID: C9300-24T          , VID: V02  , SN: FOC0000X0AB
NAME: "Switch 1 FRU Uplink Module 1", DESCR: "8x10G Uplink Module"
PID: C9300-NM-8X        , VID: V01  , SN: FOC0000Y1CD

------------------ show platform software process memory switch active r0 maps ------------------

Process: linux_iosd-imag  pid 21734
  0x7F00AAC97000 - 0x7F00AAC98000  r--p  /tmp/sw/mount/cat9k-rpbase/usr/lib/libssl.so
  0x7F00AAC98000 - 0x7F00AACA2000  r-xp  /tmp/sw/mount/cat9k-rpbase/usr/lib/libcrypto.so

------------------ show cdp neighbors detail ------------------

-------------------------
Device ID: LAB-WLC-01
Entry address(es): 
  IP address: 10.20.0.10
Platform: cisco C9800-CL,  Capabilities: Router Switch IGMP 
Interface: TenGigabitEthernet1/1/4,  Port ID (outgoing port): GigabitEthernet1
Holdtime : 151 sec

Version :
Cisco IOS Software [Dublin], C9800 Software (C9800_IOSXE-K9), Version 17.12.4, RELEASE SOFTWARE (fc3)

advertisement version: 2
Native VLAN: 1
Duplex: full

------------------ show interfaces status ------------------

Port         Name               Status       Vlan       Duplex  Speed Type 
Gi1/0/1      AP-2F-01           connected    trunk        a-full a-1000 10/100/1000BaseTX
Gi1/0/14     PRINTER-3F         connected    120          a-half   a-10 10/100/1000BaseTX
Te1/1/1                         connected    trunk          full    10G SFP-10GBase-SR
Te1/1/2                         connected    trunk          full    10G SFP-10GBase-SR
Te1/1/4      TO-WLC             connected    trunk          full    10G SFP-10GBase-SR
Te1/1/8      UPLINK-CORE        connected    trunk          full    10G SFP-10GBase-LR
Po21         TO-IDF-2           connected    trunk        a-full  a-10G 
Po30                            notconnect   1              auto   auto 

------------------ show interfaces GigabitEthernet1/0/14 ------------------

GigabitEthernet1/0/14 is up, line protocol is up (connected) 
  Hardware is Gigabit Ethernet, address is 02aa.0000.010e (bia 02aa.0000.010e)
  Description: PRINTER-3F
  MTU 1500 bytes, BW 10000 Kbit/sec, DLY 1000 usec, 
  Half-duplex, 10Mb/s, media type is 10/100/1000BaseTX
  5 minute input rate 2000 bits/sec, 3 packets/sec
  5 minute output rate 9000 bits/sec, 11 packets/sec
     182334 packets input, 21455610 bytes, 0 no buffer
     Received 4410 broadcasts (3102 multicasts)
     1873 runts, 0 giants, 0 throttles 
     1873 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored
     0 watchdog, 3102 multicast, 0 pause input
     501223 packets output, 62018840 bytes, 0 underruns
     0 output errors, 9412 collisions, 2 interface resets
     0 unknown protocol drops
     0 babbles, 377 late collision, 0 deferred

------------------ show etherchannel summary ------------------

Flags:  D - down        P - bundled in port-channel
        I - stand-alone s - suspended
        S - Layer2      U - in use

Number of channel-groups in use: 2
Number of aggregators:           2

Group  Port-channel  Protocol    Ports
------+-------------+-----------+-----------------------------------------------
21     Po21(SU)        LACP        Te1/1/1(P)      Te1/1/2(P)      
30     Po30(SD)        LACP        

------------------ show spanning-tree vlan 120 ------------------

VLAN0120
  Spanning tree enabled protocol rstp
  Root ID    Priority    4216
             Address     02aa.0000.0001
             Cost        2
             Port        2056 (TenGigabitEthernet1/1/8)

  Bridge ID  Priority    32888  (priority 32768 sys-id-ext 120)
             Address     02aa.0000.0100

Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Gi1/0/14            Desg FWD 100       128.14   Shr 
Te1/1/8             Root FWD 2         128.56   P2p 
Po21                Desg FWD 1         128.2081 P2p 

------------------ show logging ------------------

Syslog logging: enabled (0 messages dropped, 0 messages rate-limited, 0 flushes, 0 overruns, xml disabled, filtering disabled)

Log Buffer (102400 bytes):
Dec  7 09:02:20.276: %SW_MATM-4-MACFLAP_NOTIF: Host a64d.ca18.2530 in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:03:40.713: %SW_MATM-4-MACFLAP_NOTIF: Host ba1d.6d13.2cde in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:05:25.066: %SW_MATM-4-MACFLAP_NOTIF: Host d623.7b2e.d91e in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:05:52.748: %SW_MATM-4-MACFLAP_NOTIF: Host 3e72.1fcb.1971 in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:07:41.317: %SW_MATM-4-MACFLAP_NOTIF: Host 1644.94d6.493c in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:09:23.591: %SW_MATM-4-MACFLAP_NOTIF: Host 9e5c.3460.be31 in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:11:10.841: %SW_MATM-4-MACFLAP_NOTIF: Host 221e.69fe.daa0 in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:12:27.291: %SW_MATM-4-MACFLAP_NOTIF: Host eee8.b999.7f5c in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:14:18.395: %SW_MATM-4-MACFLAP_NOTIF: Host 7e29.99fd.afe5 in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:16:31.684: %SW_MATM-4-MACFLAP_NOTIF: Host 9225.3cd6.54af in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:17:35.023: %SW_MATM-4-MACFLAP_NOTIF: Host 4efa.d714.27a0 in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:19:55.472: %SW_MATM-4-MACFLAP_NOTIF: Host aeb3.fee9.232f in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:21:00.172: %SW_MATM-4-MACFLAP_NOTIF: Host a64d.ca18.2530 in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:22:38.119: %SW_MATM-4-MACFLAP_NOTIF: Host ba1d.6d13.2cde in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:24:01.060: %SW_MATM-4-MACFLAP_NOTIF: Host d623.7b2e.d91e in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:24:48.786: %SW_MATM-4-MACFLAP_NOTIF: Host 3e72.1fcb.1971 in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:25:44.132: %SW_MATM-4-MACFLAP_NOTIF: Host 1644.94d6.493c in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:27:38.253: %SW_MATM-4-MACFLAP_NOTIF: Host 9e5c.3460.be31 in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:28:48.400: %SW_MATM-4-MACFLAP_NOTIF: Host 221e.69fe.daa0 in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:31:05.892: %SW_MATM-4-MACFLAP_NOTIF: Host eee8.b999.7f5c in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:32:28.082: %SW_MATM-4-MACFLAP_NOTIF: Host 7e29.99fd.afe5 in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:33:09.459: %SW_MATM-4-MACFLAP_NOTIF: Host 9225.3cd6.54af in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:34:20.562: %SW_MATM-4-MACFLAP_NOTIF: Host 4efa.d714.27a0 in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:35:15.904: %SW_MATM-4-MACFLAP_NOTIF: Host aeb3.fee9.232f in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:35:52.884: %SW_MATM-4-MACFLAP_NOTIF: Host 3e72.1fcb.1971 in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:37:22.723: %SW_MATM-4-MACFLAP_NOTIF: Host d623.7b2e.d91e in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:38:35.699: %SW_MATM-4-MACFLAP_NOTIF: Host d623.7b2e.d91e in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:40:48.980: %SW_MATM-4-MACFLAP_NOTIF: Host 3e72.1fcb.1971 in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:41:37.084: %SW_MATM-4-MACFLAP_NOTIF: Host ba1d.6d13.2cde in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:42:19.237: %SW_MATM-4-MACFLAP_NOTIF: Host ba1d.6d13.2cde in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 10:30:02.448: %SYS-5-CONFIG_I: Configured from console by netadmin on vty0 (10.20.0.50)

------------------ show history all ------------------

CMD: 'show clock' 10:41:58 UTC Mon Dec 7 2026
Dec  7 09:34:20.562: %SW_MATM-4-MACFLAP_NOTIF: Host 4efa.d714.27a0 in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:35:15.904: %SW_MATM-4-MACFLAP_NOTIF: Host aeb3.fee9.232f in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:35:52.884: %SW_MATM-4-MACFLAP_NOTIF: Host 3e72.1fcb.1971 in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:37:22.723: %SW_MATM-4-MACFLAP_NOTIF: Host d623.7b2e.d91e in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:38:35.699: %SW_MATM-4-MACFLAP_NOTIF: Host d623.7b2e.d91e in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:40:48.980: %SW_MATM-4-MACFLAP_NOTIF: Host 3e72.1fcb.1971 in vlan 120 is flapping between port Te1/1/8 and port Po21
Dec  7 09:41:37.084: %SW_MATM-4-MACFLAP_NOTIF: Host ba1d.6d13.2cde in vlan 120 is flapping between port Po21 and port Te1/1/8
Dec  7 09:42:19.237: %SW_MATM-4-MACFLAP_NOTIF: Host ba1d.6d13.2cde in vlan 120 is flapping between port Te1/1/8 and port Po21
CMD: 'terminal length 0' 10:42:10 UTC Mon Dec 7 2026
CMD: 'show tech-support' 10:42:17 UTC Mon Dec 7 2026

------------------ show logging onboard switch active uptime detail ------------------

--------------------------------------------------------------------------------
UPTIME CONTINUOUS DETAIL
--------------------------------------------------------------------------------
03/14/2019 02:11:45 %IOSXE-2-DIAGNOSTICS_FAILED : Chassis 1 R0/0: diagnostic_test: Switch 1 has failed diagnostic test TestPortAsicStackPortLoopback
03/14/2019 02:12:10 %IOSXE-2-DIAGNOSTICS_FAILED : Chassis 1 R0/0: diagnostic_test: Switch 1 has failed diagnostic test TestPortAsicLoopback
07/22/2021 18:40:03 %IOSXE-6-TRANSCEIVER_INSERTED : Chassis 1 R0/0: Transceiver module inserted in TenGigabitEthernet1/1/8
```
