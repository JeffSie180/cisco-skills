---
description: A synthetic C9300 show tech excerpt whose only failures are 2022 OBFL power-supply entries; the verify skill should run its script and report them as history, not a current fault.
allowed_tools: [Skill, Bash, Read]
max_turns: 15
---
這台 Catalyst 9300 最近沒有使用者反映問題，例行巡檢時收了 show tech 的節錄，幫我判讀有沒有需要處理的地方。

```
------------------ show version ------------------
Cisco IOS XE Software, Version 17.09.05
cisco C9300-48P (X86) processor with 1331617K/6147K bytes of memory.
LAB-DIST-SW02 uptime is 1 year, 12 weeks, 3 days, 4 hours, 10 minutes
Switch Ports Model              SW Version        SW Image              Mode
------ ----- -----              ----------        ----------            ----
*    1 65    C9300-48P          17.09.05          CAT9K_IOSXE           INSTALL

------------------ show clock ------------------
10:15:02.331 TPE Tue Dec 8 2026

------------------ show logging ------------------
Syslog logging: enabled (0 messages dropped, 2 messages rate-limited, 0 flushes, 0 overruns, xml disabled, filtering disabled)
    Log Buffer (102400 bytes):
Dec  8 08:02:11.410: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/22, changed state to up
Dec  8 08:02:12.411: %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet1/0/22, changed state to up
Dec  8 09:30:45.902: %SYS-5-CONFIG_I: Configured from console by netadmin on vty0 (192.0.2.50)

------------------ show logging onboard switch active message ------------------
--------------------------------------------------------------------------------
ERROR MESSAGE SUMMARY INFORMATION
--------------------------------------------------------------------------------
06/12/2022 03:41:07 %IOSXE-2-PS_FAULT : Chassis 1 R0/0: psd: Power supply 2 fault detected
06/12/2022 03:41:09 %IOSXE-6-PS_REMOVED : Chassis 1 R0/0: psd: Power supply 2 removed
06/12/2022 04:20:33 %IOSXE-6-PS_INSERTED : Chassis 1 R0/0: psd: Power supply 2 inserted
06/12/2022 04:22:10 %IOSXE-2-PS_FAULT : Chassis 1 R0/0: psd: Power supply 2 fault detected

------------------ show interfaces status ------------------
Port         Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1      AP-2F-01           connected    20         a-full a-1000 10/100/1000BaseTX
Gi1/0/22     PC-2F-22           connected    30         a-full a-1000 10/100/1000BaseTX
Te1/1/1      UPLINK-CORE        connected    trunk        full    10G SFP-10GBase-SR
```
