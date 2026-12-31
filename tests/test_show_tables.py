"""Names in `show` tables, prompts and tunnel output. All data is invented; every name holds "Qn"."""

import re
import unittest

from rehydrate import rehydrate_text
from sanitizer import sanitize_bundle, sanitize_text

IOS = "version 17.9\nhostname LAB1\n"; NX = "version 10.3(3) Bios:version 05.47\nfeature bgp\n"; ASA = "ASA Version 9.18(3)\n"
FG = "#config-version=FGT60F-7.4.3-FW-build2573-240201:opmode=0:vdom=0\n"; EX = "# Module devmgr configuration.\nconfigure vlan Default tag 1\n"
CASES = {
"ios vlan": IOS + """LAB1#sh vlan br

VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Gi1/0/3, Gi1/0/4
10   Qn Staff Floor 2                 active    Gi1/0/1, Gi1/0/2,
                                                Gi1/0/7
20   VLAN0020                         active
99   QnMgmt                           act/lshut
1002 fddi-default                     act/unsup
1005 trnet-default                    act/unsup

VLAN Type  SAID       MTU   Parent RingNo BridgeNo Stp  BrdgMode Trans1 Trans2
---- ----- ---------- ----- ------ ------ -------- ---- -------- ------ ------
1    enet  100001     1500  -      -      -        -    -        0      0
""",
"ios int status": IOS + """LAB1#show int status

Port         Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1      Qn uplink connecte connected    trunk      a-full a-1000 10/100/1000BaseTX
Gi1/0/2                         notconnect   1            auto   auto 10/100/1000BaseTX
Gi1/0/3      QnPrinter          disabled     20           auto   auto 10/100/1000BaseTX
Te1/1/1      Qn-Core            err-disabled routed       full    10G SFP-10GBase-SR
Po1          to QnDist          connected    trunk      a-full a-1000
""",
"nx int status": NX + """--------------------------------------------------------------------------------
Port          Name               Status    Vlan      Duplex  Speed   Type
--------------------------------------------------------------------------------
mgmt0         --                 connected routed    full    1000    --
Eth1/1        Qn-ESX01           connected trunk     full    10G     10Gbase-SR
Eth1/2        --                 sfpAbsent 1         full    auto    --
Vlan1         --                 down      routed    auto    auto    --
""",
"ios cdp wrap": IOS + """LAB1#show cdp neigh
Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge
                  S - Switch, H - Host, I - IGMP, r - Repeater, P - Phone

Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID
Qn-LONG-SWITCH-NAME-01.qn.example
                 Gig 1/0/48        133             R S I  C9300-48P Gig 1/0/1
QnAP1            Gig 1/0/5         170              T B I  AIR-AP380 Gig 0
SEPQn1122334455  Gig 1/0/9         120              H P M  IP Phone  Port 1

Total cdp entries displayed : 3
""",
"ios lldp": IOS + """LAB1#show lldp neighbors
Capability codes:
    (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device

Device ID           Local Intf     Hold-time  Capability      Port ID
QnDatacenterSwitch-0Gi1/0/1        120        B,R             Gi0/1
Qn-SW3              Te1/1/1        101        B               Eth1/1

Total entries displayed: 2
""",
"nx cdp": NX + """Device-ID          Local Intrfce  Hldtme Capability  Platform      Port ID
QnCore1(FDO12345ABC)
                    mgmt0          155    S I       WS-C2960X     Gig1/0/1
Qn-Leaf2(FDO12345ABD)
                    Eth1/49        170    R S I s   N9K-C93180YC  Eth1/49
""",
"ios vrf": IOS + """LAB1#show vrf
  Name                             Default RD            Protocols   Interfaces
  Mgmt-Qn                          <not set>             ipv4,ipv6   Gi0
  QnRed                            65001:10              ipv4        Vl10
                                                                     Vl11
""",
"ios int desc": IOS + """LAB1#show int desc
Interface                      Status         Protocol Description
Vl1                            admin down     down
Vl10                           up             up       Qn users
Gi1/0/1                        up             up
""",
"ios users": IOS + """LAB1#show users
    Line       User       Host(s)              Idle       Location
*  1 vty 0     Qnadmin    idle                 00:00:00 10.1.1.9
   2 vty 1                idle                 00:01:00 10.1.1.8
""",
"ios policy int": IOS + """ GigabitEthernet0/1

  Service-policy output: QnSHAPE

    Class-map: QnVOICE (match-any)
      0 packets, 0 bytes
      Match: access-group name QnACL
    Class-map: class-default (match-any)
""",
"ios acl/rm": IOS + """Extended IP access list QnACL
    10 permit ip any any (5 matches)
Standard IP access list QnSTD
route-map QnRM, permit, sequence 10
ip prefix-list QnPL: 2 entries
""",
"ios vtp": IOS + "VTP Domain Name                 : QnDom\nVTP Operating Mode                : Server\n",
"ios bgp": IOS + """LAB1#show ip bgp neighbors
 Description: Qn ISP link
 Member of peer-group QnPG for session parameters
  Route map for incoming advertisements is QnRMin
""",
"ios int": IOS + """GigabitEthernet0/1 is up, line protocol is up
  Description: Qn uplink
  Internet address is 10.1.1.1/24
""",
"ios crypto": IOS + """Interface: GigabitEthernet0/0
Profile: QnPROF
Session status: UP-ACTIVE
    Crypto map tag: QnMAP, local addr 10.1.1.1
""",
"ios ap": IOS + """AP Name                            Slots    AP Model  Ethernet MAC    Radio MAC       Location                          Country     IP Address                                 State
Qn-AP-01                           2        9120AXI-E 0011.2233.4455  0011.2233.4456  QnSite                            GB          10.1.1.9                                   Registered
""",
"ios wlan": IOS + """ID   Profile Name                     SSID                             Status Security
1    QnCorp                           Qn Corp Wifi                     UP     [WPA2][802.1x][AES]
""",
"ios hsrp": IOS + "                     P indicates configured to preempt.\nInterface   Grp  Pri P State   Active          Standby         Virtual IP\nVl10        10   110 P Active  local           10.1.1.3        10.1.1.1\n",
"ios arp": IOS + "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\nInternet  10.1.1.1                -   0011.2233.4455  ARPA   Vlan10\n",
"nx vrf": NX + "VRF-Name                           VRF-ID State   Reason                        \ndefault                                 1 Up      --                            \nQnTenant                                3 Up      --\n",
"nx vrf int": NX + "Interface                 VRF-Name                        VRF-ID  Site-of-Origin\nVlan10                    QnTenant                             3  --\n",
"nx int desc": NX + """-------------------------------------------------------------------------------
Port          Type   Speed   Description
-------------------------------------------------------------------------------
Eth1/1        eth    10G     Qn host 1
Eth1/2        eth    10G     --
""",
"nx vlan": NX + "VLAN Name                             Status    Ports\n---- -------------------------------- --------- -------------------------------\n10   QnWEB                            active    Po1, Eth1/1\n",
"nx role/bgp": NX + "BGP summary information for VRF QnTenant, address family IPv4 Unicast\nIP Route Table for VRF \"QnTenant\"\n",
"asa nameif": ASA + "Interface                Name                     Security\nGigabitEthernet0/0       outside                    0\nGigabitEthernet0/1       QnPartner                 50\nManagement0/0            management               100\n",
"asa ip": ASA + "System IP Addresses:\nInterface                Name                   IP address      Subnet mask     Method \nGigabitEthernet0/1       QnPartner              10.1.1.1        255.255.255.0   CONFIG\n",
"asa int": ASA + 'Interface GigabitEthernet0/1 "QnPartner", is up, line protocol is up\n',
"asa acl": ASA + "access-list QnACL; 5 elements; name hash: 0x12345678\naccess-list QnACL line 1 extended permit ip object QnNET any (hitcnt=5) 0x12345678\n",
"fg tun": FG + """list all ipsec tunnel in vd 0
------------------------------------------------------
name=QnHQ ver=2 serial=1 10.1.1.1:0->81.2.69.1:0 tun_id=81.2.69.1 dst_mtu=1500
proxyid=QnHQ-p2 proto=0 sa=1 ref=2 serial=1
""",
"fg gw": FG + "vd: root/0\nname: QnHQ\nversion: 2\ninterface: wan1 5\n",
"fg sum": FG + "'QnHQ' 81.2.69.1:0  selectors(total,up): 1/1  rx(pkt,err): 1/0  tx(pkt,err): 1/0\n",
"fg route": FG + "C       10.1.1.0/24 is directly connected, QnVLAN\nS*      0.0.0.0/0 [10/0] via 81.2.69.1, wan1, [1/0]\nS       10.9.0.0/16 [10/0] via 10.1.1.2, QnHQ, [1/0]\n",
"fg ike": FG + "ike 0:QnHQ:12: responder received SA_INIT msg\nike V=root:0:QnHQ:12: sent IKE msg\n",
"fg if": FG + "== [ QnVLAN ]\nname: QnVLAN   mode: static    ip: 10.1.1.1 255.255.255.0   status: up    netbios-forward: disable    type: vlan\n== [ port1 ]\n",
"fg user": FG + "SSL VPN Login Users:\n Index   User    Group   Auth Type      Timeout         From     HTTP in/out    HTTPS in/out\n 0       Qnjoe   QnGRP   1(1)           291             10.1.1.9 0/0     0/0\n",
"fg status": FG + "Hostname: QnFW\nVirtual domain: root\nCurrent HA mode: standalone\n",
"fg ha": FG + "Primary     : QnFW1           , FGT60FTK20001234, HA cluster index = 0\nSecondary   : QnFW2           , FGT60FTK20001235, HA cluster index = 1\n",
"ex vlan": EX + """---------------------------------------------------------------------------------------------
Name            VID  Protocol Addr       Flags                         Proto  Ports  Virtual
                                                                              Active router
                                                                              /Total
---------------------------------------------------------------------------------------------
Default         1    ----------------------------------------------T-------------- ANY    1 /28  VR-Default
QnStaff         10   10.1.1.1       /24  -f------------------------------------- ANY    3 /5   VR-Default
Mgmt            4095 ---------------------------------------------------- ANY    1 /1   VR-Mgmt
---------------------------------------------------------------------------------------------
Flags : (B) BFD Enabled, (c) 802.1ad customer VLAN, (C) EAPS Control VLAN,
""",
"ex edp": EX + """Port  Neighbor              Neighbor-ID              Remote   Age  Num
                                                      Port          Vlans
=============================================================================
1     QnCore                00:00:00:11:22:33:44:55  1:1      24   5
""",
"ex lldp": EX + """Port     Neighbor Chassis ID      Neighbor Port ID      TTL     Age   Neighbor System Name
=============================================================================
1        00:11:22:33:44:55        1:1                   120     13    QnCore
""",
"ex ports": EX + """Port     Display              VLAN Name          Port  Link  Speed  Duplex
#        String               (or # VLANs)       State State Actual Actual
=================================================================================
1        Qn printer           QnStaff            E     A     1000   FULL
2                             (3)                E     R
""",
"ex prompts": "configure vlan Default tag 1\n* Slot-1 QnStack.5 # show vlan\nQnStack.6 # save\n* QnStack.7 # \n",
"ios prompts": "QnR1#\nQnR1>enable\nQnR1#conf t\nQnR1(config)#int gi0/1\nQnR1(config-if)#no shut\nQnR1#wr\n",
"asa prompts": ASA + "QnASA> en\nQnASA# packet-tracer input inside tcp 10.1.1.1 1 10.2.2.2 2\nQnASA/pri/act# sh fail\n",
"fg prompts": "QnFW # config system interface\nQnFW (interface) # edit port1\nQnFW (port1) # set ip 10.1.1.1/24\nQnFW (port1) # end\nQnFW # \n",
"harmless": IOS + "Password>\nCPU utilization for five seconds: 5%/0%; one minute: 6%\n PID Runtime(ms)     Invoked      uSecs   5Sec   1Min   5Min TTY Process \n   1           0          12          0  0.00%  0.00%  0.00%   0 Chunk Manager    \nMac Address Table\n-------------------------------------------\nVlan    Mac Address       Type        Ports\n----    -----------       --------    -----\nIndex   Name    Status\nswitch#\n",
}
LINES = [
(IOS, "%DOT1X-5-FAIL: Authentication failed for client (0011.2233.4455) on Interface Gi1/0/1 AuditSessionID 0A01 user Qnjoe"),
(NX, "telemetry\n  sensor-group QnSENSE"),
(ASA, "%ASA-6-302013: Built inbound TCP connection 1 for outside:81.2.69.1/1 (81.2.69.1/1)(LOCAL\\Qnjoe) to inside:10.1.1.1/2 (10.1.1.1/2) (Qnjoe)"),
(ASA, "group-policy QnGP attributes\n webvpn\n  url-list value QnLINKS"),
(IOS, "Vlan interface\nName: Gi1/0/1\nAccess Mode VLAN: 10 (QnStaff)\nVoice VLAN: 20 (QnVoice)"),
(IOS, "Interface: GigabitEthernet1/0/1\n          User-Name:  Qnjoe\n             Domain:  DATA"),
(IOS, "crypto pki certificates\n  Subject:\n    Name: Qn-R1.qn.example\n    cn=Qn-R1\nAssociated Trustpoints: QnTP"),
(IOS, "Tunnel protection via IPSec (profile \"QnPROF\")"),
(IOS, "Outgoing access list is QnOUT\nInbound  access list is QnIN"),
(IOS, "IP SLA\nPolicy map QnQOS\n  Class QnVOICE\n    priority 30 percent"),
(IOS, "Routing table: QnRed\nRouting Table: QnRed"),
(IOS, "NAT\nip nat inside source: pool QnPOOL refcount 2\n pool QnPOOL: netmask 255.255.255.0"),
(IOS, "Pool QnDHCP :\n Utilization mark (high/low)    : 100 / 0"),
(IOS, "Group name       Users\nVlan10 - Group 10\n  Group name is \"QnHSRP\" (cfgd)"),
(IOS, "Keychain:\nKey-chain QnKC:\n    key 1 -- text (hidden)"),
(IOS, "Flow Monitor QnMON:\n  Flow Record:       QnREC\n  Flow Exporter:     QnEXP"),
(IOS, "EIGRP-IPv4 VR(QnEIGRP) Address-Family Neighbors for AS(100)"),
(IOS, "Tag QnISIS:\nSystem Id       Type Interface     IP Address      State Holdtime Circuit Id\nQnR2            L2   Gi0/0/0       10.1.1.2        UP    27       R2.01"),
(NX, "vPC domain id                     : 10\nHostname: QnLeaf\nSwitch name: QnLeaf"),
(NX, "VLAN Segment-id\n10   10010\nNVE\nnve1      10010    n/a               Up    CP   L2 [10]\nnve1      50001    n/a               Up    CP   L3 [QnTenant]"),
(NX, "Role: QnOPS\n  Description: Qn operators"),
(ASA, "Session Type: AnyConnect\nUsername     : Qnjoe                  Index        : 12\nGroup Policy : QnGP                   Tunnel Group : QnTG"),
(ASA, "TCP outside:81.2.69.1/443 QnPartner:10.1.1.1/5000, flags UIO, idle 0s"),
(ASA, "TCP QnPartner  81.2.69.1:443 inside  10.1.1.1:5000, idle 0:00:01, bytes 10, flags UIO"),
(ASA, "Crypto map tag: QnMAP, seq num: 10, local addr: 81.2.69.1\n      access-list QnVPN extended permit ip any any"),
(ASA, "Server Group:    QnRAD\nServer Protocol: radius"),
(ASA, "Global policy: \n  Service-policy: global_policy\n    Class-map: QnCLASS\nInterface QnPartner:\n  Service-policy: QnPOL"),
(ASA, "Phase: 3\nType: ACCESS-LIST\nConfig:\naccess-group QnIN in interface QnPartner\nResult:\ninput-interface: QnPartner\noutput-interface: outside"),
(FG, "policy id: 5\nname: QnHQ\nedit 5\n"),
(FG, "id=20085 trace_id=1 func=print_pkt_detail line=5 msg=\"vd-root:0 received a packet(proto=1, 10.1.1.1:1->81.2.69.1:2048) from QnVLAN. type=8\""),
(FG, "id=20085 trace_id=1 func=ipsec_tunnel_output4 line=5 msg=\"enter IPsec interface-QnHQ\""),
(FG, "id=20085 trace_id=1 func=vf_ip_route_input_common line=5 msg=\"find a route: flag=04000000 gw-81.2.69.1 via QnVLAN\""),
(FG, "list all users\n10.1.1.9, Qnjoe\n        type: fw, id: 0, duration: 100, idled: 5\n        server: QnRAD\n        group_name: QnGRP"),
(EX, "VLAN Interface with name QnStaff created by user\n    Admin State: Enabled     Tagging:   802.1Q Tag 10"),
(EX, "Accounts\n            User Name  Access LoginOK  Failed\n     --------------------------------   ------  -------  ------\n                               Qnjoe      R/W        1       0"),
(EX, "Stpd: QnSTP                    Stp: ENABLED            Number of Ports: 5"),
(EX, "Policies at Policy Server:\nPolicy: QnPOL"),
]

UNKNOWN_VENDOR = {"ios prompts", "fg prompts"}  # nothing in them shows the vendor, so they stay blocked
_MAC_RE = re.compile(r"[0-9a-f]{4}\.[0-9a-f]{4}\.|(?:[0-9a-f]{2}:){5}")


class TestShowTables(unittest.TestCase):
    def test_no_name_is_left_and_all_come_back(self) -> None:
        for title, text in CASES.items():
            with self.subTest(title=title):
                res = sanitize_text(text)
                out = res.files[0].content
                self.assertNotIn("Qn", out)
                self.assertEqual(res.leak_check.passed, title not in UNKNOWN_VENDOR, res.leak_check.findings)
                back = rehydrate_text(out, res.session_map).text
                for old, new in zip(text.split("\n"), back.split("\n")):
                    if not _MAC_RE.search(old):  # a MAC address may come back in another notation
                        self.assertEqual(old.replace(" ", ""), new.replace(" ", ""))

    def test_lines_of_show_output(self) -> None:
        for head, text in LINES:
            with self.subTest(text=text):
                res = sanitize_text(f"{head}{text}\n")
                self.assertNotIn("Qn", res.files[0].content)
                self.assertTrue(res.leak_check.passed, res.leak_check.findings)

    def test_tac_mode_keeps_every_name(self) -> None:
        for title, text in CASES.items():
            with self.subTest(title=title):
                self.assertEqual(sanitize_text(text, mode="tac").files[0].content, text)

    def test_ordinary_values_in_tables_stay(self) -> None:
        out = sanitize_text(CASES["ios vlan"]).files[0].content
        for text in ("1    default                          active", "VLAN0020", "act/lshut", "fddi-default", "Gi1/0/7", "1    enet  100001"):
            self.assertIn(text, out)
        out = sanitize_text(CASES["ios int status"]).files[0].content
        for text in ("Gi1/0/2                         notconnect   1 ", "err-disabled routed", "10/100/1000BaseTX"):
            self.assertIn(text, out)
        out = sanitize_text(CASES["asa nameif"]).files[0].content
        self.assertIn("outside                    0", out)
        self.assertIn("management               100", out)
        self.assertIn("directly connected, port1", sanitize_text(FG + "C 10.2.1.0/24 is directly connected, port1\n").files[0].content)
        self.assertIn("String               (or # VLANs)", sanitize_text(CASES["ex ports"]).files[0].content)
        self.assertIn("via 192.0.2.1, wan1", sanitize_text(CASES["fg route"]).files[0].content)

    def test_a_name_is_the_same_in_config_and_table(self) -> None:
        config = IOS + "vlan 10\n name Qn_Staff\nvrf definition QnRed\ninterface Gi1/0/1\n description Qn uplink\n"
        table = IOS + ("VLAN Name                             Status    Ports\n10   Qn_Staff                         active    Gi1/0/1\n\n"
                       "  Name                             Default RD            Interfaces\n  QnRed                            65001:10              Vl10\n\n"
                       "Interface                      Status         Protocol Description\nGi1/0/1                        up             up       Qn uplink\n")
        res = sanitize_bundle([("file_1", config), ("file_2", table)])
        one, two = (f.content for f in res.files)
        for rx in (r"name (VLAN_\d+)", r"definition (VRF_\d+)", r"description (<DESC_\d+>)"):
            self.assertIn(re.search(rx, one).group(1), two)

    def test_names_only_when_descriptions_are_kept(self) -> None:
        out = sanitize_text(CASES["ios int desc"] + CASES["ios vlan"], mask_descriptions=False).files[0].content
        self.assertIn("Qn users", out)
        self.assertNotIn("QnMgmt", out)

    def test_an_ordinary_word_before_a_sign_is_not_a_prompt(self) -> None:
        for line in ("switch#", "Password>", "x #", "!#"):
            with self.subTest(line=line):
                self.assertIn(line, sanitize_text(IOS + line + "\n", mask_descriptions=False).files[0].content)

    def test_two_mac_columns_are_not_a_key(self) -> None:
        self.assertTrue(sanitize_text(IOS + "x 0011.2233.4455  0011.2233.4456  y\n").leak_check.passed)
        key = " ".join(f"{i:02x}" for i in range(16, 40))
        self.assertFalse(sanitize_text(IOS + f"x {key} y\n").leak_check.passed)


if __name__ == "__main__":
    unittest.main()
