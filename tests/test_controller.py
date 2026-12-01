"""Test Task 2 controller contracts with Ryu module, datapath, parser and decoded-header doubles.

Uses unittest/mock and the real Codes.policy. Loads controller.py in a controlled sys.modules
context without installing or running Ryu. These tests do not verify wire decoding,
serialization, event dispatch, real switches or timeouts. RTM: T2-01..10 and message contracts
supporting T2-11..13.
"""

from dataclasses import dataclass
import importlib.util
import logging
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, Callable, List
import unittest
from unittest.mock import Mock, patch

from Codes import config
from Codes.policy import check_policy


# OpenFlow 1.3 constants identify recorded arguments; they do not implement a switch or protocol simulator.
OFP = SimpleNamespace(
    OFP_VERSION=4, OFPFC_ADD=0, OFPFC_DELETE=3, OFPIT_APPLY_ACTIONS=4,
    OFP_NO_BUFFER=0xFFFFFFFF, OFPP_CONTROLLER=0xFFFFFFFD, OFPP_FLOOD=0xFFFFFFFB,
    OFPP_ANY=0xFFFFFFFF, OFPG_ANY=0xFFFFFFFF, OFPCML_NO_BUFFER=0xFFFF,
    OFPMPF_REPLY_MORE=1,
    OFPFF_SEND_FLOW_REM=1,
)


@dataclass
class Ethernet:
    """Represent the Ethernet src, dst and ethertype fields consumed by the controller."""

    src: str
    dst: str
    ethertype: int = 0x0800


@dataclass
class IPv4:
    """Represent IPv4 fields without byte parsing or checksum calculation."""

    src: str
    dst: str
    proto: int = 6


@dataclass
class TCP:
    """Represent TCP ports and flags. bits defaults to zero for older non-SYN fixtures; IDS cases
    explicitly supply an initial SYN.
    """

    src_port: int = 12345
    dst_port: int = 80
    bits: int = 0


class ParsedPacket:
    """Return supplied headers by type without implementing the Ryu packet codec."""

    def __init__(self, headers: List[Any]) -> None:
        """Store test headers without I/O; return None."""
        self.headers = headers

    def get_protocol(self, protocol: type) -> Any:
        """Return the first header of the requested type or None without external effects."""
        return next((h for h in self.headers if isinstance(h, protocol)), None)


class FakeRyuApp:
    """Supply a logger-only RyuApp double without greenlets, sockets or scheduling."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Accept framework arguments and create a standard-library logger without network
        effects.
        """
        self.logger = logging.getLogger("netguardian.controller.test")

    def start(self) -> None:
        """Provide the Phase 3 lifecycle stub without starting a real Ryu event loop."""

    def stop(self) -> None:
        """Provide the Phase 3 stop stub without real greenlets."""


def _event_decorator(event: type, dispatchers: Any) -> Callable:
    """Record handler declarations without simulating Ryu event dispatch."""
    def decorate(method: Callable) -> Callable:
        """Attach event metadata and return the original function without invoking it."""
        method.test_event = (event, dispatchers)
        return method
    return decorate


def _load_controller() -> ModuleType:
    """Inject the Ryu API surface only during import and restore sys.modules on context exit."""
    names = (
        "ryu", "ryu.base", "ryu.base.app_manager", "ryu.controller",
        "ryu.controller.ofp_event", "ryu.controller.handler", "ryu.lib", "ryu.lib.packet",
        "ryu.lib.packet.ethernet", "ryu.lib.packet.ipv4", "ryu.lib.packet.tcp",
        "ryu.lib.packet.packet", "ryu.lib.packet.ether_types", "ryu.lib.packet.in_proto",
        "ryu.ofproto", "ryu.ofproto.ofproto_v1_3", "ryu.lib.hub",
    )
    modules = {name: ModuleType(name) for name in names}
    for name, module in modules.items():
        if "." in name:
            parent, attribute = name.rsplit(".", 1)
            setattr(modules[parent], attribute, module)
    modules["ryu.base.app_manager"].RyuApp = FakeRyuApp
    events = modules["ryu.controller.ofp_event"]
    for name in ("EventOFPSwitchFeatures", "EventOFPStateChange", "EventOFPPacketIn",
                 "EventOFPFlowStatsReply", "EventOFPPortStatsReply", "EventOFPBarrierReply",
                 "EventOFPFlowRemoved", "EventOFPErrorMsg"):
        setattr(events, name, type(name, (), {}))
    handler = modules["ryu.controller.handler"]
    handler.CONFIG_DISPATCHER, handler.MAIN_DISPATCHER, handler.DEAD_DISPATCHER = "config", "main", "dead"
    handler.set_ev_cls = _event_decorator
    modules["ryu.lib.packet.ethernet"].ethernet = Ethernet
    modules["ryu.lib.packet.ipv4"].ipv4 = IPv4
    modules["ryu.lib.packet.tcp"].tcp = TCP
    modules["ryu.lib.packet.ether_types"].ETH_TYPE_IP = 0x0800
    modules["ryu.lib.packet.ether_types"].ETH_TYPE_LLDP = 0x88CC
    modules["ryu.lib.packet.in_proto"].IPPROTO_TCP = 6
    modules["ryu.lib.packet.packet"].Packet = Mock(side_effect=AssertionError("must inject parsed headers"))
    modules["ryu.ofproto.ofproto_v1_3"].OFP_VERSION = OFP.OFP_VERSION
    modules["ryu.lib.hub"].spawn = Mock()
    modules["ryu.lib.hub"].sleep = Mock()
    modules["ryu.lib.hub"].kill = Mock()
    modules["ryu.lib.hub"].joinall = Mock()
    spec = importlib.util.spec_from_file_location(
        "Codes._controller_contract_test", Path(__file__).resolve().parents[1] / "Codes/controller.py",
    )
    module = importlib.util.module_from_spec(spec)
    with patch.dict("sys.modules", modules):
        spec.loader.exec_module(module)
    return module


class FakeParser:
    """Record message arguments without OpenFlow encoding, decoding or switch actions."""

    def OFPMatch(self, **fields: Any) -> dict:
        """Return match fields for independent checks of match specificity."""
        return fields

    def OFPActionOutput(self, port: int, max_len: Any = None) -> SimpleNamespace:
        """Record output port and max_len without transmitting packets."""
        return SimpleNamespace(port=port, max_len=max_len)

    def OFPInstructionActions(self, type_: int, actions: list) -> SimpleNamespace:
        """Record Apply-Actions for buffer-handling and DROP assertions."""
        return SimpleNamespace(type=type_, actions=actions)

    def OFPFlowMod(self, **fields: Any) -> SimpleNamespace:
        """Record Flow_Mod arguments without serialization or real flow-table changes."""
        return SimpleNamespace(kind="flow_mod", **fields)

    def OFPPacketOut(self, **fields: Any) -> SimpleNamespace:
        """Record Packet_Out arguments without sockets or packet transmission."""
        return SimpleNamespace(kind="packet_out", **fields)

    def OFPFlowStatsRequest(self, datapath: Any) -> SimpleNamespace:
        """Record Phase 3 flow request arguments without sending OpenFlow bytes."""
        return SimpleNamespace(kind="flow_request", datapath=datapath)

    def OFPPortStatsRequest(self, datapath: Any, flags: int, port_no: int) -> SimpleNamespace:
        """Record Phase 3 port request arguments without querying a switch."""
        return SimpleNamespace(kind="port_request", datapath=datapath, flags=flags, port_no=port_no)

    def OFPBarrierRequest(self, datapath: Any) -> SimpleNamespace:
        """Record Phase 4 Barrier arguments without switch ordering or real confirmation."""
        return SimpleNamespace(kind="barrier_request", datapath=datapath)


class FakeDatapath:
    """Provide a DPID, protocol constants, parser and sent-message list as an API double."""

    def __init__(self, dpid: int) -> None:
        """Store the DPID and initialize an empty message list without connecting to a switch."""
        self.id = dpid
        self.ofproto, self.ofproto_parser = OFP, FakeParser()
        self.sent = []
        self.xid = 0

    def set_xid(self, message: Any) -> None:
        """Allocate increasing test XIDs without simulating the wire protocol."""
        self.xid += 1
        message.xid = self.xid

    def send_msg(self, message: Any) -> None:
        """Append a message to sent and return None without network transmission."""
        self.sent.append(message)


class ControllerTests(unittest.TestCase):
    """Invoke real handlers and inspect recorded messages. Tests return None and report assertion
    failures.

    The controlled import supplies module; each test receives independent app, datapath and
    host fixtures. Real dispatch, codecs, OVS expiry and connectivity are covered by separate
    Ubuntu validation.
    """

    @classmethod
    def setUpClass(cls) -> None:
        """Load the controller and API doubles once without retaining fake Ryu modules globally."""
        cls.module = _load_controller()

    def setUp(self) -> None:
        """Create fresh app/datapath fixtures and clear registration messages before Packet_In
        assertions.
        """
        self.app = self.module.NetGuardianController()
        self.dp = FakeDatapath(1)
        self.hosts = {h.name: h for h in config.NETWORK_CONFIG.hosts}
        self._connect(self.dp)

    def _connect(self, dp: FakeDatapath) -> None:
        """Call the features handler without a socket connection, then clear the recorded
        table-miss.
        """
        self.app.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=dp)))
        dp.sent.clear()

    def _headers(self, source: str = "h8", destination: str = "h7", proto: int = 6) -> list:
        """Build header fixtures from validated configuration, independently of policy
        expectations.
        """
        src, dst = self.hosts[source], self.hosts[destination]
        headers = [Ethernet(src.mac, dst.mac), IPv4(src.ip.split("/")[0], dst.ip.split("/")[0], proto)]
        if proto == 6:
            headers.append(TCP())
        return headers

    def _packet(self, headers: list, port: int = 2, buffer_id: int = OFP.OFP_NO_BUFFER,
                dp: Any = None) -> None:
        """Pass decoded headers to the real handler without parsing packet bytes; return None."""
        dp = dp if dp is not None else self.dp
        msg = SimpleNamespace(datapath=dp, match={"in_port": port}, buffer_id=buffer_id, data=b"test frame")
        with patch.object(self.module.packet, "Packet", return_value=ParsedPacket(headers)):
            self.app.packet_in_handler(SimpleNamespace(msg=msg))

    def _known_server(self, dp: Any = None) -> None:
        """Seed a learned destination port without depending on another test."""
        dp = dp if dp is not None else self.dp
        self.app.mac_to_port[dp.id][self.hosts["h7"].mac] = 3

    def _messages(self, kind: str) -> list:
        """Select recorded messages by type for duplicate Packet_Out and rule checks."""
        return [m for m in self.dp.sent if m.kind == kind]

    def test_version_and_handler_registration(self) -> None:
        """Check OF1.3 and handler declarations; real dispatch is validated separately on Ubuntu."""
        self.assertEqual(self.app.OFP_VERSIONS, [4])
        self.assertEqual(self.app.switch_features_handler.test_event[1], "config")
        self.assertEqual(self.app.packet_in_handler.test_event[1], "main")
        self.assertEqual(self.app.state_change_handler.test_event[1], ["main", "dead"])

    def test_table_miss_is_persistent_priority_zero(self) -> None:
        """Require a persistent priority-zero table-miss with idle0/hard0 and full packets to the
        controller.
        """
        self.app.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=self.dp)))
        rule = self.dp.sent[-1]
        self.assertEqual((rule.priority, rule.idle_timeout, rule.hard_timeout, rule.match), (0, 0, 0, {}))
        action = rule.instructions[0].actions[0]
        self.assertEqual((action.port, action.max_len), (OFP.OFPP_CONTROLLER, OFP.OFPCML_NO_BUFFER))
        self.assertEqual(rule.cookie, config.TABLE_MISS_COOKIE)

    def test_per_dpid_mac_learning(self) -> None:
        """Keep MAC learning independent per DPID, allowing different ports for the same MAC."""
        other = FakeDatapath(2)
        self._connect(other)
        headers = self._headers()
        self._packet(headers, port=2)
        self._packet(headers, port=5, dp=other)
        self.assertEqual(self.app.mac_to_port[1][headers[0].src], 2)
        self.assertEqual(self.app.mac_to_port[2][headers[0].src], 5)

    def test_learning_log_has_timestamp_dpid_mac_and_port(self) -> None:
        """Inspect learning logs from real handler calls without treating them as network
        experiment evidence.
        """
        with self.assertLogs(self.app.logger, level="INFO") as logged:
            self._packet(self._headers())
        text = "\n".join(logged.output)
        self.assertRegex(text, r"timestamp=\d{4}-\d{2}-\d{2}T.*Z")
        for value in ("dpid=0000000000000001", self.hosts["h8"].mac, "port=2"):
            self.assertIn(value, text)

    def test_mac_movement_removes_only_related_forwarding(self) -> None:
        """Invalidate old ingress and destination paths on MAC movement; restrict DELETE to the
        forwarding cookie.
        """
        headers = self._headers()
        self._packet(headers, port=2)
        self.dp.sent.clear()
        self._packet(headers, port=4)
        deletes = [m for m in self._messages("flow_mod") if m.command == OFP.OFPFC_DELETE]
        self.assertEqual(len(deletes), 2)
        self.assertEqual([m.match for m in deletes], [{"eth_src": headers[0].src}, {"eth_dst": headers[0].src}])
        for message in deletes:
            self.assertEqual((message.cookie, message.cookie_mask), (config.FORWARDING_COOKIE, config.COOKIE_ROLE_MASK))
            self.assertNotEqual(message.cookie, config.TABLE_MISS_COOKIE)
            self.assertNotEqual(message.cookie, config.POLICY_DROP_COOKIE)
        self.assertEqual(self.app.mac_to_port[1][headers[0].src], 4)

    def test_repeated_same_port_learning_does_not_delete_flows(self) -> None:
        """Avoid treating repeated packets on the same port as MAC movement."""
        headers = self._headers()
        self._packet(headers)
        self.dp.sent.clear()
        self._packet(headers)
        self.assertEqual(self._messages("flow_mod"), [])

    def test_policy_denial_precedes_known_or_unknown_forwarding(self) -> None:
        """Learn the source before checking policy, and never forward denied packets regardless
        of destination knowledge.
        """
        for proto in (1, 6, 17):
            for known in (False, True):
                with self.subTest(proto=proto, known=known):
                    self.app.mac_to_port[1].clear()
                    self.dp.sent.clear()
                    if known:
                        self._known_server()
                    headers = self._headers("h6", proto=proto)
                    def checked(source: str, destination: str) -> Any:
                        """Assert call order before invoking the real pure policy function."""
                        self.assertEqual(self.app.mac_to_port[1][headers[0].src], 2)
                        self.assertEqual(self.dp.sent, [])
                        return check_policy(source, destination)
                    with patch.object(self.module, "check_policy", side_effect=checked):
                        self._packet(headers)
                    rule, = self._messages("flow_mod")
                    self.assertEqual(rule.match, {"eth_type": 0x0800, "ipv4_src": "10.0.3.31", "ipv4_dst": "10.0.3.40"})
                    self.assertEqual(rule.instructions, [])
                    self.assertEqual(rule.idle_timeout, 5)
                    self.assertGreater(rule.priority, config.FORWARDING_PRIORITY)
                    self.assertEqual(self._messages("packet_out"), [])

    def test_authorized_clients_and_h8_forward(self) -> None:
        """Forward all Table 2 permitted clients and unrestricted h8 through the allowed path."""
        self._known_server()
        for host in ("h1", "h2", "h3", "h4", "h5", "h8"):
            with self.subTest(host=host):
                self.dp.sent.clear()
                self._packet(self._headers(host))
                rule, = self._messages("flow_mod")
                self.assertEqual((rule.priority, rule.idle_timeout), (10, 5))
                self.assertEqual(rule.instructions[0].actions[0].port, 3)
                self.assertEqual(len(self._messages("packet_out")), 1)

    def test_h6_can_reach_non_protected_host(self) -> None:
        """Deny h6 only access to h7 without a global Guest-MAC or source-IP DROP."""
        headers = self._headers("h6", "h1")
        self.app.mac_to_port[1][headers[0].dst] = 1
        self._packet(headers)
        self.assertEqual(self._messages("flow_mod")[0].priority, config.FORWARDING_PRIORITY)
        self.assertEqual(len(self._messages("packet_out")), 1)

    def test_arp_bypasses_ipv4_policy_without_ip_wildcard(self) -> None:
        """Allow h6/h7 ARP forwarding using ARP-only rules that cannot authorize IPv4."""
        self._known_server()
        headers = [Ethernet(self.hosts["h6"].mac, self.hosts["h7"].mac, 0x0806)]
        with patch.object(self.module, "check_policy", side_effect=AssertionError("ARP is not IPv4")):
            self._packet(headers)
        rule, = self._messages("flow_mod")
        self.assertEqual(rule.match["eth_type"], 0x0806)
        self.assertNotIn("ipv4_src", rule.match)
        self.assertEqual(rule.idle_timeout, 5)

    def test_tcp_match_contains_complete_directional_key(self) -> None:
        """Match ingress, EtherType, IPv4 addresses, protocol and both TCP ports explicitly."""
        self._known_server()
        self._packet(self._headers())
        rule, = self._messages("flow_mod")
        self.assertEqual(rule.match, {
            "in_port": 2, "eth_src": self.hosts["h8"].mac, "eth_dst": self.hosts["h7"].mac,
            "eth_type": 0x0800, "ipv4_src": "10.0.3.99", "ipv4_dst": "10.0.3.40",
            "ip_proto": 6, "tcp_src": 12345, "tcp_dst": 80,
        })

    def test_distinct_tcp_tuples_do_not_share_broad_match(self) -> None:
        """Change the match when either TCP port changes rather than using a broad MAC/IP rule."""
        self._known_server()
        for src, dst in ((12345, 80), (12346, 80), (12346, 81)):
            headers = self._headers()
            headers[-1] = TCP(src, dst)
            self._packet(headers)
        rules = self._messages("flow_mod")
        self.assertEqual({(r.match["tcp_src"], r.match["tcp_dst"]) for r in rules},
                         {(12345, 80), (12346, 80), (12346, 81)})

    def test_other_ipv4_protocols_keep_addresses_and_protocol(self) -> None:
        """Preserve L3 addresses and protocol in ICMP/UDP rules so they cannot match TCP."""
        self._known_server()
        for proto in (1, 17):
            with self.subTest(proto=proto):
                self.dp.sent.clear()
                self._packet(self._headers(proto=proto))
                match = self._messages("flow_mod")[0].match
                self.assertEqual((match["eth_type"], match["ip_proto"]), (0x0800, proto))
                self.assertIn("ipv4_src", match)
                self.assertIn("ipv4_dst", match)
                self.assertNotIn("tcp_src", match)

    def test_unknown_destination_floods_without_caching(self) -> None:
        """Flood unknown unicast using Packet_Out without caching FLOOD, allowing later
        destination learning.
        """
        self._packet(self._headers())
        self.assertEqual(self._messages("flow_mod"), [])
        packet_out, = self._messages("packet_out")
        self.assertEqual(packet_out.actions[0].port, OFP.OFPP_FLOOD)

    def test_broadcast_and_multicast_always_flood(self) -> None:
        """Flood broadcast and multicast independently of unicast learning on the specified
        loop-free topology.
        """
        for mac in ("ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01"):
            with self.subTest(mac=mac):
                self.dp.sent.clear()
                self.app.mac_to_port[1][mac] = 3
                self._packet([Ethernet(self.hosts["h8"].mac, mac, 0x0806)])
                self.assertEqual(self._messages("flow_mod"), [])
                self.assertEqual(self._messages("packet_out")[0].actions[0].port, OFP.OFPP_FLOOD)

    def test_buffered_known_packet_has_no_duplicate_packet_out(self) -> None:
        """Treat buffer_id=0 as valid and avoid duplicate Packet_Out after Flow_Mod releases the
        packet.
        """
        self._known_server()
        for buffer_id in (0, 42):
            with self.subTest(buffer_id=buffer_id):
                self.dp.sent.clear()
                self._packet(self._headers(), buffer_id=buffer_id)
                self.assertEqual(self._messages("flow_mod")[0].buffer_id, buffer_id)
                self.assertEqual(self._messages("packet_out"), [])

    def test_unbuffered_known_packet_includes_data_once(self) -> None:
        """Send exactly one Packet_Out with original data for a known destination using
        NO_BUFFER.
        """
        self._known_server()
        self._packet(self._headers())
        self.assertEqual(len(self._messages("flow_mod")), 1)
        packet_out, = self._messages("packet_out")
        self.assertEqual((packet_out.buffer_id, packet_out.data), (OFP.OFP_NO_BUFFER, b"test frame"))

    def test_buffered_unknown_packet_uses_buffer_without_data(self) -> None:
        """Reference the buffer in Packet_Out for an unknown destination without duplicating its
        data.
        """
        self._packet(self._headers(), buffer_id=0)
        packet_out, = self._messages("packet_out")
        self.assertEqual((packet_out.buffer_id, packet_out.data), (0, None))
        self.assertEqual(self._messages("flow_mod"), [])

    def test_policy_drop_can_consume_buffer_without_packet_out(self) -> None:
        """Let the DROP Flow_Mod consume a denied buffered packet without a forwarding
        Packet_Out.
        """
        self._packet(self._headers("h6"), buffer_id=0)
        self.assertEqual(self._messages("flow_mod")[0].buffer_id, 0)
        self.assertEqual(self._messages("packet_out"), [])

    def test_incomplete_tcp_is_forwarded_only_packet_by_packet(self) -> None:
        """Forward permitted IPv4 packets missing a TCP header individually without broad cached
        rules.
        """
        self._known_server()
        self._packet(self._headers()[:2])
        self.assertEqual(self._messages("flow_mod"), [])
        self.assertEqual(len(self._messages("packet_out")), 1)

    def test_missing_or_invalid_ipv4_is_not_forwarded(self) -> None:
        """Reject unparseable IPv4 instead of bypassing policy through a broad L2 fallback."""
        for headers in (self._headers()[:1], [self._headers()[0], IPv4("bad", "10.0.3.40")]):
            with self.subTest(headers=headers), self.assertLogs(self.app.logger, level="WARNING"):
                self.dp.sent.clear()
                self._packet(headers)
                self.assertEqual(self.dp.sent, [])

    def test_non_ipv4_l2_forwarding_is_ethertype_scoped(self) -> None:
        """Scope non-IPv4 L2 rules by EtherType to prevent IPv4 policy bypass."""
        self._known_server()
        self._packet([Ethernet(self.hosts["h8"].mac, self.hosts["h7"].mac, 0x88B5)])
        self.assertEqual(self._messages("flow_mod")[0].match["eth_type"], 0x88B5)

    def test_empty_and_lldp_packets_are_ignored(self) -> None:
        """Ignore packets without Ethernet and LLDP frames before host learning or flooding."""
        for headers in ([], [Ethernet("00:00:00:00:00:01", "01:80:c2:00:00:0e", 0x88CC)]):
            self._packet(headers)
            self.assertEqual(self.dp.sent, [])
            self.assertEqual(self.app.mac_to_port[1], {})

    def test_no_output_back_to_same_ingress(self) -> None:
        """Avoid sending a packet back to its known destination on the ingress port."""
        self.app.mac_to_port[1][self.hosts["h7"].mac] = 2
        self._packet(self._headers())
        self.assertEqual(self.dp.sent, [])

    def test_disconnect_cleans_only_its_datapath(self) -> None:
        """Clear only the disconnected DPID state without deleting other switch state or global
        flows.
        """
        other = FakeDatapath(2)
        self._connect(other)
        self._packet(self._headers())
        self.app.state_change_handler(SimpleNamespace(datapath=self.dp, state="dead"))
        self.assertNotIn(1, self.app.datapaths)
        self.assertNotIn(1, self.app.mac_to_port)
        self.assertIs(self.app.datapaths[2], other)

    def test_reconnection_ignores_old_disconnect_and_packets(self) -> None:
        """Ignore late DEAD and Packet_In events from an old connection after same-DPID
        reconnection.
        """
        replacement = FakeDatapath(1)
        self._connect(replacement)
        self.app.state_change_handler(SimpleNamespace(datapath=self.dp, state="dead"))
        self._packet(self._headers())
        self.assertIs(self.app.datapaths[1], replacement)
        self.assertEqual(self.app.mac_to_port[1], {})
        self.assertEqual(self.dp.sent, [])

    def test_main_state_registers_without_resetting_same_connection(self) -> None:
        """Preserve learning on repeated MAIN notifications for the same connection and
        initialize new DPIDs independently.
        """
        self._packet(self._headers())
        self.app.state_change_handler(SimpleNamespace(datapath=self.dp, state="main"))
        self.assertIn(self.hosts["h8"].mac, self.app.mac_to_port[1])
        other = FakeDatapath(2)
        self.app.state_change_handler(SimpleNamespace(datapath=other, state="main"))
        self.assertEqual(self.app.mac_to_port[2], {})
