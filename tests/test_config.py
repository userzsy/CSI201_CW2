"""Validate Task 1 configuration against independent values from the original PDF.

Uses unittest, dataclasses and Codes.config without importing Mininet or Ryu. Positive cases
trace T1-02/03/04; negative cases check boundaries before topology.py receives a
configuration. The PDF oracle verifies configuration only, not a running network.
"""

from dataclasses import FrozenInstanceError, replace
import unittest
from typing import Any

from Codes.config import NETWORK_CONFIG, LinkConfig, NetworkConfig, validate_network_config


class NetworkConfigTests(unittest.TestCase):
    """Check source values and structural constraints. Test methods return None and fail on unmet
    assertions. dataclasses.replace creates isolated invalid inputs without changing
    NETWORK_CONFIG or system resources.
    """

    def _with_host(self, **changes: Any) -> NetworkConfig:
        """Replace only the first host to isolate one invalid field."""
        return replace(
            NETWORK_CONFIG,
            hosts=(replace(NETWORK_CONFIG.hosts[0], **changes),) + NETWORK_CONFIG.hosts[1:],
        )

    def test_exact_hosts_from_table_1(self) -> None:
        """Check the eight address, prefix and attachment records against PDF Table 1 and Figure
        1.
        """
        expected = {
            "h1": ("10.0.1.11/16", "00:00:00:00:01:11", "s1"),
            "h2": ("10.0.1.12/16", "00:00:00:00:01:12", "s1"),
            "h3": ("10.0.2.21/16", "00:00:00:00:02:11", "s2"),
            "h4": ("10.0.2.22/16", "00:00:00:00:02:12", "s2"),
            "h5": ("10.0.2.23/16", "00:00:00:00:02:13", "s2"),
            "h6": ("10.0.3.31/16", "00:00:00:00:03:11", "s3"),
            "h7": ("10.0.3.40/16", "00:00:00:00:03:20", "s3"),
            "h8": ("10.0.3.99/16", "00:00:00:00:03:99", "s3"),
        }
        self.assertEqual(len(NETWORK_CONFIG.hosts), 8)
        self.assertEqual(
            {h.name: (h.ip, h.mac, h.attached_switch) for h in NETWORK_CONFIG.hosts},
            expected,
        )

    def test_switches_and_dpid_convention(self) -> None:
        """Check Figure 1 switches and the frozen project DPID convention; the PDF does not
        prescribe these DPIDs.
        """
        self.assertEqual(
            [(s.name, s.dpid) for s in NETWORK_CONFIG.switches],
            [("s1", "0000000000000001"), ("s2", "0000000000000002"),
             ("s3", "0000000000000003")],
        )
        self.assertEqual(len({s.dpid for s in NETWORK_CONFIG.switches}), 3)
        for switch in NETWORK_CONFIG.switches:
            self.assertRegex(switch.dpid, r"^[0-9a-f]{16}$")

    def test_exact_links_from_figure_1(self) -> None:
        """List the ten undirected Figure 1 data links independently, excluding controller
        connections.
        """
        expected = {
            frozenset(edge) for edge in (
                ("s1", "s2"), ("s2", "s3"), ("s1", "h1"), ("s1", "h2"),
                ("s2", "h3"), ("s2", "h4"), ("s2", "h5"),
                ("s3", "h6"), ("s3", "h7"), ("s3", "h8"),
            )
        }
        self.assertEqual(len(NETWORK_CONFIG.links), 10)
        self.assertEqual({frozenset((e.node1, e.node2)) for e in NETWORK_CONFIG.links}, expected)

    def test_switch_ports_follow_declaration_order(self) -> None:
        """Check independent switch port sequences and automatically assigned host ports."""
        next_port = {"s1": 1, "s2": 1, "s3": 1}
        for link in NETWORK_CONFIG.links:
            for node, port in ((link.node1, link.node1_port), (link.node2, link.node2_port)):
                if node in next_port:
                    self.assertEqual(port, next_port[node])
                    next_port[node] += 1
                else:
                    self.assertIsNone(port)
        self.assertEqual(next_port, {"s1": 4, "s2": 6, "s3": 5})

    def test_controller_and_openflow_from_pdf(self) -> None:
        """Check the Figure 1 controller endpoint and Task 1 item 3 without relying on API
        defaults.
        """
        c = NETWORK_CONFIG.controller
        self.assertEqual((c.name, c.ip, c.port), ("c0", "127.0.0.1", 6633))
        self.assertEqual(NETWORK_CONFIG.openflow_protocol, "OpenFlow13")

    def test_canonical_configuration_is_valid(self) -> None:
        """Validate the canonical configuration without claiming network creation or successful
        ping.
        """
        self.assertIsNone(validate_network_config())

    def test_configuration_is_immutable(self) -> None:
        """Check frozen records and tuple collections to prevent unintended configuration
        changes.
        """
        for item, field, value in (
            (NETWORK_CONFIG, "openflow_protocol", "OpenFlow10"),
            (NETWORK_CONFIG.hosts[0], "ip", "10.0.9.1/16"),
            (NETWORK_CONFIG.switches[0], "dpid", "0" * 16),
            (NETWORK_CONFIG.links[0], "node1_port", 9),
            (NETWORK_CONFIG.controller, "port", 9999),
        ):
            with self.subTest(field=field), self.assertRaises(FrozenInstanceError):
                setattr(item, field, value)
        for field in ("hosts", "switches", "links"):
            self.assertIsInstance(getattr(NETWORK_CONFIG, field), tuple)

    def test_invalid_structure_is_rejected(self) -> None:
        """Reject invalid structures, mutable collections and empty collections with a traceable
        ValueError.
        """
        with self.assertRaisesRegex(ValueError, "NetworkConfig"):
            validate_network_config(None)
        for field in ("hosts", "switches", "links"):
            for value in ((), [], (object(),)):
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, field):
                    validate_network_config(replace(NETWORK_CONFIG, **{field: value}))
        with self.assertRaisesRegex(ValueError, "ControllerConfig"):
            validate_network_config(replace(NETWORK_CONFIG, controller=None))

    def test_invalid_ipv4_or_prefix_is_rejected(self) -> None:
        """Reject missing or invalid prefixes, invalid addresses and IPv6 with host-field
        context.
        """
        for ip in ("10.0.1.999/16", "10.0.1.11", "10.0.1.11/33", "::1/128", None):
            with self.subTest(ip=ip), self.assertRaisesRegex(ValueError, "h1.ip"):
                validate_network_config(self._with_host(ip=ip))

    def test_duplicate_ip_ignores_prefix_difference(self) -> None:
        """Treat the same IPv4 address with different prefixes as a duplicate."""
        with self.assertRaisesRegex(ValueError, "IPv4.*重复"):
            validate_network_config(self._with_host(ip="10.0.1.12/24"))

    def test_invalid_mac_is_rejected(self) -> None:
        """Reject invalid MAC digits, length and separators without silently correcting
        addresses.
        """
        for mac in ("00:00:00:00:01:zz", "00:01:11", "00-00-00-00-01-11", None):
            with self.subTest(mac=mac), self.assertRaisesRegex(ValueError, "h1.mac"):
                validate_network_config(self._with_host(mac=mac))

    def test_duplicate_mac_is_case_insensitive(self) -> None:
        """Check MAC uniqueness independently of letter case."""
        hosts = (replace(NETWORK_CONFIG.hosts[0], mac="aa:bb:cc:dd:ee:ff"),
                 replace(NETWORK_CONFIG.hosts[1], mac="AA:BB:CC:DD:EE:FF"))
        with self.assertRaisesRegex(ValueError, "MAC.*重复"):
            validate_network_config(replace(NETWORK_CONFIG, hosts=hosts + NETWORK_CONFIG.hosts[2:]))

    def test_duplicate_host_is_rejected(self) -> None:
        """Reject duplicate host names before they can overwrite Mininet node indexes."""
        with self.assertRaisesRegex(ValueError, "主机名称.*重复"):
            validate_network_config(self._with_host(name="h2"))

    def test_duplicate_switch_is_rejected(self) -> None:
        """Require unique switch names as well as unique host names."""
        switches = (replace(NETWORK_CONFIG.switches[0], name="s2"),) + NETWORK_CONFIG.switches[1:]
        with self.assertRaisesRegex(ValueError, "交换机名称.*重复"):
            validate_network_config(replace(NETWORK_CONFIG, switches=switches))

    def test_cross_role_and_invalid_names_are_rejected(self) -> None:
        """Check the shared nameToNode namespace and reject empty or whitespace names."""
        for name in ("s1", "c0", "", "h 1", None):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_network_config(self._with_host(name=name))

    def test_invalid_and_duplicate_dpids_are_rejected(self) -> None:
        """Require consistently encoded, separator-free DPIDs that are unique across switches."""
        for dpid in ("1", "00:00:00:00:00:00:00:01", "000000000000000G", None,
                     "0000000000000002"):
            switches = (replace(NETWORK_CONFIG.switches[0], dpid=dpid),) + NETWORK_CONFIG.switches[1:]
            with self.subTest(dpid=dpid), self.assertRaisesRegex(ValueError, "dpid|DPID"):
                validate_network_config(replace(NETWORK_CONFIG, switches=switches))

    def test_unknown_attached_switch_is_rejected(self) -> None:
        """Require every host attachment to reference a declared switch."""
        with self.assertRaisesRegex(ValueError, "attached_switch"):
            validate_network_config(self._with_host(attached_switch="s9"))

    def test_unknown_link_endpoint_is_rejected(self) -> None:
        """Reject data links referencing missing nodes or controller c0."""
        for node in ("h9", "c0"):
            links = (replace(NETWORK_CONFIG.links[0], node2=node),) + NETWORK_CONFIG.links[1:]
            with self.subTest(node=node), self.assertRaisesRegex(ValueError, "端点未知"):
                validate_network_config(replace(NETWORK_CONFIG, links=links))

    def test_self_and_reversed_duplicate_links_are_rejected(self) -> None:
        """Reject self-loops and reversed duplicates of undirected links."""
        for link in (LinkConfig("s1", "s1", 9, 10), LinkConfig("s2", "s1", 9, 9)):
            with self.subTest(link=link), self.assertRaisesRegex(ValueError, "自环|重复链路"):
                validate_network_config(replace(NETWORK_CONFIG, links=NETWORK_CONFIG.links + (link,)))

    def test_duplicate_switch_port_is_rejected(self) -> None:
        """Reject reuse of a switch port by different links."""
        links = (replace(NETWORK_CONFIG.links[0], node1_port=2),) + NETWORK_CONFIG.links[1:]
        with self.assertRaisesRegex(ValueError, "交换机端口重复"):
            validate_network_config(replace(NETWORK_CONFIG, links=links))

    def test_invalid_switch_ports_are_rejected(self) -> None:
        """Require positive integer switch ports and reject bool values."""
        for port in (None, 0, -1, True, "1"):
            links = (replace(NETWORK_CONFIG.links[0], node1_port=port),) + NETWORK_CONFIG.links[1:]
            with self.subTest(port=port), self.assertRaisesRegex(ValueError, "正整数"):
                validate_network_config(replace(NETWORK_CONFIG, links=links))

    def test_host_ports_and_attachments_are_checked(self) -> None:
        """Leave host port allocation to Mininet and require links to match attached_switch."""
        for link in (LinkConfig("s1", "h1", 2, 0), LinkConfig("s2", "h1", 6)):
            links = NETWORK_CONFIG.links[:2] + (link,) + NETWORK_CONFIG.links[3:]
            with self.subTest(link=link), self.assertRaisesRegex(ValueError, "主机端口|attached_switch"):
                validate_network_config(replace(NETWORK_CONFIG, links=links))

    def test_missing_host_link_is_rejected(self) -> None:
        """Reject missing host access links before allocating resources."""
        with self.assertRaisesRegex(ValueError, "缺少接入链路"):
            validate_network_config(replace(NETWORK_CONFIG, links=NETWORK_CONFIG.links[:-1]))

    def test_invalid_controller_is_rejected(self) -> None:
        """Require a bare IPv4 controller address and valid TCP port; reject CIDR, IPv6 and bool
        ports.
        """
        for ip in ("127.0.0.1/8", "::1", "999.1.1.1", None):
            controller = replace(NETWORK_CONFIG.controller, ip=ip)
            with self.subTest(ip=ip), self.assertRaisesRegex(ValueError, "controller.ip"):
                validate_network_config(replace(NETWORK_CONFIG, controller=controller))
        for port in (0, 65536, True, "6633"):
            controller = replace(NETWORK_CONFIG.controller, port=port)
            with self.subTest(port=port), self.assertRaisesRegex(ValueError, "controller.port"):
                validate_network_config(replace(NETWORK_CONFIG, controller=controller))

    def test_wrong_openflow_is_rejected(self) -> None:
        """Enforce T1-04 OpenFlow 1.3 without falling back to defaults or multiple versions."""
        for protocol in ("OpenFlow10", "OpenFlow13,OpenFlow10", None):
            with self.subTest(protocol=protocol), self.assertRaisesRegex(ValueError, "OpenFlow13"):
                validate_network_config(replace(NETWORK_CONFIG, openflow_protocol=protocol))
