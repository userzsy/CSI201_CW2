"""用原始 PDF 的独立预期值验证 Task 1 配置，不从待测配置生成正确答案。

依赖标准库 unittest/dataclasses 和 Codes.config；不导入 Mininet/Ryu。
正向测试追踪 T1-02/03/04，负向测试检查传给 topology.py 前的配置边界。

RTM：T1-02/03/04；独立原文oracle只核对配置，不证明网络运行。
"""

from dataclasses import FrozenInstanceError, replace
import unittest
from typing import Any

from Codes.config import NETWORK_CONFIG, LinkConfig, NetworkConfig, validate_network_config


class NetworkConfigTests(unittest.TestCase):
    """验证源数据及结构约束；各 test 方法返回 None，断言不满足时报告失败。

    通过 replace 创建独立的错误配置，所有测试均不改变 NETWORK_CONFIG 或系统资源。
    """

    def _with_host(self, **changes: Any) -> NetworkConfig:
        """只替换第一台主机，保留其他字段以隔离一个待测错误。"""
        return replace(
            NETWORK_CONFIG,
            hosts=(replace(NETWORK_CONFIG.hosts[0], **changes),) + NETWORK_CONFIG.hosts[1:],
        )

    def test_exact_hosts_from_table_1(self) -> None:
        """核对 PDF p.1 Table 1 和 p.2 Fig.1 的八组地址、前缀及接入交换机。"""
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
        """交换机来自 Fig.1；DPID 是已冻结的工程选择，不是假称 PDF 给定值。"""
        self.assertEqual(
            [(s.name, s.dpid) for s in NETWORK_CONFIG.switches],
            [("s1", "0000000000000001"), ("s2", "0000000000000002"),
             ("s3", "0000000000000003")],
        )
        self.assertEqual(len({s.dpid for s in NETWORK_CONFIG.switches}), 3)
        for switch in NETWORK_CONFIG.switches:
            self.assertRegex(switch.dpid, r"^[0-9a-f]{16}$")

    def test_exact_links_from_figure_1(self) -> None:
        """独立列出 Fig.1 的十条无向数据链路，避免将控制连接混为数据边。"""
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
        """各交换机独立递增端口；主机端不硬编码端口，防止接口编号冲突。"""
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
        """核对 Fig.1 控制器端点和 Task 1 item 3，不能套用 API 默认端口。"""
        c = NETWORK_CONFIG.controller
        self.assertEqual((c.name, c.ip, c.port), ("c0", "127.0.0.1", 6633))
        self.assertEqual(NETWORK_CONFIG.openflow_protocol, "OpenFlow13")

    def test_canonical_configuration_is_valid(self) -> None:
        """规范配置通过纯校验，但此结果不表示网络已创建或 ping 成功。"""
        self.assertIsNone(validate_network_config())

    def test_configuration_is_immutable(self) -> None:
        """配置成员与外层记录均 frozen，集合为 tuple，避免未来模块悄悄改地址。"""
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
        """错误输入和可变/空集合应产生可定位的 ValueError，而非导入网络依赖。"""
        with self.assertRaisesRegex(ValueError, "NetworkConfig"):
            validate_network_config(None)
        for field in ("hosts", "switches", "links"):
            for value in ((), [], (object(),)):
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, field):
                    validate_network_config(replace(NETWORK_CONFIG, **{field: value}))
        with self.assertRaisesRegex(ValueError, "ControllerConfig"):
            validate_network_config(replace(NETWORK_CONFIG, controller=None))

    def test_invalid_ipv4_or_prefix_is_rejected(self) -> None:
        """拒绝缺少前缀、越界前缀、非法地址和 IPv6，保留主机字段定位。"""
        for ip in ("10.0.1.999/16", "10.0.1.11", "10.0.1.11/33", "::1/128", None):
            with self.subTest(ip=ip), self.assertRaisesRegex(ValueError, "h1.ip"):
                validate_network_config(self._with_host(ip=ip))

    def test_duplicate_ip_ignores_prefix_difference(self) -> None:
        """同一 IPv4 即使声明不同前缀仍为地址冲突。"""
        with self.assertRaisesRegex(ValueError, "IPv4.*重复"):
            validate_network_config(self._with_host(ip="10.0.1.12/24"))

    def test_invalid_mac_is_rejected(self) -> None:
        """拒绝非法十六进制、长度和分隔符，不静默修正作业地址。"""
        for mac in ("00:00:00:00:01:zz", "00:01:11", "00-00-00-00-01-11", None):
            with self.subTest(mac=mac), self.assertRaisesRegex(ValueError, "h1.mac"):
                validate_network_config(self._with_host(mac=mac))

    def test_duplicate_mac_is_case_insensitive(self) -> None:
        """MAC 的大小写不能让同一硬件地址绕过唯一性检查。"""
        hosts = (replace(NETWORK_CONFIG.hosts[0], mac="aa:bb:cc:dd:ee:ff"),
                 replace(NETWORK_CONFIG.hosts[1], mac="AA:BB:CC:DD:EE:FF"))
        with self.assertRaisesRegex(ValueError, "MAC.*重复"):
            validate_network_config(replace(NETWORK_CONFIG, hosts=hosts + NETWORK_CONFIG.hosts[2:]))

    def test_duplicate_host_is_rejected(self) -> None:
        """不能通过重复名称覆盖 Mininet 的主机索引。"""
        with self.assertRaisesRegex(ValueError, "主机名称.*重复"):
            validate_network_config(self._with_host(name="h2"))

    def test_duplicate_switch_is_rejected(self) -> None:
        """交换机名称同样必须唯一，不能只验证主机。"""
        switches = (replace(NETWORK_CONFIG.switches[0], name="s2"),) + NETWORK_CONFIG.switches[1:]
        with self.assertRaisesRegex(ValueError, "交换机名称.*重复"):
            validate_network_config(replace(NETWORK_CONFIG, switches=switches))

    def test_cross_role_and_invalid_names_are_rejected(self) -> None:
        """检查共享 nameToNode 命名空间、空名称与空白名称。"""
        for name in ("s1", "c0", "", "h 1", None):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_network_config(self._with_host(name=name))

    def test_invalid_and_duplicate_dpids_are_rejected(self) -> None:
        """DPID 必须使用统一无分隔符编码，并在三个交换机之间唯一。"""
        for dpid in ("1", "00:00:00:00:00:00:00:01", "000000000000000G", None,
                     "0000000000000002"):
            switches = (replace(NETWORK_CONFIG.switches[0], dpid=dpid),) + NETWORK_CONFIG.switches[1:]
            with self.subTest(dpid=dpid), self.assertRaisesRegex(ValueError, "dpid|DPID"):
                validate_network_config(replace(NETWORK_CONFIG, switches=switches))

    def test_unknown_attached_switch_is_rejected(self) -> None:
        """主机引用必须指向已声明的交换机。"""
        with self.assertRaisesRegex(ValueError, "attached_switch"):
            validate_network_config(self._with_host(attached_switch="s9"))

    def test_unknown_link_endpoint_is_rejected(self) -> None:
        """数据链路不能引用不存在的节点或控制器 c0。"""
        for node in ("h9", "c0"):
            links = (replace(NETWORK_CONFIG.links[0], node2=node),) + NETWORK_CONFIG.links[1:]
            with self.subTest(node=node), self.assertRaisesRegex(ValueError, "端点未知"):
                validate_network_config(replace(NETWORK_CONFIG, links=links))

    def test_self_and_reversed_duplicate_links_are_rejected(self) -> None:
        """无向边反向重复和自环均不得成为额外拓扑链路。"""
        for link in (LinkConfig("s1", "s1", 9, 10), LinkConfig("s2", "s1", 9, 9)):
            with self.subTest(link=link), self.assertRaisesRegex(ValueError, "自环|重复链路"):
                validate_network_config(replace(NETWORK_CONFIG, links=NETWORK_CONFIG.links + (link,)))

    def test_duplicate_switch_port_is_rejected(self) -> None:
        """相同交换机的两个不同链路不能占用同一端口。"""
        links = (replace(NETWORK_CONFIG.links[0], node1_port=2),) + NETWORK_CONFIG.links[1:]
        with self.assertRaisesRegex(ValueError, "交换机端口重复"):
            validate_network_config(replace(NETWORK_CONFIG, links=links))

    def test_invalid_switch_ports_are_rejected(self) -> None:
        """交换机端须为正整数，包括拒绝 bool 伪装的端口号。"""
        for port in (None, 0, -1, True, "1"):
            links = (replace(NETWORK_CONFIG.links[0], node1_port=port),) + NETWORK_CONFIG.links[1:]
            with self.subTest(port=port), self.assertRaisesRegex(ValueError, "正整数"):
                validate_network_config(replace(NETWORK_CONFIG, links=links))

    def test_host_ports_and_attachments_are_checked(self) -> None:
        """主机端口由 Mininet 分配，且实际链路必须与 attached_switch 一致。"""
        for link in (LinkConfig("s1", "h1", 2, 0), LinkConfig("s2", "h1", 6)):
            links = NETWORK_CONFIG.links[:2] + (link,) + NETWORK_CONFIG.links[3:]
            with self.subTest(link=link), self.assertRaisesRegex(ValueError, "主机端口|attached_switch"):
                validate_network_config(replace(NETWORK_CONFIG, links=links))

    def test_missing_host_link_is_rejected(self) -> None:
        """声明了主机但漏建其接入链路时，必须在分配资源前失败。"""
        with self.assertRaisesRegex(ValueError, "缺少接入链路"):
            validate_network_config(replace(NETWORK_CONFIG, links=NETWORK_CONFIG.links[:-1]))

    def test_invalid_controller_is_rejected(self) -> None:
        """控制器使用裸 IPv4 和合法 TCP 端口，不能接受 CIDR、IPv6 或布尔端口。"""
        for ip in ("127.0.0.1/8", "::1", "999.1.1.1", None):
            controller = replace(NETWORK_CONFIG.controller, ip=ip)
            with self.subTest(ip=ip), self.assertRaisesRegex(ValueError, "controller.ip"):
                validate_network_config(replace(NETWORK_CONFIG, controller=controller))
        for port in (0, 65536, True, "6633"):
            controller = replace(NETWORK_CONFIG.controller, port=port)
            with self.subTest(port=port), self.assertRaisesRegex(ValueError, "controller.port"):
                validate_network_config(replace(NETWORK_CONFIG, controller=controller))

    def test_wrong_openflow_is_rejected(self) -> None:
        """T1-04 要求 OpenFlow 1.3；不能悄悄退回默认版本或多个协议版本。"""
        for protocol in ("OpenFlow10", "OpenFlow13,OpenFlow10", None):
            with self.subTest(protocol=protocol), self.assertRaisesRegex(ValueError, "OpenFlow13"):
                validate_network_config(replace(NETWORK_CONFIG, openflow_protocol=protocol))
