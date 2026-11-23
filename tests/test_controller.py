"""Task 2 控制器契约单测，使用 Ryu 模块、datapath/parser 和解析结果替身。

依赖标准库 unittest/mock 和真实 Codes.policy；在受控 sys.modules 上下文中加载
实际 controller.py，不安装/运行 Ryu，不声称验证了 Ryu 线格式解析、序列化或事件循环。

RTM：T2-01..10，支持T2-11..13的消息契约；不验证真实codec/交换机/超时。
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


# OpenFlow 1.3 常量只供消息记录器辨认参数，不实现交换机或协议模拟器。
OFP = SimpleNamespace(
    OFP_VERSION=4, OFPFC_ADD=0, OFPFC_DELETE=3, OFPIT_APPLY_ACTIONS=4,
    OFP_NO_BUFFER=0xFFFFFFFF, OFPP_CONTROLLER=0xFFFFFFFD, OFPP_FLOOD=0xFFFFFFFB,
    OFPP_ANY=0xFFFFFFFF, OFPG_ANY=0xFFFFFFFF, OFPCML_NO_BUFFER=0xFFFF,
    OFPMPF_REPLY_MORE=1,
    OFPFF_SEND_FLOW_REM=1,
)


@dataclass
class Ethernet:
    """Ethernet 解析结果替身，字段对应控制器使用的 src/dst/ethertype。"""

    src: str
    dst: str
    ethertype: int = 0x0800


@dataclass
class IPv4:
    """IPv4 解析结果替身，不执行字节解析或校验和计算。"""

    src: str
    dst: str
    proto: int = 6


@dataclass
class TCP:
    """TCP 端口/flags 替身；bits 默认0保留旧非SYN夹具，IDS测试显式给初始 SYN。"""

    src_port: int = 12345
    dst_port: int = 80
    bits: int = 0


class ParsedPacket:
    """只按类型返回已指定的 header；不把它当作真实 Ryu packet codec。"""

    def __init__(self, headers: List[Any]) -> None:
        """保存测试 headers，返回 None，不执行 I/O。"""
        self.headers = headers

    def get_protocol(self, protocol: type) -> Any:
        """返回指定类型的首个 header 或 None；无异常和外部副作用。"""
        return next((h for h in self.headers if isinstance(h, protocol)), None)


class FakeRyuApp:
    """仅提供 logger 的 RyuApp 替身；不会启动 greenlet、socket 或调度器。"""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """接收框架参数并建立标准库 logger；返回 None，无网络副作用。"""
        self.logger = logging.getLogger("netguardian.controller.test")

    def start(self) -> None:
        """Phase 3 生命周期替身；不启动真实 Ryu event loop。"""

    def stop(self) -> None:
        """Phase 3 停止替身；无真实 greenlet。"""


def _event_decorator(event: type, dispatchers: Any) -> Callable:
    """记录 handler 声明供测试核对；不模拟真实 Ryu 事件分发。"""
    def decorate(method: Callable) -> Callable:
        """保留原函数并附上事件元数据，返回该函数，不调用处理器。"""
        method.test_event = (event, dispatchers)
        return method
    return decorate


def _load_controller() -> ModuleType:
    """只在测试导入期间注入 Ryu API 表面；退出上下文立即恢复 sys.modules。"""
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
    """只构造消息参数记录，不实现 OpenFlow 编解码或交换机动作。"""

    def OFPMatch(self, **fields: Any) -> dict:
        """返回字段字典，无外部副作用；用于独立核对匹配是否足够具体。"""
        return fields

    def OFPActionOutput(self, port: int, max_len: Any = None) -> SimpleNamespace:
        """返回 port/max_len 动作记录，不发送数据包。"""
        return SimpleNamespace(port=port, max_len=max_len)

    def OFPInstructionActions(self, type_: int, actions: list) -> SimpleNamespace:
        """返回 Apply-Actions 记录，供缓冲处理与 DROP 检查。"""
        return SimpleNamespace(type=type_, actions=actions)

    def OFPFlowMod(self, **fields: Any) -> SimpleNamespace:
        """返回 Flow_Mod 参数记录；不序列化字节或应用真实流表。"""
        return SimpleNamespace(kind="flow_mod", **fields)

    def OFPPacketOut(self, **fields: Any) -> SimpleNamespace:
        """返回 Packet_Out 参数记录；不创建 socket 或向主机发包。"""
        return SimpleNamespace(kind="packet_out", **fields)

    def OFPFlowStatsRequest(self, datapath: Any) -> SimpleNamespace:
        """Phase 3 flow request 参数记录，不发送 OpenFlow 字节。"""
        return SimpleNamespace(kind="flow_request", datapath=datapath)

    def OFPPortStatsRequest(self, datapath: Any, flags: int, port_no: int) -> SimpleNamespace:
        """Phase 3 port request 参数记录，不查询交换机。"""
        return SimpleNamespace(kind="port_request", datapath=datapath, flags=flags, port_no=port_no)

    def OFPBarrierRequest(self, datapath: Any) -> SimpleNamespace:
        """Phase 4 Barrier 参数记录；不实现交换机有序处理或真实确认。"""
        return SimpleNamespace(kind="barrier_request", datapath=datapath)


class FakeDatapath:
    """DPID、协议常量、parser 与 sent 消息列表组成的 API 替身。"""

    def __init__(self, dpid: int) -> None:
        """保存 DPID 并创建空消息列表；返回 None，不连接任何交换机。"""
        self.id = dpid
        self.ofproto, self.ofproto_parser = OFP, FakeParser()
        self.sent = []
        self.xid = 0

    def set_xid(self, message: Any) -> None:
        """Phase 3 分配递增测试 XID；不模拟线协议。"""
        self.xid += 1
        message.xid = self.xid

    def send_msg(self, message: Any) -> None:
        """把消息追加到 sent，返回 None；不实现真实网络发送。"""
        self.sent.append(message)


class ControllerTests(unittest.TestCase):
    """调用实际 handler 代码并检查消息，所有测试返回 None、失败时报告断言错误。

    module 保留受控导入的控制器，app/dp/hosts 是每项测试的独立内存夹具；
    后续真实 Ryu dispatch、codec、OVS 表项超时及连通性仍须 Ubuntu 验证。
    """

    @classmethod
    def setUpClass(cls) -> None:
        """加载控制器及测试 API 替身一次，返回 None，不保留全局假 Ryu 模块。"""
        cls.module = _load_controller()

    def setUp(self) -> None:
        """每项测试建立全新 app/datapath；清除注册消息以隔离 Packet_In 断言。"""
        self.app = self.module.NetGuardianController()
        self.dp = FakeDatapath(1)
        self.hosts = {h.name: h for h in config.NETWORK_CONFIG.hosts}
        self._connect(self.dp)

    def _connect(self, dp: FakeDatapath) -> None:
        """调用 features handler 而非连接真实 socket，随后清空已记录的 table-miss。"""
        self.app.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=dp)))
        dp.sent.clear()

    def _headers(self, source: str = "h8", destination: str = "h7", proto: int = 6) -> list:
        """从已验证配置构造报头夹具；不是从实现生成策略预期值。"""
        src, dst = self.hosts[source], self.hosts[destination]
        headers = [Ethernet(src.mac, dst.mac), IPv4(src.ip.split("/")[0], dst.ip.split("/")[0], proto)]
        if proto == 6:
            headers.append(TCP())
        return headers

    def _packet(self, headers: list, port: int = 2, buffer_id: int = OFP.OFP_NO_BUFFER,
                dp: Any = None) -> None:
        """注入解析结果调用实际 handler，不执行 Packet 字节解析；返回 None。"""
        dp = dp if dp is not None else self.dp
        msg = SimpleNamespace(datapath=dp, match={"in_port": port}, buffer_id=buffer_id, data=b"test frame")
        with patch.object(self.module.packet, "Packet", return_value=ParsedPacket(headers)):
            self.app.packet_in_handler(SimpleNamespace(msg=msg))

    def _known_server(self, dp: Any = None) -> None:
        """设置已学习的目的端口，单测不要求先执行另一项测试来建立状态。"""
        dp = dp if dp is not None else self.dp
        self.app.mac_to_port[dp.id][self.hosts["h7"].mac] = 3

    def _messages(self, kind: str) -> list:
        """选择某类已发送记录，便于检查重复 Packet_Out 与规则参数。"""
        return [m for m in self.dp.sent if m.kind == kind]

    def test_version_and_handler_registration(self) -> None:
        """核对 OF1.3 和事件声明；实际 Ryu 调度器能否分发仍是 Ubuntu 项。"""
        self.assertEqual(self.app.OFP_VERSIONS, [4])
        self.assertEqual(self.app.switch_features_handler.test_event[1], "config")
        self.assertEqual(self.app.packet_in_handler.test_event[1], "main")
        self.assertEqual(self.app.state_change_handler.test_event[1], ["main", "dead"])

    def test_table_miss_is_persistent_priority_zero(self) -> None:
        """table-miss 使用 idle0/hard0，输出完整包到 controller，不继承动态 idle5。"""
        self.app.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=self.dp)))
        rule = self.dp.sent[-1]
        self.assertEqual((rule.priority, rule.idle_timeout, rule.hard_timeout, rule.match), (0, 0, 0, {}))
        action = rule.instructions[0].actions[0]
        self.assertEqual((action.port, action.max_len), (OFP.OFPP_CONTROLLER, OFP.OFPCML_NO_BUFFER))
        self.assertEqual(rule.cookie, config.TABLE_MISS_COOKIE)

    def test_per_dpid_mac_learning(self) -> None:
        """相同 MAC 在不同 DPID 上允许映射到不同端口，不能共享一张学习表。"""
        other = FakeDatapath(2)
        self._connect(other)
        headers = self._headers()
        self._packet(headers, port=2)
        self._packet(headers, port=5, dp=other)
        self.assertEqual(self.app.mac_to_port[1][headers[0].src], 2)
        self.assertEqual(self.app.mac_to_port[2][headers[0].src], 5)

    def test_learning_log_has_timestamp_dpid_mac_and_port(self) -> None:
        """仅记录真实 handler 调用产生的学习日志，不用它冒充网络实验日志。"""
        with self.assertLogs(self.app.logger, level="INFO") as logged:
            self._packet(self._headers())
        text = "\n".join(logged.output)
        self.assertRegex(text, r"timestamp=\d{4}-\d{2}-\d{2}T.*Z")
        for value in ("dpid=0000000000000001", self.hosts["h8"].mac, "port=2"):
            self.assertIn(value, text)

    def test_mac_movement_removes_only_related_forwarding(self) -> None:
        """移动同时使旧入口/目的路径失效；DELETE 必须带转发 cookie，保护 table-miss。"""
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
        """重传/重复包不应被误判为 MAC 移动并反复清空规则。"""
        headers = self._headers()
        self._packet(headers)
        self.dp.sent.clear()
        self._packet(headers)
        self.assertEqual(self._messages("flow_mod"), [])

    def test_policy_denial_precedes_known_or_unknown_forwarding(self) -> None:
        """先学源 MAC 再查策略，即使未知目的或已有目的端口也不得发出被拒绝包。"""
        for proto in (1, 6, 17):
            for known in (False, True):
                with self.subTest(proto=proto, known=known):
                    self.app.mac_to_port[1].clear()
                    self.dp.sent.clear()
                    if known:
                        self._known_server()
                    headers = self._headers("h6", proto=proto)
                    def checked(source: str, destination: str) -> Any:
                        """检查调用顺序，再执行真实纯策略；错误时由断言失败定位。"""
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
        """Table 2 的所有允许主机和未受额外限制的 h8 均进入转发路径。"""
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
        """h6 仅被拒绝访问 h7，不得按 Guest MAC 或源 IP 全局 DROP。"""
        headers = self._headers("h6", "h1")
        self.app.mac_to_port[1][headers[0].dst] = 1
        self._packet(headers)
        self.assertEqual(self._messages("flow_mod")[0].priority, config.FORWARDING_PRIORITY)
        self.assertEqual(len(self._messages("packet_out")), 1)

    def test_arp_bypasses_ipv4_policy_without_ip_wildcard(self) -> None:
        """h6/h7 的 ARP 允许转发，但安装的规则只能命中 ARP，不能授权 IPv4。"""
        self._known_server()
        headers = [Ethernet(self.hosts["h6"].mac, self.hosts["h7"].mac, 0x0806)]
        with patch.object(self.module, "check_policy", side_effect=AssertionError("ARP is not IPv4")):
            self._packet(headers)
        rule, = self._messages("flow_mod")
        self.assertEqual(rule.match["eth_type"], 0x0806)
        self.assertNotIn("ipv4_src", rule.match)
        self.assertEqual(rule.idle_timeout, 5)

    def test_tcp_match_contains_complete_directional_key(self) -> None:
        """未来五元组可见性：入口、IPv4/proto/TCP 两端口及 EtherType 均明确匹配。"""
        self._known_server()
        self._packet(self._headers())
        rule, = self._messages("flow_mod")
        self.assertEqual(rule.match, {
            "in_port": 2, "eth_src": self.hosts["h8"].mac, "eth_dst": self.hosts["h7"].mac,
            "eth_type": 0x0800, "ipv4_src": "10.0.3.99", "ipv4_dst": "10.0.3.40",
            "ip_proto": 6, "tcp_src": 12345, "tcp_dst": 80,
        })

    def test_distinct_tcp_tuples_do_not_share_broad_match(self) -> None:
        """改变 TCP 源或目的端口必须改变匹配，不能退化为宽 MAC/IP 转发。"""
        self._known_server()
        for src, dst in ((12345, 80), (12346, 80), (12346, 81)):
            headers = self._headers()
            headers[-1] = TCP(src, dst)
            self._packet(headers)
        rules = self._messages("flow_mod")
        self.assertEqual({(r.match["tcp_src"], r.match["tcp_dst"]) for r in rules},
                         {(12345, 80), (12346, 80), (12346, 81)})

    def test_other_ipv4_protocols_keep_addresses_and_protocol(self) -> None:
        """ICMP/UDP 规则保留 L3 字段和协议号，不扩大为能命中 TCP 的 MAC 规则。"""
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
        """未知单播只 Packet_Out FLOOD，不缓存 FLOOD，以便后续目的 MAC 能被学习。"""
        self._packet(self._headers())
        self.assertEqual(self._messages("flow_mod"), [])
        packet_out, = self._messages("packet_out")
        self.assertEqual(packet_out.actions[0].port, OFP.OFPP_FLOOD)

    def test_broadcast_and_multicast_always_flood(self) -> None:
        """广播/组播不误用普通单播学习项；FLOOD 依赖规范中的无环拓扑。"""
        for mac in ("ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01"):
            with self.subTest(mac=mac):
                self.dp.sent.clear()
                self.app.mac_to_port[1][mac] = 3
                self._packet([Ethernet(self.hosts["h8"].mac, mac, 0x0806)])
                self.assertEqual(self._messages("flow_mod"), [])
                self.assertEqual(self._messages("packet_out")[0].actions[0].port, OFP.OFPP_FLOOD)

    def test_buffered_known_packet_has_no_duplicate_packet_out(self) -> None:
        """buffer_id=0 同样有效；Flow_Mod 释放后不得再发送 Packet_Out。"""
        self._known_server()
        for buffer_id in (0, 42):
            with self.subTest(buffer_id=buffer_id):
                self.dp.sent.clear()
                self._packet(self._headers(), buffer_id=buffer_id)
                self.assertEqual(self._messages("flow_mod")[0].buffer_id, buffer_id)
                self.assertEqual(self._messages("packet_out"), [])

    def test_unbuffered_known_packet_includes_data_once(self) -> None:
        """NO_BUFFER 时规则不会释放包，须且仅须一次携带原始数据的 Packet_Out。"""
        self._known_server()
        self._packet(self._headers())
        self.assertEqual(len(self._messages("flow_mod")), 1)
        packet_out, = self._messages("packet_out")
        self.assertEqual((packet_out.buffer_id, packet_out.data), (OFP.OFP_NO_BUFFER, b"test frame"))

    def test_buffered_unknown_packet_uses_buffer_without_data(self) -> None:
        """未知目的未装 Flow_Mod，必须用 Packet_Out 引用缓存而非再复制数据。"""
        self._packet(self._headers(), buffer_id=0)
        packet_out, = self._messages("packet_out")
        self.assertEqual((packet_out.buffer_id, packet_out.data), (0, None))
        self.assertEqual(self._messages("flow_mod"), [])

    def test_policy_drop_can_consume_buffer_without_packet_out(self) -> None:
        """拒绝项的缓存包交给 DROP Flow_Mod，不能产生任何转发 Packet_Out。"""
        self._packet(self._headers("h6"), buffer_id=0)
        self.assertEqual(self._messages("flow_mod")[0].buffer_id, 0)
        self.assertEqual(self._messages("packet_out"), [])

    def test_incomplete_tcp_is_forwarded_only_packet_by_packet(self) -> None:
        """缺少 TCP 头的允许 IPv4 包不安装宽规则，避免碎片掩盖其他五元组。"""
        self._known_server()
        self._packet(self._headers()[:2])
        self.assertEqual(self._messages("flow_mod"), [])
        self.assertEqual(len(self._messages("packet_out")), 1)

    def test_missing_or_invalid_ipv4_is_not_forwarded(self) -> None:
        """不能解析的 IPv4 不得绕过策略退回 L2 宽匹配。"""
        for headers in (self._headers()[:1], [self._headers()[0], IPv4("bad", "10.0.3.40")]):
            with self.subTest(headers=headers), self.assertLogs(self.app.logger, level="WARNING"):
                self.dp.sent.clear()
                self._packet(headers)
                self.assertEqual(self.dp.sent, [])

    def test_non_ipv4_l2_forwarding_is_ethertype_scoped(self) -> None:
        """普通非 IPv4 L2 规则也限定 EtherType，不形成能绕过 IPv4 策略的通配。"""
        self._known_server()
        self._packet([Ethernet(self.hosts["h8"].mac, self.hosts["h7"].mac, 0x88B5)])
        self.assertEqual(self._messages("flow_mod")[0].match["eth_type"], 0x88B5)

    def test_empty_and_lldp_packets_are_ignored(self) -> None:
        """无 Ethernet 与 LLDP 控制帧不进入主机学习/广播路径。"""
        for headers in ([], [Ethernet("00:00:00:00:00:01", "01:80:c2:00:00:0e", 0x88CC)]):
            self._packet(headers)
            self.assertEqual(self.dp.sent, [])
            self.assertEqual(self.app.mac_to_port[1], {})

    def test_no_output_back_to_same_ingress(self) -> None:
        """已知目的就在同一上联端口时不回送，保持树拓扑的普通 split horizon。"""
        self.app.mac_to_port[1][self.hosts["h7"].mac] = 2
        self._packet(self._headers())
        self.assertEqual(self.dp.sent, [])

    def test_disconnect_cleans_only_its_datapath(self) -> None:
        """断开清理本 DPID 内存，不删除其他交换机状态或全局流表。"""
        other = FakeDatapath(2)
        self._connect(other)
        self._packet(self._headers())
        self.app.state_change_handler(SimpleNamespace(datapath=self.dp, state="dead"))
        self.assertNotIn(1, self.app.datapaths)
        self.assertNotIn(1, self.app.mac_to_port)
        self.assertIs(self.app.datapaths[2], other)

    def test_reconnection_ignores_old_disconnect_and_packets(self) -> None:
        """同 DPID 新连接建立后，旧连接的迟到 DEAD/Packet_In 不得污染当前状态。"""
        replacement = FakeDatapath(1)
        self._connect(replacement)
        self.app.state_change_handler(SimpleNamespace(datapath=self.dp, state="dead"))
        self._packet(self._headers())
        self.assertIs(self.app.datapaths[1], replacement)
        self.assertEqual(self.app.mac_to_port[1], {})
        self.assertEqual(self.dp.sent, [])

    def test_main_state_registers_without_resetting_same_connection(self) -> None:
        """MAIN 重复通知保留同一连接的学习表；首次注册新 DPID 则建立独立状态。"""
        self._packet(self._headers())
        self.app.state_change_handler(SimpleNamespace(datapath=self.dp, state="main"))
        self.assertIn(self.hosts["h8"].mac, self.app.mac_to_port[1])
        other = FakeDatapath(2)
        self.app.state_change_handler(SimpleNamespace(datapath=other, state="main"))
        self.assertEqual(self.app.mac_to_port[2], {})
