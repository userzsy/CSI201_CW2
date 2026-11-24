"""网络配置的唯一来源，供 topology.py、policy.py 和 controller.py 使用。

仅依赖 dataclasses、ipaddress 等 Python 标准库，可在 Windows 独立验证。
主机取自 PDF p.1 Table 1，连线与控制器取自 p.2 Fig.1；Task 2 仅追加主机身份策略、
流表优先级和超时；Task 3 追加流量/服务器/监控设置。不改变 Phase 1 配置，
Task 4 追加 IDSConfig 初始工程值；Task 5 追加经过校验的 ExperimentConfig 编排参数。
测试使用独立转录的原文数据核对本模块，避免自证。
"""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface
import re
import math
from typing import Iterable, Optional, Tuple


@dataclass(frozen=True)
class HostConfig:
    """主机配置：ip 保留 CIDR 前缀，attached_switch 供连线校验使用。

    topology.py 将 name、ip 和 mac 原样传给 Mininet，不从主机名称推导地址。
    """

    name: str
    ip: str
    mac: str
    attached_switch: str


@dataclass(frozen=True)
class SwitchConfig:
    """交换机身份，供 topology.py 传给 OVSSwitch。

    name 对应 Fig.1，dpid 是无分隔符的 16 位小写十六进制串。
    """

    name: str
    dpid: str


@dataclass(frozen=True)
class LinkConfig:
    """一条无向数据链路及两端端口；主机端为 None，交换机端为正整数。

    topology.py 仅传入明确指定的端口，让 Mininet 正常分配主机接口编号。
    """

    node1: str
    node2: str
    node1_port: Optional[int] = None
    node2_port: Optional[int] = None


@dataclass(frozen=True)
class ControllerConfig:
    """topology.py 注册 RemoteController 所需的 name、裸 IPv4 和 TCP port。

    只描述外部端点，不拥有或启动 Ryu 进程。
    """

    name: str
    ip: str
    port: int


@dataclass(frozen=True)
class NetworkConfig:
    """topology.py 的完整 Task 1 输入；tuple 与 frozen 成员保持配置不可变。

    hosts/switches/links 保存声明顺序，controller 为外部 Ryu 端点，
    openflow_protocol 使用 Mininet OVSSwitch 的协议字符串表示。
    """

    hosts: Tuple[HostConfig, ...]
    switches: Tuple[SwitchConfig, ...]
    links: Tuple[LinkConfig, ...]
    controller: ControllerConfig
    openflow_protocol: str


# T1-02/T1-03：PDF p.1 Table 1 与 p.2 Fig.1 是地址和连接关系的原始依据。
NETWORK_CONFIG: NetworkConfig = NetworkConfig(
    hosts=(
        HostConfig("h1", "10.0.1.11/16", "00:00:00:00:01:11", "s1"),
        HostConfig("h2", "10.0.1.12/16", "00:00:00:00:01:12", "s1"),
        HostConfig("h3", "10.0.2.21/16", "00:00:00:00:02:11", "s2"),
        HostConfig("h4", "10.0.2.22/16", "00:00:00:00:02:12", "s2"),
        HostConfig("h5", "10.0.2.23/16", "00:00:00:00:02:13", "s2"),
        HostConfig("h6", "10.0.3.31/16", "00:00:00:00:03:11", "s3"),
        HostConfig("h7", "10.0.3.40/16", "00:00:00:00:03:20", "s3"),
        HostConfig("h8", "10.0.3.99/16", "00:00:00:00:03:99", "s3"),
    ),
    # PDF 未指定 DPID；1/2/3 的固定编码是工程选择，不能当作原文要求。
    switches=(
        SwitchConfig("s1", "0000000000000001"),
        SwitchConfig("s2", "0000000000000002"),
        SwitchConfig("s3", "0000000000000003"),
    ),
    # 保持 Fig.1 的链路集合；各交换机按本声明顺序独立从端口 1 递增编号。
    links=(
        LinkConfig("s1", "s2", 1, 1),
        LinkConfig("s2", "s3", 2, 1),
        LinkConfig("s1", "h1", 2),
        LinkConfig("s1", "h2", 3),
        LinkConfig("s2", "h3", 3),
        LinkConfig("s2", "h4", 4),
        LinkConfig("s2", "h5", 5),
        LinkConfig("s3", "h6", 2),
        LinkConfig("s3", "h7", 3),
        LinkConfig("s3", "h8", 4),
    ),
    controller=ControllerConfig("c0", "127.0.0.1", 6633),
    openflow_protocol="OpenFlow13",  # T1-04，PDF p.2 Task 1 item 3。
)


def _check_unique(values: Iterable[str], label: str) -> None:
    """检查多个身份字段的唯一性，错误中保留重复值以便定位配置问题。"""
    seen = set()
    for value in values:
        if value in seen:
            raise ValueError(f"{label} 重复: {value!r}")
        seen.add(value)


def validate_network_config(config: NetworkConfig = NETWORK_CONFIG) -> None:
    """纯 Python 校验网络配置，不创建任何网络资源。

    参数: config 为 NetworkConfig，主机 ip 必须带 IPv4 CIDR 前缀。
    返回: None，表示结构、地址、关联关系和端口均有效。
    异常: ValueError，包含无效字段、重复标识或错误链路的信息。
    副作用: 无；不导入 Mininet/Ryu，不修改输入，也不验证真实连通性。
    """
    if not isinstance(config, NetworkConfig):
        raise ValueError("config 必须是 NetworkConfig")
    for field, item_type in (
        ("hosts", HostConfig), ("switches", SwitchConfig), ("links", LinkConfig)
    ):
        items = getattr(config, field)
        if not isinstance(items, tuple) or not items:
            raise ValueError(f"{field} 必须是非空 tuple")
        if not all(isinstance(item, item_type) for item in items):
            raise ValueError(f"{field} 必须只包含 {item_type.__name__}")
    if not isinstance(config.controller, ControllerConfig):
        raise ValueError("controller 必须是 ControllerConfig")

    host_names = tuple(host.name for host in config.hosts)
    switch_names = tuple(switch.name for switch in config.switches)
    all_names = host_names + switch_names + (config.controller.name,)
    for name in all_names:
        if not isinstance(name, str) or not name or any(c.isspace() for c in name):
            raise ValueError(f"节点名称必须是非空且不含空白的字符串: {name!r}")
    _check_unique(host_names, "主机名称")
    _check_unique(switch_names, "交换机名称")
    # Mininet 的 nameToNode 是共享命名空间，跨角色重名同样不允许。
    _check_unique(all_names, "节点名称")

    addresses = []
    macs = []
    for host in config.hosts:
        if not isinstance(host.ip, str) or "/" not in host.ip:
            raise ValueError(f"{host.name}.ip 必须带 IPv4 CIDR 前缀: {host.ip!r}")
        try:
            addresses.append(str(IPv4Interface(host.ip).ip))
        except ValueError as error:
            raise ValueError(f"{host.name}.ip 无效: {host.ip!r}") from error
        if not isinstance(host.mac, str) or not re.fullmatch(
            r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", host.mac
        ):
            raise ValueError(f"{host.name}.mac 格式无效: {host.mac!r}")
        macs.append(host.mac.lower())
        if host.attached_switch not in switch_names:
            raise ValueError(f"{host.name}.attached_switch 未知: {host.attached_switch!r}")
    _check_unique(addresses, "主机 IPv4 地址")
    _check_unique(macs, "MAC 地址")

    for switch in config.switches:
        if not isinstance(switch.dpid, str) or not re.fullmatch(r"[0-9a-f]{16}", switch.dpid):
            raise ValueError(f"{switch.name}.dpid 必须是 16 位小写十六进制串")
    _check_unique((switch.dpid for switch in config.switches), "DPID")

    controller = config.controller
    try:
        if not isinstance(controller.ip, str):
            raise ValueError("地址不是字符串")
        IPv4Address(controller.ip)
    except ValueError as error:
        raise ValueError(f"controller.ip 必须是裸 IPv4 地址: {controller.ip!r}") from error
    if type(controller.port) is not int or not 1 <= controller.port <= 65535:
        raise ValueError("controller.port 必须是 1..65535 的整数")
    if config.openflow_protocol != "OpenFlow13":
        raise ValueError("openflow_protocol 必须是 OpenFlow13（PDF p.2）")

    hosts = {host.name: host for host in config.hosts}
    endpoints = set(host_names + switch_names)
    seen_links = set()
    used_ports = set()
    linked_hosts = set()
    for link in config.links:
        for node in (link.node1, link.node2):
            if not isinstance(node, str) or node not in endpoints:
                raise ValueError(f"链路端点未知: {node!r}")
        if link.node1 == link.node2:
            raise ValueError(f"不允许自环链路: {link.node1}")
        # 无向边反向声明也属于重复，不能仅比较声明顺序。
        edge = frozenset((link.node1, link.node2))
        if edge in seen_links:
            raise ValueError(f"重复链路: {link.node1} -- {link.node2}")
        seen_links.add(edge)
        for node, peer, port in (
            (link.node1, link.node2, link.node1_port),
            (link.node2, link.node1, link.node2_port),
        ):
            if node in switch_names:
                # bool 是 int 子类，但不能用 True 冒充交换机端口 1。
                if type(port) is not int or port <= 0:
                    raise ValueError(f"{node} 的交换机端口必须是正整数: {port!r}")
                if (node, port) in used_ports:
                    raise ValueError(f"交换机端口重复: {node}:{port}")
                used_ports.add((node, port))
            else:
                if port is not None:
                    raise ValueError(f"{node} 的主机端口应为 None，由 Mininet 分配")
                if peer != hosts[node].attached_switch:
                    raise ValueError(f"{node} 的链路必须连接 attached_switch")
                linked_hosts.add(node)
    if linked_hosts != set(host_names):
        raise ValueError(f"主机缺少接入链路: {sorted(set(host_names) - linked_hosts)}")


# T2-06/07/08，PDF p.3 Table 2：规则引用主机身份，IP 仍只存在于 NETWORK_CONFIG。
PROTECTED_SERVER_HOST = "h7"
SERVER_ALLOWED_HOSTS = ("h1", "h2", "h3", "h4", "h5")
SERVER_DENIED_HOSTS = ("h6",)

# T2-05，PDF p.3：5 秒是原文要求；优先级数值及 cookie 是工程选择。
DYNAMIC_IDLE_TIMEOUT = 5
TABLE_MISS_PRIORITY = 0
FORWARDING_PRIORITY = 10
POLICY_DROP_PRIORITY = 100
TABLE_MISS_COOKIE = 0
FORWARDING_COOKIE = 1
POLICY_DROP_COOKIE = 2
COOKIE_EXACT_MASK = 0xFFFFFFFFFFFFFFFF
FLOW_TABLE_ID = 0


@dataclass(frozen=True)
class TrafficSettings:
    """Task 3 工程默认值，非PDF测量值；不改变既有数值或安全实验参数。

    packet_rate_pps为ICMP目标包/s、普通TCP目标数据段/s（TCP_INFO独立测量）；
    connection_rate_per_s仅用于不同五元组连接尝试/s，不能混作实际段数或消息数。
    """

    packet_rate_pps: float = 10.0
    connection_rate_per_s: float = 50.0
    duration_s: float = 10.0
    payload_size: int = 128
    first_source_port: int = 20000
    last_source_port: int = 60999
    python_command: str = "python3"


@dataclass(frozen=True)
class ServerSettings:
    """h7 的标准库 TCP 服务参数；行分帧保证一次应用消息对应一次响应。"""

    port: int = 5001
    socket_timeout_s: float = 1.0
    shutdown_timeout_s: float = 3.0
    max_payload_size: int = 65536
    response: bytes = b"OK\n"


@dataclass(frozen=True)
class MonitoringSettings:
    """轮询/截止时间和输出名是工程选择；Task 3 不定义 IDS 阈值。"""

    poll_interval_s: float = 2.0
    reply_timeout_s: float = 1.0
    results_directory: str = "results"
    active_graph: str = "active_flows.svg"
    traffic_graph: str = "traffic_volume.svg"


TRAFFIC_SETTINGS = TrafficSettings()
SERVER_SETTINGS = ServerSettings()
MONITORING_SETTINGS = MonitoringSettings()


def host_ip(name: str) -> str:
    """按主机 name 返回集中配置的裸 IPv4 str（T1-03）；未知名称抛 ValueError。

    不修改配置，不查询实际主机地址，无网络或文件副作用。
    """
    for host in NETWORK_CONFIG.hosts:
        if host.name == name:
            return str(IPv4Interface(host.ip).ip)
    raise ValueError(f"未知主机: {name}")


# Task 4 cookie 的低 8 位表示角色，高位区分会话/generation；MAC 移动仅删转发角色。
COOKIE_ROLE_MASK = 0xFF
COOKIE_GENERATION_SHIFT = 8
COOKIE_SESSION_SHIFT = 32
COOKIE_GENERATION_LIMIT = (1 << (COOKIE_SESSION_SHIFT - COOKIE_GENERATION_SHIFT)) - 1
COOKIE_SESSION_MASK = COOKIE_EXACT_MASK >> COOKIE_SESSION_SHIFT
MITIGATION_COOKIE_ROLE = 3
MITIGATION_PRIORITY = 200
TCP_PROTOCOL = 6


@dataclass(frozen=True)
class IDSConfig:
    """Task 4 初始工程参数（PDF pp.4-5），不是课程指定值，尚未 Ubuntu 校准。

    低/高速为 connections/s，不替换 Task 3 包速率；实际移除可能先由 idle5 触发。
    """

    monitoring_interval_s: float = 5.0
    threshold_new_flows_per_s: float = 5.0
    low_rate_connections_per_s: float = 1.0
    high_rate_connections_per_s: float = 10.0
    mitigation_hard_timeout_s: int = 15
    target_source_host: str = "h8"
    target_destination_host: str = PROTECTED_SERVER_HOST
    target_protocol: int = TCP_PROTOCOL

    def __post_init__(self) -> None:
        """纯校验有限参数/主机/TCP；非法值抛 ValueError，无网络或文件副作用。"""
        positive = (self.monitoring_interval_s, self.low_rate_connections_per_s, self.high_rate_connections_per_s)
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0 for v in positive):
            raise ValueError("IDS interval/traffic rates 必须为有限正数")
        threshold = self.threshold_new_flows_per_s
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not math.isfinite(threshold) or threshold < 0:
            raise ValueError("IDS threshold 必须为有限非负数")
        if self.low_rate_connections_per_s >= self.high_rate_connections_per_s:
            raise ValueError("低速测试必须低于高速测试")
        if type(self.mitigation_hard_timeout_s) is not int or not 1 <= self.mitigation_hard_timeout_s <= 65535:
            raise ValueError("mitigation hard_timeout 必须为 1..65535 秒")
        host_ip(self.target_source_host)
        host_ip(self.target_destination_host)
        if self.target_source_host == self.target_destination_host or type(self.target_protocol) is not int or self.target_protocol != TCP_PROTOCOL:
            raise ValueError("IDS 目标必须是不同主机间的 TCP")


IDS_SETTINGS = IDSConfig()


@dataclass(frozen=True)
class ExperimentConfig:
    """Task 5 编排初始参数；五次是原文 p.5 要求，其余默认值尚待 Ubuntu 校准。

    IDS 窗口与 OpenFlow poll 分开；不在配置构造时启动进程/网络或写结果。
    """

    runs: int = 5
    startup_timeout_s: float = 30.0
    event_poll_s: float = 0.1
    ids_interval_s: float = IDS_SETTINGS.monitoring_interval_s
    poll_interval_s: float = MONITORING_SETTINGS.poll_interval_s
    high_duration_s: float = 20.0
    low_duration_s: float = 10.0
    normal_duration_s: float = 2.0
    probe_duration_s: float = 2.0
    rtt_duration_s: float = 5.0
    rtt_samples: int = 5
    icmp_rate_pps: float = TRAFFIC_SETTINGS.packet_rate_pps
    normal_rate_pps: float = TRAFFIC_SETTINGS.packet_rate_pps
    low_rate_per_s: float = IDS_SETTINGS.low_rate_connections_per_s
    high_rate_per_s: float = IDS_SETTINGS.high_rate_connections_per_s
    port: int = SERVER_SETTINGS.port
    payload_size: int = TRAFFIC_SETTINGS.payload_size

    def __post_init__(self) -> None:
        """纯校验正数、样本数和速率关系；非法值抛 ValueError，无运行副作用。"""
        positive = (self.startup_timeout_s, self.event_poll_s, self.ids_interval_s, self.poll_interval_s,
                    self.high_duration_s, self.low_duration_s, self.normal_duration_s, self.probe_duration_s,
                    self.rtt_duration_s, self.icmp_rate_pps, self.normal_rate_pps,
                    self.low_rate_per_s, self.high_rate_per_s)
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0 for v in positive):
            raise ValueError("实验时间/速率必须为有限正数")
        if type(self.runs) is not int or self.runs < 1 or type(self.rtt_samples) is not int or self.rtt_samples < 2:
            raise ValueError("runs 必须为正整数，RTT 至少请求两个样本")
        if not self.low_rate_per_s <= IDS_SETTINGS.threshold_new_flows_per_s < self.high_rate_per_s:
            raise ValueError("低/高速必须分别不高于/高于初始 IDS 阈值")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("实验 TCP port 必须为 1..65535")
        if type(self.payload_size) is not int or not 1 <= self.payload_size <= SERVER_SETTINGS.max_payload_size:
            raise ValueError("实验 payload 超出服务上限")
        if math.ceil(self.icmp_rate_pps * self.rtt_duration_s) < self.rtt_samples:
            raise ValueError("RTT 时长/速率不足以发送请求样本数")


EXPERIMENT_SETTINGS = ExperimentConfig()
