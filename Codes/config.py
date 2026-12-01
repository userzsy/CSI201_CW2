"""Provide the shared network configuration for topology, policy and controller code.

Only standard-library modules such as dataclasses and ipaddress are required, so the
configuration can be checked on Windows. Hosts follow PDF p.1 Table 1; links and the
controller follow p.2 Fig.1. Task 2 adds identity policies, priorities and timeouts without
changing the topology. Task 3 adds traffic/server/monitor settings, Task 4 adds engineering
IDS defaults, and Task 5 adds validated orchestration parameters. Tests compare against
independently transcribed coursework data.
"""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface
import re
import math
from typing import Iterable, Optional, Tuple


@dataclass(frozen=True)
class HostConfig:
    """Describe a host, retaining its CIDR prefix and declared access switch.

    topology.py passes name, ip and mac directly to Mininet; it does not infer addresses from
    host names. attached_switch also supports link validation.
    """

    name: str
    ip: str
    mac: str
    attached_switch: str


@dataclass(frozen=True)
class SwitchConfig:
    """Describe an OVSSwitch identity used by topology.py.

    name follows Fig.1; dpid is a 16-character lowercase hexadecimal string without
    separators.
    """

    name: str
    dpid: str


@dataclass(frozen=True)
class LinkConfig:
    """Describe an undirected data link and its endpoint ports.

    Host ports are None; switch ports are positive integers. topology.py passes only explicit
    ports so Mininet can assign host interface numbers normally.
    """

    node1: str
    node2: str
    node1_port: Optional[int] = None
    node2_port: Optional[int] = None


@dataclass(frozen=True)
class ControllerConfig:
    """Supply the name, bare IPv4 address and TCP port for a RemoteController.

    This configuration describes an external endpoint; it neither owns nor starts Ryu.
    """

    name: str
    ip: str
    port: int


@dataclass(frozen=True)
class NetworkConfig:
    """Collect the complete Task 1 input consumed by topology.py.

    Tuples and frozen member records keep the configuration immutable. Host, switch and link
    declaration order is retained. controller describes external Ryu, while openflow_protocol
    uses the Mininet OVSSwitch protocol name.
    """

    hosts: Tuple[HostConfig, ...]
    switches: Tuple[SwitchConfig, ...]
    links: Tuple[LinkConfig, ...]
    controller: ControllerConfig
    openflow_protocol: str


# T1-02/T1-03: addresses and links come from PDF p.1 Table 1 and p.2 Fig.1.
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
    # DPIDs 1/2/3 are an engineering choice; the PDF does not prescribe them.
    switches=(
        SwitchConfig("s1", "0000000000000001"),
        SwitchConfig("s2", "0000000000000002"),
        SwitchConfig("s3", "0000000000000003"),
    ),
    # Preserve Fig.1 links; switch port numbering follows this declaration order.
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
    openflow_protocol="OpenFlow13",  # T1-04: PDF p.2 Task 1 item 3.
)


def _check_unique(values: Iterable[str], label: str) -> None:
    """Reject duplicate identity values, including the repeated value in the error."""
    seen = set()
    for value in values:
        if value in seen:
            raise ValueError(f"{label} 重复: {value!r}")
        seen.add(value)


def validate_network_config(config: NetworkConfig = NETWORK_CONFIG) -> None:
    """Validate a NetworkConfig without creating network resources.

    Host IP values must retain their IPv4 CIDR prefix. Return None when identities, links,
    addresses and ports are valid; otherwise raise ValueError identifying the invalid or
    duplicate field. Do not import Mininet/Ryu, mutate the input or claim that real
    connectivity has been verified.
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
    # Mininet shares nameToNode across roles, so cross-role name collisions are invalid.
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
        # A reversed declaration is still a duplicate undirected link.
        edge = frozenset((link.node1, link.node2))
        if edge in seen_links:
            raise ValueError(f"重复链路: {link.node1} -- {link.node2}")
        seen_links.add(edge)
        for node, peer, port in (
            (link.node1, link.node2, link.node1_port),
            (link.node2, link.node1, link.node2_port),
        ):
            if node in switch_names:
                # bool subclasses int, but True must not masquerade as switch port 1.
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


# T2-06/07/08, PDF p.3 Table 2: policies use host identities; IPs stay in NETWORK_CONFIG.
PROTECTED_SERVER_HOST = "h7"
SERVER_ALLOWED_HOSTS = ("h1", "h2", "h3", "h4", "h5")
SERVER_DENIED_HOSTS = ("h6",)

# T2-05, PDF p.3 requires idle5; priority and cookie values are engineering choices.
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
    """Hold Task 3 engineering defaults, not measured or course-prescribed rates.

    packet_rate_pps denotes ICMP packets/s or normal TCP target logical data segments/s, with
    TCP_INFO measuring the latter independently. connection_rate_per_s counts distinct
    five-tuple connection attempts, not segments or application messages. These settings do
    not replace the separate security-experiment parameters.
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
    """Configure the standard-library h7 TCP service and its line-framed responses."""

    port: int = 5001
    socket_timeout_s: float = 1.0
    shutdown_timeout_s: float = 3.0
    max_payload_size: int = 65536
    response: bytes = b"OK\n"


@dataclass(frozen=True)
class MonitoringSettings:
    """Hold engineering polling, deadline and output defaults; Task 3 defines no IDS threshold."""

    poll_interval_s: float = 2.0
    reply_timeout_s: float = 1.0
    results_directory: str = "results"
    active_graph: str = "active_flows.svg"
    traffic_graph: str = "traffic_volume.svg"


TRAFFIC_SETTINGS = TrafficSettings()
SERVER_SETTINGS = ServerSettings()
MONITORING_SETTINGS = MonitoringSettings()


def host_ip(name: str) -> str:
    """Return the configured bare IPv4 string for a host name (T1-03).

    Raise ValueError for an unknown name. Do not mutate configuration, query the live host or
    perform network/file I/O.
    """
    for host in NETWORK_CONFIG.hosts:
        if host.name == name:
            return str(IPv4Interface(host.ip).ip)
    raise ValueError(f"未知主机: {name}")


# Task 4 cookies encode role in the low 8 bits and session/generation above; MAC moves delete only forwarding roles.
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
    """Hold Task 4 engineering settings rather than coursework-mandated values (PDF pp.4-5).

    Controlled native validation is recorded separately. Low/high rates are connections/s and
    do not replace Task 3 packet rates. idle_timeout=5 may remove mitigation before its hard
    timeout expires.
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
        """Validate finite parameters, configured hosts and TCP; raise ValueError without I/O."""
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
    """Hold Task 5 orchestration defaults; five runs are required by PDF p.5.

    Other values are engineering settings whose native validation is recorded separately. IDS
    windows and OpenFlow polling remain distinct. Construction starts no processes or networks
    and writes no results.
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
        """Reject invalid durations, rates, sample counts or rate ordering with ValueError;
        perform no I/O.
        """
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
