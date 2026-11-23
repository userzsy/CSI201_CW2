"""Task 4 纯 Python 五元组、generation 生命周期和固定窗口速率（PDF pp.4-5）。

初始 SYN 只建候选，入口 Flow Statistics 确认后才计一次。实际 FlowRemoved 退休
该代后才允许 tuple 重用；FIN/RST/重复 SYN 不自行宣布新连接。旧 OpenFlow match
仍在时无法可靠识别重用，故高速生成器必须用不同源端口。本模块无 Ryu/I/O/线程。
"""

from dataclasses import dataclass
from enum import Enum
from ipaddress import IPv4Address
import math
from typing import Dict, List, Optional, Tuple

if __package__:
    from . import config
else:
    import config


@dataclass(frozen=True)
class TCPFlowKey:
    """完整方向五元组，不可变且可哈希；反方向不同，protocol 必须为 TCP。"""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int = config.TCP_PROTOCOL

    def __post_init__(self) -> None:
        """规范裸 IPv4，校验观测端口 0..65535；非法字段抛 ValueError，无 I/O。"""
        for name in ("src_ip", "dst_ip"):
            value = getattr(self, name)
            if not isinstance(value, str):
                raise ValueError("五元组 IP 必须为裸 IPv4 字符串")
            object.__setattr__(self, name, str(IPv4Address(value)))
        if any(type(port) is not int or not 0 <= port <= 65535 for port in (self.src_port, self.dst_port)):
            raise ValueError("五元组 TCP port 超出 0..65535")
        if type(self.protocol) is not int or self.protocol != config.TCP_PROTOCOL:
            raise ValueError("TCPFlowKey 的 transport protocol 必须为 TCP")


class ConfirmationState(str, Enum):
    """统计确认与速率资格分开表示；过迟/缓解前旧候选可确认存在但不重计数。"""

    CANDIDATE = "CANDIDATE"
    CONFIRMED = "CONFIRMED"
    LATE = "LATE"
    SUPPRESSED = "SUPPRESSED"


@dataclass
class FlowRecord:
    """tuple 当前代的活动状态；first_seen 归属窗口，confirmation 只记首次确认。

    active 在 FlowRemoved/断连后为 False，退休记录从活动表移除，计数不因移除撤销。
    """

    key: TCPFlowKey
    ingress_dpid: int
    first_seen_mono_s: float
    generation: int
    confirmation_mono_s: Optional[float] = None
    active: bool = True
    statistics_state: ConfirmationState = ConfirmationState.CANDIDATE
    counted: bool = False
    removed_mono_s: Optional[float] = None


@dataclass(frozen=True)
class RateWindow:
    """封闭的 [start,end) 固定窗口结果；空窗口为 0，严格 rate > threshold 才可疑。"""

    index: int
    start_mono_s: float
    end_mono_s: float
    confirmed_new_flows: int
    rate_new_flows_per_s: float
    threshold_new_flows_per_s: float
    suspicious: bool


def ingress_location(host_name: str) -> Tuple[int, int]:
    """从集中 host/switch/link 配置推导接入 DPID/端口；无接入时抛 ValueError。"""
    host = next((h for h in config.NETWORK_CONFIG.hosts if h.name == host_name), None)
    if host is None:
        raise ValueError("未知 IDS 源主机")
    dpid = next(int(s.dpid, 16) for s in config.NETWORK_CONFIG.switches if s.name == host.attached_switch)
    for link in config.NETWORK_CONFIG.links:
        if link.node1 == host.attached_switch and link.node2 == host.name:
            return dpid, link.node1_port
        if link.node2 == host.attached_switch and link.node1 == host.name:
            return dpid, link.node2_port
    raise ValueError("IDS 源主机缺少接入链路")


def _time(value: float) -> None:
    """校验 monotonic 秒数；NaN/无穷/负数/布尔值抛 ValueError，无副作用。"""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError("monotonic timestamp 必须为有限非负秒数")


class FlowTracker:
    """入口单点候选/确认计数器，拥有活动代、开放窗口计数及短期退休 tombstone。

    窗口由 epoch 锚定，按 SYN first_seen 归属；关闭延迟默认 poll+reply=3秒。
    宽限结束及之后的确认标 LATE，不追改已发布结果。此模型不是完整 TCP 状态机。
    """

    def __init__(self, settings: config.IDSConfig = config.IDS_SETTINGS, epoch_mono_s: float = 0.0,
                 confirmation_grace_s: float = config.MONITORING_SETTINGS.poll_interval_s + config.MONITORING_SETTINGS.reply_timeout_s) -> None:
        """建立纯内存状态；时间/宽限非法抛 ValueError，无 Ryu 或文件副作用。"""
        _time(epoch_mono_s)
        _time(confirmation_grace_s)
        self.settings, self.epoch, self.grace = settings, epoch_mono_s, confirmation_grace_s
        self.ingress_dpid, self.ingress_port = ingress_location(settings.target_source_host)
        self.source_ip = config.host_ip(settings.target_source_host)
        self.destination_ip = config.host_ip(settings.target_destination_host)
        self.records: Dict[TCPFlowKey, FlowRecord] = {}
        self.retired_at: Dict[TCPFlowKey, float] = {}
        self.window_counts: Dict[int, int] = {}
        self.retired_pending: Dict[Tuple[TCPFlowKey, int], FlowRecord] = {}
        self.generation = 0
        self.finalized_index = -1
        self.suppressed_through = -1.0

    def is_target(self, key: TCPFlowKey, dpid: int) -> bool:
        """只接受配置源/目的/TCP 和源接入交换机，无状态变化。"""
        return (key.src_ip == self.source_ip and key.dst_ip == self.destination_ip
                and key.protocol == self.settings.target_protocol and dpid == self.ingress_dpid)

    def _window_index(self, timestamp: float) -> int:
        """[epoch+kW,epoch+(k+1)W) 划窗，精确边界属于下一窗口。"""
        return math.floor((timestamp - self.epoch) / self.settings.monitoring_interval_s)

    def record_packet_in(self, key: TCPFlowKey, ingress_dpid: int, tcp_flags: int,
                         observed_mono_s: float) -> Optional[FlowRecord]:
        """初始 SYN 建候选，重复/非初始包返回已有代；非目标/过旧观察返回 None。

        时间/flags 非法抛 ValueError；不为下游、SYN-ACK、FIN/RST 新建候选或计数。
        """
        _time(observed_mono_s)
        if type(tcp_flags) is not int or not 0 <= tcp_flags <= 0x1FF:
            raise ValueError("TCP flags 必须为 9-bit 整数")
        if not self.is_target(key, ingress_dpid):
            return None
        if key in self.records:
            return self.records[key]
        index = self._window_index(observed_mono_s)
        if (index < 0 or index <= self.finalized_index or observed_mono_s < self.retired_at.get(key, -1)
                or observed_mono_s <= self.suppressed_through or not tcp_flags & 0x02 or tcp_flags & 0x15):
            return None
        self.generation += 1
        record = FlowRecord(key, ingress_dpid, observed_mono_s, self.generation)
        self.records[key] = record
        return record

    def confirm_flow(self, key: TCPFlowKey, ingress_dpid: int, generation: int,
                     confirmed_mono_s: float, stats_request_mono_s: Optional[float] = None) -> bool:
        """完整入口 Flow Statistics 确认当前代；返回是否首次纳入窗口计数。

        cookie/generation 对应由控制器核对；错代/下游/无候选/重复确认不计数。
        确认不可早于 SYN，且必须早于窗口结束加宽限，边界本身为 LATE。
        已退休候选仅在 stats_request_mono_s 不晚于移除时可由迟到快照确认，不影响新代。
        """
        _time(confirmed_mono_s)
        if stats_request_mono_s is not None:
            _time(stats_request_mono_s)
            if stats_request_mono_s > confirmed_mono_s:
                return False
        record = self.records.get(key)
        if record is None or record.generation != generation:
            record = self.retired_pending.get((key, generation))
        if (not self.is_target(key, ingress_dpid) or record is None or record.generation != generation
                or record.confirmation_mono_s is not None or confirmed_mono_s < record.first_seen_mono_s):
            return False
        if not record.active and (stats_request_mono_s is None or stats_request_mono_s > record.removed_mono_s):
            return False  # 只有移除前发出的快照，才有资格在回复迟到时确认旧代。
        record.confirmation_mono_s = confirmed_mono_s
        index = self._window_index(record.first_seen_mono_s)
        deadline = self.epoch + (index + 1) * self.settings.monitoring_interval_s + self.grace
        if record.first_seen_mono_s <= self.suppressed_through:
            record.statistics_state = ConfirmationState.SUPPRESSED
        elif index <= self.finalized_index or confirmed_mono_s >= deadline:
            record.statistics_state = ConfirmationState.LATE
        else:
            record.statistics_state = ConfirmationState.CONFIRMED
            record.counted = True
            self.window_counts[index] = self.window_counts.get(index, 0) + 1
        self.retired_pending.pop((key, generation), None)
        return record.counted

    def remove_flow(self, key: TCPFlowKey, ingress_dpid: int, generation: int,
                    removed_mono_s: float) -> Optional[FlowRecord]:
        """FlowRemoved 退休匹配代，返回记录；错代/下游/早于已知事件的回调返回 None。"""
        _time(removed_mono_s)
        record = self.records.get(key)
        if (not self.is_target(key, ingress_dpid) or record is None or record.generation != generation
                or removed_mono_s < (record.confirmation_mono_s if record.confirmation_mono_s is not None else record.first_seen_mono_s)):
            return None
        record.active = False
        record.removed_mono_s = removed_mono_s
        del self.records[key]
        self.retired_at[key] = removed_mono_s
        if record.confirmation_mono_s is None and self._window_index(record.first_seen_mono_s) > self.finalized_index:
            self.retired_pending[(key, generation)] = record
        return record

    def calculate_rate(self, index: int) -> RateWindow:
        """纯读开放窗口 count/W；非法或已封闭 index 抛 ValueError。"""
        if type(index) is not int or index < 0 or index <= self.finalized_index:
            raise ValueError("窗口 index 必须尚未封闭")
        count = self.window_counts.get(index, 0)
        interval = self.settings.monitoring_interval_s
        rate = count / interval
        start = self.epoch + index * interval
        return RateWindow(index, start, start + interval, count, rate,
                          self.settings.threshold_new_flows_per_s, rate > self.settings.threshold_new_flows_per_s)

    def evaluate(self, now: float) -> List[RateWindow]:
        """顺序封闭已过宽限的固定窗口，包括空窗口；较早 evaluate 不重复发布。

        不重置活动 tuple 去重；短期退休 tombstone 在窗口关闭后可安全清理。
        """
        _time(now)
        results = []
        while self.epoch + (self.finalized_index + 2) * self.settings.monitoring_interval_s + self.grace <= now:
            index = self.finalized_index + 1
            results.append(self.calculate_rate(index))
            self.window_counts.pop(index, None)
            self.finalized_index = index
        earliest = self.epoch + (self.finalized_index + 1) * self.settings.monitoring_interval_s
        self.retired_at = {key: timestamp for key, timestamp in self.retired_at.items() if timestamp >= earliest}
        self.retired_pending = {key: record for key, record in self.retired_pending.items()
                                if self._window_index(record.first_seen_mono_s) > self.finalized_index}
        return results

    def suppress_existing(self, now: float) -> None:
        """缓解/断连时清算尚未发布的旧计数，避免恢复后重报缓解前的流；无 I/O。"""
        _time(now)
        self.suppressed_through = max(self.suppressed_through, now)
        self.window_counts.clear()

    def disconnect(self, ingress_dpid: int, now: float) -> None:
        """仅源入口断连退休活动代并清算旧计数；其他交换机不影响 IDS。"""
        _time(now)
        if ingress_dpid != self.ingress_dpid:
            return
        for record in tuple(self.records.values()):
            record.active = False
            self.retired_at[record.key] = now
        self.records.clear()
        self.retired_pending.clear()
        self.suppress_existing(now)
