"""Model Task 4 five-tuples, generations and fixed-window rates without Ryu or I/O (PDF pp.4-5).

An initial SYN creates a candidate; ingress FlowStats confirms it once. Only actual
FlowRemoved retires a generation for tuple reuse; FIN/RST/repeated SYN alone do not announce a
new connection. Reuse cannot be reliably distinguished while the old OpenFlow match exists, so
high-rate traffic uses distinct source ports. No threads or external resources are owned here.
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
    """Represent a complete directional, immutable, hashable TCP five-tuple; reverse traffic has
    a different key.
    """

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int = config.TCP_PROTOCOL

    def __post_init__(self) -> None:
        """Normalize bare IPv4 addresses and validate observed ports 0..65535; raise ValueError
        without I/O.
        """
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
    """Separate statistics confirmation from rate eligibility; late/suppressed candidates may
    exist without being recounted.
    """

    CANDIDATE = "CANDIDATE"
    CONFIRMED = "CONFIRMED"
    LATE = "LATE"
    SUPPRESSED = "SUPPRESSED"


@dataclass
class FlowRecord:
    """Track the active generation of one tuple and its first confirmation.

    first_seen determines window membership. FlowRemoved/disconnection sets active False and
    removes the active record; retirement does not undo a confirmed count.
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
    """Represent a closed [start,end) window; empty windows have rate zero and suspicion requires
    rate > threshold.
    """

    index: int
    start_mono_s: float
    end_mono_s: float
    confirmed_new_flows: int
    rate_new_flows_per_s: float
    threshold_new_flows_per_s: float
    suspicious: bool


def ingress_location(host_name: str) -> Tuple[int, int]:
    """Return (ingress DPID int, switch port int) for a configured host, without I/O.

    Derive the single counting location from topology (T4-01). Unknown hosts or missing access
    links raise ValueError.
    """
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
    """Reject nonfinite, negative or boolean monotonic-second values with ValueError and no side
    effects.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError("monotonic timestamp 必须为有限非负秒数")


class FlowTracker:
    """Own ingress candidates/generations, open-window counts and short-lived retirement
    tombstones.

    Windows are epoch-anchored and assigned by SYN first_seen, with default poll+reply grace
    of 3 seconds. Confirmations at or after grace expiry are LATE and cannot rewrite published
    results. This is not a complete TCP state machine.
    """

    def __init__(self, settings: config.IDSConfig = config.IDS_SETTINGS, epoch_mono_s: float = 0.0,
                 confirmation_grace_s: float = config.MONITORING_SETTINGS.poll_interval_s + config.MONITORING_SETTINGS.reply_timeout_s) -> None:
        """Initialize memory only; invalid epoch/grace raises ValueError without Ryu or file side
        effects.
        """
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
        """Return whether a TCPFlowKey observed at dpid matches the configured ingress target.

        Downstream/reverse observations do not count (T4-01/02). Neither state nor I/O is
        changed.
        """
        return (key.src_ip == self.source_ip and key.dst_ip == self.destination_ip
                and key.protocol == self.settings.target_protocol and dpid == self.ingress_dpid)

    def _window_index(self, timestamp: float) -> int:
        """Assign [epoch+kW, epoch+(k+1)W) windows; an exact upper boundary belongs to the next
        window.
        """
        return math.floor((timestamp - self.epoch) / self.settings.monitoring_interval_s)

    def record_packet_in(self, key: TCPFlowKey, ingress_dpid: int, tcp_flags: int,
                         observed_mono_s: float) -> Optional[FlowRecord]:
        """Create initial-SYN candidates; return an existing generation for duplicate/noninitial
        packets.

        Return None for nontarget/stale observations. Invalid times or 9-bit flags raise
        ValueError. key is directional, ingress_dpid identifies the observer, and
        observed_mono_s is in seconds. Downstream, SYN-ACK, FIN and RST create no new
        candidate/count. Only candidate memory changes; confirm_flow must count it (T4-04).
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
        """Confirm a generation from complete ingress FlowStats; return whether it first enters a
        window count.

        The controller checks cookie/generation correlation. Wrong generation, downstream,
        missing candidate or duplicate confirmation never counts. Confirmation must follow SYN
        and precede window end plus grace; the boundary itself is LATE. A retired candidate
        accepts a delayed snapshot only if stats_request_mono_s is no later than removal,
        without affecting its replacement. key/ingress/generation identify the candidate; both
        times use monotonic seconds and invalid times raise ValueError. Only memory changes;
        no I/O occurs (T4-01/04/05).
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
            return False  # Only snapshots requested before removal may confirm a retired generation on a late reply.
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
        """Retire a generation identified by key/ingress_dpid/generation at actual event receipt
        time.

        removed_mono_s uses monotonic seconds. Return the retired FlowRecord or None for wrong
        generation/downstream/stale callbacks; invalid time raises ValueError. Update only
        memory/tombstones without undoing confirmed counts or doing I/O (T4-02/04).
        """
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
        """Return an open window's count/W and strict threshold comparison (T4-05/06).

        Invalid or finalized index raises ValueError. The denominator is the fixed window
        duration, excluding grace. Do not mutate state or perform I/O.
        """
        if type(index) is not int or index < 0 or index <= self.finalized_index:
            raise ValueError("窗口 index 必须尚未封闭")
        count = self.window_counts.get(index, 0)
        interval = self.settings.monitoring_interval_s
        rate = count / interval
        start = self.epoch + index * interval
        return RateWindow(index, start, start + interval, count, rate,
                          self.settings.threshold_new_flows_per_s, rate > self.settings.threshold_new_flows_per_s)

    def evaluate(self, now: float) -> List[RateWindow]:
        """Finalize grace-expired windows in order, including empty ones, without duplicate
        publication.

        Retain active-tuple deduplication; clear retirement tombstones when their windows
        close. now uses monotonic seconds; invalid times raise ValueError. Return RateWindow
        objects ordered by index. Update window memory only, without alerts or file writes
        (T4-04/05).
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
        """Clear unpublished old counts through monotonic now; return None (T4-09/11).

        Invalid time raises ValueError. Update the suppression boundary so recovery does not
        re-alert on pre-mitigation flows. No I/O occurs.
        """
        _time(now)
        self.suppressed_through = max(self.suppressed_through, now)
        self.window_counts.clear()

    def disconnect(self, ingress_dpid: int, now: float) -> None:
        """Retire ingress generations at monotonic now; return None.

        Non-ingress disconnection leaves IDS unchanged. Invalid time raises ValueError. Change
        memory only; do not invent actual switch flow removals.
        """
        _time(now)
        if ingress_dpid != self.ingress_dpid:
            return
        for record in tuple(self.records.values()):
            record.active = False
            self.retired_at[record.key] = now
        self.records.clear()
        self.retired_pending.clear()
        self.suppress_existing(now)
