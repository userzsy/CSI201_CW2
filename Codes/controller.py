"""Implement Tasks 2-4 using real Ryu OpenFlow 1.3 forwarding, statistics and ingress IDS.

Use config.py constants and policy.py decisions. Windows tests inject temporary Ryu API
doubles; production has no fallback. Task 5 adds run/status/event coordination, while
experiment.py retains orchestration ownership. Real experiments require Ubuntu. PDF pp.3-5
applies: FlowRemoved ends mitigation; Barrier confirms ordered processing rather than
end-to-end packet blocking.
"""

import csv
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
import uuid
from typing import Any, Dict, List, Optional

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib.packet import ether_types, ethernet, in_proto, ipv4, packet, tcp
from ryu.lib import hub
from ryu.ofproto import ofproto_v1_3

if __package__:
    from . import config
    from .policy import PolicyAction, check_policy
    from .monitoring import Monitor, network_active_snapshot, record_csv
    from .runtime import RuntimeContext, listener_is_ready, read_json
    from .flow_tracker import FlowTracker, FlowRecord, RateWindow, TCPFlowKey
else:
    # Load same-directory configuration when ryu-manager imports the file from Codes; leave system paths unchanged.
    import config
    from policy import PolicyAction, check_policy
    from monitoring import Monitor, network_active_snapshot, record_csv
    from runtime import RuntimeContext, listener_is_ready, read_json
    from flow_tracker import FlowTracker, FlowRecord, RateWindow, TCPFlowKey


SECURITY_COLUMNS = (
    "run_id", "event_id", "record_type", "timestamp", "monotonic_s", "source_host", "source_ip",
    "destination_ip", "measured_new_flow_rate", "threshold_new_flows_per_s", "monitoring_interval_s",
    "window_start_mono_s", "window_end_mono_s", "confirmed_new_flows", "ingress_dpid", "cookie", "state",
    "detected_mono_s", "installation_request_mono_s", "barrier_confirmed_mono_s", "removed_mono_s",
    "removal_reason", "rule_duration_s", "flow_mod_xid", "barrier_xid", "error",
)


@dataclass
class MitigationRecord:
    """Associate one alert/mitigation with fixed endpoints, ingress, cookie and event ID.

    REQUESTED -> PENDING_BARRIER -> ACTIVE; REMOVED/ABSENT/FAILED/DISCONNECTED are terminal
    states. UNCONFIRMED means sending or Barrier failed and installation is unknown; it must
    not be reported as success or restart the timeout.
    """

    event_id: str
    source_host: str
    source_ip: str
    destination_ip: str
    ingress_dpid: int
    cookie: int
    window: RateWindow
    detected_mono_s: float
    datapath: Any
    state: str = "REQUESTED"
    installation_request_mono_s: Optional[float] = None
    barrier_confirmed_mono_s: Optional[float] = None
    removed_mono_s: Optional[float] = None
    removal_reason: Optional[int] = None
    rule_duration_s: Optional[float] = None
    flow_mod_xid: Optional[int] = None
    barrier_xid: Optional[int] = None
    error: str = ""
    detected_monotonic_ns: Optional[int] = None
    barrier_reply_monotonic_ns: Optional[int] = None


def _timestamp() -> str:
    """Return UTC ISO 8601 log time, never a performance clock or fabricated measurement."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class NetGuardianController(app_manager.RyuApp):
    """Own datapaths and per-DPID MAC-to-port tables in one Ryu application.

    Keep current connection objects so late events from replaced connections cannot clear new
    state. mac_to_port[dpid][mac] records ingress ports independently per switch. Policy
    remains in policy.py, statistics in monitoring.py, and pure tracking in flow_tracker.py,
    which owns no Ryu handlers.
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize in-memory application state and forward arguments to RyuApp.

        Return None and propagate framework errors. Framework start owns polling; the
        constructor itself creates no files or network resources.
        """
        super().__init__(*args, **kwargs)
        self.datapaths: Dict[int, Any] = {}
        self.mac_to_port: Dict[int, Dict[str, int]] = {}
        self.runtime = RuntimeContext.from_environment()
        monitor_settings, ids_settings = config.MONITORING_SETTINGS, config.IDS_SETTINGS
        if self.runtime is not None:
            monitor_settings = replace(monitor_settings, poll_interval_s=self.runtime.settings.poll_interval_s,
                                       reply_timeout_s=min(monitor_settings.reply_timeout_s, self.runtime.settings.poll_interval_s / 2))
            ids_settings = replace(ids_settings, monitoring_interval_s=self.runtime.settings.ids_interval_s)
        self.monitoring = Monitor(monitor_settings, self.runtime.run_id if self.runtime is not None else None)
        self._monitor_running = False
        self._monitor_thread = None
        self.ids = FlowTracker(ids_settings, epoch_mono_s=time.monotonic(),
                               confirmation_grace_s=monitor_settings.poll_interval_s + monitor_settings.reply_timeout_s)
        self._cookie_session = (uuid.uuid4().int & config.COOKIE_SESSION_MASK) << config.COOKIE_SESSION_SHIFT
        self._cookie_serial = 0
        self._tracked_cookies: Dict[int, FlowRecord] = {}
        self._record_cookies: Dict[int, int] = {}
        self.mitigations: Dict[int, MitigationRecord] = {}
        self._security_rows: List[dict] = []
        self._runtime_started = False
        self._monitor_status = "NOT_STARTED"
        self._last_complete_interval = None
        self._last_complete_ns = None
        self._control_id = None

    def _results_directory(self) -> Path:
        """Return this run's output directory, or the manual-mode directory, without creating it."""
        return (self.runtime.directory if self.runtime is not None else
                Path(__file__).resolve().parent / self.monitoring.settings.results_directory)

    def _publish_runtime_status(self, controller_state: str = "RUNNING") -> None:
        """Atomically publish actual listener/DPID/MAC/monitor state; do no I/O without a
        runtime.
        """
        if self.runtime is None:
            return
        self.runtime.status(dict(controller_state=controller_state, started=self._runtime_started,
                                 listening=listener_is_ready(os.getpid()), connected_dpids=[f"{dpid:016x}" for dpid in sorted(self.datapaths)],
                                 mac_to_port={f"{dpid:016x}": dict(table) for dpid, table in self.mac_to_port.items()},
                                 monitoring_status=self._monitor_status, monitoring_active=self._monitor_running,
                                 last_complete_interval=self._last_complete_interval, last_complete_monotonic_ns=self._last_complete_ns,
                                 control_ack=self._control_id, poll_interval_s=self.monitoring.settings.poll_interval_s,
                                 reply_timeout_s=self.monitoring.settings.reply_timeout_s,
                                 ids_interval_s=self.ids.settings.monitoring_interval_s))

    def _stop_monitoring_requested(self) -> bool:
        """Read this run's atomic STOP_MONITORING command within the existing polling coroutine."""
        if self.runtime is None:
            return False
        command = read_json(self.runtime.directory / "control.json")
        if command is None:
            return False
        if command.get("schema_version") != 1 or command.get("run_id") != self.runtime.run_id or command.get("command") != "STOP_MONITORING":
            raise ValueError("runtime 控制命令不属于当前 run/协议")
        self._control_id = command["command_id"]
        return True

    def _new_cookie(self, role: int) -> int:
        """Create session/serial/role cookies; raise on exhaustion rather than wrap and
        misassociate old callbacks.
        """
        self._cookie_serial += 1
        if self._cookie_serial > config.COOKIE_GENERATION_LIMIT:
            raise RuntimeError("controller cookie 安装序号耗尽")
        return self._cookie_session | (self._cookie_serial << config.COOKIE_GENERATION_SHIFT) | role

    def _forwarding_cookie(self, record: FlowRecord) -> int:
        """Assign a new cookie per installation while counting an active TCP generation once.

        Remove the replaced cookie association so late FlowRemoved or statistics cannot retire
        or confirm the replacement installation.
        """
        old = self._record_cookies.get(record.generation)
        if old is not None:
            self._tracked_cookies.pop(old, None)
        cookie = self._new_cookie(config.FORWARDING_COOKIE)
        self._record_cookies[record.generation] = cookie
        self._tracked_cookies[cookie] = record
        return cookie

    def _queue_security(self, record: MitigationRecord, record_type: str, now: float) -> None:
        """Queue CSV snapshots and synchronously journal runtime ALERT/Barrier integer
        nanoseconds.

        The single polling writer still flushes CSV. Small JSONL writes can block the event
        loop; their native timing is an experimental concern, not a latency guarantee.
        """
        self._security_rows.append(dict(
            run_id=self.monitoring.run_id, event_id=record.event_id, record_type=record_type,
            timestamp=_timestamp(), monotonic_s=now, source_host=record.source_host, source_ip=record.source_ip,
            destination_ip=record.destination_ip, measured_new_flow_rate=record.window.rate_new_flows_per_s,
            threshold_new_flows_per_s=record.window.threshold_new_flows_per_s,
            monitoring_interval_s=self.ids.settings.monitoring_interval_s,
            window_start_mono_s=record.window.start_mono_s, window_end_mono_s=record.window.end_mono_s,
            confirmed_new_flows=record.window.confirmed_new_flows, ingress_dpid=f"{record.ingress_dpid:016x}",
            cookie=hex(record.cookie), state=record.state, detected_mono_s=record.detected_mono_s,
            installation_request_mono_s=record.installation_request_mono_s,
            barrier_confirmed_mono_s=record.barrier_confirmed_mono_s, removed_mono_s=record.removed_mono_s,
            removal_reason=record.removal_reason, rule_duration_s=record.rule_duration_s,
            flow_mod_xid=record.flow_mod_xid, barrier_xid=record.barrier_xid, error=record.error,
        ))
        if self.runtime is not None:
            captured_ns = time.monotonic_ns()
            if record_type == "ALERT":
                record.detected_monotonic_ns = captured_ns
            elif record_type == "BARRIER_CONFIRMED":
                record.barrier_reply_monotonic_ns = captured_ns
            data = dict(self._security_rows[-1], detection_monotonic_ns=record.detected_monotonic_ns,
                        barrier_reply_monotonic_ns=record.barrier_reply_monotonic_ns)
            self.runtime.emit(record_type, data, record.event_id, captured_ns)

    def _flush_security_events(self, directory: Optional[Path] = None) -> None:
        """Append security_events.csv through one polling writer only when events exist.

        Tests may supply a temporary directory. Invalid headers, incomplete tails and I/O
        errors propagate; do not silently repair experimental evidence.
        """
        if not self._security_rows:
            return
        root = Path(directory) if directory is not None else self._results_directory()
        path = root / "security_events.csv"
        present = path.exists() and path.stat().st_size > 0
        if present:
            with path.open(encoding="utf-8", newline="") as stream:
                if next(csv.reader(stream)) != list(SECURITY_COLUMNS):
                    raise ValueError("security_events.csv header 不匹配")
            with path.open("rb") as stream:
                stream.seek(-1, 2)
                if stream.read(1) != b"\n":
                    raise ValueError("security_events.csv 尾行不完整")
        root.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=SECURITY_COLUMNS)
            if not present:
                writer.writeheader()
            writer.writerows(self._security_rows)
        self._security_rows.clear()

    def _finish_mitigation(self, record: MitigationRecord, state: str, now: float) -> None:
        """End only the current cookie's mitigation; fill removal time only for an actual
        FlowRemoved.
        """
        if self.mitigations.get(record.ingress_dpid) is not record:
            return
        record.state = state
        del self.mitigations[record.ingress_dpid]
        self._queue_security(record, state, now)

    def _begin_mitigation(self, window: RateWindow, now: float) -> Optional[MitigationRecord]:
        """Emit one alert and one DROP/Barrier for a suspicious window, idempotently while
        active.

        Scope DROP to h8->h7 IPv4/TCP with idle5/hard15. Either timeout may restore access;
        never reinstall automatically to extend mitigation.
        """
        dpid = self.ids.ingress_dpid
        if dpid in self.mitigations or not window.suspicious:
            return None
        datapath = self.datapaths.get(dpid)
        record = MitigationRecord(str(uuid.uuid4()), self.ids.settings.target_source_host,
                                  self.ids.source_ip, self.ids.destination_ip, dpid,
                                  self._new_cookie(config.MITIGATION_COOKIE_ROLE), window, now, datapath)
        self.mitigations[dpid] = record
        self.ids.suppress_existing(now)
        self._queue_security(record, "ALERT", now)
        self.logger.warning("security_alert %s", json.dumps(self._security_rows[-1], sort_keys=True))
        if datapath is None:
            record.error = "入口 datapath 不在线"
            self._finish_mitigation(record, "FAILED", now)
            return record
        parser, ofp = datapath.ofproto_parser, datapath.ofproto
        try:
            record.installation_request_mono_s = time.monotonic()
            message = parser.OFPFlowMod(
                datapath=datapath, command=ofp.OFPFC_ADD, table_id=config.FLOW_TABLE_ID,
                cookie=record.cookie, priority=config.MITIGATION_PRIORITY,
                match=parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ip_proto=self.ids.settings.target_protocol,
                                      ipv4_src=record.source_ip, ipv4_dst=record.destination_ip),
                instructions=[], idle_timeout=config.DYNAMIC_IDLE_TIMEOUT,
                hard_timeout=self.ids.settings.mitigation_hard_timeout_s, flags=ofp.OFPFF_SEND_FLOW_REM,
            )
            datapath.set_xid(message)
            record.flow_mod_xid = message.xid
            if datapath.send_msg(message) is False:
                raise RuntimeError("Flow_Mod 未进入 datapath 发送队列")
            record.state = "PENDING_BARRIER"
            barrier = parser.OFPBarrierRequest(datapath)
            datapath.set_xid(barrier)
            record.barrier_xid = barrier.xid
            if datapath.send_msg(barrier) is False:
                raise RuntimeError("Barrier 未进入 datapath 发送队列")
            self._queue_security(record, "INSTALL_REQUESTED", record.installation_request_mono_s)
        except Exception as error:
            record.state, record.error = "UNCONFIRMED", str(error)
            self._queue_security(record, "INSTALL_UNCONFIRMED", time.monotonic())
            self.logger.exception("mitigation_install_unconfirmed event_id=%s", record.event_id)
        return record

    def _evaluate_ids(self, now: float) -> None:
        """Publish closed windows in the single scheduler; act only above threshold with no
        active mitigation.
        """
        for window in self.ids.evaluate(now):
            if self.runtime is not None:
                self.runtime.emit("IDS_WINDOW", dict(index=window.index, start_mono_s=window.start_mono_s,
                                  end_mono_s=window.end_mono_s, confirmed_new_flows=window.confirmed_new_flows,
                                  rate_new_flows_per_s=window.rate_new_flows_per_s, threshold=window.threshold_new_flows_per_s))
            if window.suspicious:
                self._begin_mitigation(window, now)
        self._tracked_cookies = {cookie: record for cookie, record in self._tracked_cookies.items()
                                 if record.active or (record.key, record.generation) in self.ids.retired_pending}

    def _disconnect_ids(self, datapath: Any) -> None:
        """Clear ingress tracking and mitigation on current-connection loss/replacement without
        inventing removal events.
        """
        now = time.monotonic()
        self.ids.disconnect(datapath.id, now)
        if datapath.id == self.ids.ingress_dpid:
            self._tracked_cookies.clear()
            self._record_cookies.clear()
            record = self.mitigations.get(datapath.id)
            if record is not None and record.datapath is datapath:
                self._finish_mitigation(record, "DISCONNECTED", now)

    def _key_from_match(self, match: dict) -> Optional[TCPFlowKey]:
        """Extract a complete IPv4/TCP five-tuple; return None for missing/invalid fields rather
        than guessing ports.
        """
        try:
            if match["eth_type"] != ether_types.ETH_TYPE_IP:
                return None
            return TCPFlowKey(match["ipv4_src"], match["ipv4_dst"], match["tcp_src"], match["tcp_dst"], match["ip_proto"])
        except (KeyError, ValueError, TypeError):
            return None

    def _confirm_statistics(self, rows: List[dict], sample_time: float) -> None:
        """Confirm registered generations using complete ingress snapshots and their cookies.

        Ignore replaced cookies, downstream observations and non-forwarding entries. Retired
        candidates may retain cookies during grace; only a snapshot requested before removal
        can confirm that retired generation.
        """
        for row in rows:
            cookie = int(row["cookie"], 16)
            record = self._tracked_cookies.get(cookie)
            match = json.loads(row["match"])
            if (record is not None and row["table_id"] == config.FLOW_TABLE_ID
                    and row["priority"] == config.FORWARDING_PRIORITY and match.get("in_port") == self.ids.ingress_port
                    and self._key_from_match(match) == record.key):
                self.ids.confirm_flow(record.key, self.ids.ingress_dpid, record.generation,
                                      sample_time, self.monitoring.started)
                if not record.active and (record.key, record.generation) not in self.ids.retired_pending:
                    self._tracked_cookies.pop(cookie, None)
        mitigation = self.mitigations.get(self.ids.ingress_dpid)
        if (mitigation is not None and mitigation.installation_request_mono_s is not None
                and self.monitoring.started > mitigation.installation_request_mono_s
                and not any(int(row["cookie"], 16) == mitigation.cookie for row in rows)):
            # A complete snapshot requested after FlowMod proves absence; record observation time, not an invented expiry.
            self._finish_mitigation(mitigation, "ABSENT", sample_time)

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def barrier_reply_handler(self, event: Any) -> None:
        """Record same-connection, matching-XID Barrier confirmation from event.msg; return None.

        T4-09/T5-13: ignore duplicate/old replies without changing timestamps. Update
        mitigation state/events and propagate runtime I/O errors to the framework.
        """
        msg = event.msg
        record = self.mitigations.get(msg.datapath.id)
        if (self.datapaths.get(msg.datapath.id) is not msg.datapath or record is None
                or record.datapath is not msg.datapath or record.barrier_xid != msg.xid
                or record.barrier_confirmed_mono_s is not None or record.state != "PENDING_BARRIER"):
            return
        record.barrier_confirmed_mono_s = time.monotonic()
        record.state = "ACTIVE"
        self._queue_security(record, "BARRIER_CONFIRMED", record.barrier_confirmed_mono_s)

    @set_ev_cls(ofp_event.EventOFPErrorMsg, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def error_msg_handler(self, event: Any) -> None:
        """Associate event.msg connection/XID/type/code errors with mitigation; return None.

        A rejected FlowMod becomes FAILED; a Barrier error becomes UNCONFIRMED. Ignore old
        connections. T4-09 forbids claiming installation after a send error; runtime journal
        I/O errors propagate.
        """
        msg = event.msg
        record = self.mitigations.get(msg.datapath.id)
        if (self.datapaths.get(msg.datapath.id) is not msg.datapath or record is None
                or msg.xid not in (record.flow_mod_xid, record.barrier_xid)):
            return
        record.error = f"OpenFlow type={msg.type} code={msg.code} xid={msg.xid}"
        if msg.xid == record.flow_mod_xid:
            self._finish_mitigation(record, "FAILED", time.monotonic())
        else:
            record.state = "UNCONFIRMED"
            self._queue_security(record, "BARRIER_ERROR", time.monotonic())

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def flow_removed_handler(self, event: Any) -> None:
        """Retire a forwarding generation or mitigation using event.msg connection/cookie/match.

        Return None; ignore old callbacks (T4-04/11). Record actual removal reason/duration,
        not an invented switch timestamp. Runtime I/O or malformed message errors propagate;
        subsequent real traffic must demonstrate recovery.
        """
        msg = event.msg
        if self.datapaths.get(msg.datapath.id) is not msg.datapath:
            return
        now = time.monotonic()
        record = self._tracked_cookies.get(msg.cookie)
        if (record is not None and msg.datapath.id == self.ids.ingress_dpid
                and msg.table_id == config.FLOW_TABLE_ID and msg.priority == config.FORWARDING_PRIORITY
                and self._key_from_match(dict(msg.match.items())) == record.key):
            if self.ids.remove_flow(record.key, msg.datapath.id, record.generation, now) is not None:
                if (record.key, record.generation) not in self.ids.retired_pending:
                    self._tracked_cookies.pop(msg.cookie, None)
                self._record_cookies.pop(record.generation, None)
                self.logger.info("tracked_flow_removed timestamp=%s cookie=%s reason=%s monotonic_s=%s",
                                 _timestamp(), hex(msg.cookie), msg.reason, now)
        mitigation = self.mitigations.get(msg.datapath.id)
        if (mitigation is not None and mitigation.datapath is msg.datapath and mitigation.cookie == msg.cookie
                and msg.table_id == config.FLOW_TABLE_ID and msg.priority == config.MITIGATION_PRIORITY):
            match = dict(msg.match.items())
            expected = dict(eth_type=ether_types.ETH_TYPE_IP, ip_proto=self.ids.settings.target_protocol,
                            ipv4_src=mitigation.source_ip, ipv4_dst=mitigation.destination_ip)
            if match != expected:
                return
            mitigation.removed_mono_s, mitigation.removal_reason = now, msg.reason
            mitigation.rule_duration_s = msg.duration_sec + msg.duration_nsec / 1_000_000_000
            self._finish_mitigation(mitigation, "REMOVED", now)

    def start(self) -> Any:
        """Start the single hub polling coroutine and return the framework result.

        Take no arguments; return None if already running. Update runtime state/events without
        per-switch threads (T3-06/07/T5-01). Framework/runtime I/O errors propagate.
        """
        if self._monitor_running:
            return None
        result = super().start()
        if not self._monitor_running:
            self._runtime_started = True
            self._monitor_running = True
            self._monitor_status = "STARTING"
            self._monitor_thread = hub.spawn(self._monitor_loop)
            if self.runtime is not None:
                self.runtime.emit("CONTROLLER_STARTED", {})
                self._publish_runtime_status()
        return result

    def stop(self) -> None:
        """Stop/join this application's polling coroutine, stop Ryu, then flush events.

        Take no arguments and return None on success. Framework/file errors propagate; partial
        multipart data never becomes a complete sample (T3-08/T5-01).
        """
        self._monitor_running = False
        if self._monitor_thread is not None:
            hub.kill(self._monitor_thread)
            hub.joinall([self._monitor_thread])
            self._monitor_thread = None
        try:
            super().stop()
        finally:
            self._flush_security_events()  # Stop framework handlers before the final flush of lifecycle events they may have queued.
            if self.runtime is not None:
                self._monitor_status = "STOPPED"
                self.runtime.emit("CONTROLLER_STOPPED", {})
                self._publish_runtime_status("STOPPED")

    def _request_statistics(self) -> None:
        """Start a full-roster interval and request flow/port statistics from online datapaths.

        Assign and register XIDs before send_msg. Failed sends retain missing state rather
        than fabricating empty replies.
        """
        self.monitoring.begin_interval(self.datapaths)
        for dpid in self.monitoring.required:
            datapath = self.datapaths.get(dpid)
            if datapath is None:
                continue
            parser = datapath.ofproto_parser
            for kind in ("flow", "port"):
                try:
                    request = (parser.OFPFlowStatsRequest(datapath) if kind == "flow" else
                               parser.OFPPortStatsRequest(datapath, 0, datapath.ofproto.OFPP_ANY))
                    datapath.set_xid(request)
                    self.monitoring.register_request(dpid, kind, request.xid)
                    datapath.send_msg(request)
                except Exception:
                    self.logger.exception("stats_request_failed dpid=%016x kind=%s", dpid, kind)

    def _monitor_loop(self) -> None:
        """Coordinate polling/deadlines in one hub coroutine; handlers do not write CSV or
        graphs.

        Only this writer appends CSV. Disk failures stop collection and are logged, not
        reported as successful output. Explicit offline CLI generates graphs outside the
        controller loop. High-load latency needs actual native measurements.
        """
        try:
            while self._monitor_running:
                if self._stop_monitoring_requested():
                    break
                started = time.monotonic()
                self._request_statistics()
                hub.sleep(self.monitoring.settings.reply_timeout_s)
                snapshots = self.monitoring.finalize()
                record_csv(self._results_directory(), snapshots)
                if self.runtime is not None:
                    snapshot = network_active_snapshot(snapshots["monitoring_intervals.csv"])
                    self.runtime.emit("MONITORING_SNAPSHOT", dict(snapshot, interval_id=self.monitoring.interval_id))
                    if snapshot["complete"]:
                        self._last_complete_interval = self.monitoring.interval_id
                        self._last_complete_ns = time.monotonic_ns()
                    self._monitor_status = "RUNNING"
                    self._publish_runtime_status()
                self._evaluate_ids(time.monotonic())
                self._flush_security_events()
                if self._stop_monitoring_requested():
                    break
                hub.sleep(max(0.0, self.monitoring.settings.poll_interval_s - (time.monotonic() - started)))
        except Exception:
            self._monitor_running = False
            self._monitor_status = "ERROR"
            self.logger.exception("monitoring_stopped_after_error")
        finally:
            self._monitor_running = False
            if self._monitor_status != "ERROR":
                self._monitor_status = "STOPPED"
            if self.runtime is not None:
                self._flush_security_events()
                self.runtime.emit("MONITORING_STOPPED", dict(command_id=self._control_id, status=self._monitor_status))
                self._publish_runtime_status()

    def _statistics_reply(self, event: Any, kind: str) -> None:
        """Accept multipart replies only from current connections and delegate collection without
        handler-side CSV writes.
        """
        msg = event.msg
        if self.datapaths.get(msg.datapath.id) is msg.datapath:
            accepted = self.monitoring.receive(msg.datapath.id, kind, msg.xid, msg.body,
                                               bool(msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE))
            reply = self.monitoring.replies.get((msg.datapath.id, kind))
            if accepted and kind == "flow" and msg.datapath.id == self.ids.ingress_dpid and reply is not None and reply.complete:
                try:
                    # Reuse complete-snapshot validation; unvalidated or unfinished multipart data cannot confirm IDS flows.
                    rows = self.monitoring._flows(reply.records, {})
                except (ValueError, TypeError, AttributeError, KeyError):
                    self.logger.warning("invalid_flow_snapshot_for_ids dpid=%016x", msg.datapath.id)
                else:
                    self._confirm_statistics(rows, reply.sample_time)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, event: Any) -> None:
        """Delegate event.msg FlowStats replies to correlation state; return None (T3-06/T4-01).

        Update multipart/ingress-confirmation state; ignore wrong XIDs or old connections. A
        snapshot completes only after the final part. Do not write CSV here; message/API and
        runtime journal errors propagate.
        """
        self._statistics_reply(event, "flow")

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, event: Any) -> None:
        """Delegate event.msg PortStats replies to correlation state; return None (T3-07).

        Update multipart state and let monitoring derive deltas from cumulative counters. Do
        not write CSV here; message/API errors propagate.
        """
        self._statistics_reply(event, "port")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, event: Any) -> None:
        """Initialize a features connection and install persistent table-miss (T2-05, PDF p.3).

        event.msg.datapath identifies the connection; return None. Reset only this DPID's
        learning table and send rules. Ryu construction/send errors propagate.
        """
        datapath = event.msg.datapath
        if self.datapaths.get(datapath.id) is not None:
            self._disconnect_ids(self.datapaths[datapath.id])
            self.monitoring.disconnect(datapath.id)
        self.datapaths[datapath.id] = datapath
        self.mac_to_port[datapath.id] = {}
        parser, ofp = datapath.ofproto_parser, datapath.ofproto
        self._add_flow(
            datapath, config.TABLE_MISS_PRIORITY, parser.OFPMatch(),
            [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)],
            cookie=config.TABLE_MISS_COOKIE, idle_timeout=0,
        )
        self.logger.info("switch_features timestamp=%s dpid=%016x", _timestamp(), datapath.id)
        if self.runtime is not None:
            self.runtime.emit("SWITCH_CONNECTED", dict(dpid=f"{datapath.id:016x}"))
            self._publish_runtime_status()

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change_handler(self, event: Any) -> None:
        """Track event.datapath/event.state and clear only the corresponding connection state.

        Return None and propagate framework errors. Update current connection/MAC tables; send
        no flow-deletion commands and do not remove table-miss.
        """
        datapath = event.datapath
        if event.state == MAIN_DISPATCHER:
            if self.datapaths.get(datapath.id) is not datapath:
                if datapath.id in self.datapaths:
                    self._disconnect_ids(self.datapaths[datapath.id])
                self.monitoring.disconnect(datapath.id)
                self.datapaths[datapath.id] = datapath
                self.mac_to_port[datapath.id] = {}
            self.logger.info("switch_connected timestamp=%s dpid=%016x", _timestamp(), datapath.id)
        elif event.state == DEAD_DISPATCHER and self.datapaths.get(datapath.id) is datapath:
            self._disconnect_ids(datapath)
            self.monitoring.disconnect(datapath.id)
            del self.datapaths[datapath.id]
            self.mac_to_port.pop(datapath.id, None)
            self.logger.info("switch_disconnected timestamp=%s dpid=%016x", _timestamp(), datapath.id)
            if self.runtime is not None:
                self.runtime.emit("SWITCH_DISCONNECTED", dict(dpid=f"{datapath.id:016x}"))
                self._publish_runtime_status()

    def _add_flow(
        self, datapath: Any, priority: int, match: Any, actions: List[Any], *,
        cookie: int, buffer_id: Optional[int] = None,
        idle_timeout: int = config.DYNAMIC_IDLE_TIMEOUT,
        flags: int = 0,
    ) -> None:
        """Use one ADD path: dynamic entries default to idle5; only table-miss explicitly uses
        zero.
        """
        parser, ofp = datapath.ofproto_parser, datapath.ofproto
        instructions = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)] if actions else []
        fields = dict(
            datapath=datapath, command=ofp.OFPFC_ADD, table_id=config.FLOW_TABLE_ID,
            cookie=cookie, priority=priority, match=match, instructions=instructions,
            idle_timeout=idle_timeout, hard_timeout=0, flags=flags,
        )
        # buffer_id=0 is valid; a truthiness check could release a buffered packet twice.
        if buffer_id is not None:
            fields["buffer_id"] = buffer_id
        datapath.send_msg(parser.OFPFlowMod(**fields))

    def _learn_mac(self, datapath: Any, mac: str, port: int) -> None:
        """Learn this DPID's source MAC and remove only matching forwarding-cookie rules on a
        move.
        """
        table = self.mac_to_port[datapath.id]
        old_port = table.get(mac)
        if old_port == port:
            return
        table[mac] = port
        if old_port is not None:
            parser, ofp = datapath.ofproto_parser, datapath.ofproto
            # A MAC move invalidates old source/destination forwarding; cookie filtering protects policy and table-miss.
            for field in ("eth_src", "eth_dst"):
                datapath.send_msg(parser.OFPFlowMod(
                    datapath=datapath, command=ofp.OFPFC_DELETE,
                    table_id=config.FLOW_TABLE_ID, cookie=config.FORWARDING_COOKIE,
                    cookie_mask=config.COOKIE_ROLE_MASK,
                    out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
                    match=parser.OFPMatch(**{field: mac}),
                ))
        self.logger.info(
            "mac_learning timestamp=%s dpid=%016x mac=%s port=%d old_port=%s",
            _timestamp(), datapath.id, mac, port, old_port,
        )

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, event: Any) -> None:
        """Process Packet_In through MAC learning, IPv4 policy, then FlowMod or PacketOut.

        event.msg supplies datapath, match/in_port, buffer_id and data; return None. OpenFlow
        construction/send errors propagate; malformed IPv4/address data is logged and dropped.
        Update only this switch's MAC table. Target SYN creates an ingress IDS candidate
        counted only after complete statistics; active mitigation also blocks PacketOut from
        bypassing DROP.
        """
        msg = event.msg
        datapath = msg.datapath
        if self.datapaths.get(datapath.id) is not datapath:
            return  # Late PacketIn from an old connection must not contaminate a reconnected switch's learning table.
        parser, ofp = datapath.ofproto_parser, datapath.ofproto
        in_port = msg.match["in_port"]
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        self._learn_mac(datapath, eth.src, in_port)
        ip = None
        if eth.ethertype == ether_types.ETH_TYPE_IP:
            ip = pkt.get_protocol(ipv4.ipv4)
            if ip is None:
                self.logger.warning("incomplete_ipv4 dpid=%016x", datapath.id)
                return
            try:
                decision = check_policy(ip.src, ip.dst)
            except ValueError:
                self.logger.warning("invalid_ipv4 dpid=%016x", datapath.id)
                return
            if decision.action is PolicyAction.DENY:
                # T2-08: L3 DROP matches IPv4 source/destination without TCP/MAC restrictions and must not block ARP.
                self._add_flow(
                    datapath, config.POLICY_DROP_PRIORITY,
                    parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ipv4_src=ip.src, ipv4_dst=ip.dst),
                    [], cookie=config.POLICY_DROP_COOKIE, buffer_id=msg.buffer_id,
                )
                self.logger.info(
                    "policy_drop timestamp=%s dpid=%016x source=%s destination=%s reason=%s",
                    _timestamp(), datapath.id, ip.src, ip.dst, decision.reason,
                )
                return  # DENY must never reach the unknown-destination/flood PacketOut path.

        tracked = None
        if ip is not None and ip.proto == self.ids.settings.target_protocol:
            segment = pkt.get_protocol(tcp.tcp)
            if segment is not None:
                key = TCPFlowKey(ip.src, ip.dst, segment.src_port, segment.dst_port, ip.proto)
                if self.ids.is_target(key, datapath.id):
                    if datapath.id in self.mitigations:
                        return  # Even after idle expiry, PacketOut must not bypass mitigation before removal evidence arrives.
                    if in_port == self.ids.ingress_port:
                        tracked = self.ids.record_packet_in(key, datapath.id, segment.bits, time.monotonic())

        # Flood unknown/multicast destinations only in this loop-free tree; do not cache FLOOD rules.
        multicast = bool(int(eth.dst.split(":")[0], 16) & 1)
        out_port = ofp.OFPP_FLOOD if multicast else self.mac_to_port[datapath.id].get(eth.dst, ofp.OFPP_FLOOD)
        if out_port == in_port:
            return  # Avoid sending traffic back through its ingress port.
        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofp.OFPP_FLOOD:
            match = self._forwarding_match(parser, pkt, eth, ip, in_port)
            if match is not None:
                cookie = self._forwarding_cookie(tracked) if tracked is not None else config.FORWARDING_COOKIE
                self._add_flow(
                    datapath, config.FORWARDING_PRIORITY, match, actions,
                    cookie=cookie, buffer_id=msg.buffer_id,
                    flags=ofp.OFPFF_SEND_FLOW_REM if tracked is not None else 0,
                )
                if msg.buffer_id != ofp.OFP_NO_BUFFER:
                    return  # FlowMod already releases the buffered packet; do not send another PacketOut.
        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        datapath.send_msg(parser.OFPPacketOut(
            datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port, actions=actions, data=data,
        ))

    def _forwarding_match(
        self, parser: Any, pkt: Any, eth: Any, ip: Any, in_port: int,
    ) -> Optional[Any]:
        """Build narrow EtherType/IPv4 matches; missing TCP headers allow packet forwarding but
        no broad cached rule.
        """
        fields = dict(in_port=in_port, eth_src=eth.src, eth_dst=eth.dst, eth_type=eth.ethertype)
        if ip is not None:
            fields.update(ipv4_src=ip.src, ipv4_dst=ip.dst, ip_proto=ip.proto)
            if ip.proto == in_proto.IPPROTO_TCP:
                segment = pkt.get_protocol(tcp.tcp)
                if segment is None:
                    return None
                # C-04 engineering rule: a new TCP five-tuple must miss existing connection forwarding entries.
                fields.update(tcp_src=segment.src_port, tcp_dst=segment.dst_port)
        return parser.OFPMatch(**fields)
