"""Task 2-4 的 Ryu OpenFlow 1.3 转发、统计适配与入口 IDS 控制器。

依赖课程环境的真实 Ryu，使用 config.py 的常量和 policy.py 的纯策略；Windows
测试只在上下文注入 Ryu API 替身，无生产回退。Task 5 仅增加 run/status/event
协调接口，编排仍归 experiment.py；不在 Windows 运行真实实验。
依据 PDF pp.3-5；FlowRemoved 决定恢复，Barrier 记录有序处理确认而非端到端探测。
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
    # ryu-manager 从 Codes 目录按文件加载时，仍使用同目录配置而不改系统路径。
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
    """一次告警/缓解的关联状态，源/目的/入口/cookie/event ID 均固定。

    REQUESTED -> PENDING_BARRIER -> ACTIVE；REMOVED/ABSENT/FAILED/DISCONNECTED 为终态。
    UNCONFIRMED 表示发送/Barrier 失败但实际安装未知，不能冒充成功或重置超时。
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
    """产生 UTC ISO 8601 日志时间；不用于后续性能计时或伪造实验结果。"""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class NetGuardianController(app_manager.RyuApp):
    """单个 Ryu 应用，拥有 datapaths 与按 DPID 隔离的 mac_to_port。

    datapaths 保存当前连接对象，防止旧连接的迟到事件清除新连接状态；
    mac_to_port[dpid][mac] 保存入口端口，不在不同交换机之间共享学习结果。
    policy.py 不变，统计委托 monitoring.py；flow_tracker.py 是纯逻辑，不拥有 Ryu handler。
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """初始化应用状态；参数转交 RyuApp，返回 None，框架异常原样传播。

        副作用仅为建立内存表；轮询由框架 start 启动，不在构造时创建文件或网络。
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
        """集成模式输出归本 run，手动模式保留旧目录；此函数不创建文件。"""
        return (self.runtime.directory if self.runtime is not None else
                Path(__file__).resolve().parent / self.monitoring.settings.results_directory)

    def _publish_runtime_status(self, controller_state: str = "RUNNING") -> None:
        """原子发布真实进程 listener/DPID/MAC/监控状态；无 runtime 时完全无 I/O。"""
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
        """同 run 原子控制文件只允许 STOP_MONITORING，在既有协程检查，不另建轮询器。"""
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
        """会话+安装序号+角色生成唯一 cookie；耗尽时抛错，绝不回绕误认旧回调。"""
        self._cookie_serial += 1
        if self._cookie_serial > config.COOKIE_GENERATION_LIMIT:
            raise RuntimeError("controller cookie 安装序号耗尽")
        return self._cookie_session | (self._cookie_serial << config.COOKIE_GENERATION_SHIFT) | role

    def _forwarding_cookie(self, record: FlowRecord) -> int:
        """每次实际规则安装使用新 cookie，但同一活动 TCP generation 仍只计一次。

        替换规则后删除旧 cookie 关联，迟到的旧 FlowRemoved/统计不得退休或确认新安装。
        """
        old = self._record_cookies.get(record.generation)
        if old is not None:
            self._tracked_cookies.pop(old, None)
        cookie = self._new_cookie(config.FORWARDING_COOKIE)
        self._record_cookies[record.generation] = cookie
        self._tracked_cookies[cookie] = record
        return cookie

    def _queue_security(self, record: MitigationRecord, record_type: str, now: float) -> None:
        """排队CSV字段快照；runtime模式同步写JSONL，保留ALERT/Barrier现场整数ns。

        CSV仍由唯一poll writer刷新；小量JSONL I/O可能阻塞event loop，须在Ubuntu校准。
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
        """单 poll writer 追加 security_events.csv；无真实告警则不创建文件。

        测试可指定临时目录；header/尾行错误或 I/O 失败向上报告，不能静默修复证据。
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
        """结束当前 cookie 的活动状态，旧记录不影响新事件；只有真实 FlowRemoved 填移除时间。"""
        if self.mitigations.get(record.ingress_dpid) is not record:
            return
        record.state = state
        del self.mitigations[record.ingress_dpid]
        self._queue_security(record, state, now)

    def _begin_mitigation(self, window: RateWindow, now: float) -> Optional[MitigationRecord]:
        """真实可疑窗口触发一次告警和一次 DROP/Barrier；活动事件期间完全幂等。

        DROP 是 h8->h7 IPv4/TCP，idle5/hard15，任一到期即可恢复，绝不自动重装延长。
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
        """唯一调度协程发布封闭窗口，严格超阈值且无活动缓解时才触发动作。"""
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
        """当前连接断开/替换时清理入口跟踪与缓解；不伪造 FlowRemoved/到期时间。"""
        now = time.monotonic()
        self.ids.disconnect(datapath.id, now)
        if datapath.id == self.ids.ingress_dpid:
            self._tracked_cookies.clear()
            self._record_cookies.clear()
            record = self.mitigations.get(datapath.id)
            if record is not None and record.datapath is datapath:
                self._finish_mitigation(record, "DISCONNECTED", now)

    def _key_from_match(self, match: dict) -> Optional[TCPFlowKey]:
        """只从完整 IPv4/TCP match 提取五元组；缺字段/非法值返回 None，不猜测端口。"""
        try:
            if match["eth_type"] != ether_types.ETH_TYPE_IP:
                return None
            return TCPFlowKey(match["ipv4_src"], match["ipv4_dst"], match["tcp_src"], match["tcp_dst"], match["ip_proto"])
        except (KeyError, ValueError, TypeError):
            return None

    def _confirm_statistics(self, rows: List[dict], sample_time: float) -> None:
        """完整入口快照按已登记 cookie 确认代；替换后的旧 cookie/下游/非转发条目不计数。

        已退休候选的 cookie 可在宽限内保留，只有移除前请求的迟到快照能确认该旧代。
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
            # 已在 Flow_Mod 后发出的完整统计确认不存在；记录观察时间，不捏造实际 expiry。
            self._finish_mitigation(mitigation, "ABSENT", sample_time)

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def barrier_reply_handler(self, event: Any) -> None:
        """读取 event.msg 的datapath/xid，记录同连接同Barrier安装确认，返回None。

        T4-09/T5-13：重复/旧回复不改时间；更新缓解内存/事件，runtime I/O错误向框架传播。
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
        """按 event.msg 的连接/xid/type/code 关联错误，返回None并记录缓解状态。

        Flow_Mod拒绝为FAILED，Barrier错误为UNCONFIRMED；旧事件忽略。
        T4-09：不把发送错误当安装成功，runtime记录I/O错误向框架传播。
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
        """按 event.msg 的cookie/连接/匹配退休转发代或结束缓解，返回None。

        T4-04/11：旧回调忽略；更新内存/真实移除原因与时长，不伪造精确交换机时钟。
        runtime I/O或异常消息字段错误向框架传播，恢复需实际后续流量证明。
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
        """无参数，启动唯一hub轮询协程并返回框架结果；已运行时返回None。

        T3-06/07/T5-01：更新运行状态/事件，不建每交换机线程；框架或runtime I/O错误传播。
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
        """无参数，停止/等待轮询并交回Ryu，最后刷新事件，成功返回None。

        仅清理本app协程，框架/文件错误传播；未完成分片不冒充完整采样（T3-08/T5-01）。
        """
        self._monitor_running = False
        if self._monitor_thread is not None:
            hub.kill(self._monitor_thread)
            hub.joinall([self._monitor_thread])
            self._monitor_thread = None
        try:
            super().stop()
        finally:
            self._flush_security_events()  # 先停框架 handler，最后刷新其可能排队的生命周期行。
            if self.runtime is not None:
                self._monitor_status = "STOPPED"
                self.runtime.emit("CONTROLLER_STOPPED", {})
                self._publish_runtime_status("STOPPED")

    def _request_statistics(self) -> None:
        """为完整配置 roster 开始一个周期，仅向在线 datapath 发送 flow/port 请求。

        set_xid/register 在 send_msg 前执行；发送失败保留缺失状态而不伪造空回复。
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
        """一个 hub 协程协调 polling/deadline；事件handler不写CSV或生成图表。

        CSV 仅在此协程写入，磁盘错误记日志并停止采集，避免把失败输出当成功；
        图表由显式离线 CLI 生成，不占用控制器循环。实际高负载延迟须 Ubuntu 测量。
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
        """只接受当前连接的 multipart 回复，委托收集器；不在事件 handler 写 CSV。"""
        msg = event.msg
        if self.datapaths.get(msg.datapath.id) is msg.datapath:
            accepted = self.monitoring.receive(msg.datapath.id, kind, msg.xid, msg.body,
                                               bool(msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE))
            reply = self.monitoring.replies.get((msg.datapath.id, kind))
            if accepted and kind == "flow" and msg.datapath.id == self.ids.ingress_dpid and reply is not None and reply.complete:
                try:
                    # 重用 Phase 3 的完整快照校验，不能用未经最终分片/字段验证的统计确认。
                    rows = self.monitoring._flows(reply.records, {})
                except (ValueError, TypeError, AttributeError, KeyError):
                    self.logger.warning("invalid_flow_snapshot_for_ids dpid=%016x", msg.datapath.id)
                else:
                    self._confirm_statistics(rows, reply.sample_time)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, event: Any) -> None:
        """将 event.msg Flow Statistics Reply 委托到关联器，返回None（T3-06/T4-01）。

        更新分片/入口确认内存；错XID/旧连接忽略，最后一片前不完成snapshot。
        不写CSV；消息/API及runtime事件I/O错误向框架传播。
        """
        self._statistics_reply(event, "flow")

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, event: Any) -> None:
        """将 event.msg Port Statistics Reply 委托到关联器，返回None（T3-07）。

        更新分片内存，原始累积counter由模块计算delta；不写CSV，消息/API错误传播。
        """
        self._statistics_reply(event, "port")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, event: Any) -> None:
        """为 features 事件建立状态并安装持久 table-miss（T2-05，PDF p.3）。

        参数: event.msg.datapath 是该交换机连接；返回 None。
        异常: Ryu 构造/发送错误向框架传播；副作用: 清空此 DPID 的旧学习表并发送规则。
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
        """跟踪连接/断开事件，仅清理对应连接的内存表。

        参数: event.datapath/event.state；返回 None；框架异常原样传播。
        副作用: 更新当前连接和学习表，不发删除流表命令，不影响 table-miss。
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
        """统一 ADD 路径；动态规则默认 idle5，只有 table-miss 显式传入 0。"""
        parser, ofp = datapath.ofproto_parser, datapath.ofproto
        instructions = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)] if actions else []
        fields = dict(
            datapath=datapath, command=ofp.OFPFC_ADD, table_id=config.FLOW_TABLE_ID,
            cookie=cookie, priority=priority, match=match, instructions=instructions,
            idle_timeout=idle_timeout, hard_timeout=0, flags=flags,
        )
        # buffer_id=0 也是有效缓存；不能用 truthiness，否则可能重复释放同一包。
        if buffer_id is not None:
            fields["buffer_id"] = buffer_id
        datapath.send_msg(parser.OFPFlowMod(**fields))

    def _learn_mac(self, datapath: Any, mac: str, port: int) -> None:
        """更新本 DPID 的源 MAC；移动时仅清除该 MAC 的 forwarding-cookie 规则。"""
        table = self.mac_to_port[datapath.id]
        old_port = table.get(mac)
        if old_port == port:
            return
        table[mac] = port
        if old_port is not None:
            parser, ofp = datapath.ofproto_parser, datapath.ofproto
            # 旧的目的输出和旧的源入口都可能失效；cookie 过滤保护策略与 table-miss。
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
        """处理 Packet_In：先学习、再 IPv4 策略、最后安装规则或发 Packet_Out。

        参数: event.msg 提供 datapath、match/in_port、buffer_id 和 data；返回 None。
        异常: OpenFlow 构造/发送错误原样传播；不完整 IPv4 或无效地址记日志并丢弃。
        副作用: 更新本交换机 MAC 表并发送 Flow_Mod/Packet_Out；目标SYN交给入口IDS，
        仅作为候选，完整统计确认后才计新流；活动缓解阻止匹配Packet_Out绕过DROP。
        """
        msg = event.msg
        datapath = msg.datapath
        if self.datapaths.get(datapath.id) is not datapath:
            return  # 旧连接的迟到 Packet_In 不得污染重新连接后的学习表。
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
                # T2-08：L3 DROP 不带 TCP/MAC 限制，但明确匹配 IPv4，绝不误伤 ARP。
                self._add_flow(
                    datapath, config.POLICY_DROP_PRIORITY,
                    parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ipv4_src=ip.src, ipv4_dst=ip.dst),
                    [], cookie=config.POLICY_DROP_COOKIE, buffer_id=msg.buffer_id,
                )
                self.logger.info(
                    "policy_drop timestamp=%s dpid=%016x source=%s destination=%s reason=%s",
                    _timestamp(), datapath.id, ip.src, ip.dst, decision.reason,
                )
                return  # DENY 绝不能落入广播/未知目的的 Packet_Out 路径。

        tracked = None
        if ip is not None and ip.proto == self.ids.settings.target_protocol:
            segment = pkt.get_protocol(tcp.tcp)
            if segment is not None:
                key = TCPFlowKey(ip.src, ip.dst, segment.src_port, segment.dst_port, ip.proto)
                if self.ids.is_target(key, datapath.id):
                    if datapath.id in self.mitigations:
                        return  # DROP 已过 idle 但移除证明未到时，也不能由 Packet_Out 越过缓解。
                    if in_port == self.ids.ingress_port:
                        tracked = self.ids.record_packet_in(key, datapath.id, segment.bits, time.monotonic())

        # Flood 只用于这份无环树拓扑中的未知/组播目的，不缓存 FLOOD 规则。
        multicast = bool(int(eth.dst.split(":")[0], 16) & 1)
        out_port = ofp.OFPP_FLOOD if multicast else self.mac_to_port[datapath.id].get(eth.dst, ofp.OFPP_FLOOD)
        if out_port == in_port:
            return  # 不将流量沿其入口端口送回，避免不必要的回送。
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
                    return  # Flow_Mod 已释放缓存包，不再发送第二份 Packet_Out。
        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        datapath.send_msg(parser.OFPPacketOut(
            datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port, actions=actions, data=data,
        ))

    def _forwarding_match(
        self, parser: Any, pkt: Any, eth: Any, ip: Any, in_port: int,
    ) -> Optional[Any]:
        """按 EtherType/IPv4 协议构造窄匹配；缺 TCP 头时只逐包转发，不装宽规则。"""
        fields = dict(in_port=in_port, eth_src=eth.src, eth_dst=eth.dst, eth_type=eth.ethertype)
        if ip is not None:
            fields.update(ipv4_src=ip.src, ipv4_dst=ip.dst, ip_proto=ip.proto)
            if ip.proto == in_proto.IPPROTO_TCP:
                segment = pkt.get_protocol(tcp.tcp)
                if segment is None:
                    return None
                # C-04 工程约定：每个新 TCP 五元组均不命中旧连接的缓存转发规则。
                fields.update(tcp_src=segment.src_port, tcp_dst=segment.dst_port)
        return parser.OFPMatch(**fields)
