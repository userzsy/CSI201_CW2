"""Task 5 集成编排与四指标计算（PDF p.5）；import 不启动任何实验。

复用 Task 1-4 模块，功能验证一次，性能默认五次完整重启。真实执行仅允许课程
Ubuntu/root；Windows 使用假进程/网络/时钟测试。elapsed 只用同 OS monotonic_ns，
Barrier Reply 按本阶段明确要求作为安装确认。无实际观测绝不生成替代测量值。
"""

import argparse
from dataclasses import asdict, dataclass, field, replace
import json
import logging
import math
import os
from pathlib import Path
import re
import shutil
import signal
import statistics
import subprocess
import sys
import time
from typing import Any, Optional
import uuid

if __package__:
    from . import config, monitoring, tcp_server, topology, traffic_generator
    from .flow_tracker import ingress_location
    from .runtime import RuntimeContext, append_csv, listener_is_ready, read_events, read_json, write_json
else:
    import config
    import monitoring
    import tcp_server
    import topology
    import traffic_generator
    from flow_tracker import ingress_location
    from runtime import RuntimeContext, append_csv, listener_is_ready, read_events, read_json, write_json


LOGGER = logging.getLogger(__name__)
METRICS = {
    "average_rtt_ms": ("ms", "arithmetic mean of successful exact h1->h7 ping RTT samples before abnormal traffic"),
    "active_openflow_flows": ("entries", "peak sum of s1+s2+s3 switch-local non-table-miss entries across complete run snapshots"),
    "intrusion_detection_time_ms": ("ms", "(ALERT monotonic_ns - runner high-rate launch monotonic_ns)/1000000"),
    "mitigation_response_time_ms": ("ms", "(same-event Barrier Reply monotonic_ns - detection monotonic_ns)/1000000"),
}
RUN_COLUMNS = ("evaluation_id", "run_id", "run_index", "status", *METRICS,
               "mean_active_openflow_flows", "rtt_sample_count", "rtt_failed_probes", "active_snapshot_count",
               "run_directory", "error", "cleanup_errors")
SUMMARY_COLUMNS = ("evaluation_id", "metric", "unit", "mean", "sample_standard_deviation", "measurement_definition",
                   "required_runs", "recorded_runs", "complete_runs", "valid_five_run_evaluation")


@dataclass(frozen=True)
class RTTMeasurement:
    """实际 ping 统计；零成功时 mean=None，失败和无法精确读数的回复分别保留。"""

    samples_ms: tuple
    transmitted: int
    received: int
    failed_probes: int
    unmeasured_replies: int
    mean_ms: Optional[float]


def parse_rtt(output: str) -> RTTMeasurement:
    """解析 Linux ping 的逐包 time= 与实际汇总；不把 time< 上界或 summary avg 当样本。

    output为实际ping stdout，返回RTTMeasurement，包含样本均值/失败/未测回复数。
    重复icmp_seq只取一次；缺失/矛盾统计抛ValueError，无I/O（T5-10）。
    """
    summary = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", output)
    if summary is None:
        raise ValueError("缺少实际 ping 发送/接收统计")
    sent, received = map(int, summary.groups())
    if sent < 1 or received > sent:
        raise ValueError("ping 汇总计数无效")
    samples = {}
    for line in output.splitlines():
        value = re.search(r"icmp_seq=(\d+).*?\btime=([0-9]+(?:\.[0-9]+)?)\s*ms\b", line)
        if value is not None:
            sequence, milliseconds = int(value[1]), float(value[2])
            if not math.isfinite(milliseconds):
                raise ValueError("RTT 不是有限数")
            samples.setdefault(sequence, milliseconds)
    if len(samples) > received:
        raise ValueError("RTT 样本多于成功回复")
    values = tuple(samples.values())
    return RTTMeasurement(values, sent, received, sent-received, received-len(values),
                          statistics.mean(values) if values else None)


def active_flow_metrics(events: list) -> dict:
    """读取本 run 的归一化 events，返回 peak/mean/sample_count/完整 series。

    完整 roster 才参与 peak/mean，缺口不补0；重复或非法快照抛 ValueError，无 I/O。
    """
    series, counts, seen = [], [], set()
    required = {switch.dpid for switch in config.NETWORK_CONFIG.switches}
    for event in events:
        if event["type"] != "MONITORING_SNAPSHOT":
            continue
        data = event["data"]
        interval = data["interval_id"]
        if interval in seen:
            raise ValueError("重复 monitoring interval，不能重复计入均值")
        seen.add(interval)
        value = data["active_openflow_flows"]
        complete = data["complete"] is True
        if complete:
            switch_counts = data["switch_counts"]
            if (set(switch_counts) != required or any(type(v) is not int or v < 0 for v in switch_counts.values())
                    or type(value) is not int or value != sum(switch_counts.values())):
                raise ValueError("网络 active snapshot 的 roster/计数不一致")
            counts.append(value)
        series.append(dict(interval_id=interval, monotonic_ns=event["monotonic_ns"],
                           complete=complete, active_openflow_flows=value if complete else None,
                           switch_counts=data["switch_counts"]))
    return dict(peak=max(counts) if counts else None, mean=statistics.mean(counts) if counts else None,
                sample_count=len(counts), series=series)


def timing_metrics(traffic_start_ns: int, alert: Optional[dict], barrier: Optional[dict]) -> dict:
    """用runner的traffic_start_ns和controller的alert/barrier事件dict返回两个ms指标。

    T5-12/13：检测=(ALERT-start)/1e6，响应=(Barrier-ALERT)/1e6，先整数相减。
    缺事件/错关联/负时间抛ValueError，无I/O，不用Flow_Mod发送时刻替代。
    """
    if alert is None or barrier is None:
        raise ValueError("缺少 ALERT 或 Barrier Reply，性能计时不完整")
    if (alert["type"] != "ALERT" or barrier["type"] != "BARRIER_CONFIRMED"
            or alert["run_id"] != barrier["run_id"] or not alert.get("event_id")
            or alert["event_id"] != barrier["event_id"] or alert["data"]["cookie"] != barrier["data"]["cookie"]):
        raise ValueError("计时事件的 run/event/cookie 不一致")
    detected, confirmed = alert["monotonic_ns"], barrier["monotonic_ns"]
    if any(type(value) is not int or value < 0 for value in (traffic_start_ns, detected, confirmed)):
        raise ValueError("计时必须为非负整数 monotonic_ns")
    if not traffic_start_ns <= detected <= confirmed:
        raise ValueError("计时事件顺序无效")
    return dict(intrusion_detection_time_ms=(detected-traffic_start_ns)/1_000_000,
                mitigation_response_time_ms=(confirmed-detected)/1_000_000)


@dataclass
class RunResult:
    """每次尝试均保留一行；未测得值为 None，错误与 cleanup_errors 不互相覆盖。"""

    run_id: str
    run_index: int
    run_directory: str
    status: str = "INCOMPLETE"
    average_rtt_ms: Optional[float] = None
    active_openflow_flows: Optional[int] = None
    mean_active_openflow_flows: Optional[float] = None
    intrusion_detection_time_ms: Optional[float] = None
    mitigation_response_time_ms: Optional[float] = None
    rtt_sample_count: int = 0
    rtt_failed_probes: int = 0
    active_snapshot_count: int = 0
    error: str = ""
    cleanup_errors: list = field(default_factory=list)


def performance_summary(records: list, evaluation_id: str) -> list:
    """将 RunResult 列表与 evaluation_id 转为四项汇总行，无文件副作用。

    只有五个独立完整 run 才发布课程均值/样本标准差；失败/缺值保留空结果。
    """
    complete = [row for row in records if row.status == "COMPLETE" and not row.cleanup_errors
                and all(getattr(row, metric) is not None and isinstance(getattr(row, metric), (int,float))
                        and not isinstance(getattr(row, metric),bool) and math.isfinite(getattr(row, metric))
                        and getattr(row, metric) >= 0 for metric in METRICS)]
    valid = (len(records) == len(complete) == 5 and len({row.run_id for row in records}) == 5
             and len({row.run_directory for row in records}) == 5 and {row.run_index for row in records} == set(range(1,6)))
    result = []
    for metric,(unit,definition) in METRICS.items():
        values = [getattr(row,metric) for row in complete]
        result.append(dict(evaluation_id=evaluation_id, metric=metric, unit=unit,
                           mean=statistics.mean(values) if valid else None,
                           sample_standard_deviation=statistics.stdev(values) if valid else None,
                           measurement_definition=definition, required_runs=5, recorded_runs=len(records),
                           complete_runs=len(complete), valid_five_run_evaluation="true" if valid else "false"))
    return result


def collect_results(records: list, directory: Path, evaluation_id: str) -> list:
    """将 records/evaluation_id 追加到 directory 的两份 CSV，返回四项汇总行。

    实际失败不省略、不代入零；目录按需创建，schema/尾行或文件错误原样传播。
    """
    rows = []
    for record in records:
        value = asdict(record)
        value["evaluation_id"] = evaluation_id
        value["cleanup_errors"] = json.dumps(record.cleanup_errors,ensure_ascii=False)
        rows.append(value)
    summary = performance_summary(records,evaluation_id)
    append_csv(Path(directory)/"performance_runs.csv",RUN_COLUMNS,rows)
    append_csv(Path(directory)/"performance_summary.csv",SUMMARY_COLUMNS,summary)
    return summary


@dataclass
class SystemResources:
    """本run唯一资源拥有者；部分启动也能尽力清理，不按进程名全局杀任务。

    jobs保存(name, TrafficJob)，其余句柄分别归本run；next_source_port为下次预留起点，
    cleanup_errors独立保留次要错误，cleaned保证外层多次finally不会重复销毁资源。
    """

    context: RuntimeContext
    controller: Any = None
    network: Any = None
    server: Any = None
    controller_log: Any = None
    jobs: list = field(default_factory=list)
    cleanup_errors: list = field(default_factory=list)
    cleaned: bool = False
    next_source_port: int = config.TRAFFIC_SETTINGS.first_source_port


def create_run(parent: Path, name: str, settings: config.ExperimentConfig, evaluation_id: str) -> SystemResources:
    """在 parent/name 写 settings/evaluation_id manifest，返回空资源拥有者。

    创建全新 run UUID；存在同名目录或 I/O 错误传播，绝不重用旧状态/记录或启动进程。
    """
    directory = Path(parent)/name
    directory.mkdir(exist_ok=False)
    context = RuntimeContext(str(uuid.uuid4()),directory,settings,"experiment",evaluation_id)
    context.manifest()
    return SystemResources(context)


def _status(system: SystemResources) -> Optional[dict]:
    """只接受本 run/PID 的新鲜 controller 状态，旧/缺状态不可表示 readiness。"""
    status = read_json(system.context.directory/"controller_status.json")
    if status is None:
        return None
    if (status.get("schema_version") != 1 or status.get("run_id") != system.context.run_id
            or system.controller is None or status.get("pid") != system.controller.pid):
        raise ValueError("controller status 的 run/PID 不匹配")
    recorded = status.get("monotonic_ns")
    if type(recorded) is not int or recorded < 0:
        raise ValueError("controller status clock 无效")
    freshness = max(1.0,2*system.context.settings.poll_interval_s+config.MONITORING_SETTINGS.reply_timeout_s+0.5)
    age = time.monotonic_ns()-recorded
    if age < 0 or age > freshness*1_000_000_000:
        return None
    return status


def _wait(system: SystemResources, predicate: Any, description: str, timeout: Optional[float] = None) -> Any:
    """健康检查加有界等待；进程死亡立即失败，不以 sleep/日志字符串推断就绪。"""
    limit = system.context.settings.startup_timeout_s if timeout is None else timeout
    deadline = time.monotonic_ns()+int(limit*1_000_000_000)
    while True:
        if system.controller is None or system.controller.poll() is not None:
            raise RuntimeError(f"Ryu 进程未运行: {description}")
        value = predicate()
        if value:
            return value
        if time.monotonic_ns() >= deadline:
            raise TimeoutError(f"等待超时: {description}")
        time.sleep(system.context.settings.event_poll_s)


def _ready(system: SystemResources) -> bool:
    """监听、完整 DPID roster 和实际完整监控周期全部满足，才允许测量流量。"""
    status = _status(system)
    required = {switch.dpid for switch in config.NETWORK_CONFIG.switches}
    completed = status.get("last_complete_monotonic_ns") if status else None
    freshness_ns = int(max(1.0,2*system.context.settings.poll_interval_s+config.MONITORING_SETTINGS.reply_timeout_s+0.5)*1e9)
    return bool(status and status.get("started") and status.get("listening")
                and set(status.get("connected_dpids",())) == required and status.get("monitoring_active")
                and status.get("monitoring_status") == "RUNNING" and status.get("last_complete_interval") is not None
                and type(completed) is int and 0 <= time.monotonic_ns()-completed <= freshness_ns)


def _verify_nodes(system: SystemResources) -> None:
    """检查实际 h1-h8/IP/MAC/交换机 DPID，不重建拓扑或重新实现其生命周期。"""
    net = system.network
    if {host.name for host in net.hosts} != {host.name for host in config.NETWORK_CONFIG.hosts}:
        raise RuntimeError("实际主机 roster 不符")
    for host in config.NETWORK_CONFIG.hosts:
        actual = net.get(host.name)
        if actual.IP() != config.host_ip(host.name) or actual.MAC().lower() != host.mac:
            raise RuntimeError(f"实际主机配置不符: {host.name}")
    if {node.name:int(str(node.dpid),16) for node in net.switches} != {node.name:int(node.dpid,16) for node in config.NETWORK_CONFIG.switches}:
        raise RuntimeError("实际交换机 DPID 配置不符")


def start_system(system: SystemResources) -> SystemResources:
    """启动拥有的 Ryu、现有 Mininet 和 h7服务，等待机器状态/实际 listen/完整监控。

    部分失败时 cleanup 后原异常原样传播；不安装依赖、不改系统服务。
    system为create_run创建的拥有者，返回同一SystemResources；会启动子进程/网络/服务，
    依赖/就绪/超时/I/O错误传播，全部资源归本run清理（T5-01）。
    """
    LOGGER.info("starting run %s",system.context.run_id)
    try:
        _ensure_course_environment()
        executable = shutil.which("ryu-manager")
        if executable is None:
            raise RuntimeError("课程环境未找到已有 ryu-manager，不自动安装")
        if listener_is_ready():
            raise RuntimeError("控制器端口已被占用，不能覆盖现有服务")
        system.controller_log = (system.context.directory/"controller.log").open("w",encoding="utf-8")
        endpoint = config.NETWORK_CONFIG.controller
        env = dict(os.environ,NETGUARDIAN_RUN_ID=system.context.run_id,NETGUARDIAN_RUN_DIR=str(system.context.directory.resolve()))
        system.controller = subprocess.Popen([executable,"--ofp-listen-host",endpoint.ip,"--ofp-tcp-listen-port",str(endpoint.port),
                                              str(Path(__file__).resolve().parent/"controller.py")],
                                             cwd=Path(__file__).resolve().parent,env=env,stdout=system.controller_log,
                                             stderr=subprocess.STDOUT,shell=False)
        def listening() -> bool:
            """只读 controller 自己的 started/listening 状态，尚不要求交换机先连接。"""
            status = _status(system)
            return bool(status and status.get("started") and status.get("listening"))
        _wait(system,listening,"Ryu application/listener")
        system.network = topology.build_network()
        topology.start_network(system.network)
        _verify_nodes(system)
        _wait(system,lambda:_ready(system),"s1-s3 and monitoring ready")
        system.server = tcp_server.start_server(system.network.get(config.PROTECTED_SERVER_HOST),system.context.settings.port)
        system.context.emit("SYSTEM_READY",{})
        return system
    except BaseException:
        cleanup(system)
        raise


def _stop_controller(process: Any) -> None:
    """SIGINT 触发 Ryu manager 的有序 close；超时才 SIGTERM/kill，不影响其他进程。"""
    if process.poll() is not None:
        return
    for action in (lambda:process.send_signal(signal.SIGINT),process.terminate,process.kill):
        action()
        try:
            process.wait(timeout=config.SERVER_SETTINGS.shutdown_timeout_s)
            return
        except subprocess.TimeoutExpired:
            continue
    raise TimeoutError("Ryu 进程强制终止后仍未退出")


def _stop_monitoring(system: SystemResources) -> None:
    """控制文件请求停止并等待同 command ID 的机器 ACK，再允许拆除网络。"""
    if system.controller is None or system.controller.poll() is not None:
        return
    current = _status(system)
    if current and current.get("monitoring_status") == "ERROR":
        raise RuntimeError("monitoring 已报告 ERROR，不能把停止失败算作成功清理")
    if current and not current.get("monitoring_active") and current.get("monitoring_status") == "STOPPED":
        return  # 已经以本 run/PID 的状态确认停止，不等待一个死协程再读取新命令。
    command = system.context.request_stop_monitoring()
    def stopped() -> bool:
        """状态 ACK 既要 command匹配，也要真实 polling 已停。"""
        status = _status(system)
        if status and status.get("monitoring_status") == "ERROR":
            raise RuntimeError("monitoring 在停止期间报告 ERROR")
        return bool(status and status.get("control_ack") == command and not status.get("monitoring_active")
                    and status.get("monitoring_status") == "STOPPED")
    _wait(system,stopped,"monitoring stop acknowledgement",min(system.context.settings.startup_timeout_s,
          system.context.settings.poll_interval_s+config.MONITORING_SETTINGS.reply_timeout_s+config.SERVER_SETTINGS.shutdown_timeout_s))


def cleanup(system: SystemResources) -> list:
    """traffic -> server -> monitoring -> Mininet -> Ryu -> logs，所有步骤尽力且只尝试一次。

    返回次要错误列表并记录日志，不覆盖启动/测量原始异常；不调用全局 mn -c/pkill。
    """
    if system.cleaned:
        return system.cleanup_errors
    system.cleaned = True
    def stop_job(name: str, job: Any) -> None:
        """失败退出也保存已实际完成的 worker 结果，不丢弃中断前的原始尝试记录。"""
        result = job.stop()
        if result is not None:
            _save_traffic(system,name,result)
    steps = [("traffic",lambda name=name,job=job:stop_job(name,job)) for name,job in reversed(system.jobs)]
    if system.server is not None:
        steps.append(("server",lambda:tcp_server.stop_server(system.server)))
    if system.controller is not None:
        steps.append(("monitoring",lambda:_stop_monitoring(system)))
    if system.network is not None:
        steps.append(("network",lambda:topology.stop_network(system.network)))
    if system.controller is not None:
        steps.append(("controller",lambda:_stop_controller(system.controller)))
    if system.controller_log is not None:
        steps.append(("logs",system.controller_log.close))
    for name,action in steps:
        try:
            action()
        except BaseException as error:
            system.cleanup_errors.append(f"{name}: {type(error).__name__}: {error}")
            LOGGER.exception("cleanup failed: %s",name)
    return system.cleanup_errors


def _ensure_course_environment() -> None:
    """真实入口必须为 Linux/root；Windows import/help/替身测试不启动 Ryu/Mininet。"""
    if sys.platform != "linux" or not hasattr(os,"geteuid") or os.geteuid() != 0:
        raise RuntimeError("真实实验必须在课程 Ubuntu 使用 sudo/python3 执行；不自动配置环境")


def _events(system: SystemResources) -> list:
    """只读本 run 的 controller journal，完整坏行/混 run 是错误而非可忽略测量。"""
    events = read_events(system.context.directory/"controller_events.jsonl",system.context.run_id)
    now = time.monotonic_ns()
    if any(event["monotonic_ns"] > now for event in events):
        raise ValueError("controller event 不属于当前共享 monotonic clock")
    return events


def _launch(system: SystemResources, name: str, mode: str, source: str, destination: str,
            rate: float, duration: float, count: Optional[int] = None) -> tuple:
    """使用既有异步 namespace 接口；runner 紧邻 launch 捕获高流量起点整数 ns。

    所有任务归 system，后续高/低/探测任务使用预留区间末端，避免同 run 源端口重用。
    """
    if not _ready(system):
        raise RuntimeError("控制器/交换机/监控未就绪，拒绝启动测量流量")
    settings = system.context.settings
    first_port = system.next_source_port if mode == "high-rate-tcp" else None
    source_host = system.network.get(source)
    started_ns = time.monotonic_ns()
    job = traffic_generator.start_traffic(source_host,mode,destination,rate,duration,settings.port,
                                          settings.payload_size,count,first_port)
    system.jobs.append((name,job))
    if job.reserved_until is not None:
        system.next_source_port = job.reserved_until
    system.context.emit("TRAFFIC_START",dict(name=name,mode=mode,source=source,destination=destination,
                        rate=rate,duration_s=duration,source_port_start=first_port,
                        host_dispatch_monotonic_ns=job.launched_monotonic_ns),monotonic_ns=started_ns)
    return job,started_ns


def _save_traffic(system: SystemResources, name: str, result: traffic_generator.TrafficResult) -> None:
    """保留真实 worker 汇总和 stdout/逐连接记录，不把计划参数写成实际测量。"""
    write_json(system.context.directory/(name+"_traffic.json"),asdict(result))


def _traffic(system: SystemResources, name: str, mode: str, source: str, destination: str,
             rate: float, duration: float, count: Optional[int] = None) -> traffic_generator.TrafficResult:
    """同步使用同一个异步接口并保存原始结果，清理仍归 system.jobs。"""
    job,_ = _launch(system,name,mode,source,destination,rate,duration,count)
    result = job.wait()
    _save_traffic(system,name,result)
    return result


def _ping(system: SystemResources, source: str, destination: str, allowed: bool, name: str) -> traffic_generator.TrafficResult:
    """实际 ICMP 策略探测；允许须成功，拒绝须确有发送且0回复，网络错误不可算策略成功。"""
    settings = system.context.settings
    result = _traffic(system,name,"icmp",source,destination,settings.icmp_rate_pps,settings.rtt_duration_s,3)
    passed = result.attempts > 0 and not result.errors and (result.packets_received > 0 if allowed else result.packets_received == 0)
    system.context.emit("POLICY_PROBE",dict(name=name,source=source,destination=destination,
                        expected_allowed=allowed,passed=passed,attempts=result.attempts,replies=result.packets_received))
    if not passed:
        raise RuntimeError(f"策略探测失败: {source}->{destination}")
    return result


def _require_tcp(result: traffic_generator.TrafficResult, description: str) -> None:
    """成功连接和应用响应均是实际 worker 观测；只有 connect 数不算完成服务验证。"""
    if result.successful_connections < 1 or result.messages_sent < 1 or result.errors:
        raise RuntimeError(f"TCP 服务/响应验证失败: {description}")


def _monitoring_evidence(system: SystemResources) -> bool:
    """等待原模块生成真实 flow/port CSV 及正的完整网络快照，不复制其统计分类逻辑。"""
    for filename,columns in (("flow_stats.csv",monitoring.FLOW_COLUMNS),("port_stats.csv",monitoring.PORT_COLUMNS)):
        path = system.context.directory/filename
        if not path.exists():
            return False
        # 写盘可能正在追加，仅接纳已换行的完整行；header 要与生产 schema 完全一致。
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines(keepends=True)
        complete = "".join(line for line in lines if line.endswith("\n"))
        if not complete:
            return False
        import io
        import csv
        reader = csv.DictReader(io.StringIO(complete))
        if reader.fieldnames != list(columns):
            raise ValueError("监控 CSV header 不一致")
        rows = list(reader)
        if any(row["run_id"] != system.context.run_id for row in rows):
            raise ValueError("监控 CSV 混入其他 run")
        if not rows:
            return False
    snapshots = [event for event in _events(system) if event["type"] == "MONITORING_SNAPSHOT"
                 and event["data"]["complete"] and event["data"]["active_openflow_flows"] > 0]
    return bool(snapshots)


def _mitigation_rule_observed(system: SystemResources, alert: dict) -> bool:
    """用真实Flow Statistics CSV核对已安装cookie/优先级/IPv4-TCP匹配，而不是只看发送日志。"""
    path = system.context.directory/"flow_stats.csv"
    if not path.exists():
        return False
    import csv
    import io
    text = path.read_text(encoding="utf-8")
    complete = "".join(line for line in text.splitlines(keepends=True) if line.endswith("\n"))
    if not complete:
        return False
    reader = csv.DictReader(io.StringIO(complete))
    if reader.fieldnames != list(monitoring.FLOW_COLUMNS):
        raise ValueError("Flow Statistics schema 不匹配")
    expected = dict(eth_type=2048,ip_proto=config.IDS_SETTINGS.target_protocol,
                    ipv4_src=config.host_ip(config.IDS_SETTINGS.target_source_host),
                    ipv4_dst=config.host_ip(config.IDS_SETTINGS.target_destination_host))
    for row in reader:
        if row["run_id"] != system.context.run_id:
            raise ValueError("Flow Statistics 混 run")
        if (row["cookie"] == alert["data"]["cookie"] and row["switch_id"] == alert["data"]["ingress_dpid"]
                and int(row["priority"]) == config.MITIGATION_PRIORITY and int(row["idle_timeout_s"]) == config.DYNAMIC_IDLE_TIMEOUT
                and json.loads(row["match"]) == expected):
            return True
    return False


def _verify_mac_learning(system: SystemResources) -> bool:
    """从控制器机器状态验证实际学习表；接入位置复用现有 ingress_location 配置解析。"""
    status = _status(system)
    if status is None:
        return False
    for name in ("h1",config.PROTECTED_SERVER_HOST):
        dpid,port = ingress_location(name)
        host = next(host for host in config.NETWORK_CONFIG.hosts if host.name == name)
        if status.get("mac_to_port",{}).get(f"{dpid:016x}",{}).get(host.mac) != port:
            return False
    return True


def _await_attack_events(system: SystemResources, started_ns: int) -> tuple:
    """按本 run/目标/launch 后时间寻找 ALERT，并等同 event/cookie Barrier，不用 Flow_Mod 代替。"""
    source,destination = config.host_ip(config.IDS_SETTINGS.target_source_host),config.host_ip(config.IDS_SETTINGS.target_destination_host)
    def alert_ready() -> Optional[dict]:
        """旧低速/其他目标事件不能误配到当前高速任务。"""
        return next((event for event in _events(system) if event["type"] == "ALERT" and event["monotonic_ns"] >= started_ns
                     and event["data"].get("source_ip") == source and event["data"].get("destination_ip") == destination),None)
    alert = _wait(system,alert_ready,"high-rate security alert")
    if alert["data"]["measured_new_flow_rate"] <= alert["data"]["threshold_new_flows_per_s"]:
        raise ValueError("ALERT 没有严格超过记录阈值")
    def barrier_ready() -> Optional[dict]:
        """同连接事件 cookie 关联来自控制器，缺 Barrier 不生成时间替代值。"""
        events = _events(system)
        if any(event["event_id"] == alert["event_id"] and event["type"] in ("FAILED","DISCONNECTED","BARRIER_ERROR","INSTALL_UNCONFIRMED") for event in events):
            raise RuntimeError("缓解安装失败或未确认")
        return next((event for event in events if event["type"] == "BARRIER_CONFIRMED" and event["event_id"] == alert["event_id"]
                     and event["data"]["cookie"] == alert["data"]["cookie"]),None)
    barrier = _wait(system,barrier_ready,"same-event Barrier Reply")
    system.context.emit("ALERT_ASSOCIATED",dict(alert_event_id=alert["event_id"],cookie=alert["data"]["cookie"],
                        traffic_start_monotonic_ns=started_ns))
    timing_metrics(started_ns,alert,barrier)
    return alert,barrier


def _high_rate(system: SystemResources) -> tuple:
    """启动可停止高速任务，取得关联告警/Barrier 后立刻停止异常流量并保存真实结果。"""
    settings = system.context.settings
    job,started_ns = _launch(system,"high","high-rate-tcp",config.IDS_SETTINGS.target_source_host,
                             config.PROTECTED_SERVER_HOST,settings.high_rate_per_s,settings.high_duration_s)
    alert,barrier = _await_attack_events(system,started_ns)
    result = job.stop()
    if result is None or result.attempts < 1:
        raise RuntimeError("高速任务没有可用的实际尝试结果")
    _save_traffic(system,"high",result)
    return started_ns,alert,barrier


def verify_functionality(system: SystemResources) -> dict:
    """在已启动 system 上运行一次功能验证，返回实际检查项/关联事件 dict。

    使用主机流量、控制器状态及 CSV，不用 pingall；验证/I/O 异常传播，由外层清理。
    """
    settings = system.context.settings
    checks = []
    _verify_nodes(system)
    if not _ready(system):
        raise RuntimeError("完整功能流程的 runtime 未就绪")
    checks.append("topology/controller/monitoring_ready")
    for source,destination,allowed,name in (("h1","h7",True,"authorized_h1"),("h3","h7",True,"authorized_h3"),
                                            ("h6","h7",False,"guest_denied"),("h6","h1",True,"guest_nonprotected")):
        _ping(system,source,destination,allowed,name)
    checks.append("icmp_and_enterprise_policy")
    _wait(system,lambda:_verify_mac_learning(system),"MAC learning state")
    checks.append("mac_learning")
    result = _traffic(system,"normal","tcp","h1","h7",settings.normal_rate_pps,settings.normal_duration_s)
    _require_tcp(result,"normal h1->h7")
    checks.append("normal_tcp_server_response")
    _wait(system,lambda:_monitoring_evidence(system),"flow/port CSV and active entries")
    checks.append("flow_port_csv")
    low_start = time.monotonic_ns()
    result = _traffic(system,"low","high-rate-tcp","h8","h7",settings.low_rate_per_s,settings.low_duration_s)
    _require_tcp(result,"low-rate h8")
    # 等最后一个低速候选窗口及统计宽限发布，不能只在生成器退出瞬间检查无告警。
    quiet_end = time.monotonic_ns()+int((settings.ids_interval_s+settings.poll_interval_s+
                                        min(config.MONITORING_SETTINGS.reply_timeout_s,settings.poll_interval_s/2))*1e9)
    def low_settled() -> bool:
        """保持健康检查且确认整个低速观察期没有新 ALERT。"""
        if any(event["type"] == "ALERT" and event["monotonic_ns"] >= low_start for event in _events(system)):
            raise RuntimeError("低速流量触发了告警")
        return time.monotonic_ns() >= quiet_end
    _wait(system,low_settled,"low-rate no-alert settlement",settings.startup_timeout_s+settings.ids_interval_s)
    checks.append("low_rate_no_alert")
    _,alert,barrier = _high_rate(system)
    _wait(system,lambda:_mitigation_rule_observed(system,alert),"installed scoped DROP in Flow Statistics")
    checks.append("high_rate_alert_and_barrier")
    def removed() -> Optional[dict]:
        """恢复演示要求实际 FlowRemoved，ABSENT 观察不能冒充超时事件。"""
        return next((event for event in _events(system) if event["type"] == "REMOVED" and event["event_id"] == alert["event_id"]),None)
    if removed() is not None:
        raise RuntimeError("缓解在阻断/合法连续性探测前已移除，验证不完整")
    blocked = _traffic(system,"blocked_probe","high-rate-tcp","h8","h7",1,settings.probe_duration_s)
    # 本地bind/建socket失败不等于交换机阻断；要求每次记录确实进入connect且没有连接成功。
    attempted = bool(blocked.records) and all(row.get("connect_attempted") is True and row.get("connected") is False
                                            for row in blocked.records)
    if blocked.attempts < 1 or not attempted or blocked.successful_connections != 0 or removed() is not None:
        raise RuntimeError("h8 TCP 阻断未被有效观察")
    system.context.emit("BLOCK_PROBE",dict(alert_event_id=alert["event_id"],attempts=blocked.attempts,connected=blocked.successful_connections))
    legitimate = _traffic(system,"legitimate_during_drop","tcp","h1","h7",settings.normal_rate_pps,settings.normal_duration_s)
    _require_tcp(legitimate,"legitimate traffic during mitigation")
    if removed() is not None:
        raise RuntimeError("合法流量验证未处于缓解活动期")
    checks.append("h8_blocked_legitimate_continues")
    _wait(system,removed,"actual mitigation FlowRemoved",config.IDS_SETTINGS.mitigation_hard_timeout_s+settings.startup_timeout_s)
    recovered = _traffic(system,"recovery","high-rate-tcp","h8","h7",settings.low_rate_per_s,settings.probe_duration_s)
    _require_tcp(recovered,"h8 recovery after expiry")
    checks.append("recovery_after_timeout")
    return dict(run_id=system.context.run_id,status="COMPLETE",checks=checks,alert_event_id=alert["event_id"],
                barrier_monotonic_ns=barrier["monotonic_ns"])


def evaluate_run(system: SystemResources, result: RunResult) -> None:
    """在已启动 system 测 h1 RTT/高流量事件，更新传入 result，返回 None。

    写原始 worker/RTT 文件；测量/I/O 异常传播，不重复完整功能演示。
    active scalar 在清理后从完整 journal 计算，以保留整个 run 的监控时序。
    """
    settings = system.context.settings
    ping = _traffic(system,"rtt","icmp","h1","h7",settings.icmp_rate_pps,settings.rtt_duration_s,settings.rtt_samples)
    output = "\n".join(record.get("stdout","") for record in ping.records)
    rtt = parse_rtt(output)
    result.rtt_sample_count, result.rtt_failed_probes = len(rtt.samples_ms),rtt.failed_probes
    append_csv(system.context.directory/"rtt_samples.csv",("run_id","sample_index","rtt_ms"),
               [dict(run_id=system.context.run_id,sample_index=index,rtt_ms=value) for index,value in enumerate(rtt.samples_ms,1)])
    if len(rtt.samples_ms) < 2 or rtt.unmeasured_replies or ping.errors:
        raise RuntimeError("正常 RTT 成功精确样本不足/无法解析或 worker 出错")
    result.average_rtt_ms = rtt.mean_ms
    start,alert,barrier = _high_rate(system)
    for name,value in timing_metrics(start,alert,barrier).items():
        setattr(result,name,value)
    _wait(system,lambda:any(event["type"] == "MONITORING_SNAPSHOT" and event["monotonic_ns"] >= barrier["monotonic_ns"]
                           and event["data"]["complete"] for event in _events(system)),"post-Barrier complete flow snapshot")


def _execute_run(system: SystemResources, run_index: int, functional: bool = False) -> RunResult:
    """外层结果边界：任何失败保留该 run，finally 清理，次要清理错误不覆盖原错误。"""
    result = RunResult(system.context.run_id,run_index,str(system.context.directory))
    try:
        start_system(system)
        if functional:
            report = verify_functionality(system)
            write_json(system.context.directory/"functional_result.json",report)
        else:
            evaluate_run(system,result)
        result.status = "COMPLETE"
    except BaseException as error:
        result.status, result.error = "FAILED",f"{type(error).__name__}: {error}"
        LOGGER.exception("run failed: %s",system.context.run_id)
    finally:
        result.cleanup_errors = list(cleanup(system))
    if result.cleanup_errors:
        result.status = "FAILED"
    if not functional:
        try:
            active = active_flow_metrics(_events(system))
            result.active_openflow_flows, result.mean_active_openflow_flows = active["peak"],active["mean"]
            result.active_snapshot_count = active["sample_count"]
            write_json(system.context.directory/"active_flow_series.json",dict(run_id=result.run_id,**active))
            if active["peak"] is None and result.status == "COMPLETE":
                result.status, result.error = "INCOMPLETE","缺少完整 s1-s3 active snapshot"
        except Exception as error:
            if not result.error:
                result.error = f"{type(error).__name__}: {error}"
            result.status = "FAILED"
    write_json(system.context.directory/"run_result.json",asdict(result))
    return result


def run_evaluation(mode: str, settings: config.ExperimentConfig, results_directory: Path) -> dict:
    """按 mode/settings 在 results_directory 创建隔离运行并返回最终报告 dict。

    functional 一次、performance 每次重启；all 先功能再默认五次独立性能运行。
    失败/未运行也保留行；任何五次缺项不发布均值。测试显式给 temporary directory。
    运行错误存入记录，非法 mode/输出 I/O 错误传播；拥有的进程均经 cleanup 回收。
    """
    if mode not in ("functional","performance","all"):
        raise ValueError("无效实验 mode")
    evaluation_id = str(uuid.uuid4())
    session = Path(results_directory)/"runtime"/evaluation_id
    session.mkdir(parents=True,exist_ok=False)
    functional_result = None
    if mode in ("functional","all"):
        functional_result = _execute_run(create_run(session,"functional",settings,evaluation_id),0,True)
    records = []
    blocked = functional_result is not None and functional_result.status != "COMPLETE"
    if mode in ("performance","all"):
        for index in range(1,settings.runs+1):
            system = create_run(session,f"run_{index:02d}",settings,evaluation_id)
            if blocked:
                record = RunResult(system.context.run_id,index,str(system.context.directory),"NOT_RUN",error="前置功能失败/中断，未宣称运行")
                write_json(system.context.directory/"run_result.json",asdict(record))
            else:
                record = _execute_run(system,index)
                blocked = record.error.startswith(("KeyboardInterrupt:","SystemExit:"))
            records.append(record)
    summary = collect_results(records,Path(results_directory)/"task5",evaluation_id) if records else []
    valid = bool(summary and all(row["valid_five_run_evaluation"] == "true" for row in summary))
    complete = valid if records else functional_result is not None and functional_result.status == "COMPLETE"
    report = dict(evaluation_id=evaluation_id,session_directory=str(session),mode=mode,
                  status="COMPLETE" if complete else "INCOMPLETE",valid_five_run_evaluation=valid,
                  functional=asdict(functional_result) if functional_result is not None else None,
                  runs=[asdict(record) for record in records],summary=summary)
    write_json(session/"evaluation_result.json",report)
    return report


def main(argv: Optional[list] = None) -> None:
    """解析可选argv（None读取命令行）并运行指定模式，成功返回None（T5-01..14）。

    先校验参数/Ubuntu/root/输出范围；argparse错误SystemExit2，评价不完整SystemExit1，
    输出I/O错误传播。真实入口启动拥有资源并写结果，import/--help无运行副作用。
    """
    parser = argparse.ArgumentParser(description="Task 5 NetGuardian integration; real runs require course Ubuntu/root")
    parser.add_argument("--mode",choices=("functional","performance","all"),required=True)
    parser.add_argument("--runs",type=int,default=config.EXPERIMENT_SETTINGS.runs)
    parser.add_argument("--startup-timeout",type=float,default=config.EXPERIMENT_SETTINGS.startup_timeout_s)
    parser.add_argument("--monitoring-interval",type=float,default=config.EXPERIMENT_SETTINGS.ids_interval_s,help="IDS fixed window seconds")
    parser.add_argument("--poll-interval",type=float,default=config.EXPERIMENT_SETTINGS.poll_interval_s,help="OpenFlow statistics poll seconds")
    parser.add_argument("--results-dir",type=Path,default=Path(__file__).resolve().parent/config.MONITORING_SETTINGS.results_directory)
    parser.add_argument("--high-rate",type=float,default=config.EXPERIMENT_SETTINGS.high_rate_per_s)
    parser.add_argument("--low-rate",type=float,default=config.EXPERIMENT_SETTINGS.low_rate_per_s)
    parser.add_argument("--traffic-duration",type=float,default=config.EXPERIMENT_SETTINGS.high_duration_s)
    parser.add_argument("--normal-rate",type=float,default=config.EXPERIMENT_SETTINGS.normal_rate_pps)
    parser.add_argument("--port",type=int,default=config.EXPERIMENT_SETTINGS.port)
    parser.add_argument("--payload-size",type=int,default=config.EXPERIMENT_SETTINGS.payload_size)
    parser.add_argument("--rtt-samples",type=int,default=config.EXPERIMENT_SETTINGS.rtt_samples)
    options = parser.parse_args(argv)
    try:
        settings = replace(config.EXPERIMENT_SETTINGS,runs=options.runs,startup_timeout_s=options.startup_timeout,
                           ids_interval_s=options.monitoring_interval,poll_interval_s=options.poll_interval,
                           high_rate_per_s=options.high_rate,low_rate_per_s=options.low_rate,
                           high_duration_s=options.traffic_duration,normal_rate_pps=options.normal_rate,
                           port=options.port,payload_size=options.payload_size,rtt_samples=options.rtt_samples)
        traffic_generator.validate_parameters("high-rate-tcp","h8","h7",settings.high_rate_per_s,settings.high_duration_s,settings.port,settings.payload_size)
        root = (Path(__file__).resolve().parent/config.MONITORING_SETTINGS.results_directory).resolve()
        options.results_dir.resolve().relative_to(root)
        _ensure_course_environment()
    except (ValueError,RuntimeError) as error:
        parser.error(str(error))
    logging.basicConfig(level=logging.INFO,format="%(asctime)s %(levelname)s %(message)s")
    report = run_evaluation(options.mode,settings,options.results_dir.resolve())
    print(json.dumps(dict(status=report["status"],evaluation_id=report["evaluation_id"],session_directory=report["session_directory"],
                          valid_five_run_evaluation=report["valid_five_run_evaluation"]),ensure_ascii=False))
    if report["status"] != "COMPLETE":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
