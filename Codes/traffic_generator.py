"""Task 3 的 ICMP、持久 TCP 与不同五元组 TCP（PDF pp.3-4，T3-02..05）。

父进程仅用 Mininet Host.popen(argv, shell=False) 在源主机 namespace 启动本文件。
子进程使用 ping/标准库 socket；导入不启动网络。普通 TCP 以MSS内单帧控制目标
数据段节奏，以Linux TCP_INFO独立记录实际段率；消息/控制段/连接率分别记录。
TCP_NODELAY不等于包数保证，内核段数也不等于NIC线上抓包；原生验证仍待Ubuntu。
高速模式的 rate 单位明确为 connections/s，不以持久连接重复写入冒充新五元组。
"""

import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import logging
import math
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Optional

if __package__:
    from . import config
else:
    import config


LOGGER = logging.getLogger(__name__)

# Linux UAPI tcp_info v4.6+稳定前缀：8字节头、24*u32、4*u64、6*u32，共160字节。
# 仅Linux native endian读取固定u32；短旧内核结构拒绝，不猜测data计数或退回消息计数。
TCP_INFO_SIZE = 160
TCP_INFO_MSS_OFFSET = 16
TCP_INFO_TOTAL_OFFSET = 136
TCP_INFO_DATA_OFFSET = 156


def _parse_tcp_info(raw: bytes) -> dict:
    """纯解析Linux tcp_info前160字节，返回snd_mss/data_segs_out/segs_out整数dict。

    T3-04：布局依据Linux v4.6 UAPI，后续字段忽略；短结构或异常字段抛ValueError。
    计数是每socket内核发送段数（含数据重传），不是应用消息或物理NIC抓包，无I/O。
    """
    if not isinstance(raw, bytes) or len(raw) < TCP_INFO_SIZE:
        raise ValueError("TCP_INFO缺少v4.6+ data_segs_out前缀（至少160字节）")
    mss, data, total = (struct.unpack_from("=I",raw,offset)[0] for offset in
                        (TCP_INFO_MSS_OFFSET,TCP_INFO_DATA_OFFSET,TCP_INFO_TOTAL_OFFSET))
    if not 2 <= mss <= 65535 or data > total:
        raise ValueError("TCP_INFO MSS/段计数不一致，不能认作有效测量")
    return dict(send_mss_bytes=mss,data_segments=data,total_segments=total)


def _read_tcp_info(client: Any) -> dict:
    """只读已有Linux TCP socket的TCP_INFO，返回归一化快照；不打开额外socket/线程。

    非Linux/无常量抛OSError；getsockopt错误或布局ValueError由worker记录为不可用。
    不修改网络设置，且不会把全连接总段数当作data-only包数（T3-04）。
    """
    if sys.platform != "linux" or not hasattr(socket,"TCP_INFO"):
        raise OSError("Linux TCP_INFO不可用；实际段率未验证")
    return _parse_tcp_info(client.getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,TCP_INFO_SIZE))


def _tcp_rate_summary(target: float, messages: int, elapsed: float,
                      first: Optional[dict], last: Optional[dict], error: str = "") -> dict:
    """用同socket首末内核计数和monotonic窗口计算段率/偏差，返回结果字段dict，无I/O。

    T3-04：data_delta/elapsed与messages/elapsed独立；纯ACK等只进入total_delta。
    不猜测u32回绕；无测量/计数回退/非法时长均保留空实测值及明确状态，不以目标补零。
    偏差=(observed-target)/target*100，正负状态不使用未经课程规定的误差容限。
    target为目标段/s，messages为已确认消息数，elapsed为秒；first/last为同socket快照，
    error保留能力失败原因。非法target/messages抛ValueError，其余缺值通过状态返回。
    """
    if (isinstance(target,bool) or not isinstance(target,(int,float)) or not math.isfinite(target) or target <= 0
            or type(messages) is not int or messages < 0):
        raise ValueError("目标段率须为有限正数，应用消息数须为非负整数")
    time_valid = isinstance(elapsed,(int,float)) and not isinstance(elapsed,bool) and math.isfinite(elapsed) and elapsed >= 0
    duration_valid = time_valid and elapsed > 0
    result = dict(target_packet_rate_pps=target,application_message_count=messages,
                  measurement_duration_s=elapsed if time_valid else None,
                  application_message_rate_per_s=messages/elapsed if duration_valid else None,
                  observed_tcp_data_segments=None,observed_tcp_data_rate_pps=None,
                  observed_tcp_total_segments=None,observed_tcp_total_rate_pps=None,
                  rate_deviation_percent=None,rate_measurement_method="LINUX_TCP_INFO_DELTA",
                  rate_measurement_status="UNAVAILABLE",rate_measurement_error=error,rate_control_status="UNVERIFIED")
    if first is None or last is None:
        return result
    data, total = last["data_segments"]-first["data_segments"],last["total_segments"]-first["total_segments"]
    if data < 0 or total < 0 or data > total:
        result.update(rate_measurement_status="INVALID_COUNTERS",rate_measurement_error="TCP_INFO计数回退/回绕或data大于total；不猜测差值")
        return result
    result.update(observed_tcp_data_segments=data,observed_tcp_total_segments=total)
    if not duration_valid:
        result.update(rate_measurement_status="INVALID_DURATION",rate_measurement_error="实际monotonic测量窗口必须为有限正秒数")
        return result
    observed = data/elapsed
    result.update(observed_tcp_data_rate_pps=observed,observed_tcp_total_rate_pps=total/elapsed,
                  rate_deviation_percent=(observed-target)/target*100,rate_measurement_status="MEASURED",
                  rate_control_status="BELOW_TARGET" if observed < target else ("ABOVE_TARGET" if observed > target else "AT_TARGET"))
    return result


def utc_now() -> str:
    """返回带 UTC 时区的 ISO 8601 时间；仅用于审计，节奏使用 monotonic。"""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def ensure_namespace(source: str) -> None:
    """CLI 必须在 Linux 非根网络 namespace；失败抛 RuntimeError，无网络副作用。

    此守卫防止从 Windows/宿主根 namespace 误发流量；TCP 还绑定配置源 IP。
    namespace 与实际 IP/路由是否就绪最终由课程 VM 验证。
    source为配置主机名，成功返回None；未知名称抛ValueError，读取namespace的OS错误传播。
    """
    config.host_ip(source)
    if sys.platform != "linux" or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("必须通过 Mininet Host.popen 或 Mininet CLI 在主机网络 namespace 中运行")


@dataclass
class TrafficResult:
    """一次有界任务的实际结果；ICMP 的连接计数为 0，逐连接错误保留在 records。

    attempts: ICMP 实际发送数、普通 TCP 连接尝试数或高速 TCP 连接尝试数。
    messages_sent 是收到完整成功响应的 TCP 应用消息数（ICMP 为实际发送数），
    不声称等于线上 TCP 包数；连接成功但响应失败仍记录为已连接加消息错误。
    records中的connect_attempted区分本地socket/bind错误与真正进入connect的失败探测。
    普通TCP另记目标data段/s、同socket TCP_INFO增量/实际monotonic窗口/偏差与消息率；
    握手前与close后的控制段不在窗口内。缺能力/坏counter/零时长不伪造PPS，其他模式
    rate_measurement_status=NOT_APPLICABLE。请求payload与MSS内实际payload分别保留。
    """

    mode: str
    started_at: str
    ended_at: str = ""
    attempts: int = 0
    successful_connections: int = 0
    failed_connections: int = 0
    messages_sent: int = 0
    packets_received: int = 0
    records: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    interrupted: bool = False
    target_packet_rate_pps: Optional[float] = None
    application_message_count: Optional[int] = None
    application_message_rate_per_s: Optional[float] = None
    measurement_duration_s: Optional[float] = None
    observed_tcp_data_segments: Optional[int] = None
    observed_tcp_data_rate_pps: Optional[float] = None
    observed_tcp_total_segments: Optional[int] = None
    observed_tcp_total_rate_pps: Optional[float] = None
    rate_deviation_percent: Optional[float] = None
    rate_measurement_method: Optional[str] = None
    rate_measurement_status: str = "NOT_APPLICABLE"
    rate_measurement_error: str = ""
    rate_control_status: str = "NOT_APPLICABLE"
    tcp_send_mss_bytes: Optional[int] = None
    requested_payload_size: Optional[int] = None
    effective_payload_size: Optional[int] = None


def validate_parameters(mode: str, source: str, destination: str, rate: float,
                        duration: float, port: int, payload_size: int,
                        count: Optional[int] = None, source_port_start: Optional[int] = None) -> None:
    """校验 mode/主机名/rate/duration/port/payload/count/source_port_start，返回None。

    T3-04/05：rate为ICMP包/s、普通TCP目标数据段/s或高速连接尝试/s；duration为秒。
    payload为请求字节数；普通TCP获取MSS后记录并限制到MSS-1（留出换行），而非猜测包数。
    count只限ICMP；可选source_port_start只限逐连接模式。非法值抛ValueError，无I/O。
    """
    if mode not in ("icmp", "tcp", "high-rate-tcp"):
        raise ValueError("mode 必须为 icmp/tcp/high-rate-tcp")
    config.host_ip(source)
    config.host_ip(destination)
    for value in (rate, duration):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
            raise ValueError("rate/duration 必须为有限正数")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("TCP port 必须为 1..65535")
    if type(payload_size) is not int or not 1 <= payload_size <= config.SERVER_SETTINGS.max_payload_size:
        raise ValueError("payload-size 超出服务分帧上限")
    if count is not None and (type(count) is not int or count <= 0 or mode != "icmp"):
        raise ValueError("count 仅用于 ICMP，且必须为正整数")
    if mode != "icmp" and destination != config.PROTECTED_SERVER_HOST:
        raise ValueError("Task 3 TCP 目的必须为 h7")
    if source_port_start is not None and mode != "high-rate-tcp":
        raise ValueError("source-port-start 仅用于逐连接 TCP")
    if mode == "high-rate-tcp":
        if source != "h8":
            raise ValueError("高速安全实验源必须为 h8")
        first = config.TRAFFIC_SETTINGS.first_source_port if source_port_start is None else source_port_start
        if type(first) is not int or not config.TRAFFIC_SETTINGS.first_source_port <= first <= config.TRAFFIC_SETTINGS.last_source_port:
            raise ValueError("source-port-start 超出配置源端口池")
        budget = config.TRAFFIC_SETTINGS.last_source_port - first + 1
        if math.ceil(rate * duration) > budget:
            raise ValueError("连接尝试预算超过不复用源端口的可用范围")


def _stop_process(process: Any) -> None:
    """只结束本函数持有的子进程，先 terminate，再有界等待/kill；不按名称杀进程。"""
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=config.SERVER_SETTINGS.shutdown_timeout_s)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=config.SERVER_SETTINGS.shutdown_timeout_s)


class TrafficJob:
    """Task 5 拥有的 namespace 子进程句柄；wait/stop 共用实际 JSON 解码和幂等清理。

    reserved_until 是预留端口范围的末端（不包含），使同 run 后续低/高/探测任务不重用。
    """

    def __init__(self, process: Any, duration: float, launched_monotonic_ns: int,
                 reserved_until: Optional[int] = None) -> None:
        """保存已启动进程/时长/派发时刻，无额外启动；异常仍由拥有者清理。"""
        self.process, self.duration = process, duration
        self.launched_monotonic_ns, self.reserved_until = launched_monotonic_ns, reserved_until
        self.finished = False
        self.result = None
        self.error = None

    def wait(self, timeout: Optional[float] = None) -> TrafficResult:
        """有界communicate解析真实worker JSON，返回TrafficResult，重复调用复用结果/错误。

        timeout为可选等待秒数；超时/非零退出/解码或清理错误传播并缓存，finally关闭句柄。
        无替代结果（T3-02..05/T5-01），进程只在start_traffic启动一次。
        """
        if self.finished:
            if self.error is not None:
                raise self.error
            return self.result
        try:
            output, error = self.process.communicate(timeout=self.duration + 2 * config.SERVER_SETTINGS.shutdown_timeout_s if timeout is None else timeout)
            if self.process.returncode != 0:
                raise RuntimeError(f"流量 worker 失败: {error.strip()}")
            self.result = TrafficResult(**json.loads(output))
            return self.result
        except BaseException as error:
            self.error = error
            raise
        finally:
            try:
                _stop_process(self.process)
            except BaseException as error:
                if self.error is None:
                    self.error = error  # 清理失败同样缓存，后续wait不得从失败变成成功。
                    raise
                LOGGER.exception("流量清理失败，保留原始异常")
            finally:
                self.finished = True
                for stream in (self.process.stdout, self.process.stderr):
                    if stream is not None:
                        stream.close()

    def stop(self) -> Optional[TrafficResult]:
        """请求已有 worker 优雅停止，返回实际结果或已结束失败任务的 None。

        communicate 排空 JSON 管道；必要时 wait 强制清理，进程/解码/清理异常传播。
        """
        if self.finished:
            return self.result
        if self.process.poll() is None:
            self.process.terminate()
        return self.wait(config.SERVER_SETTINGS.shutdown_timeout_s)


def start_traffic(source_host: Any, mode: str, destination: str, rate: float,
                  duration: float, port: int = config.SERVER_SETTINGS.port,
                  payload_size: int = config.TRAFFIC_SETTINGS.payload_size, count: Optional[int] = None,
                  source_port_start: Optional[int] = None) -> TrafficJob:
    """只在源 Host.popen 启动异步任务，返回归调用方拥有的句柄；先验证所有参数。

    launched_monotonic_ns 紧邻 popen 派发；它不是子进程首次 SYN 的精确时间。
    参数单位同validate_parameters；source_host为Mininet Host，返回TrafficJob。
    ValueError先于启动，popen/API错误传播；调用方负责wait/stop回收本任务（T5-01）。
    """
    source = source_host.name
    validate_parameters(mode, source, destination, rate, duration, port, payload_size, count, source_port_start)
    argv = [config.TRAFFIC_SETTINGS.python_command, str(Path(__file__).resolve()),
            "--mode", mode, "--source", source, "--destination", destination,
            "--rate", str(rate), "--duration", str(duration), "--port", str(port),
            "--payload-size", str(payload_size)]
    if count is not None:
        argv.extend(["--count", str(count)])
    if source_port_start is not None:
        argv.extend(["--source-port-start", str(source_port_start)])
    reserved_until = None
    if mode == "high-rate-tcp":
        first = config.TRAFFIC_SETTINGS.first_source_port if source_port_start is None else source_port_start
        reserved_until = first + math.ceil(rate * duration)
    launched_ns = time.monotonic_ns()
    process = source_host.popen(argv, shell=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, encoding="utf-8")
    return TrafficJob(process, duration, launched_ns, reserved_until)


def _run_host(source_host: Any, mode: str, destination: str, rate: float,
              duration: float, port: int, payload_size: int, count: Optional[int] = None,
              source_port_start: Optional[int] = None) -> TrafficResult:
    """原同步 API 仍等待同一个异步适配器；不复制 worker/生成/清理业务逻辑。"""
    job = start_traffic(source_host, mode, destination, rate, duration, port, payload_size, count, source_port_start)
    try:
        return job.wait()
    finally:
        job.stop()


def run_icmp(source_host: Any, destination: str, packet_rate_pps: float = config.TRAFFIC_SETTINGS.packet_rate_pps,
             duration_s: float = config.TRAFFIC_SETTINGS.duration_s, count: Optional[int] = None) -> TrafficResult:
    """在source_host向destination发ICMP，返回实际ping计数/原始输出TrafficResult。

    packet_rate_pps为包/s，duration_s为秒，count可限制发送数；无成功回复也保留实际丢包。
    参数ValueError、进程/输出/超时错误传播；拥有的worker经finally清理（T3-02/04）。
    """
    return _run_host(source_host, "icmp", destination, packet_rate_pps, duration_s,
                     config.SERVER_SETTINGS.port, config.TRAFFIC_SETTINGS.payload_size, count)


def run_tcp(source_host: Any, destination: str = "h7", packet_rate_pps: float = config.TRAFFIC_SETTINGS.packet_rate_pps,
            duration_s: float = config.TRAFFIC_SETTINGS.duration_s, port: int = config.SERVER_SETTINGS.port,
            payload_size: int = config.TRAFFIC_SETTINGS.payload_size) -> TrafficResult:
    """在source_host向destination/port用一个持久TCP发送消息，返回TrafficResult。

    packet_rate_pps为目标TCP数据段/s，duration_s为秒，payload_size为请求字节数。
    MSS可用时将实际payload限制在MSS-1并记录；TCP_INFO独立计段/总段率，不用消息数替代。
    参数/worker/超时错误传播，连接失败计入结果且不重连；拥有资源有序清理（T3-03/04）。
    """
    return _run_host(source_host, "tcp", destination, packet_rate_pps, duration_s, port, payload_size)


def run_high_rate_tcp(source_host: Any, destination: str = "h7",
                      connection_rate_per_s: float = config.TRAFFIC_SETTINGS.connection_rate_per_s,
                      duration_s: float = config.TRAFFIC_SETTINGS.duration_s,
                      port: int = config.SERVER_SETTINGS.port,
                      payload_size: int = config.TRAFFIC_SETTINGS.payload_size,
                      source_port_start: Optional[int] = None) -> TrafficResult:
    """从source_host(h8)到destination(h7)/port逐连接发送，返回实际TrafficResult。

    connection_rate_per_s为尝试/s，duration_s为秒，payload_size为字节，source_port_start
    可预留同run的不重用端口区间；失败照常记录。非法参数/worker/超时错误传播并清理。
    不产生IDS/缓解逻辑（T3-05/T4-03），每次connect前设置connect_attempted。
    """
    return _run_host(source_host, "high-rate-tcp", destination, connection_rate_per_s,
                     duration_s, port, payload_size, source_port_start=source_port_start)


def _exchange(client: Any, payload: bytes) -> None:
    """发送一条换行分帧消息并精确读取响应；EOF/错误响应抛 OSError。"""
    client.sendall(payload + b"\n")
    response = b""
    while len(response) < len(config.SERVER_SETTINGS.response):
        chunk = client.recv(len(config.SERVER_SETTINGS.response) - len(response))
        if not chunk:
            raise OSError("服务器在响应完成前断开")
        response += chunk
    if response != config.SERVER_SETTINGS.response:
        raise OSError("服务器响应不符合协议")


def _tcp_worker(options: Any, stop: threading.Event, socket_factory: Any = socket.socket,
                clock: Any = time.monotonic, sleep: Any = time.sleep,
                info_reader: Any = _read_tcp_info) -> TrafficResult:
    """socket 边界可注入；顺序尝试限速、不追赶突发，失败消耗源端口且绝不复用。

    连接/响应超时可降低实际速率，记录实际尝试，不声称达到请求速率。普通 TCP
    只建一次连接，高速 TCP 每次建/关连接；所有路径 finally close。
    普通TCP在连接后/关闭前各读一次同socket TCP_INFO，不增加捕获资源。MSS内单帧+
    send起点间隔控制目标段率，读失败只标UNAVAILABLE，不影响正常服务/IDS高低速语义。
    """
    result = TrafficResult(options.mode, utc_now())
    start = clock()
    deadline, due = start + options.duration, start
    client = None
    rate_first, rate_started, rate_error = None, None, ""
    payload_size = options.payload_size
    if options.mode == "tcp":
        result.target_packet_rate_pps = options.rate
        result.application_message_count = 0
        result.rate_measurement_method = "LINUX_TCP_INFO_DELTA"
        result.rate_measurement_status = "NOT_CONNECTED"
        result.rate_control_status = "UNVERIFIED"
        result.requested_payload_size = options.payload_size
        result.effective_payload_size = payload_size
    try:
        while not stop.is_set() and clock() < deadline:
            if options.mode == "high-rate-tcp" and result.attempts >= math.ceil(options.rate * options.duration):
                break  # 浮点时间边界也不能多消耗一个源端口，超过预先校验的预算。
            while not stop.is_set() and clock() < min(due, deadline):
                # 真实时钟会在条件与参数计算之间前进；跨过due时等待量钳到0而不是崩溃。
                sleep(max(0.0, min(0.1, due - clock(), deadline - clock())))
            if stop.is_set() or clock() >= deadline:
                break
            if client is None:
                first_port = getattr(options, "source_port_start", None)
                source_port = ((config.TRAFFIC_SETTINGS.first_source_port if first_port is None else first_port) + result.attempts
                               if options.mode == "high-rate-tcp" else 0)
                result.attempts += 1
                record = dict(source_port=source_port, started_at=utc_now(),
                              connect_attempted=False, connected=False, error="")
                result.records.append(record)
                try:
                    client = socket_factory(socket.AF_INET, socket.SOCK_STREAM)
                    client.settimeout(min(config.SERVER_SETTINGS.socket_timeout_s, max(0.001, deadline - clock())))
                    client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    client.bind((config.host_ip(options.source), source_port))
                    # bind/建socket失败不能当作远端DROP；只有进入connect才是实际连接探测。
                    record["connect_attempted"] = True
                    client.connect((config.host_ip(options.destination), options.port))
                    record["source_port"] = client.getsockname()[1]
                    record["connected"] = True
                    result.successful_connections += 1
                except OSError as error:
                    result.failed_connections += 1
                    record["error"] = str(error)
                    result.errors.append(str(error))
                    if client is not None:
                        client.close()
                    client = None
                    record["ended_at"] = utc_now()
                    if options.mode == "tcp":
                        break
                if options.mode == "tcp" and client is not None:
                    try:
                        rate_first = info_reader(client)
                        result.tcp_send_mss_bytes = rate_first["send_mss_bytes"]
                        payload_size = min(payload_size,result.tcp_send_mss_bytes-1)
                        result.effective_payload_size = payload_size
                        record["tcp_info_start"] = dict(rate_first)
                    except (OSError,ValueError,AttributeError) as error:
                        rate_error = f"{type(error).__name__}: {error}"
                    rate_started = clock()
                    record["rate_start_mono_s"] = rate_started
            if client is not None:
                try:
                    client.settimeout(min(config.SERVER_SETTINGS.socket_timeout_s, max(0.001, deadline - clock())))
                    send_started = clock() if options.mode == "tcp" else None
                    _exchange(client, b"x" * payload_size)
                    result.messages_sent += 1
                except OSError as error:
                    result.records[-1]["error"] = str(error)
                    result.errors.append(str(error))
                    if options.mode == "tcp":
                        break
                finally:
                    if options.mode == "high-rate-tcp":
                        client.close()
                        client = None
                        result.records[-1]["ended_at"] = utc_now()
            # 起始时间至少相隔 1/rate；连接耗时过长后不积累补发债务。
            # normal用实际send起点重新排下一个槽；调度延迟或慢响应不积累“补发债务”。
            due = max((send_started if options.mode == "tcp" else due) + 1.0 / options.rate, clock())
    finally:
        if client is not None:
            try:
                if options.mode == "tcp" and rate_started is not None:
                    last = None
                    if rate_first is not None:
                        try:
                            last = info_reader(client)
                            result.records[-1]["tcp_info_end"] = dict(last)
                        except (OSError,ValueError,AttributeError) as error:
                            rate_error = f"{type(error).__name__}: {error}"
                    rate_ended = clock()
                    result.records[-1]["rate_end_mono_s"] = rate_ended
                    for name,value in _tcp_rate_summary(options.rate,result.messages_sent,rate_ended-rate_started,
                                                       rate_first,last,rate_error).items():
                        setattr(result,name,value)
            finally:
                client.close()  # TCP_INFO只读已有句柄；测量错误也走同一socket关闭路径。
                result.records[-1]["ended_at"] = utc_now()
        if options.mode == "tcp":
            result.application_message_count = result.messages_sent
            if rate_started is None:
                result.rate_measurement_error = "未建立正常TCP连接，实际段率不可用"
        result.interrupted = stop.is_set()
        result.ended_at = utc_now()
    return result


def _icmp_worker(options: Any) -> TrafficResult:
    """在已经验证的 namespace 内运行 Linux ping；只从真实汇总解析发送/接收数。"""
    result = TrafficResult("icmp", utc_now())
    count = min(options.count, math.ceil(options.rate * options.duration)) if options.count else math.ceil(options.rate * options.duration)
    # P9-01/T3-02：课程VM的ping同时使用-c/-w时按回复数等待，丢包会超发。
    # 仅-c限制ECHO_REQUEST数量；已有communicate(timeout=duration)负责实际时长上限。
    argv = ["ping", "-n", "-I", config.host_ip(options.source), "-i", str(1.0 / options.rate),
            "-c", str(count), config.host_ip(options.destination)]
    process = subprocess.Popen(argv, shell=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, encoding="utf-8", env={**os.environ, "LC_ALL": "C"})
    try:
        try:
            output, error = process.communicate(timeout=options.duration)
        except subprocess.TimeoutExpired:
            process.send_signal(signal.SIGINT)  # ping 的 SIGINT 会打印已实际完成的统计。
            output, error = process.communicate(timeout=config.SERVER_SETTINGS.shutdown_timeout_s)
        match = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", output)
        if match is None:
            raise RuntimeError(f"ping 未返回可解析的实际统计: {error or output}")
        result.attempts, result.packets_received = map(int, match.groups())
        result.messages_sent = result.attempts
        result.records.append(dict(stdout=output, stderr=error, exit_code=process.returncode))
        if process.returncode not in (0, 1):
            result.errors.append(error or f"ping exit {process.returncode}")
    finally:
        primary_error = sys.exc_info()[0] is not None
        try:
            _stop_process(process)
        except BaseException:
            if not primary_error:
                raise
            LOGGER.exception("ping清理失败，保留原始读取/解析异常")
        finally:
            # 即使停止失败也关闭拥有的双管道；无原始异常时清理错误仍须向上报告。
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
            result.ended_at = utc_now()
    return result


def main(argv: Optional[list] = None) -> None:
    """CLI 校验参数及 namespace 后执行 worker，stdout 输出单个 UTF-8 JSON。

    argv 为可选参数列表；错误由 argparse/异常给出非零退出；Ctrl+C 清理资源。
    """
    parser = argparse.ArgumentParser(description="Task 3 namespace traffic; ICMP packets/s / TCP target data segments/s / high-rate connections/s")
    parser.add_argument("--mode", choices=("icmp", "tcp", "high-rate-tcp"), required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--destination", default=config.PROTECTED_SERVER_HOST)
    parser.add_argument("--rate", type=float, default=None, help="icmp: packets/s; tcp: target data segments/s (TCP_INFO measured); high-rate-tcp: connections/s")
    parser.add_argument("--duration", type=float, default=config.TRAFFIC_SETTINGS.duration_s)
    parser.add_argument("--port", type=int, default=config.SERVER_SETTINGS.port)
    parser.add_argument("--payload-size", type=int, default=config.TRAFFIC_SETTINGS.payload_size,
                        help="requested bytes; normal TCP caps payload at observed MSS-1 and records effective bytes")
    parser.add_argument("--count", type=int)
    parser.add_argument("--source-port-start", type=int, help="high-rate-tcp: reserve distinct ports across jobs in one run")
    options = parser.parse_args(argv)
    if options.rate is None:
        options.rate = (config.TRAFFIC_SETTINGS.connection_rate_per_s if options.mode == "high-rate-tcp"
                        else config.TRAFFIC_SETTINGS.packet_rate_pps)
    try:
        validate_parameters(options.mode, options.source, options.destination, options.rate,
                            options.duration, options.port, options.payload_size, options.count, options.source_port_start)
    except ValueError as error:
        parser.error(str(error))
    ensure_namespace(options.source)
    stop = threading.Event()
    if options.mode == "icmp":
        def interrupt_icmp(*_: Any) -> None:
            """SIGTERM 也进入 ping 的 finally 清理，避免父 worker 退出后遗留 ping。"""
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, interrupt_icmp)
        result = _icmp_worker(options)
    else:
        # 信号仅设置停止标志，socket timeout 给出有界退出，不在 handler 中做网络 I/O。
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        signal.signal(signal.SIGINT, lambda *_: stop.set())
        result = _tcp_worker(options, stop)
    print(json.dumps(asdict(result), ensure_ascii=False))


if __name__ == "__main__":
    main()
