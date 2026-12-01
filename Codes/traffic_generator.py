"""Generate Task 3 ICMP, persistent TCP and distinct-five-tuple TCP traffic (PDF pp.3-4,
T3-02..05).

The parent uses Mininet Host.popen(argv, shell=False) in the source namespace. Workers use
ping/standard-library sockets; imports start no network. Normal TCP paces MSS-bounded frames
and independently measures Linux TCP_INFO segment rates. Messages, control/total segments and
connections are distinct. TCP_NODELAY is not a packet-count guarantee, nor are kernel segments
physical NIC captures. Native validation is recorded separately. High-rate rate units are
connection attempts/s; repeated writes on one connection do not create new five-tuples.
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

# Linux tcp_info v4.6+ prefix: 8 header bytes, 24*u32, 4*u64 and 6*u32 = 160 bytes.
# Read fixed u32 fields in Linux native endian; reject short layouts without guessing data or substituting messages.
TCP_INFO_SIZE = 160
TCP_INFO_MSS_OFFSET = 16
TCP_INFO_TOTAL_OFFSET = 136
TCP_INFO_DATA_OFFSET = 156


def _parse_tcp_info(raw: bytes) -> dict:
    """Parse the first 160 Linux tcp_info bytes into snd_mss/data_segs_out/segs_out integers.

    Use the Linux v4.6 UAPI prefix and ignore later fields (T3-04). Short/invalid layouts
    raise ValueError without I/O. Counters describe per-socket kernel segments, including
    possible data retransmissions, not application messages or physical NIC packets.
    """
    if not isinstance(raw, bytes) or len(raw) < TCP_INFO_SIZE:
        raise ValueError("TCP_INFO缺少v4.6+ data_segs_out前缀（至少160字节）")
    mss, data, total = (struct.unpack_from("=I",raw,offset)[0] for offset in
                        (TCP_INFO_MSS_OFFSET,TCP_INFO_DATA_OFFSET,TCP_INFO_TOTAL_OFFSET))
    if not 2 <= mss <= 65535 or data > total:
        raise ValueError("TCP_INFO MSS/段计数不一致，不能认作有效测量")
    return dict(send_mss_bytes=mss,data_segments=data,total_segments=total)


def _read_tcp_info(client: Any) -> dict:
    """Read TCP_INFO on an existing Linux TCP socket and return a normalized snapshot.

    Open no extra socket/thread and change no network setting. Non-Linux/missing constants
    raise OSError; getsockopt errors or layout ValueError become worker unavailability. Do not
    treat total connection segments as data-only packets (T3-04).
    """
    if sys.platform != "linux" or not hasattr(socket,"TCP_INFO"):
        raise OSError("Linux TCP_INFO不可用；实际段率未验证")
    return _parse_tcp_info(client.getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,TCP_INFO_SIZE))


def _tcp_rate_summary(target: float, messages: int, elapsed: float,
                      first: Optional[dict], last: Optional[dict], error: str = "") -> dict:
    """Return segment rates/deviation from same-socket snapshots and a monotonic window, without
    I/O.

    T3-04 keeps data_delta/elapsed independent of messages/elapsed; pure ACKs contribute only
    to total_delta. Do not guess u32 wraparound. Missing measurement, regressing counters or
    invalid duration keep empty observations and explicit status, not target or zero
    substitutes. Deviation is (observed-target)/target*100 without an invented course
    tolerance. target is segments/s, messages counts acknowledged messages, elapsed is
    seconds, first/last are same-socket snapshots, and error retains capability failure
    details. Invalid target/messages raises ValueError; other invalid/missing measurements are
    represented by returned status fields.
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
    """Return UTC ISO 8601 audit time; pacing uses monotonic time instead."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def ensure_namespace(source: str) -> None:
    """Require a Linux non-root network namespace for CLI traffic; return None on success.

    source is a configured host name. Unknown names raise ValueError, namespace OS errors
    propagate and an invalid execution namespace raises RuntimeError. No network side effects
    occur. This prevents Windows/root-namespace traffic; TCP additionally binds the configured
    source IP. Actual address/route readiness requires native tests.
    """
    config.host_ip(source)
    if sys.platform != "linux" or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("必须通过 Mininet Host.popen 或 Mininet CLI 在主机网络 namespace 中运行")


@dataclass
class TrafficResult:
    """Retain actual results of a bounded job, including per-connection errors in records.

    ICMP connection counts are zero. attempts means actual ICMP sends, normal TCP connection
    attempts, or high-rate connection attempts. messages_sent counts TCP messages with
    complete valid responses (actual sends for ICMP), not wire packets. A connection with a
    failed response remains connected with a message error. connect_attempted separates local
    socket/bind failures from actual remote probes. Normal TCP retains target data rate,
    same-socket TCP_INFO deltas, actual monotonic window, measured rate/deviation and message
    rate. The window excludes pre-handshake and post-close control segments. Missing
    capability/bad counters/zero duration never fabricate PPS; other modes use NOT_APPLICABLE.
    Requested and MSS-bounded effective payload sizes are retained separately.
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
    """Validate mode/hosts/rate/duration/port/payload/count/source_port_start; return None.

    Rate units are ICMP packets/s, normal TCP target data segments/s or high-rate connection
    attempts/s; duration is seconds (T3-04/05). Payload is requested bytes; normal TCP
    records/caps it at observed MSS-1 for the newline instead of guessing packet counts. count
    applies only to ICMP; source_port_start only to connection mode. Invalid values raise
    ValueError without I/O.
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
    """Terminate only the owned subprocess, then wait/kill with deadlines; never kill by a global
    process name.
    """
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=config.SERVER_SETTINGS.shutdown_timeout_s)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=config.SERVER_SETTINGS.shutdown_timeout_s)


class TrafficJob:
    """Own a Task 5 namespace subprocess with shared JSON decoding and idempotent wait/stop
    cleanup.

    reserved_until is the exclusive reserved-port endpoint, preventing reuse across subsequent
    low/high/probe jobs within the run.
    """

    def __init__(self, process: Any, duration: float, launched_monotonic_ns: int,
                 reserved_until: Optional[int] = None) -> None:
        """Store the started process, duration and dispatch timestamp without launching more
        work; its owner handles failures.
        """
        self.process, self.duration = process, duration
        self.launched_monotonic_ns, self.reserved_until = launched_monotonic_ns, reserved_until
        self.finished = False
        self.result = None
        self.error = None

    def wait(self, timeout: Optional[float] = None) -> TrafficResult:
        """Bound communicate, decode real worker JSON and return TrafficResult; reuse cached
        result/error on repeated waits.

        timeout optionally overrides the wait in seconds. Timeout/nonzero exit/decoding/
        cleanup errors propagate and are cached; finally closes owned streams. There is no
        substitute result and start_traffic launches only once (T3-02..05/T5-01).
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
                    self.error = error  # Cache cleanup errors too; a later wait must not turn failure into success.
                    raise
                LOGGER.exception("流量清理失败，保留原始异常")
            finally:
                self.finished = True
                for stream in (self.process.stdout, self.process.stderr):
                    if stream is not None:
                        stream.close()

    def stop(self) -> Optional[TrafficResult]:
        """Request graceful worker stop and return actual results, or None for an already failed
        completed job.

        Drain JSON pipes with communicate; wait may force bounded cleanup. Process, decoding
        and cleanup errors propagate.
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
    """Validate parameters, start one source Host.popen worker and return its owned TrafficJob.

    source_host is a Mininet Host; parameter units follow validate_parameters.
    launched_monotonic_ns is captured beside dispatch, not at the worker's first SYN.
    ValueError occurs before launch; popen/API errors propagate. The caller owns wait/stop
    cleanup (T5-01).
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
    """Keep synchronous APIs on the same asynchronous adapter rather than duplicating
    worker/generation/cleanup logic.
    """
    job = start_traffic(source_host, mode, destination, rate, duration, port, payload_size, count, source_port_start)
    try:
        return job.wait()
    finally:
        job.stop()


def run_icmp(source_host: Any, destination: str, packet_rate_pps: float = config.TRAFFIC_SETTINGS.packet_rate_pps,
             duration_s: float = config.TRAFFIC_SETTINGS.duration_s, count: Optional[int] = None) -> TrafficResult:
    """Send ICMP from source_host to destination and return actual ping counts/stdout in
    TrafficResult.

    packet_rate_pps is packets/s, duration_s is seconds and optional count caps sends. Retain
    actual loss even without replies. Parameter ValueError and process/output/ timeout errors
    propagate; finally reclaims the owned worker (T3-02/04).
    """
    return _run_host(source_host, "icmp", destination, packet_rate_pps, duration_s,
                     config.SERVER_SETTINGS.port, config.TRAFFIC_SETTINGS.payload_size, count)


def run_tcp(source_host: Any, destination: str = "h7", packet_rate_pps: float = config.TRAFFIC_SETTINGS.packet_rate_pps,
            duration_s: float = config.TRAFFIC_SETTINGS.duration_s, port: int = config.SERVER_SETTINGS.port,
            payload_size: int = config.TRAFFIC_SETTINGS.payload_size) -> TrafficResult:
    """Send messages on one persistent source_host TCP connection to destination/port; return
    TrafficResult.

    packet_rate_pps targets logical TCP data segments/s, duration_s is seconds and
    payload_size is requested bytes. Record/cap payload at MSS-1 when available and measure
    data/total segment rates with TCP_INFO independently of messages. Parameter, worker and
    timeout errors propagate; connection failure is recorded without reconnecting. Owned
    resources are cleaned up (T3-03/04).
    """
    return _run_host(source_host, "tcp", destination, packet_rate_pps, duration_s, port, payload_size)


def run_high_rate_tcp(source_host: Any, destination: str = "h7",
                      connection_rate_per_s: float = config.TRAFFIC_SETTINGS.connection_rate_per_s,
                      duration_s: float = config.TRAFFIC_SETTINGS.duration_s,
                      port: int = config.SERVER_SETTINGS.port,
                      payload_size: int = config.TRAFFIC_SETTINGS.payload_size,
                      source_port_start: Optional[int] = None) -> TrafficResult:
    """Send distinct connection attempts from source_host(h8) to destination(h7)/port; return
    actual TrafficResult.

    connection_rate_per_s is attempts/s, duration_s is seconds and payload_size is bytes.
    source_port_start may reserve nonoverlapping ranges within a run. Retain failures; invalid
    parameters/worker/timeout errors propagate with cleanup. This generator implements no
    IDS/mitigation and marks connect_attempted before connect (T3-05/T4-03).
    """
    return _run_host(source_host, "high-rate-tcp", destination, connection_rate_per_s,
                     duration_s, port, payload_size, source_port_start=source_port_start)


def _exchange(client: Any, payload: bytes) -> None:
    """Send one newline-framed message and read the exact response; EOF or invalid responses
    raise OSError.
    """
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
    """Pace sequential attempts without catch-up bursts; failed attempts consume ports without
    reuse.

    Socket boundaries are injectable. Connection/response delays may lower achieved rate;
    report actual attempts rather than guaranteeing targets. Normal TCP opens one connection;
    high-rate mode opens/closes each attempt. All paths close sockets in finally. Normal TCP
    reads existing-socket TCP_INFO after connect and before close, adding no capture
    resources. MSS-bounded frames/send-start spacing target segment rate. Read failures become
    UNAVAILABLE without changing normal service or low/high connection-mode semantics.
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
                break  # Floating-point boundaries must not consume a source port beyond the validated budget.
            while not stop.is_set() and clock() < min(due, deadline):
                # The clock advances between checks; clamp crossed-deadline sleep to zero instead of raising.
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
                    # Socket/bind failure does not prove remote DROP; only entering connect is a real probe.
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
            # Space attempt starts by at least 1/rate without accumulating catch-up debt after slow connections.
            # Normal TCP schedules from the actual send start; scheduling/response delays do not create catch-up bursts.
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
                client.close()  # TCP_INFO reads the existing handle; measurement failure still reaches the same socket-close path.
                result.records[-1]["ended_at"] = utc_now()
        if options.mode == "tcp":
            result.application_message_count = result.messages_sent
            if rate_started is None:
                result.rate_measurement_error = "未建立正常TCP连接，实际段率不可用"
        result.interrupted = stop.is_set()
        result.ended_at = utc_now()
    return result


def _icmp_worker(options: Any) -> TrafficResult:
    """Run Linux ping in the validated namespace and parse sends/replies only from its actual
    summary.
    """
    result = TrafficResult("icmp", utc_now())
    count = min(options.count, math.ceil(options.rate * options.duration)) if options.count else math.ceil(options.rate * options.duration)
    # P9-01/T3-02: course ping's combined -c/-w waits for replies and can oversend under loss.
    # Use -c alone to cap ECHO_REQUEST sends; communicate(timeout=duration) bounds elapsed time.
    argv = ["ping", "-n", "-I", config.host_ip(options.source), "-i", str(1.0 / options.rate),
            "-c", str(count), config.host_ip(options.destination)]
    process = subprocess.Popen(argv, shell=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, encoding="utf-8", env={**os.environ, "LC_ALL": "C"})
    try:
        try:
            output, error = process.communicate(timeout=options.duration)
        except subprocess.TimeoutExpired:
            process.send_signal(signal.SIGINT)  # SIGINT makes ping print its actual completed statistics.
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
            # Close both owned pipes even if stopping fails; propagate cleanup errors only when no primary error exists.
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
            result.ended_at = utc_now()
    return result


def main(argv: Optional[list] = None) -> None:
    """Validate CLI parameters/namespace, execute a worker and print one UTF-8 JSON result.

    Optional argv defaults to the command line. argparse/errors give nonzero exits; Ctrl+C
    still cleans owned resources.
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
            """Route SIGTERM through ping's finally cleanup so terminating the parent worker does
            not leave ping behind.
            """
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, interrupt_icmp)
        result = _icmp_worker(options)
    else:
        # Signal handlers only set the stop flag; socket timeouts bound exit without handler-side network I/O.
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        signal.signal(signal.SIGINT, lambda *_: stop.set())
        result = _tcp_worker(options, stop)
    print(json.dumps(asdict(result), ensure_ascii=False))


if __name__ == "__main__":
    main()
