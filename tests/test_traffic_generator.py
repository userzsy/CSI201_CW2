"""Task 3 流量单测：假 Host/socket/clock/ping，无 Windows 或 Mininet 网络操作。

RTM：T3-02..05、T4-03及T5-01/07；假socket/clock不产生或验证wire pps。
"""

from dataclasses import asdict
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from Codes import config, traffic_generator as traffic


class Clock:
    """可推进 monotonic 时钟，限速测试不消耗真实时间。"""

    def __init__(self) -> None:
        """从 0 秒开始，仅建立内存状态。"""
        self.value = 0.0

    def __call__(self) -> float:
        """返回当前测试秒数，无 I/O。"""
        return self.value

    def sleep(self, seconds: float) -> None:
        """推进时钟而非真实 sleep，保留每次正等待的精确累计。"""
        self.value += seconds


class FakeSocket:
    """记录 bind/connect/send/close，不创建真实 socket，模拟部分响应与失败。"""

    def __init__(self, fail: bool = False) -> None:
        """保存失败开关及调用状态，无网络副作用。"""
        self.fail = fail
        self.closed = False
        self.messages = []
        self.responses = []

    def settimeout(self, seconds: float) -> None:
        """记录有界连接/响应 timeout。"""
        self.timeout = seconds

    def setsockopt(self, *args: object) -> None:
        """记录 TCP_NODELAY 参数，不改变操作系统设置。"""
        self.option = args

    def bind(self, address: tuple) -> None:
        """记录指定源 IP/端口，端口 0 由假 OS 分配。"""
        self.bound = address

    def connect(self, address: tuple) -> None:
        """记录目的，按夹具抛 OSError 模拟缓解期间连接失败。"""
        self.destination = address
        if self.fail:
            raise OSError("injected connect failure")

    def getsockname(self) -> tuple:
        """返回假实际源端口，避免把普通 TCP 的 bind0 当作线上五元组。"""
        return self.bound[0], self.bound[1] or 12345

    def sendall(self, payload: bytes) -> None:
        """记录帧，并拆分应答，验证客户端正确处理 TCP 流的部分 recv。"""
        self.messages.append(payload)
        self.responses.extend([b"O", b"K\n"])

    def recv(self, size: int) -> bytes:
        """返回一个预置片段，不读取真实网络。"""
        return self.responses.pop(0)

    def close(self) -> None:
        """记录清理，供正常/异常/中断路径断言。"""
        self.closed = True


class TrafficTests(unittest.TestCase):
    """每项测试返回 None，断言需求语义和资源归属，不验证真实网络速率。"""

    def options(self, mode: str = "tcp", **overrides: object) -> SimpleNamespace:
        """建立测试参数；预期速率/尝试次数由测试独立指定。"""
        values = dict(mode=mode, source="h8" if mode == "high-rate-tcp" else "h1",
                      destination="h7", rate=2.0, duration=2.0, port=5001, payload_size=8, count=None)
        values.update(overrides)
        return SimpleNamespace(**values)

    def validate(self, **overrides: object) -> None:
        """用同一参数表调用公共纯校验，无进程/socket。"""
        options = self.options(**overrides)
        traffic.validate_parameters(options.mode, options.source, options.destination, options.rate,
                                    options.duration, options.port, options.payload_size, options.count)

    def test_argument_validation_before_process(self) -> None:
        """拒绝 NaN/inf/布尔、非法端口/长度/名称/模式，不能构造 shell 输入。"""
        for values in (dict(rate=0), dict(rate=float('nan')), dict(rate=float('inf')), dict(duration=-1),
                       dict(duration=True), dict(port=True), dict(port=65536), dict(payload_size=0),
                       dict(payload_size=65537), dict(source="h1; touch bad"), dict(destination="h9"),
                       dict(mode="bad"), dict(count=1), dict(mode="tcp", destination="h2")):
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.validate(**values)

    def test_high_rate_scope_and_port_budget(self) -> None:
        """仅允许 h8->h7；预算超过源端口池时在发送前失败，绝不回绕复用。"""
        self.validate(mode="high-rate-tcp", source="h8")
        for values in (dict(source="h1"), dict(rate=50000, duration=2)):
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.validate(mode="high-rate-tcp", **values)

    def test_icmp_argv_rate_duration_count(self) -> None:
        """Linux ping用参数列表、源IP/间隔/计数；时长由父进程限制，不拼接shell。"""
        process = Mock(returncode=0)
        process.communicate.return_value = ("4 packets transmitted, 3 received, 25% packet loss", "")
        process.poll.return_value = 0
        with patch.object(traffic.subprocess, "Popen", return_value=process) as popen:
            result = traffic._icmp_worker(self.options(mode="icmp", count=10))
        argv = popen.call_args.args[0]
        self.assertEqual(argv, ["ping", "-n", "-I", "10.0.1.11", "-i", "0.5", "-c", "4", "10.0.3.40"])
        self.assertFalse(popen.call_args.kwargs["shell"])
        self.assertEqual((result.attempts, result.packets_received, result.successful_connections), (4, 3, 0))

    def test_icmp_count_cap_does_not_enable_ping_reply_deadline(self) -> None:
        """P9-01/T3-02：无回复时-c仍须限制发送数，父进程独立限制duration。"""
        process = Mock(returncode=1)
        process.communicate.return_value = ("3 packets transmitted, 0 received, 100% packet loss", "")
        process.poll.return_value = 1
        with patch.object(traffic.subprocess, "Popen", return_value=process) as popen:
            result = traffic._icmp_worker(self.options(mode="icmp", rate=5, duration=2, count=3))
        argv = popen.call_args.args[0]
        self.assertNotIn("-w", argv)
        self.assertEqual(argv[argv.index("-c")+1], "3")
        process.communicate.assert_called_once_with(timeout=2)
        self.assertEqual((result.attempts, result.packets_received), (3, 0))
        self.assertEqual(result.errors, [])

    def test_icmp_duration_interrupt_and_actual_summary(self) -> None:
        """到期对 ping 发 SIGINT 后解析实际统计，不把计划发送量当实际发送数。"""
        process = Mock(returncode=1)
        process.poll.return_value = 1
        process.communicate.side_effect = [subprocess.TimeoutExpired("ping",2), ("2 packets transmitted, 0 received", "")]
        with patch.object(traffic.subprocess, "Popen", return_value=process):
            result = traffic._icmp_worker(self.options(mode="icmp"))
        process.send_signal.assert_called_once_with(traffic.signal.SIGINT)
        self.assertEqual(result.attempts, 2)

    def test_icmp_bad_output_and_interrupt_cleanup(self) -> None:
        """无统计或中断必须报告错误并清理 ping，不能输出虚构结果。"""
        for outcome in (("bad", "permission denied"), KeyboardInterrupt()):
            process = Mock()
            process.poll.return_value = None
            if isinstance(outcome, tuple):
                process.communicate.return_value = outcome
                expected = RuntimeError
            else:
                process.communicate.side_effect = outcome
                expected = KeyboardInterrupt
            with patch.object(traffic.subprocess, "Popen", return_value=process), self.assertRaises(expected):
                traffic._icmp_worker(self.options(mode="icmp"))
            process.terminate.assert_called_once()

    def test_normal_tcp_one_persistent_connection_and_pacing(self) -> None:
        """两秒、每秒两条应用消息只建一次连接；响应部分接收仍完整处理。"""
        clock, client = Clock(), FakeSocket()
        factory = Mock(return_value=client)
        result = traffic._tcp_worker(self.options(), threading.Event(), factory, clock, clock.sleep)
        self.assertEqual((result.attempts,result.successful_connections,result.failed_connections,result.messages_sent),(1,1,0,4))
        self.assertEqual(len(client.messages),4)
        self.assertEqual(client.bound,("10.0.1.11",0))
        self.assertEqual(client.messages[0],b"xxxxxxxx\n")
        self.assertTrue(client.closed)
        factory.assert_called_once_with(socket.AF_INET,socket.SOCK_STREAM)

    def test_icmp_cleanup_error_keeps_primary_and_closes_output_streams(self) -> None:
        """T3-02/T5-01：ping停止失败仍关闭双管道；已有worker异常优先，无原异常则报告清理失败。"""
        for primary in (None,RuntimeError('fixture ping read failed')):
            process = Mock(returncode=0,stdout=io.StringIO(),stderr=io.StringIO())
            process.communicate.return_value = ('1 packets transmitted, 1 received','')
            process.communicate.side_effect = primary
            cleanup_error = OSError('fixture ping stop failed')
            expected = primary if primary is not None else cleanup_error
            with self.subTest(primary=primary), patch.object(traffic.subprocess,'Popen',return_value=process), \
                    patch.object(traffic,'_stop_process',side_effect=cleanup_error), \
                    patch.object(traffic,'LOGGER',Mock()), self.assertRaises(type(expected)) as caught:
                traffic._icmp_worker(self.options(mode='icmp'))
            self.assertIs(caught.exception,expected)
            self.assertTrue(process.stdout.closed)
            self.assertTrue(process.stderr.closed)

    def test_high_rate_distinct_ports_and_per_connection_results(self) -> None:
        """四次连接使用四个不同源端口，每次一帧并关闭，不复用持久连接。"""
        clock, clients = Clock(), [FakeSocket() for _ in range(4)]
        result = traffic._tcp_worker(self.options(mode="high-rate-tcp"), threading.Event(),
                                     Mock(side_effect=clients),clock,clock.sleep)
        self.assertEqual((result.attempts,result.successful_connections,result.messages_sent),(4,4,4))
        self.assertEqual([c.bound[1] for c in clients],[20000,20001,20002,20003])
        self.assertTrue(all(c.closed and len(c.messages)==1 for c in clients))
        self.assertTrue(all('ended_at' in row for row in result.records))

    def test_pacing_clock_crossing_due_never_requests_negative_sleep(self) -> None:
        """T3-04：两次clock读取间跨过发送点仍须限速完成，不能向sleep传负数而崩溃。"""
        current = [0.0]
        def clock() -> float:
            """每次读取推进70ms，模拟线程调度使due在计算等待量前已经过去。"""
            current[0] += 0.07
            return current[0]
        def sleep(seconds: float) -> None:
            """像真实time.sleep拒绝负数，同时仅推进内存时钟。"""
            if seconds < 0:
                raise ValueError('sleep length must be non-negative')
            current[0] += seconds
        client = FakeSocket()
        result = traffic._tcp_worker(self.options(rate=2,duration=2),threading.Event(),
                                     Mock(return_value=client),clock,sleep)
        self.assertGreater(result.messages_sent,0)
        self.assertTrue(client.closed)

    def test_failures_consume_ports_and_do_not_crash(self) -> None:
        """模拟缓解拒绝两次后恢复；失败也占用端口、记录错误并继续限速。"""
        clock, clients = Clock(), [FakeSocket(True),FakeSocket(True),FakeSocket(),FakeSocket()]
        result = traffic._tcp_worker(self.options(mode="high-rate-tcp"),threading.Event(),
                                     Mock(side_effect=clients),clock,clock.sleep)
        self.assertEqual((result.attempts,result.successful_connections,result.failed_connections),(4,2,2))
        self.assertEqual(len(result.errors),2)
        self.assertEqual([c.bound[1] for c in clients],[20000,20001,20002,20003])
        self.assertTrue(all(c.closed for c in clients))

    def test_persistent_connection_failure_does_not_reconnect(self) -> None:
        """普通 TCP 不因失败退化为高速重连；失败计数和错误信息可解释。"""
        clock, client = Clock(), FakeSocket(True)
        result = traffic._tcp_worker(self.options(),threading.Event(),Mock(return_value=client),clock,clock.sleep)
        self.assertEqual((result.attempts,result.failed_connections),(1,1))
        self.assertTrue(client.closed)

    def test_bind_failure_does_not_claim_a_connection_was_attempted(self) -> None:
        """T3-05/T5-07：bind失败没有发出connect，不能让编排器把本机错误当作网络阻断。"""
        clock,client = Clock(),FakeSocket()
        client.bind = Mock(side_effect=OSError('fixture bind failed'))
        result = traffic._tcp_worker(self.options(),threading.Event(),Mock(return_value=client),clock,clock.sleep)
        self.assertFalse(result.records[0]['connect_attempted'])
        self.assertFalse(result.records[0]['connected'])
        self.assertTrue(client.closed)

    def test_response_error_is_distinct_from_connect_failure(self) -> None:
        """连接成功但 payload 响应失败：保留连接成功计数，单独记录消息错误。"""
        clock, client = Clock(), FakeSocket()
        client.recv = Mock(return_value=b"")
        result = traffic._tcp_worker(self.options(),threading.Event(),Mock(return_value=client),clock,clock.sleep)
        self.assertEqual((result.successful_connections,result.failed_connections,result.messages_sent),(1,0,0))
        self.assertTrue(result.errors)
        self.assertTrue(client.closed)

    def test_clean_stop_during_long_pacing_wait(self) -> None:
        """停止标志在低速等待期间也被频繁检查，不必等到下个很远的发送时刻。"""
        clock, stop, client = Clock(), threading.Event(), FakeSocket()
        def sleep(seconds: float) -> None:
            """推进短等待并模拟停止信号，不产生真实等待。"""
            clock.sleep(seconds)
            stop.set()
        result = traffic._tcp_worker(self.options(rate=0.1,duration=20),stop,Mock(return_value=client),clock,sleep)
        self.assertTrue(result.interrupted)
        self.assertLessEqual(clock(),0.1)
        self.assertTrue(client.closed)

    def test_namespace_host_process_and_consistent_result(self) -> None:
        """所有公开模式经过源 Host.popen，worker JSON 返回统一结构。"""
        result = traffic.TrafficResult("tcp","2026-11-23T00:00:00Z",ended_at="2026-11-23T00:00:02Z")
        process = Mock(returncode=0)
        process.poll.return_value = 0
        process.communicate.return_value = (json.dumps(asdict(result)),"")
        host = SimpleNamespace(name="h1",popen=Mock(return_value=process))
        self.assertEqual(traffic.run_tcp(host),result)
        self.assertEqual(traffic.run_icmp(host,"h2",count=2),result)
        host.name = "h8"
        self.assertEqual(traffic.run_high_rate_tcp(host),result)
        for call in host.popen.call_args_list:
            self.assertIsInstance(call.args[0],list)
            self.assertFalse(call.kwargs["shell"])
            self.assertIn(str(Path(traffic.__file__).resolve()),call.args[0])

    def test_worker_process_timeout_cleanup(self) -> None:
        """Host 子进程到期或退出失败不能留在后台，也不返回伪成功 summary。"""
        process = Mock()
        process.poll.return_value = None
        process.communicate.side_effect = subprocess.TimeoutExpired("worker",1)
        process.wait.side_effect = [subprocess.TimeoutExpired("worker",3),0]
        host = SimpleNamespace(name="h8",popen=Mock(return_value=process))
        with self.assertRaises(subprocess.TimeoutExpired):
            traffic.run_high_rate_tcp(host)
        process.terminate.assert_called_once()
        process.kill.assert_called_once()

    def test_namespace_guard_and_cli_validation(self) -> None:
        """宿主 namespace/Windows 被拒绝；--help 无网络，非法参数先于 namespace 检查。"""
        with patch.object(traffic.sys,"platform","win32"), self.assertRaises(RuntimeError):
            traffic.ensure_namespace("h1")
        with patch.object(traffic.sys,"platform","linux"), patch.object(traffic.os,"stat",return_value=SimpleNamespace(st_ino=1)), self.assertRaises(RuntimeError):
            traffic.ensure_namespace("h1")
        with patch.object(traffic,"ensure_namespace") as guard, patch('sys.stderr',new=io.StringIO()), self.assertRaises(SystemExit):
            traffic.main(['--mode','tcp','--source','h1','--rate','nan'])
        guard.assert_not_called()

    def test_pure_modules_import_without_ryu_or_mininet(self) -> None:
        """新模块只依赖标准库；在干净子进程拦截网络框架导入。"""
        code = """
import builtins
original = builtins.__import__
def guard(name: str, *args, **kwargs) -> object:
    '''禁止框架导入，仅委托标准库与纯模块。'''
    if name.split('.')[0] in ('ryu','mininet'):
        raise AssertionError(name)
    return original(name,*args,**kwargs)
builtins.__import__ = guard
import Codes.traffic_generator, Codes.tcp_server, Codes.monitoring
"""
        result = subprocess.run([sys.executable,'-B','-c',code],cwd=Path(__file__).resolve().parents[1],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
