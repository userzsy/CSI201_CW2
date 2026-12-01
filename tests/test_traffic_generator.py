"""Test Task 3 traffic with fake Host/socket/clock/ping objects, without Windows or Mininet
networking. RTM: T3-02..05, T4-03 and T5-01/07; these fixtures neither produce nor verify wire
pps.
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
    """Provide an advanceable monotonic clock without real pacing delays."""

    def __init__(self) -> None:
        """Initialize in-memory time at zero seconds."""
        self.value = 0.0

    def __call__(self) -> float:
        """Return current test seconds without I/O."""
        return self.value

    def sleep(self, seconds: float) -> None:
        """Advance fake time and accumulate positive waits without real sleep."""
        self.value += seconds


class FakeSocket:
    """Record bind/connect/send/close and simulate partial replies and failures without real
    sockets.
    """

    def __init__(self, fail: bool = False) -> None:
        """Store failure switches and call state without network effects."""
        self.fail = fail
        self.closed = False
        self.messages = []
        self.responses = []

    def settimeout(self, seconds: float) -> None:
        """Record bounded connection/response timeouts."""
        self.timeout = seconds

    def setsockopt(self, *args: object) -> None:
        """Record TCP_NODELAY arguments without changing OS settings."""
        self.option = args

    def bind(self, address: tuple) -> None:
        """Record source IP/port and simulate OS allocation for port zero."""
        self.bound = address

    def connect(self, address: tuple) -> None:
        """Record the destination and inject OSError to represent mitigation-time connection
        failure.
        """
        self.destination = address
        if self.fail:
            raise OSError("injected connect failure")

    def getsockname(self) -> tuple:
        """Return the fixture-assigned source port rather than reporting bind0 as the on-wire
        tuple.
        """
        return self.bound[0], self.bound[1] or 12345

    def sendall(self, payload: bytes) -> None:
        """Record frames and split replies to test partial recv handling."""
        self.messages.append(payload)
        self.responses.extend([b"O", b"K\n"])

    def recv(self, size: int) -> bytes:
        """Return one supplied fragment without reading a network."""
        return self.responses.pop(0)

    def close(self) -> None:
        """Record cleanup for normal, error and interruption assertions."""
        self.closed = True


class TrafficTests(unittest.TestCase):
    """Check requirement semantics and resource ownership without validating real rates; tests
    return None.
    """

    def options(self, mode: str = "tcp", **overrides: object) -> SimpleNamespace:
        """Create options with independently specified expected rates and attempt counts."""
        values = dict(mode=mode, source="h8" if mode == "high-rate-tcp" else "h1",
                      destination="h7", rate=2.0, duration=2.0, port=5001, payload_size=8, count=None)
        values.update(overrides)
        return SimpleNamespace(**values)

    def validate(self, **overrides: object) -> None:
        """Call public pure validation using the same options without processes or sockets."""
        options = self.options(**overrides)
        traffic.validate_parameters(options.mode, options.source, options.destination, options.rate,
                                    options.duration, options.port, options.payload_size, options.count)

    def test_argument_validation_before_process(self) -> None:
        """Reject NaN, infinity, bool and invalid ports, sizes, names or modes before
        constructing process input.
        """
        for values in (dict(rate=0), dict(rate=float('nan')), dict(rate=float('inf')), dict(duration=-1),
                       dict(duration=True), dict(port=True), dict(port=65536), dict(payload_size=0),
                       dict(payload_size=65537), dict(source="h1; touch bad"), dict(destination="h9"),
                       dict(mode="bad"), dict(count=1), dict(mode="tcp", destination="h2")):
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.validate(**values)

    def test_high_rate_scope_and_port_budget(self) -> None:
        """Allow high-rate traffic only from h8 to h7 and reject exhausted source-port budgets
        without wraparound.
        """
        self.validate(mode="high-rate-tcp", source="h8")
        for values in (dict(source="h1"), dict(rate=50000, duration=2)):
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.validate(mode="high-rate-tcp", **values)

    def test_icmp_argv_rate_duration_count(self) -> None:
        """Build Linux ping argv with source IP, interval and count; enforce duration in the
        parent without shell interpolation.
        """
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
        """Check P9-01/T3-02: -c limits sends without replies while the parent independently
        limits duration.
        """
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
        """Send SIGINT on duration expiry and parse actual ping counts rather than planned sends."""
        process = Mock(returncode=1)
        process.poll.return_value = 1
        process.communicate.side_effect = [subprocess.TimeoutExpired("ping",2), ("2 packets transmitted, 0 received", "")]
        with patch.object(traffic.subprocess, "Popen", return_value=process):
            result = traffic._icmp_worker(self.options(mode="icmp"))
        process.send_signal.assert_called_once_with(traffic.signal.SIGINT)
        self.assertEqual(result.attempts, 2)

    def test_icmp_bad_output_and_interrupt_cleanup(self) -> None:
        """Report missing statistics or interruption and clean up ping without invented results."""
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
        """Use one persistent connection for two messages/s over two seconds and assemble partial
        replies.
        """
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
        """Check T3-02/T5-01: close both ping pipes on stop failure and preserve a primary worker
        error.
        """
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
        """Use four distinct source ports for four connections, each sending one frame and
        closing.
        """
        clock, clients = Clock(), [FakeSocket() for _ in range(4)]
        result = traffic._tcp_worker(self.options(mode="high-rate-tcp"), threading.Event(),
                                     Mock(side_effect=clients),clock,clock.sleep)
        self.assertEqual((result.attempts,result.successful_connections,result.messages_sent),(4,4,4))
        self.assertEqual([c.bound[1] for c in clients],[20000,20001,20002,20003])
        self.assertTrue(all(c.closed and len(c.messages)==1 for c in clients))
        self.assertTrue(all('ended_at' in row for row in result.records))

    def test_pacing_clock_crossing_due_never_requests_negative_sleep(self) -> None:
        """Check T3-04: handle a due time crossed between clock reads without negative sleep."""
        current = [0.0]
        def clock() -> float:
            """Advance 70 ms per read so scheduling can cross due before wait calculation."""
            current[0] += 0.07
            return current[0]
        def sleep(seconds: float) -> None:
            """Reject negative waits like time.sleep while advancing only in-memory time."""
            if seconds < 0:
                raise ValueError('sleep length must be non-negative')
            current[0] += seconds
        client = FakeSocket()
        result = traffic._tcp_worker(self.options(rate=2,duration=2),threading.Event(),
                                     Mock(return_value=client),clock,sleep)
        self.assertGreater(result.messages_sent,0)
        self.assertTrue(client.closed)

    def test_failures_consume_ports_and_do_not_crash(self) -> None:
        """Consume ports and record errors during two rejected connections, then recover while
        retaining pacing.
        """
        clock, clients = Clock(), [FakeSocket(True),FakeSocket(True),FakeSocket(),FakeSocket()]
        result = traffic._tcp_worker(self.options(mode="high-rate-tcp"),threading.Event(),
                                     Mock(side_effect=clients),clock,clock.sleep)
        self.assertEqual((result.attempts,result.successful_connections,result.failed_connections),(4,2,2))
        self.assertEqual(len(result.errors),2)
        self.assertEqual([c.bound[1] for c in clients],[20000,20001,20002,20003])
        self.assertTrue(all(c.closed for c in clients))

    def test_persistent_connection_failure_does_not_reconnect(self) -> None:
        """Keep normal TCP persistent without converting failure into rapid reconnects."""
        clock, client = Clock(), FakeSocket(True)
        result = traffic._tcp_worker(self.options(),threading.Event(),Mock(return_value=client),clock,clock.sleep)
        self.assertEqual((result.attempts,result.failed_connections),(1,1))
        self.assertTrue(client.closed)

    def test_bind_failure_does_not_claim_a_connection_was_attempted(self) -> None:
        """Check T3-05/T5-07: a bind failure before connect cannot be counted as observed network
        blocking.
        """
        clock,client = Clock(),FakeSocket()
        client.bind = Mock(side_effect=OSError('fixture bind failed'))
        result = traffic._tcp_worker(self.options(),threading.Event(),Mock(return_value=client),clock,clock.sleep)
        self.assertFalse(result.records[0]['connect_attempted'])
        self.assertFalse(result.records[0]['connected'])
        self.assertTrue(client.closed)

    def test_response_error_is_distinct_from_connect_failure(self) -> None:
        """Keep successful connection counts separate from later payload-response errors."""
        clock, client = Clock(), FakeSocket()
        client.recv = Mock(return_value=b"")
        result = traffic._tcp_worker(self.options(),threading.Event(),Mock(return_value=client),clock,clock.sleep)
        self.assertEqual((result.successful_connections,result.failed_connections,result.messages_sent),(1,0,0))
        self.assertTrue(result.errors)
        self.assertTrue(client.closed)

    def test_clean_stop_during_long_pacing_wait(self) -> None:
        """Check stop frequently during long low-rate waits rather than waiting until the next
        send.
        """
        clock, stop, client = Clock(), threading.Event(), FakeSocket()
        def sleep(seconds: float) -> None:
            """Advance a short wait and simulate a stop signal without real waiting."""
            clock.sleep(seconds)
            stop.set()
        result = traffic._tcp_worker(self.options(rate=0.1,duration=20),stop,Mock(return_value=client),clock,sleep)
        self.assertTrue(result.interrupted)
        self.assertLessEqual(clock(),0.1)
        self.assertTrue(client.closed)

    def test_namespace_host_process_and_consistent_result(self) -> None:
        """Run all public modes through the source Host.popen and parse a consistent worker JSON
        schema.
        """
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
        """Reap timed-out or failed Host workers without returning a false successful summary."""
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
        """Reject Windows/root-namespace execution, keep --help network-free and validate
        arguments before namespace checks.
        """
        with patch.object(traffic.sys,"platform","win32"), self.assertRaises(RuntimeError):
            traffic.ensure_namespace("h1")
        with patch.object(traffic.sys,"platform","linux"), patch.object(traffic.os,"stat",return_value=SimpleNamespace(st_ino=1)), self.assertRaises(RuntimeError):
            traffic.ensure_namespace("h1")
        with patch.object(traffic,"ensure_namespace") as guard, patch('sys.stderr',new=io.StringIO()), self.assertRaises(SystemExit):
            traffic.main(['--mode','tcp','--source','h1','--rate','nan'])
        guard.assert_not_called()

    def test_pure_modules_import_without_ryu_or_mininet(self) -> None:
        """Check standard-library-only modules in a clean subprocess that blocks Ryu/Mininet
        imports.
        """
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
