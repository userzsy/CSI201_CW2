"""Target T3-04/F-07/C-13 with independent kernel-layout/counter oracles and fake sockets/clocks.

Retains the original 276-test assertions within the current suite. TCP_INFO counts
deliberately differ from message counts to avoid circular packet-rate validation. Also checks
C-01 lowercase entry points. All measurements here are fixtures, not coursework experiment
results.
"""

import ast
from dataclasses import asdict
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from Codes import traffic_generator as traffic
from test_traffic_generator import Clock, FakeSocket


def info_bytes(mss: int = 1000, data: int = 10, total: int = 20) -> bytes:
    """Construct an independent 160-byte Linux UAPI fixture without implementation offset
    constants.
    """
    raw = bytearray(160)
    for offset,value in ((16,mss),(136,total),(156,data)):
        struct.pack_into('=I',raw,offset,value)
    return bytes(raw)


class SegmentSocket(FakeSocket):
    """Extend the socket double with independent kernel counters without real connections or
    TCP_INFO reads.
    """

    def __init__(self, clock: Clock, segments_per_write: int = 1, mss: int = 1000) -> None:
        """Store the fake clock, segments per write and MSS as test-only state."""
        super().__init__()
        self.clock,self.segments_per_write,self.mss = clock,segments_per_write,mss
        self.data,self.total = 10,20
        self.send_times = []
        self.info_calls = []
        self.exchange_delay = 0.0
        self.info_error_on = None

    def sendall(self, payload: bytes) -> None:
        """Record send times, increment data/total independently with one extra control segment,
        then simulate a reply.
        """
        self.send_times.append(self.clock())
        self.data += self.segments_per_write
        self.total += self.segments_per_write+1
        super().sendall(payload)
        self.clock.sleep(self.exchange_delay)

    def getsockopt(self, level: int, option: int, size: int) -> bytes:
        """Return an in-memory UAPI snapshot, record arguments and reject reads after close;
        allow injected errors.
        """
        if self.closed:
            raise AssertionError('measurement after socket close')
        self.info_calls.append((level,option,size))
        if len(self.info_calls) == self.info_error_on:
            raise OSError('fixture TCP_INFO unavailable')
        return info_bytes(self.mss,self.data,self.total)


class TCPInfoTests(unittest.TestCase):
    """Check field layout, counter deltas and missing/error handling without assuming one message
    equals one packet.
    """

    def test_native_endian_uapi_offsets_and_extended_tail(self) -> None:
        """Independently verify v4.6+ offsets MSS=16, total=136 and data=156 with an extensible
        tail.
        """
        expected = dict(send_mss_bytes=1460,data_segments=60,total_segments=100)
        self.assertEqual(traffic._parse_tcp_info(info_bytes(1460,60,100)),expected)
        self.assertEqual(traffic._parse_tcp_info(info_bytes(1460,60,100)+b'\0'*80),expected)

    def test_short_old_kernel_or_nonbyte_layout_rejected(self) -> None:
        """Reject old 104-byte or incomplete layouts instead of substituting padding or message
        counts.
        """
        for raw in (b'',bytes(104),bytes(159),None,160):
            with self.subTest(raw_type=type(raw)), self.assertRaises(ValueError):
                traffic._parse_tcp_info(raw)

    def test_invalid_mss_or_data_greater_than_total_rejected(self) -> None:
        """Reject zero, undersized or non-IPv4 MSS and inconsistent segment counters."""
        for raw in (info_bytes(0),info_bytes(1),info_bytes(65536),info_bytes(data=21,total=20)):
            with self.assertRaises(ValueError):
                traffic._parse_tcp_info(raw)

    def test_reader_uses_existing_socket_and_exact_option_length(self) -> None:
        """Read TCP_INFO from the existing socket with sufficient length and no extra socket or
        thread.
        """
        client = Mock()
        client.getsockopt.return_value = info_bytes()
        with patch.object(traffic.sys,'platform','linux'), patch.object(traffic.socket,'TCP_INFO',11,create=True):
            self.assertEqual(traffic._read_tcp_info(client)['data_segments'],10)
        client.getsockopt.assert_called_once_with(traffic.socket.IPPROTO_TCP,11,160)

    def test_nonlinux_reader_fails_before_socket_call(self) -> None:
        """Reject the Linux layout on Windows before reading socket or system statistics."""
        client = Mock()
        with patch.object(traffic.sys,'platform','win32'), self.assertRaises(OSError):
            traffic._read_tcp_info(client)
        client.getsockopt.assert_not_called()

    def test_reader_propagates_native_getsockopt_error(self) -> None:
        """Propagate native getsockopt errors so the worker records UNAVAILABLE without
        fabricated counters.
        """
        client = Mock()
        client.getsockopt.side_effect = OSError('fixture unsupported')
        with patch.object(traffic.sys,'platform','linux'), patch.object(traffic.socket,'TCP_INFO',11,create=True), self.assertRaises(OSError):
            traffic._read_tcp_info(client)

    def test_linux_build_without_tcp_info_constant_is_unavailable(self) -> None:
        """Report unavailable TCP_INFO when Python lacks the constant without guessing its value
        or reading the socket.
        """
        client = Mock()
        with patch.object(traffic.sys,'platform','linux'), patch.object(traffic,'socket',SimpleNamespace(IPPROTO_TCP=6)), self.assertRaises(OSError):
            traffic._read_tcp_info(client)
        client.getsockopt.assert_not_called()

    def test_segment_rate_message_rate_total_and_deviation_are_distinct(self) -> None:
        """Distinguish two messages from 30 data segments over two seconds, total 50 segments and
        +50 percent target deviation.
        """
        first = dict(data_segments=10,total_segments=20)
        last = dict(data_segments=40,total_segments=70)
        result = traffic._tcp_rate_summary(10,2,2,first,last)
        self.assertEqual((result['observed_tcp_data_segments'],result['observed_tcp_data_rate_pps']),(30,15))
        self.assertEqual((result['observed_tcp_total_segments'],result['observed_tcp_total_rate_pps']),(50,25))
        self.assertEqual((result['application_message_count'],result['application_message_rate_per_s']),(2,1))
        self.assertEqual((result['rate_deviation_percent'],result['rate_control_status']),(50,'ABOVE_TARGET'))

    def test_real_zero_segments_are_measured_zero_not_missing(self) -> None:
        """Report zero only for unchanged observed counters over positive elapsed time, with -100
        percent deviation.
        """
        point = dict(data_segments=10,total_segments=20)
        result = traffic._tcp_rate_summary(10,4,2,point,point)
        self.assertEqual((result['observed_tcp_data_rate_pps'],result['rate_deviation_percent']),(0,-100))
        self.assertEqual(result['rate_measurement_status'],'MEASURED')
        self.assertEqual(result['application_message_count'],4)

    def test_exact_target_without_invented_course_tolerance(self) -> None:
        """Report exact 10 data segments/s as AT_TARGET without inventing a coursework tolerance."""
        result = traffic._tcp_rate_summary(10,8,2,dict(data_segments=0,total_segments=2),dict(data_segments=20,total_segments=24))
        self.assertEqual((result['rate_deviation_percent'],result['rate_control_status']),(0,'AT_TARGET'))

    def test_zero_negative_nonfinite_duration_has_no_rate(self) -> None:
        """Retain observed deltas but leave rate/deviation empty for zero, negative or nonfinite
        elapsed time.
        """
        for elapsed in (0,-1,float('nan'),float('inf'),True):
            result = traffic._tcp_rate_summary(10,1,elapsed,dict(data_segments=0,total_segments=2),dict(data_segments=1,total_segments=3))
            self.assertEqual(result['rate_measurement_status'],'INVALID_DURATION')
            self.assertIsNone(result['observed_tcp_data_rate_pps'])
            self.assertIsNone(result['rate_deviation_percent'])
            self.assertEqual(result['observed_tcp_data_segments'],1)

    def test_counter_regression_wrap_or_inconsistent_delta_not_guessed(self) -> None:
        """Reject counter regression, guessed u32 wrap and data deltas exceeding total deltas."""
        for first,last in ((dict(data_segments=10,total_segments=20),dict(data_segments=9,total_segments=21)),
                           (dict(data_segments=2**32-1,total_segments=2**32-1),dict(data_segments=1,total_segments=2)),
                           (dict(data_segments=10,total_segments=20),dict(data_segments=12,total_segments=21))):
            result = traffic._tcp_rate_summary(10,1,2,first,last)
            self.assertEqual(result['rate_measurement_status'],'INVALID_COUNTERS')
            self.assertIsNone(result['observed_tcp_data_segments'])
            self.assertIsNone(result['observed_tcp_data_rate_pps'])

    def test_unavailable_measurement_never_falls_back_to_messages_or_target(self) -> None:
        """Keep messages and elapsed time when measurement is unavailable while leaving
        segment/rate/deviation fields empty.
        """
        result = traffic._tcp_rate_summary(10,4,2,None,None,'fixture unsupported')
        self.assertEqual(result['rate_measurement_status'],'UNAVAILABLE')
        self.assertEqual(result['application_message_rate_per_s'],2)
        for key in ('observed_tcp_data_segments','observed_tcp_total_segments','observed_tcp_data_rate_pps','rate_deviation_percent'):
            self.assertIsNone(result[key])

    def test_rate_validation_accepts_positive_finite_and_rejects_invalid(self) -> None:
        """Validate positive finite target rates before launch and reject invalid helper
        denominators or message counts.
        """
        for rate in (0.25,2,100.5):
            traffic.validate_parameters('tcp','h1','h7',rate,2,5001,128)
        for rate in (0,-1,True,float('nan'),float('inf'),'10'):
            with self.assertRaises(ValueError):
                traffic.validate_parameters('tcp','h1','h7',rate,2,5001,128)
            with self.assertRaises(ValueError):
                traffic._tcp_rate_summary(rate,1,1,None,None)
        with self.assertRaises(ValueError):
            traffic._tcp_rate_summary(10,-1,1,None,None)


class TCPPacketWorkerTests(unittest.TestCase):
    """Exercise the real worker with same-socket snapshots to check pacing, MSS, statistics and
    cleanup using doubles.
    """

    def options(self, **changes: object) -> SimpleNamespace:
        """Default to normal h1 TCP with existing units and ranges and test-only data."""
        values = dict(mode='tcp',source='h1',destination='h7',rate=2.0,duration=2.0,port=5001,payload_size=128,count=None)
        values.update(changes)
        return SimpleNamespace(**values)

    def run_worker(self, client: SegmentSocket, options: SimpleNamespace) -> traffic.TrafficResult:
        """Set Linux capability labels while supplying all socket operations through in-memory
        doubles.
        """
        with patch.object(traffic.sys,'platform','linux'), patch.object(traffic.socket,'TCP_INFO',11,create=True):
            return traffic._tcp_worker(options,threading.Event(),Mock(return_value=client),client.clock,client.clock.sleep)

    def test_two_targets_change_actual_segment_pacing_and_measured_rate(self) -> None:
        """Check independent two-second fixtures targeting 2/4 segments/s with observed counts
        4/8.
        """
        for target in (2,4):
            clock = Clock()
            client = SegmentSocket(clock)
            result = self.run_worker(client,self.options(rate=target))
            self.assertEqual(result.messages_sent,target*2)
            self.assertEqual(result.observed_tcp_data_segments,target*2)
            self.assertEqual(result.observed_tcp_data_rate_pps,target)
            self.assertEqual(result.measurement_duration_s,2)
            self.assertEqual(len(client.info_calls),2)
            self.assertTrue(client.closed)
            self.assertTrue(all(b-a >= 1/target-1e-12 for a,b in zip(client.send_times,client.send_times[1:])))

    def test_multiple_kernel_segments_per_message_are_reported_independently(self) -> None:
        """Report four messages and eight data segments independently as 4 pps, +100 percent
        versus a 2 pps target.
        """
        client = SegmentSocket(Clock(),segments_per_write=2)
        result = self.run_worker(client,self.options())
        self.assertEqual((result.application_message_count,result.observed_tcp_data_segments),(4,8))
        self.assertEqual((result.observed_tcp_data_rate_pps,result.rate_deviation_percent),(4,100))
        self.assertEqual(result.rate_control_status,'ABOVE_TARGET')
        self.assertEqual(result.records[0]['tcp_info_end']['data_segments'],18)

    def test_payload_cap_accounts_for_newline_and_records_request(self) -> None:
        """Cap a requested 2000-byte payload to 999 bytes plus newline for MSS=1000 and retain
        both sizes.
        """
        client = SegmentSocket(Clock(),mss=1000)
        result = self.run_worker(client,self.options(payload_size=2000))
        self.assertEqual((result.requested_payload_size,result.effective_payload_size,result.tcp_send_mss_bytes),(2000,999,1000))
        self.assertTrue(all(len(frame)==1000 and frame.endswith(b'\n') for frame in client.messages))

    def test_slow_response_does_not_catch_up_and_reports_below_target(self) -> None:
        """Avoid catch-up when a 0.7-second response exceeds the 0.5-second interval and use the
        observed 2.1-second window.
        """
        client = SegmentSocket(Clock())
        client.exchange_delay = 0.7
        result = self.run_worker(client,self.options())
        self.assertEqual(result.application_message_count,3)
        self.assertAlmostEqual(result.measurement_duration_s,2.1)
        self.assertAlmostEqual(result.observed_tcp_data_rate_pps,3/2.1)
        self.assertEqual(result.rate_control_status,'BELOW_TARGET')
        self.assertTrue(all(b-a >= 0.5 for a,b in zip(client.send_times,client.send_times[1:])))

    def test_scheduling_delay_never_creates_catchup_burst_or_negative_sleep(self) -> None:
        """Schedule from actual send times after an extra 30 ms sleep delay without catch-up
        bursts or negative waits.
        """
        clock = Clock()
        client = SegmentSocket(clock)
        def delayed_sleep(seconds: float) -> None:
            """Assert nonnegative waits and advance fake scheduling delay without real sleep."""
            self.assertGreaterEqual(seconds,0)
            clock.sleep(seconds+0.03)
        with patch.object(traffic.sys,'platform','linux'), patch.object(traffic.socket,'TCP_INFO',11,create=True):
            result = traffic._tcp_worker(self.options(),threading.Event(),Mock(return_value=client),clock,delayed_sleep)
        self.assertTrue(all(b-a >= 0.5 for a,b in zip(client.send_times,client.send_times[1:])))
        self.assertLess(result.observed_tcp_data_rate_pps,2)

    def test_initial_or_final_measurement_failure_keeps_service_and_closes_socket(self) -> None:
        """Preserve TCP service and close the same socket when either measurement snapshot fails."""
        for failure_call in (1,2):
            client = SegmentSocket(Clock())
            client.info_error_on = failure_call
            result = self.run_worker(client,self.options())
            self.assertEqual(result.messages_sent,4)
            self.assertEqual(result.errors,[])
            self.assertEqual(result.rate_measurement_status,'UNAVAILABLE')
            self.assertIsNone(result.observed_tcp_data_rate_pps)
            self.assertIsNone(result.observed_tcp_data_segments)
            self.assertIn('unavailable',result.rate_measurement_error)
            self.assertTrue(client.closed)

    def test_failed_response_can_have_data_segment_without_acknowledged_message(self) -> None:
        """Allow one transmitted data segment despite zero acknowledged messages after server
        response failure.
        """
        client = SegmentSocket(Clock())
        client.exchange_delay = 0.25
        client.recv = Mock(return_value=b'')
        result = self.run_worker(client,self.options())
        self.assertEqual((result.messages_sent,result.observed_tcp_data_segments),(0,1))
        self.assertEqual(result.observed_tcp_data_rate_pps,4)
        self.assertTrue(result.errors)
        self.assertTrue(client.closed)

    def test_old_or_invalid_tcp_info_keeps_traffic_but_never_fabricates_pps(self) -> None:
        """Preserve service with an old layout or invalid MSS while leaving unverified
        segment-rate fields empty.
        """
        for raw in (bytes(104),info_bytes(mss=0),info_bytes(data=30,total=20)):
            client = SegmentSocket(Clock())
            client.getsockopt = Mock(return_value=raw)
            result = self.run_worker(client,self.options())
            self.assertEqual(result.messages_sent,4)
            self.assertEqual(result.rate_measurement_status,'UNAVAILABLE')
            self.assertIsNone(result.observed_tcp_data_segments)
            self.assertIsNone(result.observed_tcp_data_rate_pps)
            self.assertTrue(client.closed)

    def test_early_stop_uses_actual_window_not_requested_duration(self) -> None:
        """Use the observed 0.1-second early-stop window rather than the planned 20-second
        duration.
        """
        clock,stop = Clock(),threading.Event()
        client = SegmentSocket(clock)
        def sleep(seconds: float) -> None:
            """Simulate a stop signal after the first short paced wait using only the fake clock."""
            clock.sleep(seconds)
            stop.set()
        with patch.object(traffic.sys,'platform','linux'), patch.object(traffic.socket,'TCP_INFO',11,create=True):
            result = traffic._tcp_worker(self.options(rate=0.1,duration=20),stop,Mock(return_value=client),clock,sleep)
        self.assertTrue(result.interrupted)
        self.assertEqual((result.measurement_duration_s,result.observed_tcp_data_segments),(0.1,1))
        self.assertEqual(result.observed_tcp_data_rate_pps,10)
        self.assertTrue(client.closed)

    def test_connection_failure_has_no_fake_observation(self) -> None:
        """Keep connection failures without reading TCP_INFO or inventing zero pps."""
        client = SegmentSocket(Clock())
        client.fail = True
        result = self.run_worker(client,self.options())
        self.assertEqual(result.rate_measurement_status,'NOT_CONNECTED')
        self.assertEqual(client.info_calls,[])
        self.assertIsNone(result.observed_tcp_data_segments)
        self.assertIsNone(result.measurement_duration_s)
        self.assertTrue(client.closed)

    def test_interrupted_exchange_still_closes_measurement_socket(self) -> None:
        """Read final counters and close the socket without swallowing the original
        KeyboardInterrupt.
        """
        client = SegmentSocket(Clock())
        failure = KeyboardInterrupt('fixture stopped')
        client.recv = Mock(side_effect=failure)
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.run_worker(client,self.options())
        self.assertIs(caught.exception,failure)
        self.assertTrue(client.closed)

    def test_high_rate_retains_distinct_connections_and_never_reads_tcp_info(self) -> None:
        """Preserve T4 per-connection low/high modes with distinct source ports and
        connections/s, without normal TCP_INFO measurement.
        """
        clock = Clock()
        clients = [FakeSocket() for _ in range(4)]
        reader = Mock(side_effect=AssertionError('high-rate measurement must not run'))
        result = traffic._tcp_worker(self.options(mode='high-rate-tcp',source='h8'),threading.Event(),
                                     Mock(side_effect=clients),clock,clock.sleep,reader)
        self.assertEqual([client.bound[1] for client in clients],[20000,20001,20002,20003])
        self.assertEqual(result.rate_measurement_status,'NOT_APPLICABLE')
        reader.assert_not_called()

    def test_icmp_semantics_and_rate_json_roundtrip_are_compatible(self) -> None:
        """Keep ICMP packet counts from ping and preserve TrafficJob parsing of extended
        normal-TCP JSON.
        """
        process = Mock(returncode=0)
        process.poll.return_value = 0
        process.communicate.return_value = ('2 packets transmitted, 1 received','')
        with patch.object(traffic.subprocess,'Popen',return_value=process):
            ping = traffic._icmp_worker(self.options(mode='icmp',count=2))
        self.assertEqual((ping.attempts,ping.packets_received),(2,1))
        self.assertEqual(ping.rate_measurement_status,'NOT_APPLICABLE')
        result = self.run_worker(SegmentSocket(Clock()),self.options())
        self.assertEqual(traffic.TrafficResult(**json.loads(json.dumps(asdict(result)))),result)


class CanonicalEntryTests(unittest.TestCase):
    """Check C-01 lowercase filenames, imports and commands without rewriting historical PDF or
    audit references.
    """

    def test_one_lowercase_file_and_both_actual_entrypoints(self) -> None:
        """Check exact case and both direct/package --help entry points without starting
        experiments.
        """
        root = Path(__file__).resolve().parents[1]
        self.assertEqual([p.name for p in (root/'Codes').iterdir() if p.name.lower()=='experiment.py'],['experiment.py'])
        for args in (['Codes/experiment.py','--help'],['-m','Codes.experiment','--help']):
            result = subprocess.run([sys.executable,'-B',*args],cwd=root,capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
        for path in (root/'Codes').glob('*.py'):
            for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
                names = [a.name for a in node.names] if isinstance(node,ast.Import) else ([node.module or ''] if isinstance(node,ast.ImportFrom) else [])
                self.assertFalse(any('Experiment' in name.split('.') for name in names),str(path))
        for name in ('README.md','docs/architecture.md','docs/interface-contracts.md','docs/implementation-plan.md'):
            commands = (root/name).read_text(encoding='utf-8')
            self.assertIsNone(re.search(r'\bpython3?\s+(?:-m\s+)?(?:Codes[./])?Experiment(?:\.|\s|$)',commands),name)
