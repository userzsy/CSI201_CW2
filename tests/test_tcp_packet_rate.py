"""T3-04/F-07/C-13定向回归：独立内核布局/计数oracle、假socket/时钟，无真实流量。

保留原276项测试与断言。TCP_INFO计数故意可不同于消息数，避免以应用层计数自证包率。
同时检查C-01小写入口；所有测量均是内存fixture，不能作为课程实验结果。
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
    """独立按Linux UAPI字节偏移构造160字节fixture，不引用待测实现的offset常量。"""
    raw = bytearray(160)
    for offset,value in ((16,mss),(136,total),(156,data)):
        struct.pack_into('=I',raw,offset,value)
    return bytes(raw)


class SegmentSocket(FakeSocket):
    """已有码Socket替身加上独立内核计数；不建立连接或读取实际TCP_INFO。"""

    def __init__(self, clock: Clock, segments_per_write: int = 1, mss: int = 1000) -> None:
        """保存假时钟、每次写的段数与MSS；所有counter仅用于测试，不写课程结果。"""
        super().__init__()
        self.clock,self.segments_per_write,self.mss = clock,segments_per_write,mss
        self.data,self.total = 10,20
        self.send_times = []
        self.info_calls = []
        self.exchange_delay = 0.0
        self.info_error_on = None

    def sendall(self, payload: bytes) -> None:
        """记录实际调用时刻，单独递增data/total（额外1纯控制段），再模拟应用应答。"""
        self.send_times.append(self.clock())
        self.data += self.segments_per_write
        self.total += self.segments_per_write+1
        super().sendall(payload)
        self.clock.sleep(self.exchange_delay)

    def getsockopt(self, level: int, option: int, size: int) -> bytes:
        """返回内存UAPI快照，记录参数并拒绝关闭后读取；可注入getsockopt失败。"""
        if self.closed:
            raise AssertionError('measurement after socket close')
        self.info_calls.append((level,option,size))
        if len(self.info_calls) == self.info_error_on:
            raise OSError('fixture TCP_INFO unavailable')
        return info_bytes(self.mss,self.data,self.total)


class TCPInfoTests(unittest.TestCase):
    """核对字段布局、真实counter差值与缺值/异常处理，不假定一消息等于一包。"""

    def test_native_endian_uapi_offsets_and_extended_tail(self) -> None:
        """v4.6+的MSS16、total136、data156偏移独立验证；追加新字段不改变前缀。"""
        expected = dict(send_mss_bytes=1460,data_segments=60,total_segments=100)
        self.assertEqual(traffic._parse_tcp_info(info_bytes(1460,60,100)),expected)
        self.assertEqual(traffic._parse_tcp_info(info_bytes(1460,60,100)+b'\0'*80),expected)

    def test_short_old_kernel_or_nonbyte_layout_rejected(self) -> None:
        """旧104字节及不完整前缀不能把填充/消息数当data_segs_out。"""
        for raw in (b'',bytes(104),bytes(159),None,160):
            with self.subTest(raw_type=type(raw)), self.assertRaises(ValueError):
                traffic._parse_tcp_info(raw)

    def test_invalid_mss_or_data_greater_than_total_rejected(self) -> None:
        """零/过小/非IPv4大小MSS及不一致段数不能进入可信测量。"""
        for raw in (info_bytes(0),info_bytes(1),info_bytes(65536),info_bytes(data=21,total=20)):
            with self.assertRaises(ValueError):
                traffic._parse_tcp_info(raw)

    def test_reader_uses_existing_socket_and_exact_option_length(self) -> None:
        """只读同一socket，不建立观测socket/线程，长度包含data_segs_out。"""
        client = Mock()
        client.getsockopt.return_value = info_bytes()
        with patch.object(traffic.sys,'platform','linux'), patch.object(traffic.socket,'TCP_INFO',11,create=True):
            self.assertEqual(traffic._read_tcp_info(client)['data_segments'],10)
        client.getsockopt.assert_called_once_with(traffic.socket.IPPROTO_TCP,11,160)

    def test_nonlinux_reader_fails_before_socket_call(self) -> None:
        """Windows不使用Linux布局；不可用明确报错，不读取系统网络统计。"""
        client = Mock()
        with patch.object(traffic.sys,'platform','win32'), self.assertRaises(OSError):
            traffic._read_tcp_info(client)
        client.getsockopt.assert_not_called()

    def test_reader_propagates_native_getsockopt_error(self) -> None:
        """真实能力/权限错误交给worker记录UNAVAILABLE，不伪造TCP计数。"""
        client = Mock()
        client.getsockopt.side_effect = OSError('fixture unsupported')
        with patch.object(traffic.sys,'platform','linux'), patch.object(traffic.socket,'TCP_INFO',11,create=True), self.assertRaises(OSError):
            traffic._read_tcp_info(client)

    def test_linux_build_without_tcp_info_constant_is_unavailable(self) -> None:
        """Python未暴露TCP_INFO时不猜常量值或结构，必须报告不可用且不读socket。"""
        client = Mock()
        with patch.object(traffic.sys,'platform','linux'), patch.object(traffic,'socket',SimpleNamespace(IPPROTO_TCP=6)), self.assertRaises(OSError):
            traffic._read_tcp_info(client)
        client.getsockopt.assert_not_called()

    def test_segment_rate_message_rate_total_and_deviation_are_distinct(self) -> None:
        """2消息/2秒与30数据段/2秒独立；total含50段，目标10时偏差+50%。"""
        first = dict(data_segments=10,total_segments=20)
        last = dict(data_segments=40,total_segments=70)
        result = traffic._tcp_rate_summary(10,2,2,first,last)
        self.assertEqual((result['observed_tcp_data_segments'],result['observed_tcp_data_rate_pps']),(30,15))
        self.assertEqual((result['observed_tcp_total_segments'],result['observed_tcp_total_rate_pps']),(50,25))
        self.assertEqual((result['application_message_count'],result['application_message_rate_per_s']),(2,1))
        self.assertEqual((result['rate_deviation_percent'],result['rate_control_status']),(50,'ABOVE_TARGET'))

    def test_real_zero_segments_are_measured_zero_not_missing(self) -> None:
        """正时长且真实counter不变才是0pps，偏差-100%，并非用零填补不可用值。"""
        point = dict(data_segments=10,total_segments=20)
        result = traffic._tcp_rate_summary(10,4,2,point,point)
        self.assertEqual((result['observed_tcp_data_rate_pps'],result['rate_deviation_percent']),(0,-100))
        self.assertEqual(result['rate_measurement_status'],'MEASURED')
        self.assertEqual(result['application_message_count'],4)

    def test_exact_target_without_invented_course_tolerance(self) -> None:
        """恰好10数据段/秒是AT_TARGET；只报告有符号偏差，不设置课程未规定的容限。"""
        result = traffic._tcp_rate_summary(10,8,2,dict(data_segments=0,total_segments=2),dict(data_segments=20,total_segments=24))
        self.assertEqual((result['rate_deviation_percent'],result['rate_control_status']),(0,'AT_TARGET'))

    def test_zero_negative_nonfinite_duration_has_no_rate(self) -> None:
        """非法窗口不除零；可观察counter差仍保留，实际PPS/偏差留空。"""
        for elapsed in (0,-1,float('nan'),float('inf'),True):
            result = traffic._tcp_rate_summary(10,1,elapsed,dict(data_segments=0,total_segments=2),dict(data_segments=1,total_segments=3))
            self.assertEqual(result['rate_measurement_status'],'INVALID_DURATION')
            self.assertIsNone(result['observed_tcp_data_rate_pps'])
            self.assertIsNone(result['rate_deviation_percent'])
            self.assertEqual(result['observed_tcp_data_segments'],1)

    def test_counter_regression_wrap_or_inconsistent_delta_not_guessed(self) -> None:
        """u32回退不猜回绕；data_delta大于total_delta也不能发布速率。"""
        for first,last in ((dict(data_segments=10,total_segments=20),dict(data_segments=9,total_segments=21)),
                           (dict(data_segments=2**32-1,total_segments=2**32-1),dict(data_segments=1,total_segments=2)),
                           (dict(data_segments=10,total_segments=20),dict(data_segments=12,total_segments=21))):
            result = traffic._tcp_rate_summary(10,1,2,first,last)
            self.assertEqual(result['rate_measurement_status'],'INVALID_COUNTERS')
            self.assertIsNone(result['observed_tcp_data_segments'])
            self.assertIsNone(result['observed_tcp_data_rate_pps'])

    def test_unavailable_measurement_never_falls_back_to_messages_or_target(self) -> None:
        """测量缺失保留实测消息/时长，但数据段数/pps/偏差均为空。"""
        result = traffic._tcp_rate_summary(10,4,2,None,None,'fixture unsupported')
        self.assertEqual(result['rate_measurement_status'],'UNAVAILABLE')
        self.assertEqual(result['application_message_rate_per_s'],2)
        for key in ('observed_tcp_data_segments','observed_tcp_total_segments','observed_tcp_data_rate_pps','rate_deviation_percent'):
            self.assertIsNone(result[key])

    def test_rate_validation_accepts_positive_finite_and_rejects_invalid(self) -> None:
        """实际目标rate仍在launch前纯校验；helper也拒绝非法分母/消息数。"""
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
    """用完整实际worker配同socket内核快照替身验证pacing/MSS/统计/清理，非原生实验。"""

    def options(self, **changes: object) -> SimpleNamespace:
        """默认h1正常TCP，继承既有接口单位和范围，所有数据仅为内存fixture。"""
        values = dict(mode='tcp',source='h1',destination='h7',rate=2.0,duration=2.0,port=5001,payload_size=128,count=None)
        values.update(changes)
        return SimpleNamespace(**values)

    def run_worker(self, client: SegmentSocket, options: SimpleNamespace) -> traffic.TrafficResult:
        """仅把平台/能力标签改为Linux，真实socket API完全由内存替身提供。"""
        with patch.object(traffic.sys,'platform','linux'), patch.object(traffic.socket,'TCP_INFO',11,create=True):
            return traffic._tcp_worker(options,threading.Event(),Mock(return_value=client),client.clock,client.clock.sleep)

    def test_two_targets_change_actual_segment_pacing_and_measured_rate(self) -> None:
        """两个独立fixture目标2/4段每秒，计数分别4/8，窗口2秒，绝不把目标抄作结果。"""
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
        """故意一消息产生两内核段：4消息/8数据段，实测4pps、偏差+100%，不伪称达到目标2。"""
        client = SegmentSocket(Clock(),segments_per_write=2)
        result = self.run_worker(client,self.options())
        self.assertEqual((result.application_message_count,result.observed_tcp_data_segments),(4,8))
        self.assertEqual((result.observed_tcp_data_rate_pps,result.rate_deviation_percent),(4,100))
        self.assertEqual(result.rate_control_status,'ABOVE_TARGET')
        self.assertEqual(result.records[0]['tcp_info_end']['data_segments'],18)

    def test_payload_cap_accounts_for_newline_and_records_request(self) -> None:
        """MSS1000时请求2000字节只发送999+换行，保留请求/实际值而非静默声称完整payload。"""
        client = SegmentSocket(Clock(),mss=1000)
        result = self.run_worker(client,self.options(payload_size=2000))
        self.assertEqual((result.requested_payload_size,result.effective_payload_size,result.tcp_send_mss_bytes),(2000,999,1000))
        self.assertTrue(all(len(frame)==1000 and frame.endswith(b'\n') for frame in client.messages))

    def test_slow_response_does_not_catch_up_and_reports_below_target(self) -> None:
        """每次响应耗时0.7秒超过0.5秒间隔时不补发；使用真实2.1秒窗口计算偏差。"""
        client = SegmentSocket(Clock())
        client.exchange_delay = 0.7
        result = self.run_worker(client,self.options())
        self.assertEqual(result.application_message_count,3)
        self.assertAlmostEqual(result.measurement_duration_s,2.1)
        self.assertAlmostEqual(result.observed_tcp_data_rate_pps,3/2.1)
        self.assertEqual(result.rate_control_status,'BELOW_TARGET')
        self.assertTrue(all(b-a >= 0.5 for a,b in zip(client.send_times,client.send_times[1:])))

    def test_scheduling_delay_never_creates_catchup_burst_or_negative_sleep(self) -> None:
        """每次sleep额外延迟30ms，下一槽仍从实际send起点计算，不回追原计划时间。"""
        clock = Clock()
        client = SegmentSocket(clock)
        def delayed_sleep(seconds: float) -> None:
            """检验非负等待并推进假调度延迟，不进行真实sleep。"""
            self.assertGreaterEqual(seconds,0)
            clock.sleep(seconds+0.03)
        with patch.object(traffic.sys,'platform','linux'), patch.object(traffic.socket,'TCP_INFO',11,create=True):
            result = traffic._tcp_worker(self.options(),threading.Event(),Mock(return_value=client),clock,delayed_sleep)
        self.assertTrue(all(b-a >= 0.5 for a,b in zip(client.send_times,client.send_times[1:])))
        self.assertLess(result.observed_tcp_data_rate_pps,2)

    def test_initial_or_final_measurement_failure_keeps_service_and_closes_socket(self) -> None:
        """任一快照失败仍保留正常TCP响应，测量不可用留空，关闭同一socket而非遗留捕获资源。"""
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
        """服务器回复失败时0成功消息仍可能已发出1个数据段，不把两者等同。"""
        client = SegmentSocket(Clock())
        client.exchange_delay = 0.25
        client.recv = Mock(return_value=b'')
        result = self.run_worker(client,self.options())
        self.assertEqual((result.messages_sent,result.observed_tcp_data_segments),(0,1))
        self.assertEqual(result.observed_tcp_data_rate_pps,4)
        self.assertTrue(result.errors)
        self.assertTrue(client.closed)

    def test_old_or_invalid_tcp_info_keeps_traffic_but_never_fabricates_pps(self) -> None:
        """旧内核短布局/非法MSS可退化为未验证的正常TCP，实际段字段留空，不影响服务响应。"""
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
        """提前停止的实际窗口为0.1秒，不能用计划20秒稀释实测段率。"""
        clock,stop = Clock(),threading.Event()
        client = SegmentSocket(clock)
        def sleep(seconds: float) -> None:
            """在首个短paced等待后模拟停止信号，只推进假时钟。"""
            clock.sleep(seconds)
            stop.set()
        with patch.object(traffic.sys,'platform','linux'), patch.object(traffic.socket,'TCP_INFO',11,create=True):
            result = traffic._tcp_worker(self.options(rate=0.1,duration=20),stop,Mock(return_value=client),clock,sleep)
        self.assertTrue(result.interrupted)
        self.assertEqual((result.measurement_duration_s,result.observed_tcp_data_segments),(0.1,1))
        self.assertEqual(result.observed_tcp_data_rate_pps,10)
        self.assertTrue(client.closed)

    def test_connection_failure_has_no_fake_observation(self) -> None:
        """连接未建立不读TCP_INFO，不造0pps；正常失败计数保留。"""
        client = SegmentSocket(Clock())
        client.fail = True
        result = self.run_worker(client,self.options())
        self.assertEqual(result.rate_measurement_status,'NOT_CONNECTED')
        self.assertEqual(client.info_calls,[])
        self.assertIsNone(result.observed_tcp_data_segments)
        self.assertIsNone(result.measurement_duration_s)
        self.assertTrue(client.closed)

    def test_interrupted_exchange_still_closes_measurement_socket(self) -> None:
        """应用交换中断仍执行最后读取/关闭，原KeyboardInterrupt不能被测量吞掉。"""
        client = SegmentSocket(Clock())
        failure = KeyboardInterrupt('fixture stopped')
        client.recv = Mock(side_effect=failure)
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.run_worker(client,self.options())
        self.assertIs(caught.exception,failure)
        self.assertTrue(client.closed)

    def test_high_rate_retains_distinct_connections_and_never_reads_tcp_info(self) -> None:
        """T4兼容：高低速逐连接模式仍connections/s及不同源端口，不调用正常TCP测量。"""
        clock = Clock()
        clients = [FakeSocket() for _ in range(4)]
        reader = Mock(side_effect=AssertionError('high-rate measurement must not run'))
        result = traffic._tcp_worker(self.options(mode='high-rate-tcp',source='h8'),threading.Event(),
                                     Mock(side_effect=clients),clock,clock.sleep,reader)
        self.assertEqual([client.bound[1] for client in clients],[20000,20001,20002,20003])
        self.assertEqual(result.rate_measurement_status,'NOT_APPLICABLE')
        reader.assert_not_called()

    def test_icmp_semantics_and_rate_json_roundtrip_are_compatible(self) -> None:
        """ICMP仍从ping读实际包数，普通TCP扩展JSON可由既有TrafficJob解析。"""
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
    """C-01：检查实际文件/导入/执行命令的小写一致性，不改写历史PDF/审计引用。"""

    def test_one_lowercase_file_and_both_actual_entrypoints(self) -> None:
        """文件清单精确区分大小写；直接脚本与包入口--help均不得启动实验。"""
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
