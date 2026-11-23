"""Task 5 指标单测：独立数字/事件 oracle，所有合成 CSV 只在自动清理的临时目录。

RTM：T5-10..14；独立数字oracle只验证公式/缺值/五轮汇总，不代表实际测量。
"""

import csv
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from Codes import config, experiment as experiment, monitoring
from test_monitoring import flow, port


def sample_event(kind: str, nanoseconds: int, data: dict, event_id: str = "alert-fixture") -> dict:
    """构造显式合成 journal 事件，不冒充真实控制器观测。"""
    return dict(type=kind,monotonic_ns=nanoseconds,run_id="unit-fixture",event_id=event_id,data=data)


class PerformanceMetricTests(unittest.TestCase):
    """验证公式、缺失值、entry scope 和完整五次判断，不运行任何网络实验。"""

    def setUp(self) -> None:
        """每项分配临时目录，CSV/JSON 夹具不留在 Codes/results。"""
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def records(self) -> list:
        """五个不同 run/目录的已知数字，预期均值由测试独立指定。"""
        return [experiment.RunResult(f"fixture-{i}",i,str(self.directory/f"run_{i:02d}"),"COMPLETE",
                                     average_rtt_ms=float(i),active_openflow_flows=i*2,mean_active_openflow_flows=float(i),
                                     intrusion_detection_time_ms=i*100.0,mitigation_response_time_ms=i*10.0,
                                     rtt_sample_count=5,active_snapshot_count=3) for i in range(1,6)]

    def test_rtt_samples_arithmetic_mean_and_failed_probes(self) -> None:
        """均值来自逐包成功 RTT，不能抄 ping summary avg 或把丢包当0毫秒。"""
        output = ('64 bytes: icmp_seq=1 ttl=64 time=1.0 ms\n'
                  '64 bytes: icmp_seq=2 ttl=64 time=3.0 ms\n'
                  '64 bytes: icmp_seq=4 ttl=64 time=5.0 ms\n'
                  '4 packets transmitted, 3 received, 25% packet loss\n'
                  'rtt min/avg/max/mdev = 1/999/5/1 ms\n')
        measured = experiment.parse_rtt(output)
        self.assertEqual(measured.samples_ms,(1,3,5))
        self.assertEqual((measured.mean_ms,measured.failed_probes,measured.unmeasured_replies),(3,1,0))

    def test_all_ping_failures_are_missing_mean_not_zero(self) -> None:
        """100%丢包须保留失败探测数，RTT缺失不能替换成零。"""
        measured = experiment.parse_rtt('5 packets transmitted, 0 received, 100% packet loss')
        self.assertIsNone(measured.mean_ms)
        self.assertEqual((measured.failed_probes,measured.samples_ms),(5,()))

    def test_duplicate_sequence_and_upper_bound_are_not_extra_exact_samples(self) -> None:
        """DUP只计一次；time<1是上界，不捏造1毫秒的精确 RTT。"""
        output = ('icmp_seq=1 time=0.5 ms\nicmp_seq=1 time=0.7 ms (DUP!)\n'
                  'icmp_seq=2 time<1 ms\n2 packets transmitted, 2 received\n')
        measured = experiment.parse_rtt(output)
        self.assertEqual(measured.samples_ms,(0.5,))
        self.assertEqual(measured.unmeasured_replies,1)

    def test_missing_or_inconsistent_ping_summary_rejected(self) -> None:
        """缺汇总、接收多于发送、样本多于成功回复都不能进入正式指标。"""
        for output in ('icmp_seq=1 time=1 ms','1 packets transmitted, 2 received',
                       'icmp_seq=1 time=1 ms\nicmp_seq=2 time=2 ms\n2 packets transmitted, 1 received'):
            with self.subTest(output=output),self.assertRaises(ValueError):
                experiment.parse_rtt(output)

    def test_detection_and_barrier_response_use_integer_nanoseconds(self) -> None:
        """独立 ns oracle：检测2500ms，Barrier响应250ms，绝不使用 Flow_Mod send 时间。"""
        alert = sample_event('ALERT',3_500_000_000,{'cookie':'0x103'})
        barrier = sample_event('BARRIER_CONFIRMED',3_750_000_000,{'cookie':'0x103'})
        measured = experiment.timing_metrics(1_000_000_000,alert,barrier)
        self.assertEqual(measured,dict(intrusion_detection_time_ms=2500,mitigation_response_time_ms=250))

    def test_large_clock_differences_keep_nanosecond_precision(self) -> None:
        """大绝对时钟也先整数相减，避免 float 秒转换丢失小时间差。"""
        base = 2**60
        alert = sample_event('ALERT',base+100,{'cookie':'x'})
        barrier = sample_event('BARRIER_CONFIRMED',base+300,{'cookie':'x'})
        measured = experiment.timing_metrics(base,alert,barrier)
        self.assertEqual(measured['intrusion_detection_time_ms'],0.0001)
        self.assertEqual(measured['mitigation_response_time_ms'],0.0002)

    def test_missing_wrong_or_out_of_order_timing_events_fail(self) -> None:
        """缺事件/错run、event、cookie、发送事件替代或负差都标测量不完整。"""
        alert = sample_event('ALERT',200,{'cookie':'x'})
        barrier = sample_event('BARRIER_CONFIRMED',300,{'cookie':'x'})
        for bad in (None,dict(barrier,run_id='other'),dict(barrier,event_id='other'),
                    dict(barrier,data={'cookie':'other'}),dict(barrier,type='INSTALL_REQUESTED'),
                    dict(barrier,monotonic_ns=100)):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                experiment.timing_metrics(100,alert,bad)
        with self.assertRaises(ValueError):
            experiment.timing_metrics(250,alert,barrier)

    def test_peak_mean_and_incomplete_snapshots_keep_gaps(self) -> None:
        """switch-local条目各计一次；不把不完整2交换机和0混同。"""
        events = []
        for index,counts in enumerate(((1,2,3),(2,4,6)),1):
            mapping = {f'{dpid:016x}':count for dpid,count in enumerate(counts,1)}
            events.append(sample_event('MONITORING_SNAPSHOT',index,dict(interval_id=index,complete=True,
                                       switch_counts=mapping,active_openflow_flows=sum(counts))))
        events.append(sample_event('MONITORING_SNAPSHOT',3,dict(interval_id=3,complete=False,
                                   switch_counts={'0000000000000001':99},active_openflow_flows=None)))
        measured = experiment.active_flow_metrics(events)
        self.assertEqual((measured['peak'],measured['mean'],measured['sample_count']),(12,9,2))
        self.assertIsNone(measured['series'][-1]['active_openflow_flows'])
        self.assertEqual(experiment.active_flow_metrics([])['peak'],None)

    def test_real_monitor_normalization_excludes_table_miss_not_policy_or_duplicate_switch_observations(self) -> None:
        """复用实际 monitor分类：每switch相同两条逻辑规则计2，三switch总6，table-miss不计。"""
        monitor = monitoring.Monitor(run_id='unit-fixture')
        monitor.begin_interval((1,2,3),0)
        for dpid in (1,2,3):
            monitor.register_request(dpid,'flow',1)
            monitor.register_request(dpid,'port',2)
            records = [flow(priority=0,cookie=0,match={}),flow(packet_count=0),flow(priority=100,cookie=2,match={'eth_type':2048})]
            monitor.receive(dpid,'flow',1,records,False,0.5)
            monitor.receive(dpid,'port',2,[port(p) for p in monitor.selected[dpid]],False,0.5)
        rows = monitor.finalize(1)['monitoring_intervals.csv']
        snapshot = monitoring.network_active_snapshot(rows)
        self.assertEqual(snapshot['active_openflow_flows'],6)
        self.assertEqual(set(snapshot['switch_counts'].values()),{2})

    def test_invalid_or_duplicate_active_snapshots_cannot_inflate_peak(self) -> None:
        """重复interval、缺required交换机却称complete或负counter直接报错。"""
        event = sample_event('MONITORING_SNAPSHOT',1,dict(interval_id=1,complete=True,
                             switch_counts={'0000000000000001':1},active_openflow_flows=1))
        with self.assertRaises(ValueError):
            experiment.active_flow_metrics([event])
        event['data'].update(switch_counts={f'{i:016x}':1 for i in (1,2,3)},active_openflow_flows=3)
        with self.assertRaises(ValueError):
            experiment.active_flow_metrics([event,event])

    def test_five_run_means_and_sample_standard_deviation(self) -> None:
        """五次完整独立记录均值由实际行计算；sample stdev 使用 n-1 分母。"""
        summary = experiment.performance_summary(self.records(),'evaluation-fixture')
        by_name = {row['metric']:row for row in summary}
        self.assertEqual(by_name['average_rtt_ms']['mean'],3)
        self.assertAlmostEqual(by_name['average_rtt_ms']['sample_standard_deviation'],(2.5)**0.5)
        self.assertEqual(by_name['active_openflow_flows']['mean'],6)
        self.assertEqual(by_name['intrusion_detection_time_ms']['mean'],300)
        self.assertEqual(by_name['mitigation_response_time_ms']['mean'],30)
        self.assertTrue(all(row['valid_five_run_evaluation']=='true' for row in summary))

    def test_missing_failed_or_nonfive_runs_do_not_publish_partial_means(self) -> None:
        """失败/缺指标/四次/重复run或目录不发布课程五次均值，不静默丢弃坏run。"""
        cases = [self.records()[:-1],self.records(),self.records(),self.records(),self.records()]
        cases[1][2].status = 'FAILED'
        cases[2][2].mitigation_response_time_ms = None
        cases[3][2].run_id = cases[3][1].run_id
        cases[4][2].run_directory = cases[4][1].run_directory
        for records in cases:
            with self.subTest(records=len(records)):
                summary = experiment.performance_summary(records,'evaluation-fixture')
                self.assertTrue(all(row['mean'] is None and row['sample_standard_deviation'] is None
                                    and row['valid_five_run_evaluation']=='false' for row in summary))

    def test_csv_preserves_failed_rows_and_empty_metrics_without_zero(self) -> None:
        """两份正式schema在temp往返；失败行仍保留，缺值为空而非0。"""
        records = self.records()
        records[1].status,records[1].average_rtt_ms,records[1].error = 'FAILED',None,'fixture missing RTT'
        experiment.collect_results(records,self.directory,'fixture-evaluation')
        with (self.directory/'performance_runs.csv').open(encoding='utf-8',newline='') as stream:
            reader = csv.DictReader(stream)
            rows = list(reader)
            self.assertEqual(reader.fieldnames,list(experiment.RUN_COLUMNS))
        self.assertEqual(len(rows),5)
        self.assertEqual((rows[1]['status'],rows[1]['average_rtt_ms']),('FAILED',''))
        with (self.directory/'performance_summary.csv').open(encoding='utf-8',newline='') as stream:
            summary = list(csv.DictReader(stream))
        self.assertTrue(all(row['mean']=='' for row in summary))

    def test_experiment_argument_defaults_and_invalid_values(self) -> None:
        """默认确为五次；时间、率、样本预算、端口/长度无效时纯构造失败。"""
        self.assertEqual(config.EXPERIMENT_SETTINGS.runs,5)
        for changes in (dict(runs=0),dict(runs=True),dict(rtt_samples=1),dict(startup_timeout_s=float('nan')),
                        dict(poll_interval_s=0),dict(high_rate_per_s=5),dict(low_rate_per_s=6),dict(port=0),
                        dict(payload_size=0),dict(rtt_samples=1000)):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                replace(config.EXPERIMENT_SETTINGS,**changes)
