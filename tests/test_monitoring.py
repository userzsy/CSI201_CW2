"""Task 3 监控测试：统计夹具、CSV/SVG 全在临时目录，无 Ryu/OVS/真实流量。

RTM：T3-06..12及T5-05/11；临时CSV/SVG只验证算法/格式，不能提交为实验数据。
"""

import csv
from dataclasses import replace
import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET

from Codes import config, monitoring as monitoring
from test_controller import FakeDatapath, _load_controller


def flow(**changes: object) -> SimpleNamespace:
    """独立 flow fixture，提供 Ryu 记录所需字段，不模拟 OpenFlow 处理。"""
    fields = dict(table_id=0,priority=10,cookie=1,match={'eth_type':2048,'ip_proto':6,'tcp_src':20000},
                  packet_count=10,byte_count=1000,duration_sec=3,duration_nsec=750000000,idle_timeout=5)
    fields.update(changes)
    return SimpleNamespace(**fields)


def port(number: int, base: int = 100, duration: int = 3) -> SimpleNamespace:
    """独立累积 port counter fixture，多个端口各自保留观测，不重复当网络 payload。"""
    return SimpleNamespace(port_no=number,rx_packets=base//10,tx_packets=base//20,rx_bytes=base,
                           tx_bytes=base*2,rx_errors=0,tx_errors=0,rx_dropped=0,tx_dropped=0,
                           duration_sec=duration,duration_nsec=0)


class MonitoringTests(unittest.TestCase):
    """完成/缺失/重置是不同状态；每项测试返回 None，断言失败时报告需求。"""

    def setUp(self) -> None:
        """建立纯内存收集器和自动删除的临时输出目录。"""
        self.monitor = monitoring.Monitor(run_id='unit-fixture')
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def begin(self, start: float = 0, connected: tuple = (1,2,3)) -> None:
        """开始一轮并为在线交换机登记不与旧周期重用的测试 XID。"""
        self.monitor.begin_interval(connected,start)
        for dpid in connected:
            for kind,index in (('flow',1),('port',2)):
                self.monitor.register_request(dpid,kind,self.monitor.interval_id*100+dpid*10+index)

    def receive(self, dpid: int, kind: str, records: list, more: bool = False,
                offset: float = 0.5) -> bool:
        """把统计记录交给真实收集器；最后一片采样时间明确可控。"""
        xid = self.monitor.interval_id*100+dpid*10+(1 if kind=='flow' else 2)
        return self.monitor.receive(dpid,kind,xid,records,more,self.monitor.started+offset)

    def complete(self, start: float = 0, base: int = 100) -> dict:
        """产生完整三交换机夹具，包含 table-miss 及两个实际 active entry。"""
        self.begin(start)
        for dpid in (1,2,3):
            self.receive(dpid,'flow',[flow(priority=0,cookie=0,match={}),flow(),
                                      flow(priority=100,cookie=2,match={'eth_type':2048},duration_sec=1,duration_nsec=250000000)])
            self.receive(dpid,'port',[port(p,base,int(start)+3) for p in self.monitor.selected[dpid]])
        return self.monitor.finalize(start+1,'2026-11-23T00:00:%02dZ'%int(start))

    def test_settings_validation_and_required_host_port_roster(self) -> None:
        """配置 roster 独立于连接集合；端口从原拓扑推导，不在监控写第二份配置。"""
        self.assertEqual(self.monitor.selected,{1:{2,3},2:{3,4,5},3:{2,3,4}})
        for changes in (dict(poll_interval_s=0),dict(reply_timeout_s=2),dict(reply_timeout_s=float('nan')),
                        dict(poll_interval_s=True)):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                monitoring.Monitor(replace(config.MONITORING_SETTINGS,**changes))

    def test_flow_fields_active_count_cumulative_sum_and_max_duration(self) -> None:
        """table-miss 不计 active；保留每条 duration，汇总为最大值而非虚构平均/总时长。"""
        batch = self.complete()
        rows = batch['flow_stats.csv']
        self.assertEqual(len(rows),9)
        self.assertTrue(all(row['active_flows']==2 for row in rows))
        summary = batch['monitoring_intervals.csv'][0]
        self.assertEqual((summary['packet_count'],summary['byte_count'],summary['active_flows']),(20,2000,2))
        self.assertEqual(summary['flow_duration_s_max'],3.75)
        self.assertEqual(rows[2]['flow_duration_s'],1.25)
        self.assertEqual(rows[1]['idle_timeout_s'],5)
        self.assertEqual(rows[0]['rule_role'],'table_miss')
        self.assertEqual(rows[2]['rule_role'],'policy_drop')

    def test_priority_zero_non_table_miss_still_counts(self) -> None:
        """不能只按 priority0 排除：cookie/match 不同的实际条目仍算 active。"""
        self.begin()
        self.receive(1,'flow',[flow(priority=0,cookie=99,match={'eth_type':2054})])
        self.receive(1,'port',[])
        batch = self.monitor.finalize(1)
        self.assertEqual(batch['monitoring_intervals.csv'][0]['active_flows'],1)

    def test_empty_flow_snapshot_has_zero_entries_no_fake_duration(self) -> None:
        """真实空回复可以是 active0；不能插入不存在的 flow duration 行。"""
        self.begin()
        self.receive(1,'flow',[])
        self.receive(1,'port',[])
        batch = self.monitor.finalize(1)
        row = batch['monitoring_intervals.csv'][0]
        self.assertEqual((row['active_flows'],row['packet_count'],row['byte_count']),(0,0,0))
        self.assertIsNone(row['flow_duration_s_max'])
        self.assertEqual(batch['flow_stats.csv'],[])

    def test_multipart_waits_for_last_chunk_and_matches_xid(self) -> None:
        """分片只有最后一片完成；错 XID/DPID 不得污染当前周期。"""
        self.begin()
        self.assertTrue(self.receive(1,'flow',[flow()],True))
        self.assertFalse(self.monitor.replies[(1,'flow')].complete)
        self.assertFalse(self.monitor.receive(1,'flow',999,[flow()],False,0.5))
        self.assertFalse(self.monitor.receive(4,'flow',111,[flow()],False,0.5))
        self.assertTrue(self.receive(1,'flow',[flow(cookie=2,priority=100)],False))
        self.assertFalse(self.receive(1,'flow',[],False))
        batch = self.monitor.finalize(1)
        self.assertEqual(len(batch['flow_stats.csv']),2)

    def test_port_multipart_keeps_dpid_and_kind_separate(self) -> None:
        """port 的多片也须完整，不能将同 DPID 的 flow 回复当作 port 完成。"""
        self.begin()
        self.receive(1,'port',[port(2)],True)
        self.receive(1,'flow',[flow()])
        self.assertFalse(self.monitor.replies[(1,'port')].complete)
        self.receive(1,'port',[port(3)])
        self.receive(2,'port',[port(3)],True)
        batch = self.monitor.finalize(1)
        self.assertEqual([row['port_no'] for row in batch['port_stats.csv']],[2,3])
        self.assertTrue(all(row['switch_id']=='0000000000000001' for row in batch['port_stats.csv']))

    def test_partial_or_missing_reply_never_exports_completed_snapshot(self) -> None:
        """flow 最后一片缺失时不写 partial rows，也不把缺失 active 当作 0。"""
        self.begin()
        self.receive(1,'flow',[flow()],True)
        self.receive(1,'port',[port(2)])
        batch = self.monitor.finalize(1)
        self.assertEqual(batch['flow_stats.csv'],[])
        row = batch['monitoring_intervals.csv'][0]
        self.assertEqual(row['sample_status'],'INCOMPLETE')
        self.assertIsNone(row['active_flows'])

    def test_disconnected_required_switch_is_not_omitted(self) -> None:
        """F-06：s2 轮询前断连仍在 required roster，不能声称完整两交换机总数。"""
        self.begin(connected=(1,3))
        batch = self.monitor.finalize(1)
        self.assertEqual(len(batch['monitoring_intervals.csv']),3)
        row = batch['monitoring_intervals.csv'][1]
        self.assertEqual((row['switch_id'],row['sample_status']),('0000000000000002','DISCONNECTED'))
        self.assertIsNone(row['packet_count'])

    def test_late_old_interval_and_wrong_kind_replies_ignored(self) -> None:
        """截止后到达的分片不会混入下一周期，即使 DPID 相同。"""
        self.begin()
        self.assertFalse(self.receive(1,'flow',[flow()],offset=1.1))
        self.monitor.finalize(1)
        self.begin(2)
        self.assertFalse(self.monitor.receive(1,'flow',111,[flow()],False,2.5))
        self.assertFalse(self.monitor.receive(1,'port',211,[port(2)],False,2.5))

    def test_interval_lifecycle_and_duplicate_requests(self) -> None:
        """并行周期/重复请求/提前 finalize 都失败，避免上下文被覆盖。"""
        with self.assertRaises(RuntimeError):
            self.monitor.finalize(1)
        self.begin()
        with self.assertRaises(RuntimeError):
            self.monitor.begin_interval([1],2)
        with self.assertRaises(ValueError):
            self.monitor.register_request(1,'flow',1)
        with self.assertRaises(ValueError):
            self.monitor.finalize(0.9)

    def test_first_sample_is_gap_then_rate_uses_deltas_and_elapsed(self) -> None:
        """累积 100->300 bytes、间隔两秒，每端口应为 0.0008 Mbps，不用当前累计数。"""
        first, second = self.complete(0,100),self.complete(2,300)
        self.assertTrue(all(row['delta_rx_bytes'] is None for row in first['port_stats.csv']))
        for row in second['port_stats.csv']:
            self.assertEqual((row['delta_rx_bytes'],row['delta_tx_bytes'],row['delta_elapsed_s']),(200,400,2))
            self.assertEqual(row['delta_status'],'VALID')
        first_summary = first['monitoring_intervals.csv'][0]
        second_summary = second['monitoring_intervals.csv'][0]
        self.assertIsNone(first_summary['host_ingress_mbps'])
        self.assertEqual(second_summary['host_ingress_volume_bytes'],400)
        self.assertAlmostEqual(second_summary['host_ingress_mbps'],0.0016)

    def test_counter_decrease_and_duration_regression_are_reset(self) -> None:
        """计数器下降或 duration 回退都不能解释为负流量/环绕后的巨大流量。"""
        for base,duration in ((50,5),(500,1)):
            with self.subTest(base=base,duration=duration):
                self.monitor = monitoring.Monitor(run_id='reset-fixture')
                self.complete(0,100)
                self.begin(2)
                self.receive(1,'port',[port(2,base,duration),port(3,base,duration)])
                row = self.monitor.finalize(3)['port_stats.csv'][0]
                self.assertEqual(row['delta_status'],'RESET')
                self.assertIsNone(row['delta_rx_bytes'])

    def test_zero_delta_is_real_zero(self) -> None:
        """连续相同 counters 是有效零流量，和首次/缺失的空值不同。"""
        self.complete(0,100)
        second = self.complete(2,100)
        self.assertEqual(second['monitoring_intervals.csv'][0]['host_ingress_mbps'],0.0)
        self.assertTrue(all(r['delta_status']=='VALID' for r in second['port_stats.csv']))

    def test_missing_port_invalidates_whole_selected_scope(self) -> None:
        """任一必需 host port 缺失都不能呈现部分总量为完整 switch host-ingress。"""
        self.complete(0,100)
        self.begin(2)
        self.receive(1,'port',[port(2,300,5)])
        batch = self.monitor.finalize(3)
        self.assertIsNone(batch['monitoring_intervals.csv'][0]['host_ingress_mbps'])
        following = self.complete(4,500)
        self.assertEqual([r for r in following['port_stats.csv'] if r['switch_id'].endswith('1') and r['port_no']==3][0]['delta_status'],'FIRST_OR_GAP')

    def test_missing_port_reply_and_reconnect_clear_baseline(self) -> None:
        """断连/缺失完整 port reply 后首次采样空缺，不跨缺口计算瞬时流量。"""
        for disconnect in (False,True):
            with self.subTest(disconnect=disconnect):
                self.monitor = monitoring.Monitor(run_id='gap-fixture')
                self.complete(0,100)
                self.begin(2)
                if disconnect:
                    self.monitor.disconnect(1)
                    self.assertFalse(self.receive(1,'port',[port(2)]))
                self.monitor.finalize(3)
                batch = self.complete(4,500)
                self.assertIsNone(batch['monitoring_intervals.csv'][0]['host_ingress_mbps'])

    def test_unsupported_counters_are_empty_not_unsigned_max_volume(self) -> None:
        """OF counter 全 1 是 unsupported，保留空值并禁止有效流量计算。"""
        self.begin()
        record = port(2)
        record.rx_bytes = 0xFFFFFFFFFFFFFFFF
        self.receive(1,'port',[record])
        self.receive(1,'flow',[flow(byte_count=0xFFFFFFFFFFFFFFFF)])
        batch = self.monitor.finalize(1)
        self.assertIsNone(batch['port_stats.csv'][0]['rx_bytes'])
        self.assertEqual(batch['port_stats.csv'][0]['delta_status'],'UNSUPPORTED')
        self.assertIsNone(batch['monitoring_intervals.csv'][0]['byte_count'])

    def test_invalid_and_duplicate_statistics_not_completed(self) -> None:
        """错误 duration/重复条目不能变成可信 snapshot，CSV 只写状态。"""
        for records in ([flow(duration_nsec=1_000_000_000)],[flow(),flow()]):
            self.monitor = monitoring.Monitor()
            self.begin()
            self.receive(1,'flow',records)
            batch = self.monitor.finalize(1)
            self.assertEqual(batch['monitoring_intervals.csv'][0]['flow_status'],'INVALID')
            self.assertEqual(batch['flow_stats.csv'],[])
        self.monitor = monitoring.Monitor()
        self.begin()
        self.receive(1,'port',[port(2),port(2)])
        self.assertEqual(self.monitor.finalize(1)['monitoring_intervals.csv'][0]['port_status'],'INVALID')

    def test_csv_exact_schemas_utf8_append_one_header(self) -> None:
        """三个 CSV 保留独立 schema、单位与时区，追加不重复 header，测试数据只在 temp。"""
        first,second = self.complete(0,100),self.complete(2,300)
        monitoring.record_csv(self.directory,first)
        monitoring.record_csv(self.directory,second)
        for name,columns in monitoring.CSV_SCHEMAS.items():
            with (self.directory/name).open(encoding='utf-8',newline='') as stream:
                reader = csv.DictReader(stream)
                self.assertEqual(reader.fieldnames,list(columns))
                rows = list(reader)
            self.assertTrue(rows)
            self.assertTrue(all(row['timestamp'].endswith('Z') for row in rows))
            self.assertEqual((self.directory/name).read_text(encoding='utf-8').count(','.join(columns)),1)
        self.assertIn('true',(self.directory/'port_stats.csv').read_text(encoding='utf-8'))

    def test_required_csv_columns_have_independent_source_oracle(self) -> None:
        """独立列出用户要求字段，避免测试只用实现常量自证 schema 完整。"""
        mandatory = {'timestamp','switch_id','packet_count','byte_count','active_flows'}
        self.assertTrue(mandatory <= set(monitoring.INTERVAL_COLUMNS))
        self.assertIn('flow_duration_s_max',monitoring.INTERVAL_COLUMNS)
        self.assertTrue({'table_id','priority','match','flow_duration_s','idle_timeout_s'} <= set(monitoring.FLOW_COLUMNS))
        self.assertTrue({'port_no','rx_packets','tx_packets','rx_bytes','tx_bytes','rx_errors','tx_errors',
                         'rx_dropped','tx_dropped','delta_rx_bytes','delta_elapsed_s'} <= set(monitoring.PORT_COLUMNS))

    def test_csv_rejects_wrong_header_partial_tail_and_extra_fields(self) -> None:
        """追加前拒绝不兼容 schema/断裂尾行，不能静默覆盖或拼接错误证据。"""
        batch = self.complete()
        path = self.directory/'flow_stats.csv'
        path.write_text('bad,header\n',encoding='utf-8')
        with self.assertRaises(ValueError):
            monitoring.record_csv(self.directory,batch)
        path.write_text(','.join(monitoring.FLOW_COLUMNS)+'\npartial',encoding='utf-8')
        with self.assertRaises(ValueError):
            monitoring.record_csv(self.directory,batch)
        path.write_text('',encoding='utf-8')
        batch['flow_stats.csv'][0]['extra'] = 1
        with self.assertRaises(ValueError):
            monitoring.record_csv(self.directory,batch)

    def test_graphs_parse_csv_network_sum_and_separate_mbps_series(self) -> None:
        """图表从临时 CSV 读取，active=三交换机六条，volume 用真实 delta/elapsed。"""
        monitoring.record_csv(self.directory,self.complete(0,100))
        monitoring.record_csv(self.directory,self.complete(2,300))
        original = monitoring._svg
        with patch.object(monitoring,'_svg',side_effect=original) as render:
            outputs = monitoring.generate_graphs(self.directory)
        active_series = render.call_args_list[0].args[2]
        self.assertEqual(list(active_series.values())[0],[(1.0,6),(3.0,6)])
        traffic_series = render.call_args_list[1].args[2]
        self.assertEqual(len(traffic_series),3)
        self.assertIsNone(traffic_series['0000000000000001'][0][1])
        self.assertAlmostEqual(traffic_series['0000000000000001'][1][1],0.0016)
        for path,title in zip(outputs,('Active OpenFlow Flows Over Time','Traffic Volume Over Time')):
            tree = ET.parse(path)
            self.assertTrue(tree.getroot().tag.endswith('svg'))
            text = path.read_text(encoding='utf-8')
            self.assertIn(title,text)
            self.assertIn('Elapsed time',text)
        self.assertIn('Mbps',outputs[1].read_text(encoding='utf-8'))
        self.assertIn('0.00264',outputs[1].read_text(encoding='utf-8'))

    def test_svg_gaps_break_paths_and_labels_are_escaped(self) -> None:
        """缺失值应断线，不能跨缺口插值；低于 1 Mbps 的数据仍用实际量级坐标。"""
        text = monitoring._svg('fixture <title>','Mbps',{'x':[(0,0.001),(1,None),(2,0.002)]},'fixture only')
        tree = ET.fromstring(text)
        data_path = [node for node in tree if node.tag.endswith('path')][-1]
        self.assertEqual(data_path.attrib['d'].count('M'),2)
        self.assertNotIn('L',data_path.attrib['d'])
        self.assertIn('fixture &lt;title&gt;',text)

    def test_graph_missing_switch_is_gap_not_two_switch_total(self) -> None:
        """F-06：CSV 缺一个必需交换机，即使另外两个完整也不能画完整网络点。"""
        batch = self.complete()
        batch['monitoring_intervals.csv'].pop(1)
        monitoring.record_csv(self.directory,batch)
        original = monitoring._svg
        with patch.object(monitoring,'_svg',side_effect=original) as render:
            monitoring.generate_graphs(self.directory)
        self.assertEqual(list(render.call_args_list[0].args[2].values())[0],[(1.0,None)])

    def test_graph_multiple_runs_require_selection_and_duplicate_rows_rejected(self) -> None:
        """不同 run 不连成一条曲线，重复 interval/switch 不重复计数。"""
        batch = self.complete()
        monitoring.record_csv(self.directory,batch)
        for rows in batch.values():
            for row in rows:
                row['run_id'] = 'other-fixture'
        monitoring.record_csv(self.directory,batch)
        with self.assertRaises(ValueError):
            monitoring.generate_graphs(self.directory)
        monitoring.generate_graphs(self.directory,'unit-fixture')
        monitoring.record_csv(self.directory,batch)
        with self.assertRaises(ValueError):
            monitoring.generate_graphs(self.directory,'other-fixture')

    def test_cli_rejects_output_path_escape(self) -> None:
        """离线 CLI 不能把图输出到任意系统目录；测试临时路径由纯 API 显式注入。"""
        with patch('sys.stderr',new=io.StringIO()),self.assertRaises(SystemExit):
            monitoring.main(['--results',str(self.directory)])


class ControllerMonitoringTests(unittest.TestCase):
    """Phase 3 集成只扩展真实控制器，框架是 test_controller 中的 API 替身。"""

    def setUp(self) -> None:
        """每项加载独立模块与三个假 datapath，不启动 event loop 或创建 CSV。"""
        self.module = _load_controller()
        self.app = self.module.NetGuardianController()
        for dpid in (1,2,3):
            datapath = FakeDatapath(dpid)
            self.app.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=datapath)))
            datapath.sent.clear()

    def test_one_poll_sends_both_requests_with_registered_xids(self) -> None:
        """每轮向全部三个交换机发两种请求，XID 在发送前登记且 port 请求为 ANY。"""
        self.app._request_statistics()
        for datapath in self.app.datapaths.values():
            self.assertEqual([m.kind for m in datapath.sent],['flow_request','port_request'])
            self.assertEqual([m.xid for m in datapath.sent],[1,2])
            self.assertEqual(datapath.sent[1].port_no,0xFFFFFFFF)
            self.assertEqual(self.app.monitoring.replies[(datapath.id,'flow')].xid,1)

    def test_reply_adapters_multipart_and_stale_connection(self) -> None:
        """两个 Ryu handlers 都委托同一收集器；旧连接对象的相同 DPID 回复被忽略。"""
        self.app._request_statistics()
        datapath = self.app.datapaths[1]
        with patch.object(self.app.monitoring,'receive') as receive:
            self.app.flow_stats_reply_handler(SimpleNamespace(msg=SimpleNamespace(datapath=datapath,xid=1,body=[flow()],flags=1)))
            self.app.port_stats_reply_handler(SimpleNamespace(msg=SimpleNamespace(datapath=datapath,xid=2,body=[port(2)],flags=0)))
            self.assertEqual(receive.call_args_list[0].args[1],'flow')
            self.assertTrue(receive.call_args_list[0].args[-1])
            self.assertEqual(receive.call_args_list[1].args[1],'port')
            self.assertFalse(receive.call_args_list[1].args[-1])
            self.app.flow_stats_reply_handler(SimpleNamespace(msg=SimpleNamespace(datapath=FakeDatapath(1),xid=1,body=[],flags=0)))
            self.assertEqual(receive.call_count,2)

    def test_disconnect_and_reconnect_reset_monitoring_state(self) -> None:
        """当前连接 DEAD/替换使统计基线失效，迟到旧 DEAD 不影响新连接。"""
        self.app._request_statistics()
        old = self.app.datapaths[1]
        self.app.state_change_handler(SimpleNamespace(datapath=old,state='dead'))
        self.assertIn(1,self.app.monitoring.disconnected)
        self.assertNotIn(1,self.app.datapaths)
        replacement = FakeDatapath(1)
        self.app.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=replacement)))
        self.app.state_change_handler(SimpleNamespace(datapath=old,state='dead'))
        self.assertIs(self.app.datapaths[1],replacement)

    def test_lifecycle_has_one_cooperative_monitor_and_cleanup(self) -> None:
        """start 不为每交换机建线程；stop kill/join 本协程后委托框架。"""
        hub = self.module.hub
        self.app.start()
        self.app.start()
        hub.spawn.assert_called_once_with(self.app._monitor_loop)
        task = self.app._monitor_thread
        self.app.stop()
        hub.kill.assert_called_once_with(task)
        hub.joinall.assert_called_once_with([task])
        self.assertFalse(self.app._monitor_running)

    def test_poll_scheduler_deadline_writer_and_interval(self) -> None:
        """单协程按 reply deadline 收集后写盘，周期余量用 hub.sleep；不运行真实线程。"""
        clock = [0.0]
        def sleep(seconds: float) -> None:
            """模拟 cooperative 时间；第二个 sleep 后结束循环。"""
            clock[0] += seconds
            if clock[0] >= 2:
                self.app._monitor_running = False
        self.app._monitor_running = True
        with patch.object(self.module.time,'monotonic',side_effect=lambda:clock[0]), \
             patch.object(self.module.hub,'sleep',side_effect=sleep) as wait, \
             patch.object(self.module,'record_csv') as writer:
            self.app._monitor_loop()
        self.assertEqual([call.args[0] for call in wait.call_args_list],[1.0,1.0])
        writer.assert_called_once()
        self.assertEqual(len(writer.call_args.args[1]['monitoring_intervals.csv']),3)

    def test_writer_failure_stops_monitoring_and_reports_error(self) -> None:
        """磁盘写失败不声称成功或反复追加重复周期，轮询停止并记录日志。"""
        self.app._monitor_running = True
        with patch.object(self.app,'_request_statistics'),patch.object(self.app.monitoring,'finalize',return_value={}), \
             patch.object(self.module,'record_csv',side_effect=OSError('disk full')), \
             self.assertLogs(self.app.logger,level='ERROR'):
            self.app._monitor_loop()
        self.assertFalse(self.app._monitor_running)

    def test_request_send_failure_is_reported_and_other_requests_continue(self) -> None:
        """一个 flow request 发送失败不阻断其他类型/交换机，缺失回复随后标记不完整。"""
        self.app.datapaths[1].send_msg = Mock(side_effect=[OSError('send failed'),None])
        with self.assertLogs(self.app.logger,level='ERROR'):
            self.app._request_statistics()
        self.assertEqual(self.app.datapaths[1].send_msg.call_count,2)
        self.assertEqual(len(self.app.datapaths[2].sent),2)
        self.assertEqual(len(self.app.datapaths[3].sent),2)
