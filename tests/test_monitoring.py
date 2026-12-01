"""Test Task 3 monitoring with statistics fixtures and temporary CSV/SVG files, without Ryu, OVS
or real traffic. RTM: T3-06..12 and T5-05/11. Fixture outputs verify algorithms and formats,
not experimental results.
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
    """Supply independent Ryu flow-record fields without simulating OpenFlow processing."""
    fields = dict(table_id=0,priority=10,cookie=1,match={'eth_type':2048,'ip_proto':6,'tcp_src':20000},
                  packet_count=10,byte_count=1000,duration_sec=3,duration_nsec=750000000,idle_timeout=5)
    fields.update(changes)
    return SimpleNamespace(**fields)


def port(number: int, base: int = 100, duration: int = 3) -> SimpleNamespace:
    """Supply independent cumulative port counters, keeping observations separate from network
    payload totals.
    """
    return SimpleNamespace(port_no=number,rx_packets=base//10,tx_packets=base//20,rx_bytes=base,
                           tx_bytes=base*2,rx_errors=0,tx_errors=0,rx_dropped=0,tx_dropped=0,
                           duration_sec=duration,duration_nsec=0)


class MonitoringTests(unittest.TestCase):
    """Distinguish complete, missing and reset states through explicit assertions; tests return
    None.
    """

    def setUp(self) -> None:
        """Create an in-memory collector and automatically removed output directory."""
        self.monitor = monitoring.Monitor(run_id='unit-fixture')
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def begin(self, start: float = 0, connected: tuple = (1,2,3)) -> None:
        """Start an interval and register nonreused test XIDs for connected switches."""
        self.monitor.begin_interval(connected,start)
        for dpid in connected:
            for kind,index in (('flow',1),('port',2)):
                self.monitor.register_request(dpid,kind,self.monitor.interval_id*100+dpid*10+index)

    def receive(self, dpid: int, kind: str, records: list, more: bool = False,
                offset: float = 0.5) -> bool:
        """Feed records to the real collector with an explicitly controlled final-chunk
        timestamp.
        """
        xid = self.monitor.interval_id*100+dpid*10+(1 if kind=='flow' else 2)
        return self.monitor.receive(dpid,kind,xid,records,more,self.monitor.started+offset)

    def complete(self, start: float = 0, base: int = 100) -> dict:
        """Build complete three-switch fixtures containing table-miss and two active entries."""
        self.begin(start)
        for dpid in (1,2,3):
            self.receive(dpid,'flow',[flow(priority=0,cookie=0,match={}),flow(),
                                      flow(priority=100,cookie=2,match={'eth_type':2048},duration_sec=1,duration_nsec=250000000)])
            self.receive(dpid,'port',[port(p,base,int(start)+3) for p in self.monitor.selected[dpid]])
        return self.monitor.finalize(start+1,'2026-11-23T00:00:%02dZ'%int(start))

    def test_settings_validation_and_required_host_port_roster(self) -> None:
        """Derive required host ports from central topology independently of current connections."""
        self.assertEqual(self.monitor.selected,{1:{2,3},2:{3,4,5},3:{2,3,4}})
        for changes in (dict(poll_interval_s=0),dict(reply_timeout_s=2),dict(reply_timeout_s=float('nan')),
                        dict(poll_interval_s=True)):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                monitoring.Monitor(replace(config.MONITORING_SETTINGS,**changes))

    def test_flow_fields_active_count_cumulative_sum_and_max_duration(self) -> None:
        """Exclude table-miss from active counts and preserve individual durations with a maximum
        summary.
        """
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
        """Count genuine priority-zero entries whose cookie or match differs from table-miss."""
        self.begin()
        self.receive(1,'flow',[flow(priority=0,cookie=99,match={'eth_type':2054})])
        self.receive(1,'port',[])
        batch = self.monitor.finalize(1)
        self.assertEqual(batch['monitoring_intervals.csv'][0]['active_flows'],1)

    def test_empty_flow_snapshot_has_zero_entries_no_fake_duration(self) -> None:
        """Allow a complete empty snapshot with zero active entries without inventing duration
        rows.
        """
        self.begin()
        self.receive(1,'flow',[])
        self.receive(1,'port',[])
        batch = self.monitor.finalize(1)
        row = batch['monitoring_intervals.csv'][0]
        self.assertEqual((row['active_flows'],row['packet_count'],row['byte_count']),(0,0,0))
        self.assertIsNone(row['flow_duration_s_max'])
        self.assertEqual(batch['flow_stats.csv'],[])

    def test_multipart_waits_for_last_chunk_and_matches_xid(self) -> None:
        """Complete multipart replies only at the last chunk and reject wrong XID/DPID."""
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
        """Keep multipart port replies separate from flow replies for the same DPID."""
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
        """Withhold partial flow rows and preserve missing active counts instead of zero."""
        self.begin()
        self.receive(1,'flow',[flow()],True)
        self.receive(1,'port',[port(2)])
        batch = self.monitor.finalize(1)
        self.assertEqual(batch['flow_stats.csv'],[])
        row = batch['monitoring_intervals.csv'][0]
        self.assertEqual(row['sample_status'],'INCOMPLETE')
        self.assertIsNone(row['active_flows'])

    def test_disconnected_required_switch_is_not_omitted(self) -> None:
        """Check F-06: retain disconnected s2 in the required roster rather than reporting a
        complete two-switch sum.
        """
        self.begin(connected=(1,3))
        batch = self.monitor.finalize(1)
        self.assertEqual(len(batch['monitoring_intervals.csv']),3)
        row = batch['monitoring_intervals.csv'][1]
        self.assertEqual((row['switch_id'],row['sample_status']),('0000000000000002','DISCONNECTED'))
        self.assertIsNone(row['packet_count'])

    def test_late_old_interval_and_wrong_kind_replies_ignored(self) -> None:
        """Ignore late old-interval chunks even when the DPID matches the next interval."""
        self.begin()
        self.assertFalse(self.receive(1,'flow',[flow()],offset=1.1))
        self.monitor.finalize(1)
        self.begin(2)
        self.assertFalse(self.monitor.receive(1,'flow',111,[flow()],False,2.5))
        self.assertFalse(self.monitor.receive(1,'port',211,[port(2)],False,2.5))

    def test_interval_lifecycle_and_duplicate_requests(self) -> None:
        """Reject concurrent intervals, duplicate requests and premature finalization."""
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
        """Treat the first sample as a gap, then compute 0.0008 Mbps per port from 100-to-300
        bytes over two seconds.
        """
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
        """Treat decreasing counters or regressing duration as reset rather than negative or
        wrapped traffic.
        """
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
        """Represent unchanged counters as valid zero traffic, distinct from missing baselines."""
        self.complete(0,100)
        second = self.complete(2,100)
        self.assertEqual(second['monitoring_intervals.csv'][0]['host_ingress_mbps'],0.0)
        self.assertTrue(all(r['delta_status']=='VALID' for r in second['port_stats.csv']))

    def test_missing_port_invalidates_whole_selected_scope(self) -> None:
        """Invalidate the selected host-ingress scope when any required host port is missing."""
        self.complete(0,100)
        self.begin(2)
        self.receive(1,'port',[port(2,300,5)])
        batch = self.monitor.finalize(3)
        self.assertIsNone(batch['monitoring_intervals.csv'][0]['host_ingress_mbps'])
        following = self.complete(4,500)
        self.assertEqual([r for r in following['port_stats.csv'] if r['switch_id'].endswith('1') and r['port_no']==3][0]['delta_status'],'FIRST_OR_GAP')

    def test_missing_port_reply_and_reconnect_clear_baseline(self) -> None:
        """Clear baselines after disconnect or missing complete replies instead of calculating
        rates across gaps.
        """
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
        """Preserve all-ones unsupported counters as missing values and prohibit derived traffic
        rates.
        """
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
        """Reject invalid durations or duplicate entries as complete snapshots and export status
        only.
        """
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
        """Check three independent UTF-8 CSV schemas, units and time zones with one header on
        append.
        """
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
        """List required CSV columns independently rather than validating schema using
        implementation constants alone.
        """
        mandatory = {'timestamp','switch_id','packet_count','byte_count','active_flows'}
        self.assertTrue(mandatory <= set(monitoring.INTERVAL_COLUMNS))
        self.assertIn('flow_duration_s_max',monitoring.INTERVAL_COLUMNS)
        self.assertTrue({'table_id','priority','match','flow_duration_s','idle_timeout_s'} <= set(monitoring.FLOW_COLUMNS))
        self.assertTrue({'port_no','rx_packets','tx_packets','rx_bytes','tx_bytes','rx_errors','tx_errors',
                         'rx_dropped','tx_dropped','delta_rx_bytes','delta_elapsed_s'} <= set(monitoring.PORT_COLUMNS))

    def test_csv_rejects_wrong_header_partial_tail_and_extra_fields(self) -> None:
        """Reject incompatible headers, partial tails and extra fields before append."""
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
        """Read fixture CSV graphs with six active entries across three switches and rates
        derived from delta/elapsed.
        """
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
        """Break paths at gaps, escape labels and retain actual axis magnitudes below 1 Mbps."""
        text = monitoring._svg('fixture <title>','Mbps',{'x':[(0,0.001),(1,None),(2,0.002)]},'fixture only')
        tree = ET.fromstring(text)
        data_path = [node for node in tree if node.tag.endswith('path')][-1]
        self.assertEqual(data_path.attrib['d'].count('M'),2)
        self.assertNotIn('L',data_path.attrib['d'])
        self.assertIn('fixture &lt;title&gt;',text)

    def test_graph_missing_switch_is_gap_not_two_switch_total(self) -> None:
        """Check F-06: a missing required switch produces a network graph gap, not a partial sum."""
        batch = self.complete()
        batch['monitoring_intervals.csv'].pop(1)
        monitoring.record_csv(self.directory,batch)
        original = monitoring._svg
        with patch.object(monitoring,'_svg',side_effect=original) as render:
            monitoring.generate_graphs(self.directory)
        self.assertEqual(list(render.call_args_list[0].args[2].values())[0],[(1.0,None)])

    def test_graph_multiple_runs_require_selection_and_duplicate_rows_rejected(self) -> None:
        """Require run selection and reject duplicate interval/switch rows instead of joining or
        double-counting them.
        """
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
        """Reject offline CLI output path escape; inject temporary test paths explicitly through
        the pure API.
        """
        with patch('sys.stderr',new=io.StringIO()),self.assertRaises(SystemExit):
            monitoring.main(['--results',str(self.directory)])


class ControllerMonitoringTests(unittest.TestCase):
    """Extend real Phase 3 controller behavior using the API doubles from test_controller."""

    def setUp(self) -> None:
        """Load an independent module and three fake datapaths without event loops or CSV
        creation.
        """
        self.module = _load_controller()
        self.app = self.module.NetGuardianController()
        for dpid in (1,2,3):
            datapath = FakeDatapath(dpid)
            self.app.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=datapath)))
            datapath.sent.clear()

    def test_one_poll_sends_both_requests_with_registered_xids(self) -> None:
        """Send both requests to all three switches, registering XIDs before send and using ANY
        for port requests.
        """
        self.app._request_statistics()
        for datapath in self.app.datapaths.values():
            self.assertEqual([m.kind for m in datapath.sent],['flow_request','port_request'])
            self.assertEqual([m.xid for m in datapath.sent],[1,2])
            self.assertEqual(datapath.sent[1].port_no,0xFFFFFFFF)
            self.assertEqual(self.app.monitoring.replies[(datapath.id,'flow')].xid,1)

    def test_reply_adapters_multipart_and_stale_connection(self) -> None:
        """Delegate both reply handlers to one collector and ignore replies from stale connection
        objects.
        """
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
        """Reset baselines for the current DEAD/replaced connection without accepting stale DEAD
        for its replacement.
        """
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
        """Use one cooperative monitor coroutine and kill/join it before delegating framework
        shutdown.
        """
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
        """Collect to the reply deadline, write results and sleep for the remaining interval in
        one fake coroutine.
        """
        clock = [0.0]
        def sleep(seconds: float) -> None:
            """Advance cooperative test time and end the loop after the second sleep."""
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
        """Stop monitoring and log disk-write failures without claiming success or duplicating
        intervals.
        """
        self.app._monitor_running = True
        with patch.object(self.app,'_request_statistics'),patch.object(self.app.monitoring,'finalize',return_value={}), \
             patch.object(self.module,'record_csv',side_effect=OSError('disk full')), \
             self.assertLogs(self.app.logger,level='ERROR'):
            self.app._monitor_loop()
        self.assertFalse(self.app._monitor_running)

    def test_request_send_failure_is_reported_and_other_requests_continue(self) -> None:
        """Continue other requests after one send failure and mark the missing reply incomplete."""
        self.app.datapaths[1].send_msg = Mock(side_effect=[OSError('send failed'),None])
        with self.assertLogs(self.app.logger,level='ERROR'):
            self.app._request_statistics()
        self.assertEqual(self.app.datapaths[1].send_msg.call_count,2)
        self.assertEqual(len(self.app.datapaths[2].sent),2)
        self.assertEqual(len(self.app.datapaths[3].sent),2)
