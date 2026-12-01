"""Test Task 5 metrics with independent numeric/event oracles and automatically removed synthetic
CSV files. RTM: T5-10..14; formula, missing-value and five-run checks do not represent real
measurements.
"""

import csv
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from Codes import config, experiment as experiment, monitoring
from test_monitoring import flow, port


def sample_event(kind: str, nanoseconds: int, data: dict, event_id: str = "alert-fixture") -> dict:
    """Build an explicitly synthetic journal event rather than a controller observation."""
    return dict(type=kind,monotonic_ns=nanoseconds,run_id="unit-fixture",event_id=event_id,data=data)


class PerformanceMetricTests(unittest.TestCase):
    """Check formulas, missing values, entry scope and complete five-run requirements without
    networking.
    """

    def setUp(self) -> None:
        """Create a temporary directory per test without leaving fixtures in Codes/results."""
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def records(self) -> list:
        """Supply known values for five distinct runs/directories with independently specified
        means.
        """
        return [experiment.RunResult(f"fixture-{i}",i,str(self.directory/f"run_{i:02d}"),"COMPLETE",
                                     average_rtt_ms=float(i),active_openflow_flows=i*2,mean_active_openflow_flows=float(i),
                                     intrusion_detection_time_ms=i*100.0,mitigation_response_time_ms=i*10.0,
                                     rtt_sample_count=5,active_snapshot_count=3) for i in range(1,6)]

    def test_rtt_samples_arithmetic_mean_and_failed_probes(self) -> None:
        """Average successful per-packet RTT values without copying ping summary averages or
        treating loss as zero.
        """
        output = ('64 bytes: icmp_seq=1 ttl=64 time=1.0 ms\n'
                  '64 bytes: icmp_seq=2 ttl=64 time=3.0 ms\n'
                  '64 bytes: icmp_seq=4 ttl=64 time=5.0 ms\n'
                  '4 packets transmitted, 3 received, 25% packet loss\n'
                  'rtt min/avg/max/mdev = 1/999/5/1 ms\n')
        measured = experiment.parse_rtt(output)
        self.assertEqual(measured.samples_ms,(1,3,5))
        self.assertEqual((measured.mean_ms,measured.failed_probes,measured.unmeasured_replies),(3,1,0))

    def test_all_ping_failures_are_missing_mean_not_zero(self) -> None:
        """Retain failed-probe counts and a missing RTT mean for 100 percent packet loss."""
        measured = experiment.parse_rtt('5 packets transmitted, 0 received, 100% packet loss')
        self.assertIsNone(measured.mean_ms)
        self.assertEqual((measured.failed_probes,measured.samples_ms),(5,()))

    def test_duplicate_sequence_and_upper_bound_are_not_extra_exact_samples(self) -> None:
        """Count DUP once and preserve time<1 as an upper bound rather than an exact
        one-millisecond sample.
        """
        output = ('icmp_seq=1 time=0.5 ms\nicmp_seq=1 time=0.7 ms (DUP!)\n'
                  'icmp_seq=2 time<1 ms\n2 packets transmitted, 2 received\n')
        measured = experiment.parse_rtt(output)
        self.assertEqual(measured.samples_ms,(0.5,))
        self.assertEqual(measured.unmeasured_replies,1)

    def test_missing_or_inconsistent_ping_summary_rejected(self) -> None:
        """Reject missing or inconsistent ping summaries and excessive successful sample counts."""
        for output in ('icmp_seq=1 time=1 ms','1 packets transmitted, 2 received',
                       'icmp_seq=1 time=1 ms\nicmp_seq=2 time=2 ms\n2 packets transmitted, 1 received'):
            with self.subTest(output=output),self.assertRaises(ValueError):
                experiment.parse_rtt(output)

    def test_detection_and_barrier_response_use_integer_nanoseconds(self) -> None:
        """Check independent integer-nanosecond timings of 2500 ms detection and 250 ms Barrier
        response.
        """
        alert = sample_event('ALERT',3_500_000_000,{'cookie':'0x103'})
        barrier = sample_event('BARRIER_CONFIRMED',3_750_000_000,{'cookie':'0x103'})
        measured = experiment.timing_metrics(1_000_000_000,alert,barrier)
        self.assertEqual(measured,dict(intrusion_detection_time_ms=2500,mitigation_response_time_ms=250))

    def test_large_clock_differences_keep_nanosecond_precision(self) -> None:
        """Subtract integer timestamps before conversion to preserve small differences at large
        absolute clock values.
        """
        base = 2**60
        alert = sample_event('ALERT',base+100,{'cookie':'x'})
        barrier = sample_event('BARRIER_CONFIRMED',base+300,{'cookie':'x'})
        measured = experiment.timing_metrics(base,alert,barrier)
        self.assertEqual(measured['intrusion_detection_time_ms'],0.0001)
        self.assertEqual(measured['mitigation_response_time_ms'],0.0002)

    def test_missing_wrong_or_out_of_order_timing_events_fail(self) -> None:
        """Reject missing, mismatched or out-of-order events, wrong cookies and send events
        substituted for confirmation.
        """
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
        """Count each switch-local entry once and distinguish incomplete two-switch snapshots
        from zero.
        """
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
        """Use real monitor normalization to count two entries on each of three switches while
        excluding table-miss.
        """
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
        """Reject duplicate intervals, incomplete required rosters and negative counters that
        could inflate a peak.
        """
        event = sample_event('MONITORING_SNAPSHOT',1,dict(interval_id=1,complete=True,
                             switch_counts={'0000000000000001':1},active_openflow_flows=1))
        with self.assertRaises(ValueError):
            experiment.active_flow_metrics([event])
        event['data'].update(switch_counts={f'{i:016x}':1 for i in (1,2,3)},active_openflow_flows=3)
        with self.assertRaises(ValueError):
            experiment.active_flow_metrics([event,event])

    def test_five_run_means_and_sample_standard_deviation(self) -> None:
        """Calculate five-run means from complete independent rows and sample standard deviation
        with denominator n-1.
        """
        summary = experiment.performance_summary(self.records(),'evaluation-fixture')
        by_name = {row['metric']:row for row in summary}
        self.assertEqual(by_name['average_rtt_ms']['mean'],3)
        self.assertAlmostEqual(by_name['average_rtt_ms']['sample_standard_deviation'],(2.5)**0.5)
        self.assertEqual(by_name['active_openflow_flows']['mean'],6)
        self.assertEqual(by_name['intrusion_detection_time_ms']['mean'],300)
        self.assertEqual(by_name['mitigation_response_time_ms']['mean'],30)
        self.assertTrue(all(row['valid_five_run_evaluation']=='true' for row in summary))

    def test_missing_failed_or_nonfive_runs_do_not_publish_partial_means(self) -> None:
        """Withhold coursework means for failed, missing, nonfive or duplicate runs/directories."""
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
        """Round-trip both formal CSV schemas in temporary files, retaining failed rows and empty
        missing metrics.
        """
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
        """Check five-run defaults and reject invalid timing, rate, sample budget, port or
        payload settings during pure construction.
        """
        self.assertEqual(config.EXPERIMENT_SETTINGS.runs,5)
        for changes in (dict(runs=0),dict(runs=True),dict(rtt_samples=1),dict(startup_timeout_s=float('nan')),
                        dict(poll_interval_s=0),dict(high_rate_per_s=5),dict(low_rate_per_s=6),dict(port=0),
                        dict(payload_size=0),dict(rtt_samples=1000)):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                replace(config.EXPERIMENT_SETTINGS,**changes)
