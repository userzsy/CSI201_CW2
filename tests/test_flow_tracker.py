"""Test the pure Task 4 tracker with independent tuple, time and counter oracles, without Ryu or
real networking. RTM: T4-01..07/11/12; generation/window fixtures do not simulate TCP or
OpenFlow.
"""

from dataclasses import FrozenInstanceError, replace
from pathlib import Path
import subprocess
import sys
import unittest

from Codes import config
from Codes.flow_tracker import ConfirmationState, FlowTracker, TCPFlowKey, ingress_location


class FlowTrackerTests(unittest.TestCase):
    """Return None from each test and assert explicit tuple, lifecycle and window requirements."""

    def setUp(self) -> None:
        """Fix epoch=0, W=5 and grace=3 without inferring rates from a real clock."""
        self.tracker = FlowTracker(epoch_mono_s=0)

    def key(self, source_port: int = 20000, **changes: object) -> TCPFlowKey:
        """Specify PDF target addresses independently and vary fields to check tuple identity."""
        fields = dict(src_ip='10.0.3.99',dst_ip='10.0.3.40',src_port=source_port,dst_port=5001,protocol=6)
        fields.update(changes)
        return TCPFlowKey(**fields)

    def confirmed(self, count: int, start: float = 0.1, confirm: float = 1.0) -> list:
        """Create and ingress-confirm independent candidates without deriving the expected rate
        from implementation output.
        """
        result = []
        for index in range(count):
            key = self.key(20000+index)
            record = self.tracker.record_packet_in(key,3,0x02,start)
            self.assertTrue(self.tracker.confirm_flow(key,3,record.generation,confirm))
            result.append(record)
        return result

    def test_complete_hashable_immutable_directional_identity(self) -> None:
        """Include all five immutable, hashable directional fields and require the TCP protocol."""
        key = self.key()
        variants = [self.key(20001),self.key(dst_port=5002),self.key(src_ip='10.0.1.11'),
                    self.key(dst_ip='10.0.1.12'),TCPFlowKey('10.0.3.40','10.0.3.99',5001,20000,6)]
        self.assertEqual(len({key,*variants}),6)
        self.assertEqual(key.protocol,6)
        self.assertEqual(key,self.key())
        self.assertEqual(hash(key),hash(self.key()))
        with self.assertRaises(FrozenInstanceError):
            key.src_port = 1

    def test_invalid_key_fields_rejected(self) -> None:
        """Reject non-bare IPv4, invalid or bool ports and non-TCP protocols without silent
        normalization.
        """
        cases = [dict(src_ip='::1'),dict(dst_ip='bad'),dict(src_ip=None),dict(src_ip='10.0.3.99/16'),
                 dict(src_port=-1),dict(src_port=True),dict(dst_port=65536),dict(protocol=17),dict(protocol=True)]
        for values in cases:
            with self.subTest(values=values),self.assertRaises(ValueError):
                self.key(**values)
        self.assertEqual(self.key(0,dst_port=65535).src_port,0)

    def test_ids_initial_defaults_and_validation(self) -> None:
        """Check user-selected initial engineering defaults without claiming calibration."""
        settings = config.IDS_SETTINGS
        self.assertEqual((settings.monitoring_interval_s,settings.threshold_new_flows_per_s,
                          settings.low_rate_connections_per_s,settings.high_rate_connections_per_s,
                          settings.mitigation_hard_timeout_s),(5,5,1,10,15))
        self.assertEqual((settings.target_source_host,settings.target_destination_host,settings.target_protocol),('h8','h7',6))
        for changes in (dict(monitoring_interval_s=0),dict(threshold_new_flows_per_s=float('nan')),
                        dict(threshold_new_flows_per_s=-1),dict(low_rate_connections_per_s=11),
                        dict(mitigation_hard_timeout_s=0),dict(mitigation_hard_timeout_s=True),
                        dict(target_source_host='h9'),dict(target_protocol=17)):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                replace(settings,**changes)

    def test_ingress_derived_from_central_configuration(self) -> None:
        """Derive h8 ingress as s3/port4 from central configuration and exclude downstream IDS
        observations.
        """
        self.assertEqual(ingress_location('h8'),(3,4))
        self.assertEqual((self.tracker.ingress_dpid,self.tracker.ingress_port),(3,4))
        with self.assertRaises(ValueError):
            ingress_location('h9')

    def test_syn_creates_candidate_only_statistics_counts(self) -> None:
        """Create a candidate on Packet_In and count it only after the first complete ingress
        statistics confirmation.
        """
        key = self.key()
        record = self.tracker.record_packet_in(key,3,0x02,0.1)
        self.assertEqual(record.statistics_state,ConfirmationState.CANDIDATE)
        self.assertIsNone(record.confirmation_mono_s)
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,0)
        self.assertTrue(self.tracker.confirm_flow(key,3,record.generation,1))
        self.assertEqual((record.confirmation_mono_s,record.statistics_state,record.active),(1,ConfirmationState.CONFIRMED,True))
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,1)

    def test_initial_syn_and_non_target_filtering(self) -> None:
        """Exclude ACK, SYN-ACK, FIN, RST, other endpoints and downstream observations from new
        h8 candidates.
        """
        for flags in (0,0x10,0x12,0x01,0x04,0x03,0x06):
            with self.subTest(flags=flags):
                self.assertIsNone(self.tracker.record_packet_in(self.key(),3,flags,0.1))
        for key,dpid in ((self.key(src_ip='10.0.1.11'),3),(self.key(dst_ip='10.0.1.12'),3),(self.key(),1),(self.key(),2)):
            self.assertIsNone(self.tracker.record_packet_in(key,dpid,2,0.1))
        self.assertEqual(self.tracker.records,{})

    def test_repeated_packets_and_statistics_deduplicate(self) -> None:
        """Deduplicate retransmitted SYN, ACK/FIN and repeated statistics for the same tuple
        generation.
        """
        record = self.confirmed(1)[0]
        for flags in (2,2,0x10,0x01,0x04):
            self.assertIs(self.tracker.record_packet_in(record.key,3,flags,2),record)
        for timestamp in (1.1,2,3):
            self.assertFalse(self.tracker.confirm_flow(record.key,3,record.generation,timestamp))
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,1)
        self.assertEqual(record.confirmation_mono_s,1.0)

    def test_downstream_or_statistics_without_candidate_never_counts(self) -> None:
        """Require a single-ingress initial SYN candidate before statistics can confirm a new
        attack flow.
        """
        self.assertFalse(self.tracker.confirm_flow(self.key(),3,1,1))
        record = self.tracker.record_packet_in(self.key(),3,2,0.1)
        self.assertFalse(self.tracker.confirm_flow(record.key,2,record.generation,1))
        self.assertFalse(self.tracker.confirm_flow(record.key,3,record.generation+1,1))
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,0)

    def test_different_tuples_count_independently(self) -> None:
        """Count independently confirmed target tuples with different source or destination
        ports.
        """
        for key in (self.key(),self.key(20001),self.key(dst_port=5002)):
            record = self.tracker.record_packet_in(key,3,2,0.1)
            self.tracker.confirm_flow(key,3,record.generation,1)
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,3)

    def test_new_generation_only_after_confirmed_removal(self) -> None:
        """Deduplicate an active match and allow a new generation only after FlowRemoved and
        another initial SYN.
        """
        first = self.confirmed(1)[0]
        self.assertIs(self.tracker.record_packet_in(first.key,3,2,2),first)
        self.assertIs(self.tracker.remove_flow(first.key,3,first.generation,3),first)
        self.assertFalse(first.active)
        self.assertNotIn(first.key,self.tracker.records)
        second = self.tracker.record_packet_in(first.key,3,2,3.1)
        self.assertGreater(second.generation,first.generation)
        self.assertTrue(self.tracker.confirm_flow(second.key,3,second.generation,4))
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,2)

    def test_stale_generation_removal_and_confirmation_ignored(self) -> None:
        """Ignore old-generation callbacks when confirming or retiring a newer generation of the
        same tuple.
        """
        first = self.confirmed(1)[0]
        self.tracker.remove_flow(first.key,3,first.generation,2)
        second = self.tracker.record_packet_in(first.key,3,2,2.1)
        self.assertIsNone(self.tracker.remove_flow(first.key,3,first.generation,3))
        self.assertFalse(self.tracker.confirm_flow(first.key,3,first.generation,3))
        self.assertIs(self.tracker.records[first.key],second)

    def test_removal_does_not_erase_confirmed_window_count(self) -> None:
        """Retain confirmed creation counts when short-lived flows expire before window
        evaluation.
        """
        record = self.confirmed(1)[0]
        self.tracker.remove_flow(record.key,3,record.generation,2)
        self.assertEqual(self.tracker.evaluate(8)[0].confirmed_new_flows,1)

    def test_delayed_pre_removal_snapshot_confirms_retired_generation_only(self) -> None:
        """Allow delayed pre-removal snapshots to confirm only the retired generation, not a
        replacement tuple generation.
        """
        key = self.key()
        first = self.tracker.record_packet_in(key,3,2,0.1)
        self.tracker.remove_flow(key,3,first.generation,1)
        second = self.tracker.record_packet_in(key,3,2,1.1)
        self.assertFalse(self.tracker.confirm_flow(key,3,first.generation,2,1.5))
        self.assertTrue(self.tracker.confirm_flow(key,3,first.generation,2,0.5))
        self.assertIsNone(second.confirmation_mono_s)
        self.assertFalse(first.active)
        self.assertEqual(self.tracker.retired_pending,{})
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,1)
        self.assertTrue(self.tracker.confirm_flow(key,3,second.generation,2,1.5))
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,2)

    def test_retired_unconfirmed_metadata_is_released_when_window_seals(self) -> None:
        """Release retired unconfirmed candidates when grace closes, preventing unbounded
        retention or revised rates.
        """
        record = self.tracker.record_packet_in(self.key(),3,2,0.1)
        self.tracker.remove_flow(record.key,3,record.generation,1)
        self.assertEqual(len(self.tracker.retired_pending),1)
        self.tracker.evaluate(8)
        self.assertEqual(self.tracker.retired_pending,{})
        self.assertFalse(self.tracker.confirm_flow(record.key,3,record.generation,8.1,0.5))

    def test_rate_empty_low_equal_and_above_threshold(self) -> None:
        """Use a fixed five-second denominator: rates 0, 1 and 5 do not alert; 26/5=5.2 does."""
        for count,rate,suspicious in ((0,0,False),(5,1,False),(25,5,False),(26,5.2,True)):
            with self.subTest(count=count):
                self.tracker = FlowTracker()
                self.confirmed(count)
                result = self.tracker.evaluate(8)[0]
                self.assertEqual((result.confirmed_new_flows,result.rate_new_flows_per_s,result.suspicious),(count,rate,suspicious))

    def test_half_open_first_seen_window_boundaries(self) -> None:
        """Assign first_seen=4.999 to window 0 and 5.0 to window 1 regardless of confirmation
        time.
        """
        for index,seen,confirmed in ((0,4.999,5.5),(1,5.0,6)):
            key = self.key(20000+index)
            record = self.tracker.record_packet_in(key,3,2,seen)
            self.tracker.confirm_flow(key,3,record.generation,confirmed)
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,1)
        self.assertEqual(self.tracker.calculate_rate(1).confirmed_new_flows,1)
        self.assertEqual(self.tracker.evaluate(7.999),[])
        self.assertEqual([w.index for w in self.tracker.evaluate(8)],[0])

    def test_delayed_confirmation_within_grace_counts_original_window(self) -> None:
        """Count confirmation at 7.9 in the original first_seen window without extending its
        denominator.
        """
        record = self.tracker.record_packet_in(self.key(),3,2,4.9)
        self.assertTrue(self.tracker.confirm_flow(record.key,3,record.generation,7.9))
        result = self.tracker.evaluate(8)[0]
        self.assertEqual((result.confirmed_new_flows,result.rate_new_flows_per_s),(1,0.2))

    def test_confirmation_at_or_after_grace_boundary_is_late(self) -> None:
        """Treat confirmation at or after 8 as LATE regardless of evaluation/reply call order at
        the boundary.
        """
        for timestamp,evaluate_first in ((8,False),(8,True),(8.1,False)):
            self.tracker = FlowTracker()
            record = self.tracker.record_packet_in(self.key(),3,2,0.1)
            if evaluate_first:
                self.tracker.evaluate(8)
            self.assertFalse(self.tracker.confirm_flow(record.key,3,record.generation,timestamp))
            self.assertEqual(record.statistics_state,ConfirmationState.LATE)
            self.assertFalse(record.counted)

    def test_out_of_order_confirmation_removal_and_old_syn(self) -> None:
        """Ignore pre-SYN confirmations/removals, deduplicate old SYN before retirement and never
        revise sealed windows.
        """
        record = self.tracker.record_packet_in(self.key(),3,2,2)
        self.assertFalse(self.tracker.confirm_flow(record.key,3,record.generation,1))
        self.assertIsNone(self.tracker.remove_flow(record.key,3,record.generation,1))
        self.tracker.remove_flow(record.key,3,record.generation,3)
        self.assertIsNone(self.tracker.record_packet_in(record.key,3,2,2.5))
        self.tracker.evaluate(8)
        self.assertIsNone(self.tracker.record_packet_in(record.key,3,2,4))
        self.assertEqual(self.tracker.evaluate(7),[])

    def test_empty_intervals_emitted_once_and_custom_epoch(self) -> None:
        """Emit empty windows once and honor a custom monotonic epoch without wall-clock
        dependence.
        """
        self.tracker = FlowTracker(epoch_mono_s=10)
        self.assertEqual(self.tracker.evaluate(17.9),[])
        result = self.tracker.evaluate(23)
        self.assertEqual([(w.start_mono_s,w.end_mono_s,w.confirmed_new_flows) for w in result],[(10,15,0),(15,20,0)])
        self.assertEqual(self.tracker.evaluate(23),[])

    def test_bad_times_flags_and_window_indices_rejected(self) -> None:
        """Reject NaN, negative times and invalid flags or window indexes."""
        for timestamp in (-1,True,float('inf'),float('nan')):
            with self.subTest(timestamp=timestamp),self.assertRaises(ValueError):
                self.tracker.record_packet_in(self.key(),3,2,timestamp)
        for flags in (-1,512,True):
            with self.assertRaises(ValueError):
                self.tracker.record_packet_in(self.key(),3,flags,1)
        for index in (-1,True,1.5):
            with self.assertRaises(ValueError):
                self.tracker.calculate_rate(index)

    def test_mitigation_clears_pending_old_counts_and_suppresses_late_old_candidates(self) -> None:
        """Prevent old candidates and statistics from retriggering the same attack after
        mitigation and recovery.
        """
        old = self.confirmed(1)[0]
        pending = self.tracker.record_packet_in(self.key(20001),3,2,2)
        self.tracker.suppress_existing(3)
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,0)
        self.assertFalse(self.tracker.confirm_flow(pending.key,3,pending.generation,4))
        self.assertEqual(pending.statistics_state,ConfirmationState.SUPPRESSED)
        self.assertIs(self.tracker.record_packet_in(old.key,3,2,4),old)
        fresh = self.tracker.record_packet_in(self.key(20002),3,2,3.1)
        self.assertTrue(self.tracker.confirm_flow(fresh.key,3,fresh.generation,4))

    def test_disconnect_retires_only_ingress_state(self) -> None:
        """Keep ingress deduplication on downstream disconnect; retire ingress state with markers
        protecting against old events.
        """
        record = self.confirmed(1)[0]
        self.tracker.disconnect(2,2)
        self.assertIn(record.key,self.tracker.records)
        self.tracker.disconnect(3,3)
        self.assertFalse(record.active)
        self.assertEqual(self.tracker.records,{})
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,0)
        self.assertIsNone(self.tracker.record_packet_in(record.key,3,2,2.9))

    def test_pure_import_without_network_frameworks(self) -> None:
        """Import the pure tracker in a clean subprocess that forbids Ryu/Mininet and
        network/file initialization.
        """
        code = """
import builtins
original=builtins.__import__
def guard(name: str,*args,**kwargs) -> object:
    '''只委托标准库与纯模块，框架导入即失败。'''
    if name.split('.')[0] in ('ryu','mininet'):
        raise AssertionError(name)
    return original(name,*args,**kwargs)
builtins.__import__=guard
import Codes.flow_tracker
"""
        result = subprocess.run([sys.executable,'-B','-c',code],cwd=Path(__file__).resolve().parents[1],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
