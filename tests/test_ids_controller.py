"""Test Task 4 handlers and alerts with Ryu/datapath/clock doubles and temporary CSV files. RTM:
T4-01..12/15 and event contracts supporting T4-13/14. Real security behavior and threshold
evidence are recorded separately on Ubuntu.
"""

import csv
from datetime import datetime
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from Codes import config
from Codes.flow_tracker import FlowTracker, RateWindow
from test_controller import Ethernet, FakeDatapath, IPv4, ParsedPacket, TCP, _load_controller
from test_monitoring import flow


class IDSControllerTests(unittest.TestCase):
    """Check event correlation, existing policy and finite recovery without treating fake
    Barrier/FlowRemoved as real blocking evidence.
    """

    def setUp(self) -> None:
        """Create independent app, DPID, clock and temporary-directory fixtures without starting
        coroutines or networking.
        """
        self.module = _load_controller()
        self.app = self.module.NetGuardianController()
        self.app.logger = Mock()
        self.app.ids = FlowTracker(epoch_mono_s=0)
        self.app._cookie_session = 0x1234567800000000
        self.hosts = {h.name:h for h in config.NETWORK_CONFIG.hosts}
        for dpid in (1,2,3):
            dp = FakeDatapath(dpid)
            self.app.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=dp)))
            self.app.mac_to_port[dpid][self.hosts['h7'].mac] = 3
            dp.sent.clear()
        self.dp = self.app.datapaths[3]
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def packet(self, source: str = 'h8', destination: str = 'h7', source_port: int = 20000,
               destination_port: int = 5001, flags: int = 2, proto: int = 6, eth_type: int = 2048,
               now: float = 0.1, dpid: int = 3, in_port: int = 4, buffer_id: int = 0xFFFFFFFF) -> None:
        """Pass decoded headers to the real Packet_In handler using experiment targets without
        transmitting packets.
        """
        src,dst = self.hosts[source],self.hosts[destination]
        headers = [Ethernet(src.mac,dst.mac,eth_type)]
        if eth_type == 2048:
            headers.append(IPv4(src.ip.split('/')[0],dst.ip.split('/')[0],proto))
            if proto == 6:
                headers.append(TCP(source_port,destination_port,flags))
        dp = self.app.datapaths[dpid]
        msg = SimpleNamespace(datapath=dp,match={'in_port':in_port},buffer_id=buffer_id,data=b'fixture')
        with patch.object(self.module.packet,'Packet',return_value=ParsedPacket(headers)), \
             patch.object(self.module.time,'monotonic',return_value=now):
            self.app.packet_in_handler(SimpleNamespace(msg=msg))

    def rules(self, priority: int = 10) -> list:
        """Select ADD messages emitted by handlers, excluding DELETE and Packet_Out from
        rule-installation assertions.
        """
        return [m for m in self.dp.sent if m.kind=='flow_mod' and m.command==0 and m.priority==priority]

    def stats(self, rules: list, now: float = 4.5, more: bool = False, dpid: int = 3,
              new_poll: bool = True, xid: int = 100) -> None:
        """Deliver complete multipart statistics to the real handler using records derived from
        Flow_Mod arguments.
        """
        if new_poll:
            if self.app.monitoring.active:
                self.app.monitoring.finalize(self.app.monitoring.deadline)
            self.app.monitoring.begin_interval(self.app.datapaths,now-0.25)
            self.app.monitoring.register_request(dpid,'flow',xid)
        records = [flow(cookie=rule.cookie,priority=rule.priority,match=rule.match,
                        table_id=rule.table_id,idle_timeout=rule.idle_timeout) for rule in rules]
        msg = SimpleNamespace(datapath=self.app.datapaths[dpid],xid=xid,body=records,flags=1 if more else 0)
        with patch.object(self.module.time,'monotonic',return_value=now):
            self.app.flow_stats_reply_handler(SimpleNamespace(msg=msg))

    def candidate_batch(self, count: int) -> None:
        """Create distinct source-port SYN candidates in one window and confirm them with
        complete ingress statistics.
        """
        for index in range(count):
            self.packet(source_port=20000+index,now=0.1+index*0.05)
        self.stats(self.rules())

    def activate(self, acknowledge: bool = True) -> object:
        """Supply an independently specified above-threshold window to isolate mitigation
        protocol tests from rate arithmetic.
        """
        window = RateWindow(0,0,5,26,5.2,5,True)
        with patch.object(self.module.time,'monotonic',return_value=8):
            record = self.app._begin_mitigation(window,8)
        if acknowledge:
            self.barrier(record,8.1)
        return record

    def barrier(self, record: object, now: float, xid: object = None, dp: object = None) -> None:
        """Inject a Barrier Reply using the associated request XID and current connection by
        default.
        """
        msg = SimpleNamespace(datapath=self.dp if dp is None else dp,
                              xid=record.barrier_xid if xid is None else xid)
        with patch.object(self.module.time,'monotonic',return_value=now):
            self.app.barrier_reply_handler(SimpleNamespace(msg=msg))

    def removed(self, rule: object, now: float, reason: int = 0, duration: int = 5,
                cookie: object = None, dp: object = None) -> None:
        """Inject FlowRemoved with real rule fields and a test clock without simulating OVS
        expiry.
        """
        msg = SimpleNamespace(datapath=self.dp if dp is None else dp,cookie=rule.cookie if cookie is None else cookie,
                              table_id=rule.table_id,priority=rule.priority,match=rule.match,reason=reason,
                              duration_sec=duration,duration_nsec=0)
        with patch.object(self.module.time,'monotonic',return_value=now):
            self.app.flow_removed_handler(SimpleNamespace(msg=msg))

    def test_syn_candidate_exact_rule_and_statistics_confirmation(self) -> None:
        """Require an exact forwarding rule with removal flags and generation cookie, then count
        only after statistics confirmation.
        """
        self.packet()
        rule, = self.rules()
        self.assertEqual(rule.flags,1)
        self.assertEqual(rule.cookie & 0xFF,1)
        self.assertNotEqual(rule.cookie,1)
        self.assertEqual((rule.match['in_port'],rule.match['tcp_src'],rule.match['tcp_dst']),(4,20000,5001))
        self.assertEqual((rule.idle_timeout,rule.hard_timeout),(5,0))
        self.assertEqual(self.app.ids.calculate_rate(0).confirmed_new_flows,0)
        self.stats([rule])
        self.assertEqual(self.app.ids.calculate_rate(0).confirmed_new_flows,1)

    def test_repeated_syn_current_install_cookie_and_duplicate_stats(self) -> None:
        """Allow repeated SYN to update the install cookie without changing generation or
        accepting old-install statistics.
        """
        self.packet()
        first = self.rules()[-1]
        generation = next(iter(self.app.ids.records.values())).generation
        self.packet(now=0.2)
        second = self.rules()[-1]
        self.assertNotEqual(first.cookie,second.cookie)
        self.assertEqual(next(iter(self.app.ids.records.values())).generation,generation)
        self.stats([first],now=0.5)
        self.assertEqual(self.app.ids.calculate_rate(0).confirmed_new_flows,0)
        self.stats([second],now=1.5)
        self.stats([second],now=2.5)
        self.assertEqual(self.app.ids.calculate_rate(0).confirmed_new_flows,1)

    def test_downstream_and_wrong_ingress_port_never_create_candidates(self) -> None:
        """Exclude downstream switches and incorrect access ports from canonical-ingress
        candidates.
        """
        self.packet(dpid=1,in_port=2)
        self.packet(dpid=2,in_port=2)
        self.packet(dpid=3,in_port=2)
        self.assertEqual(self.app.ids.records,{})
        self.packet()
        self.assertEqual(len(self.app.ids.records),1)

    def test_non_syn_reverse_and_non_target_traffic_do_not_count(self) -> None:
        """Exclude SYN-ACK, ACK and other legitimate users or destinations from new h8 attack
        candidates.
        """
        self.packet(flags=0x12)
        self.packet(flags=0x10)
        self.packet(source='h1')
        self.packet(source='h7',destination='h8')
        self.packet(destination='h1')
        self.assertEqual(self.app.ids.records,{})

    def test_multipart_and_wrong_xid_do_not_confirm_early(self) -> None:
        """Keep count zero for incomplete multipart replies or wrong XIDs and confirm only a
        complete matching request.
        """
        self.packet()
        self.stats(self.rules(),now=0.5,more=True)
        self.assertEqual(self.app.ids.calculate_rate(0).confirmed_new_flows,0)
        self.stats([],now=0.6,new_poll=False,xid=999)
        self.assertEqual(self.app.ids.calculate_rate(0).confirmed_new_flows,0)
        self.stats([],now=0.7,new_poll=False)
        self.assertEqual(self.app.ids.calculate_rate(0).confirmed_new_flows,1)

    def test_downstream_stats_malformed_snapshots_and_unknown_cookie_no_count(self) -> None:
        """Require complete ingress statistics with the current cookie and valid duration."""
        self.packet()
        rule = self.rules()[0]
        self.stats([rule],now=0.5,dpid=2)
        clone = SimpleNamespace(**vars(rule))
        clone.cookie += 0x100
        self.stats([clone],now=1.5)
        self.app.monitoring.finalize(self.app.monitoring.deadline)
        self.app.monitoring.begin_interval(self.app.datapaths,2)
        self.app.monitoring.register_request(3,'flow',123)
        invalid = flow(cookie=rule.cookie,match=rule.match,duration_nsec=1000000000)
        with patch.object(self.module.time,'monotonic',return_value=2.5):
            self.app.flow_stats_reply_handler(SimpleNamespace(msg=SimpleNamespace(datapath=self.dp,xid=123,body=[invalid],flags=0)))
        self.assertEqual(self.app.ids.calculate_rate(0).confirmed_new_flows,0)

    def test_unknown_destination_candidate_waits_for_real_installed_rule(self) -> None:
        """Keep an unknown-destination SYN unconfirmed while flooding; a later installed ACK rule
        may confirm its candidate.
        """
        self.app.mac_to_port[3].clear()
        self.packet()
        self.assertEqual(self.rules(),[])
        self.assertEqual(len(self.app.ids.records),1)
        self.stats([],now=0.5)
        self.assertEqual(self.app.ids.calculate_rate(0).confirmed_new_flows,0)
        self.app.mac_to_port[3][self.hosts['h7'].mac] = 3
        self.packet(flags=0x10,now=1)
        self.stats(self.rules(),now=1.5)
        self.assertEqual(self.app.ids.calculate_rate(0).confirmed_new_flows,1)

    def test_buffered_ids_forwarding_preserves_no_duplicate_packet_out(self) -> None:
        """Preserve the buffer_id=0 release path without duplicate Packet_Out when IDS cookies
        and flags are added.
        """
        self.packet(buffer_id=0)
        self.assertEqual(self.rules()[0].buffer_id,0)
        self.assertEqual([m for m in self.dp.sent if m.kind=='packet_out'],[])

    def test_low_rate_and_threshold_equality_do_not_alert(self) -> None:
        """Require no alert or result file for 1 flow/s or exactly the 5 flows/s threshold."""
        for count in (5,25):
            with self.subTest(count=count):
                self.app.ids = FlowTracker(epoch_mono_s=0)
                self.dp.sent.clear()
                self.app._tracked_cookies.clear()
                self.app._record_cookies.clear()
                self.candidate_batch(count)
                with patch.object(self.module.time,'monotonic',return_value=8):
                    self.app._evaluate_ids(8)
                self.assertEqual(self.app.mitigations,{})
                self.assertEqual(self.app._security_rows,[])
        self.app._flush_security_events(self.directory)
        self.assertFalse((self.directory/'security_events.csv').exists())

    def test_confirmed_high_rate_triggers_one_alert_and_action(self) -> None:
        """Emit one ALERT and one DROP for 50 confirmed generations in five seconds, or 10
        flows/s.
        """
        self.candidate_batch(50)
        with patch.object(self.module.time,'monotonic',return_value=8):
            self.app._evaluate_ids(8)
        self.assertEqual(len(self.app.mitigations),1)
        self.assertEqual(len(self.rules(200)),1)
        alerts = [row for row in self.app._security_rows if row['record_type']=='ALERT']
        self.assertEqual(len(alerts),1)
        self.assertEqual((alerts[0]['measured_new_flow_rate'],alerts[0]['threshold_new_flows_per_s']),(10,5))

    def test_drop_scope_priority_idle_and_hard_timeouts(self) -> None:
        """Scope mitigation to h8-to-h7 IPv4/TCP with priority 200, idle5/hard15 and removal
        notification.
        """
        record = self.activate(False)
        rule, = self.rules(200)
        self.assertEqual(rule.match,{'eth_type':2048,'ip_proto':6,'ipv4_src':'10.0.3.99','ipv4_dst':'10.0.3.40'})
        self.assertEqual((rule.priority,rule.idle_timeout,rule.hard_timeout,rule.flags),(200,5,15,1))
        self.assertEqual(rule.instructions,[])
        self.assertGreater(rule.priority,config.POLICY_DROP_PRIORITY)
        self.assertEqual(rule.cookie,record.cookie)
        self.assertEqual(rule.cookie&0xFF,3)

    def test_flow_mod_then_barrier_association_and_timing(self) -> None:
        """Confirm installation only on the matching datapath Barrier XID, preserving the raw
        callback timestamp.
        """
        record = self.activate(False)
        self.assertEqual([m.kind for m in self.dp.sent],['flow_mod','barrier_request'])
        self.assertIsNone(record.barrier_confirmed_mono_s)
        self.assertEqual(record.state,'PENDING_BARRIER')
        self.assertNotEqual(record.flow_mod_xid,record.barrier_xid)
        self.barrier(record,8.2,xid=999)
        self.barrier(record,8.3,dp=FakeDatapath(3))
        self.assertIsNone(record.barrier_confirmed_mono_s)
        self.barrier(record,8.4)
        self.assertEqual((record.state,record.installation_request_mono_s,record.barrier_confirmed_mono_s),('ACTIVE',8,8.4))
        self.barrier(record,9)
        self.assertEqual(record.barrier_confirmed_mono_s,8.4)

    def test_duplicate_thresholds_do_not_realert_reinstall_or_extend(self) -> None:
        """Retain event, cookie and install time while PENDING/ACTIVE without reinstalling or
        extending the 15-second limit.
        """
        record = self.activate(False)
        before = list(self.dp.sent)
        self.assertIsNone(self.app._begin_mitigation(record.window,9))
        self.barrier(record,9.1)
        self.assertIsNone(self.app._begin_mitigation(record.window,10))
        self.assertEqual(self.dp.sent,before)
        self.assertEqual(record.installation_request_mono_s,8)
        self.assertEqual(len([r for r in self.app._security_rows if r['record_type']=='ALERT']),1)

    def test_legitimate_traffic_and_unrelated_h8_destinations_continue(self) -> None:
        """Preserve legitimate h1/h3/h5 access, other h8 destinations, ARP/ICMP and existing h6
        policy.
        """
        self.activate()
        for source in ('h1','h3','h5'):
            self.dp.sent.clear()
            self.packet(source=source,in_port=1,now=9)
            self.assertEqual(len(self.rules(10)),1)
            self.assertEqual(len([m for m in self.dp.sent if m.kind=='packet_out']),1)
        for kwargs in (dict(destination='h1'),dict(eth_type=2054),dict(proto=1)):
            self.dp.sent.clear()
            self.packet(now=9,**kwargs)
            self.assertTrue(any(m.kind=='packet_out' for m in self.dp.sent))
        self.dp.sent.clear()
        self.packet(source='h6',in_port=2,now=9)
        self.assertEqual(len(self.rules(100)),1)
        self.assertFalse(any(m.kind=='packet_out' for m in self.dp.sent))

    def test_active_and_pending_mitigation_suppress_packet_out_without_duplicate_drop(self) -> None:
        """Prevent Packet_Out bypass of pending or active mitigation, including unknown or
        buffered destinations.
        """
        record = self.activate(False)
        self.app.mac_to_port[3].clear()
        self.dp.sent.clear()
        self.packet(now=9,buffer_id=0)
        self.assertEqual(self.dp.sent,[])
        self.barrier(record,9.1)
        self.dp.sent.clear()
        self.packet(now=10)
        self.assertEqual(self.dp.sent,[])

    def test_idle_flow_removed_recovers_before_hard_timeout_and_records_actual_event(self) -> None:
        """Recover immediately on observed idle expiry before the hard timeout without
        reinstalling DROP.
        """
        record = self.activate()
        rule = self.rules(200)[0]
        self.removed(rule,13,reason=0,duration=5)
        self.assertEqual((record.state,record.removed_mono_s,record.rule_duration_s,record.removal_reason),('REMOVED',13,5,0))
        self.assertEqual(self.app.mitigations,{})
        self.dp.sent.clear()
        self.packet(source_port=30000,now=13.1)
        self.assertEqual(len(self.rules(10)),1)
        self.assertTrue(any(m.kind=='packet_out' for m in self.dp.sent))

    def test_hard_timeout_event_and_continued_new_attack_can_redetect(self) -> None:
        """Confirm hard expiry by event and permit a new attack window to trigger a new cookie
        after recovery.
        """
        first = self.activate()
        self.removed(self.rules(200)[0],23,reason=1,duration=15)
        window = RateWindow(5,25,30,26,5.2,5,True)
        with patch.object(self.module.time,'monotonic',return_value=33):
            second = self.app._begin_mitigation(window,33)
        self.assertNotEqual(first.event_id,second.event_id)
        self.assertNotEqual(first.cookie,second.cookie)

    def test_removal_before_barrier_and_stale_callbacks_do_not_reactivate(self) -> None:
        """Keep an event terminal when removal precedes Barrier and prevent stale cookies from
        clearing later mitigation.
        """
        first = self.activate(False)
        first_rule = self.rules(200)[0]
        self.removed(first_rule,13)
        self.barrier(first,13.1)
        self.assertEqual(first.state,'REMOVED')
        with patch.object(self.module.time,'monotonic',return_value=14):
            second = self.app._begin_mitigation(first.window,14)
        self.removed(first_rule,14.1)
        self.assertIs(self.app.mitigations[3],second)

    def test_generation_reuse_after_forwarding_removed_and_old_install_ignored(self) -> None:
        """Create the next generation after current forwarding removal and ignore stale
        installation/generation callbacks.
        """
        self.packet()
        first_rule = self.rules()[0]
        self.packet(now=0.2)
        current_rule = self.rules()[-1]
        first_generation = next(iter(self.app.ids.records.values())).generation
        self.removed(first_rule,1)
        self.assertEqual(len(self.app.ids.records),1)
        self.removed(current_rule,5.2)
        self.assertEqual(self.app.ids.records,{})
        self.packet(now=5.3)
        second_generation = next(iter(self.app.ids.records.values())).generation
        self.assertGreater(second_generation,first_generation)
        self.removed(current_rule,6)
        self.assertEqual(next(iter(self.app.ids.records.values())).generation,second_generation)

    def test_delayed_snapshot_after_removed_targets_retired_cookie_generation(self) -> None:
        """Confirm a retired cookie generation within grace without altering the replacement
        generation.
        """
        self.packet()
        first_rule = self.rules()[0]
        self.app.monitoring.begin_interval(self.app.datapaths,0.75)
        self.app.monitoring.register_request(3,'flow',100)
        self.removed(first_rule,1)
        self.packet(now=1.1)
        current_rule = self.rules()[-1]
        self.stats([first_rule],now=1.25,new_poll=False)
        self.assertEqual(self.app.ids.calculate_rate(0).confirmed_new_flows,1)
        self.assertIsNone(next(iter(self.app.ids.records.values())).confirmation_mono_s)
        self.stats([current_rule],now=2.25)
        self.assertEqual(self.app.ids.calculate_rate(0).confirmed_new_flows,2)

    def test_mac_move_deletes_forwarding_role_but_preserves_policy_and_mitigation(self) -> None:
        """Delete both ordinary and IDS forwarding roles on MAC movement while preserving policy
        and mitigation cookies.
        """
        self.packet()
        tracked_cookie = self.rules()[0].cookie
        self.dp.sent.clear()
        self.packet(source='h7',destination='h8',eth_type=2054,in_port=6,now=1)
        deletes = [m for m in self.dp.sent if m.kind=='flow_mod' and m.command==3]
        self.assertEqual(len(deletes),2)
        for message in deletes:
            self.assertEqual((message.cookie,message.cookie_mask),(1,0xFF))
            self.assertEqual(tracked_cookie & message.cookie_mask,message.cookie)
            for protected in (0,2,0x1234567800000103):
                self.assertNotEqual(protected & message.cookie_mask,message.cookie)

    def test_complete_post_install_absence_recovers_without_fabricating_expiry(self) -> None:
        """Use a complete post-install ingress snapshot to observe absence without fabricating a
        FlowRemoved timestamp.
        """
        record = self.activate()
        self.stats([],now=10)
        self.assertEqual(record.state,'ABSENT')
        self.assertIsNone(record.removed_mono_s)
        self.assertEqual(self.app.mitigations,{})
        row = self.app._security_rows[-1]
        self.assertEqual((row['record_type'],row['monotonic_s']),('ABSENT',10))

    def test_partial_or_preinstall_statistics_cannot_prove_absence(self) -> None:
        """Reject partial or pre-install statistics as evidence of mitigation absence."""
        self.app.monitoring.begin_interval(self.app.datapaths,7.5)
        self.app.monitoring.register_request(3,'flow',100)
        record = self.activate()
        self.stats([],now=8.25,new_poll=False)
        self.assertIs(self.app.mitigations[3],record)
        self.stats([],now=10,more=True)
        self.assertIs(self.app.mitigations[3],record)

    def test_openflow_rejection_and_barrier_error_have_distinct_states(self) -> None:
        """Distinguish Flow_Mod rejection from an unconfirmed Barrier error."""
        record = self.activate(False)
        error = SimpleNamespace(datapath=self.dp,xid=record.barrier_xid,type=1,code=2)
        with patch.object(self.module.time,'monotonic',return_value=9):
            self.app.error_msg_handler(SimpleNamespace(msg=error))
        self.assertEqual(record.state,'UNCONFIRMED')
        self.assertIsNone(record.barrier_confirmed_mono_s)
        self.assertIsNone(self.app._begin_mitigation(record.window,9.1))
        error.xid = record.flow_mod_xid
        with patch.object(self.module.time,'monotonic',return_value=9.2):
            self.app.error_msg_handler(SimpleNamespace(msg=error))
        self.assertEqual(record.state,'FAILED')
        self.assertEqual(self.app.mitigations,{})

    def test_send_failure_is_unconfirmed_until_absence_or_removal(self) -> None:
        """Keep a send failure unconfirmed until absence/removal evidence resolves whether it
        reached the wire.
        """
        self.dp.send_msg = Mock(side_effect=OSError('send uncertain'))
        record = self.activate(False)
        self.assertEqual(record.state,'UNCONFIRMED')
        self.assertIsNone(record.barrier_confirmed_mono_s)
        self.assertEqual(self.dp.send_msg.call_count,1)
        self.stats([],now=10)
        self.assertEqual(record.state,'ABSENT')

    def test_send_queue_false_is_not_successful_installation(self) -> None:
        """Treat send_msg returning False as unconfirmed queue failure rather than successful
        transmission.
        """
        self.dp.send_msg = Mock(return_value=False)
        record = self.activate(False)
        self.assertEqual(record.state,'UNCONFIRMED')
        self.assertIsNone(record.barrier_confirmed_mono_s)
        self.dp.send_msg.assert_called_once()

    def test_disconnect_and_reconnect_clear_ids_without_fake_expiry(self) -> None:
        """Clear disconnected IDS state without inventing expiry and ignore old-connection
        callbacks after reconnect.
        """
        self.packet()
        record = self.activate()
        with patch.object(self.module.time,'monotonic',return_value=9):
            self.app.state_change_handler(SimpleNamespace(datapath=self.dp,state='dead'))
        self.assertEqual((record.state,record.removed_mono_s),('DISCONNECTED',None))
        self.assertEqual(self.app.ids.records,{})
        replacement = FakeDatapath(3)
        self.app.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=replacement)))
        self.barrier(record,10)
        self.assertEqual(record.state,'DISCONNECTED')

    def test_security_csv_schema_timestamps_and_append_lifecycle(self) -> None:
        """Check generated security CSV fields, UTC, monotonic timestamps and IDs without
        duplicating ALERT for lifecycle events.
        """
        record = self.activate()
        self.app._flush_security_events(self.directory)
        self.removed(self.rules(200)[0],13)
        self.app._flush_security_events(self.directory)
        path = self.directory/'security_events.csv'
        with path.open(encoding='utf-8',newline='') as stream:
            reader = csv.DictReader(stream)
            rows = list(reader)
            fields = set(reader.fieldnames)
        mandatory = {'event_id','timestamp','source_host','source_ip','destination_ip','measured_new_flow_rate',
                     'threshold_new_flows_per_s','monitoring_interval_s','ingress_dpid','barrier_confirmed_mono_s','removed_mono_s'}
        self.assertTrue(mandatory <= fields)
        self.assertEqual([r['record_type'] for r in rows],['ALERT','INSTALL_REQUESTED','BARRIER_CONFIRMED','REMOVED'])
        self.assertTrue(all(r['event_id']==record.event_id for r in rows))
        self.assertTrue(all(datetime.fromisoformat(r['timestamp'].replace('Z','+00:00')).utcoffset() is not None for r in rows))
        self.assertEqual(rows[-1]['removed_mono_s'],'13')
        self.assertEqual(rows[2]['barrier_confirmed_mono_s'],'8.1')
        self.assertEqual(path.read_text(encoding='utf-8').count(','.join(self.module.SECURITY_COLUMNS)),1)

    def test_security_csv_rejects_bad_header_or_partial_tail(self) -> None:
        """Reject mismatched security headers and partial tails without silently dropping queued
        events.
        """
        self.activate()
        path = self.directory/'security_events.csv'
        for text in ('wrong,header\n',','.join(self.module.SECURITY_COLUMNS)+'\npartial'):
            path.write_text(text,encoding='utf-8')
            with self.assertRaises(ValueError):
                self.app._flush_security_events(self.directory)
            self.assertTrue(self.app._security_rows)

    def test_scheduler_and_shutdown_use_same_security_writer(self) -> None:
        """Evaluate IDS in the existing monitor loop and flush lifecycle events through the same
        writer on stop.
        """
        self.activate()
        with patch.object(self.app,'_flush_security_events') as flush:
            self.app.stop()
        flush.assert_called_once_with()

    def test_cookie_limit_fails_instead_of_reusing_identity(self) -> None:
        """Fail explicitly on cookie sequence exhaustion instead of reusing identities that stale
        callbacks could match.
        """
        self.app._cookie_serial = config.COOKIE_GENERATION_LIMIT
        with self.assertRaises(RuntimeError):
            self.app._new_cookie(config.MITIGATION_COOKIE_ROLE)
