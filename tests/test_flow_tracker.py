"""Task 4 纯跟踪器单测：独立五元组/时间/计数 oracle，不运行 Ryu 或真实网络。

RTM：T4-01..07/11/12；纯generation/窗口oracle，不模拟真实TCP/OpenFlow。
"""

from dataclasses import FrozenInstanceError, replace
from pathlib import Path
import subprocess
import sys
import unittest

from Codes import config
from Codes.flow_tracker import ConfirmationState, FlowTracker, TCPFlowKey, ingress_location


class FlowTrackerTests(unittest.TestCase):
    """每项测试返回 None；失败条件对应 tuple/lifecycle/window 的显式需求。"""

    def setUp(self) -> None:
        """固定 epoch0/W5/grace3，不借助真实时钟推测新流速率。"""
        self.tracker = FlowTracker(epoch_mono_s=0)

    def key(self, source_port: int = 20000, **changes: object) -> TCPFlowKey:
        """独立指定 PDF 目标地址，字段变动由测试生成预期身份差异。"""
        fields = dict(src_ip='10.0.3.99',dst_ip='10.0.3.40',src_port=source_port,dst_port=5001,protocol=6)
        fields.update(changes)
        return TCPFlowKey(**fields)

    def confirmed(self, count: int, start: float = 0.1, confirm: float = 1.0) -> list:
        """创建 count 个独立候选并由入口统计确认，不用实现生成预期 rate。"""
        result = []
        for index in range(count):
            key = self.key(20000+index)
            record = self.tracker.record_packet_in(key,3,0x02,start)
            self.assertTrue(self.tracker.confirm_flow(key,3,record.generation,confirm))
            result.append(record)
        return result

    def test_complete_hashable_immutable_directional_identity(self) -> None:
        """五字段都进入身份；反向不同，TCP protocol 是强制字段而不是被省略的标签。"""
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
        """IP 非裸 IPv4、端口非法/布尔、非 TCP 协议全部拒绝，不能静默规范为目标流。"""
        cases = [dict(src_ip='::1'),dict(dst_ip='bad'),dict(src_ip=None),dict(src_ip='10.0.3.99/16'),
                 dict(src_port=-1),dict(src_port=True),dict(dst_port=65536),dict(protocol=17),dict(protocol=True)]
        for values in cases:
            with self.subTest(values=values),self.assertRaises(ValueError):
                self.key(**values)
        self.assertEqual(self.key(0,dst_port=65535).src_port,0)

    def test_ids_initial_defaults_and_validation(self) -> None:
        """独立核对用户指定的初始工程值，未把它们声明为已校准结果。"""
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
        """h8 的单点观察位置应由现有拓扑推导为 s3/port4，下游不参与 IDS 计数。"""
        self.assertEqual(ingress_location('h8'),(3,4))
        self.assertEqual((self.tracker.ingress_dpid,self.tracker.ingress_port),(3,4))
        with self.assertRaises(ValueError):
            ingress_location('h9')

    def test_syn_creates_candidate_only_statistics_counts(self) -> None:
        """Packet_In 只候选，首次完整入口统计确认后才从 0 增为 1。"""
        key = self.key()
        record = self.tracker.record_packet_in(key,3,0x02,0.1)
        self.assertEqual(record.statistics_state,ConfirmationState.CANDIDATE)
        self.assertIsNone(record.confirmation_mono_s)
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,0)
        self.assertTrue(self.tracker.confirm_flow(key,3,record.generation,1))
        self.assertEqual((record.confirmation_mono_s,record.statistics_state,record.active),(1,ConfirmationState.CONFIRMED,True))
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,1)

    def test_initial_syn_and_non_target_filtering(self) -> None:
        """ACK/SYN-ACK/FIN/RST 不能新建；其他源/目的/下游观察不能占用 h8 tuple。"""
        for flags in (0,0x10,0x12,0x01,0x04,0x03,0x06):
            with self.subTest(flags=flags):
                self.assertIsNone(self.tracker.record_packet_in(self.key(),3,flags,0.1))
        for key,dpid in ((self.key(src_ip='10.0.1.11'),3),(self.key(dst_ip='10.0.1.12'),3),(self.key(),1),(self.key(),2)):
            self.assertIsNone(self.tracker.record_packet_in(key,dpid,2,0.1))
        self.assertEqual(self.tracker.records,{})

    def test_repeated_packets_and_statistics_deduplicate(self) -> None:
        """同 tuple SYN 重传、ACK/FIN 和重复统计都不创建第二代或重复计数。"""
        record = self.confirmed(1)[0]
        for flags in (2,2,0x10,0x01,0x04):
            self.assertIs(self.tracker.record_packet_in(record.key,3,flags,2),record)
        for timestamp in (1.1,2,3):
            self.assertFalse(self.tracker.confirm_flow(record.key,3,record.generation,timestamp))
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,1)
        self.assertEqual(record.confirmation_mono_s,1.0)

    def test_downstream_or_statistics_without_candidate_never_counts(self) -> None:
        """全交换机 stats 不能直接产生新攻击流；必须已有单点初始 SYN 候选。"""
        self.assertFalse(self.tracker.confirm_flow(self.key(),3,1,1))
        record = self.tracker.record_packet_in(self.key(),3,2,0.1)
        self.assertFalse(self.tracker.confirm_flow(record.key,2,record.generation,1))
        self.assertFalse(self.tracker.confirm_flow(record.key,3,record.generation+1,1))
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,0)

    def test_different_tuples_count_independently(self) -> None:
        """不同源/目的端口的有效目标候选各自统计确认，不能只按 MAC/IP 去重。"""
        for key in (self.key(),self.key(20001),self.key(dst_port=5002)):
            record = self.tracker.record_packet_in(key,3,2,0.1)
            self.tracker.confirm_flow(key,3,record.generation,1)
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,3)

    def test_new_generation_only_after_confirmed_removal(self) -> None:
        """旧 match 活动期间重用去重；FlowRemoved 后同 tuple 初始 SYN 才能创建新代。"""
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
        """旧代迟到回调不能确认/退休同 tuple 的新代。"""
        first = self.confirmed(1)[0]
        self.tracker.remove_flow(first.key,3,first.generation,2)
        second = self.tracker.record_packet_in(first.key,3,2,2.1)
        self.assertIsNone(self.tracker.remove_flow(first.key,3,first.generation,3))
        self.assertFalse(self.tracker.confirm_flow(first.key,3,first.generation,3))
        self.assertIs(self.tracker.records[first.key],second)

    def test_removal_does_not_erase_confirmed_window_count(self) -> None:
        """流在评估前到期不撤销已确认的新建事件，否则短连接会被系统性漏计。"""
        record = self.confirmed(1)[0]
        self.tracker.remove_flow(record.key,3,record.generation,2)
        self.assertEqual(self.tracker.evaluate(8)[0].confirmed_new_flows,1)

    def test_delayed_pre_removal_snapshot_confirms_retired_generation_only(self) -> None:
        """活动状态已释放，但移除前请求的迟到快照仍可确认旧代，不确认同tuple新代。"""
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
        """宽限关闭后释放退休候选，只保留活动代；不能靠历史统计无限保留内存或追改速率。"""
        record = self.tracker.record_packet_in(self.key(),3,2,0.1)
        self.tracker.remove_flow(record.key,3,record.generation,1)
        self.assertEqual(len(self.tracker.retired_pending),1)
        self.tracker.evaluate(8)
        self.assertEqual(self.tracker.retired_pending,{})
        self.assertFalse(self.tracker.confirm_flow(record.key,3,record.generation,8.1,0.5))

    def test_rate_empty_low_equal_and_above_threshold(self) -> None:
        """固定分母 5 秒：0、1、5 均不超阈值，26/5=5.2 才触发。"""
        for count,rate,suspicious in ((0,0,False),(5,1,False),(25,5,False),(26,5.2,True)):
            with self.subTest(count=count):
                self.tracker = FlowTracker()
                self.confirmed(count)
                result = self.tracker.evaluate(8)[0]
                self.assertEqual((result.confirmed_new_flows,result.rate_new_flows_per_s,result.suspicious),(count,rate,suspicious))

    def test_half_open_first_seen_window_boundaries(self) -> None:
        """4.999 秒属于窗口0，5.0属于窗口1；确认时间不将候选挪到另一个窗口。"""
        for index,seen,confirmed in ((0,4.999,5.5),(1,5.0,6)):
            key = self.key(20000+index)
            record = self.tracker.record_packet_in(key,3,2,seen)
            self.tracker.confirm_flow(key,3,record.generation,confirmed)
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,1)
        self.assertEqual(self.tracker.calculate_rate(1).confirmed_new_flows,1)
        self.assertEqual(self.tracker.evaluate(7.999),[])
        self.assertEqual([w.index for w in self.tracker.evaluate(8)],[0])

    def test_delayed_confirmation_within_grace_counts_original_window(self) -> None:
        """统计延迟到7.9仍计入 first_seen0所在窗口；不通过延长分母降低 rate。"""
        record = self.tracker.record_packet_in(self.key(),3,2,4.9)
        self.assertTrue(self.tracker.confirm_flow(record.key,3,record.generation,7.9))
        result = self.tracker.evaluate(8)[0]
        self.assertEqual((result.confirmed_new_flows,result.rate_new_flows_per_s),(1,0.2))

    def test_confirmation_at_or_after_grace_boundary_is_late(self) -> None:
        """边界8及其后都为 LATE，与 evaluate/回复到达的同刻调用顺序无关。"""
        for timestamp,evaluate_first in ((8,False),(8,True),(8.1,False)):
            self.tracker = FlowTracker()
            record = self.tracker.record_packet_in(self.key(),3,2,0.1)
            if evaluate_first:
                self.tracker.evaluate(8)
            self.assertFalse(self.tracker.confirm_flow(record.key,3,record.generation,timestamp))
            self.assertEqual(record.statistics_state,ConfirmationState.LATE)
            self.assertFalse(record.counted)

    def test_out_of_order_confirmation_removal_and_old_syn(self) -> None:
        """早于 SYN 的确认/移除不生效；退休前旧 SYN 不能新建，已封闭窗口不追改。"""
        record = self.tracker.record_packet_in(self.key(),3,2,2)
        self.assertFalse(self.tracker.confirm_flow(record.key,3,record.generation,1))
        self.assertIsNone(self.tracker.remove_flow(record.key,3,record.generation,1))
        self.tracker.remove_flow(record.key,3,record.generation,3)
        self.assertIsNone(self.tracker.record_packet_in(record.key,3,2,2.5))
        self.tracker.evaluate(8)
        self.assertIsNone(self.tracker.record_packet_in(record.key,3,2,4))
        self.assertEqual(self.tracker.evaluate(7),[])

    def test_empty_intervals_emitted_once_and_custom_epoch(self) -> None:
        """空窗口也有零结果，重复评估不重复发布；自定义 epoch 不使用墙钟。"""
        self.tracker = FlowTracker(epoch_mono_s=10)
        self.assertEqual(self.tracker.evaluate(17.9),[])
        result = self.tracker.evaluate(23)
        self.assertEqual([(w.start_mono_s,w.end_mono_s,w.confirmed_new_flows) for w in result],[(10,15,0),(15,20,0)])
        self.assertEqual(self.tracker.evaluate(23),[])

    def test_bad_times_flags_and_window_indices_rejected(self) -> None:
        """NaN/负时间和非法 flags/index 不能污染速率窗口。"""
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
        """恢复后不能因缓解前积累的候选/统计重复触发同一次攻击动作。"""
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
        """下游断连不重置入口去重；入口断连清空旧代/计数，保留退休标记防旧事件。"""
        record = self.confirmed(1)[0]
        self.tracker.disconnect(2,2)
        self.assertIn(record.key,self.tracker.records)
        self.tracker.disconnect(3,3)
        self.assertFalse(record.active)
        self.assertEqual(self.tracker.records,{})
        self.assertEqual(self.tracker.calculate_rate(0).confirmed_new_flows,0)
        self.assertIsNone(self.tracker.record_packet_in(record.key,3,2,2.9))

    def test_pure_import_without_network_frameworks(self) -> None:
        """干净子进程禁止 Ryu/Mininet 导入；pure tracker 无文件/网络初始化。"""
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
