"""Task 5 编排/协调集成测试：fake进程、网络、时钟和临时文件，无真实 Linux 网络操作。

RTM：T5-01..09/12/13；mock流程与临时事件不证明原生Ryu/Mininet集成。
"""

from dataclasses import asdict, replace
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import Mock, patch

from Codes import config, experiment as experiment, monitoring, runtime, traffic_generator as traffic
from test_controller import FakeDatapath, _load_controller
from test_monitoring import flow, port
from test_traffic_generator import FakeSocket, Clock as SecondsClock
from Codes.flow_tracker import RateWindow
from test_performance_metrics import sample_event


class Clock:
    """整数纳秒假时钟，sleep只推进数字，等待超时测试不真的阻塞。"""

    def __init__(self) -> None:
        """从1秒开始，避免用真实进程时钟模拟完成实验。"""
        self.ns = 1_000_000_000

    def __call__(self) -> int:
        """返回 fake monotonic_ns，无 I/O。"""
        return self.ns

    def sleep(self, seconds: float) -> None:
        """只按请求推进时钟，不执行真实等待。"""
        self.ns += int(seconds*1e9)


def fake_network() -> Any:
    """按已有配置建立内存节点，只用于验证实际接口调用，不复制构网业务。"""
    hosts = [SimpleNamespace(name=h.name,IP=Mock(return_value=config.host_ip(h.name)),MAC=Mock(return_value=h.mac))
             for h in config.NETWORK_CONFIG.hosts]
    switches = [SimpleNamespace(name=s.name,dpid=s.dpid) for s in config.NETWORK_CONFIG.switches]
    nodes = {host.name:host for host in hosts}
    return SimpleNamespace(hosts=hosts,switches=switches,get=lambda name:nodes[name])


class RuntimeCoordinationTests(unittest.TestCase):
    """测试原子状态、单写者事件、真实listener格式与run隔离，不访问真实/proc。"""

    def setUp(self) -> None:
        """所有合成runtime文件仅在自动清理的temp，固定run ID清楚标明测试来源。"""
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.context = runtime.RuntimeContext('unit-fixture',self.directory,producer='controller',evaluation_id='fixture-eval')

    def test_atomic_status_has_pid_run_utc_integer_clock_and_no_temp_leak(self) -> None:
        """controller独占状态文件，原子替换后无半JSON，返回PID/run而不是进程存在推断。"""
        with patch.object(runtime.time,'monotonic_ns',return_value=123):
            self.context.status(dict(started=True,connected_dpids=['0000000000000003']))
        status = runtime.read_json(self.directory/'controller_status.json')
        self.assertEqual((status['run_id'],status['monotonic_ns'],status['schema_version']),('unit-fixture',123,1))
        self.assertTrue(status['timestamp'].endswith('Z'))
        self.assertGreater(status['pid'],0)
        self.assertEqual(list(self.directory.glob('*.tmp')),[])

    def test_events_are_complete_run_scoped_and_partial_utf8_tail_waits(self) -> None:
        """完整事件可读，半行含未完整UTF8也必须等待，不被当成已完成数据。"""
        self.context.emit('ALERT',{'cookie':'x'},'event-fixture',100)
        path = self.directory/'controller_events.jsonl'
        with path.open('ab') as stream:
            stream.write(b'{"partial":"\xe4\xb8')
        events = runtime.read_events(path,'unit-fixture')
        self.assertEqual(len(events),1)
        self.assertEqual((events[0]['type'],events[0]['monotonic_ns']),('ALERT',100))

    def test_foreign_run_writer_and_corrupt_complete_lines_fail(self) -> None:
        """不能静默混run/producer或跳过完整坏行，然后声称成功计时。"""
        self.context.emit('ALERT',{},'event-fixture',100)
        path = self.directory/'controller_events.jsonl'
        with self.assertRaises(ValueError):
            runtime.read_events(path,'another-run')
        event = json.loads(path.read_text(encoding='utf-8'))
        event['producer'] = 'experiment'
        path.write_text(json.dumps(event)+'\n',encoding='utf-8')
        with self.assertRaises(ValueError):
            runtime.read_events(path,'unit-fixture')
        path.write_text('{bad}\n',encoding='utf-8')
        with self.assertRaises(ValueError):
            runtime.read_events(path,'unit-fixture')

    def test_manifest_environment_run_and_directory_are_checked(self) -> None:
        """只有manifest匹配、路径在配置results根内才构造控制器context；不抄系统环境。"""
        self.context.manifest()
        settings = replace(config.MONITORING_SETTINGS,results_directory=str(self.directory))
        env = dict(NETGUARDIAN_RUN_ID='unit-fixture',NETGUARDIAN_RUN_DIR=str(self.directory))
        with patch.dict(runtime.os.environ,env),patch.object(config,'MONITORING_SETTINGS',settings):
            loaded = runtime.RuntimeContext.from_environment()
            self.assertEqual((loaded.run_id,loaded.producer),('unit-fixture','controller'))
            runtime.write_json(self.directory/'run_manifest.json',dict(schema_version=1,run_id='wrong'))
            with self.assertRaises(ValueError):
                runtime.RuntimeContext.from_environment()
        with patch.dict(runtime.os.environ,env),self.assertRaises(ValueError):
            runtime.RuntimeContext.from_environment()

    def test_listener_requires_listen_address_port_and_owned_inode(self) -> None:
        """实际proc格式中仅0A LISTEN有效，且controller状态要求socket属于自己的PID。"""
        header = 'sl local_address rem_address st tx_queue tr retrnsmt uid timeout inode\n'
        row = '0: 0100007F:19E9 00000000:0000 0A 0:0 0:0 0 0 0 77 1\n'
        self.assertTrue(runtime.parse_listener_table(header+row,{'77'}))
        self.assertFalse(runtime.parse_listener_table(header+row,{'88'}))
        self.assertFalse(runtime.parse_listener_table(header+row.replace('0A','01')))
        self.assertFalse(runtime.parse_listener_table(header+row.replace('19E9','19EA')))
        self.assertFalse(runtime.parse_listener_table(header+row.replace('0100007F','0200007F')))
        self.assertTrue(runtime.parse_listener_table(header+row.replace('0100007F','00000000')))

    def test_stop_control_is_run_scoped_with_command_id(self) -> None:
        """runner发布控制命令，ACK必须关联同run/command而非文件存在。"""
        command = self.context.request_stop_monitoring()
        stored = runtime.read_json(self.directory/'control.json')
        self.assertEqual((stored['command'],stored['command_id'],stored['run_id']),('STOP_MONITORING',command,'unit-fixture'))

    def test_csv_append_rejects_header_and_partial_tail(self) -> None:
        """通用输出只安全追加，既不覆写历史也不拼接损坏尾行。"""
        path = self.directory/'fixture.csv'
        runtime.append_csv(path,('value',),[dict(value=1)])
        runtime.append_csv(path,('value',),[dict(value=None)])
        self.assertEqual(path.read_text(encoding='utf-8').count('value'),1)
        with self.assertRaises(ValueError):
            runtime.append_csv(path,('wrong',),[dict(wrong=2)])
        path.write_text('value\npartial',encoding='utf-8')
        with self.assertRaises(ValueError):
            runtime.append_csv(path,('value',),[dict(value=3)])


class OrchestrationTests(unittest.TestCase):
    """启动失败/清理顺序/功能一次/独立五次均使用fakes，不运行真实Ryu或Mininet。"""

    def setUp(self) -> None:
        """建立fresh run以及假时钟；所有runtime/性能输出只在temp。"""
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.settings = replace(config.EXPERIMENT_SETTINGS,startup_timeout_s=0.3,event_poll_s=0.1)
        self.system = experiment.create_run(self.directory,'run_fixture',self.settings,'eval-fixture')
        self.clock = Clock()
        self.addCleanup(patch.stopall)
        patch.object(experiment.time,'monotonic_ns',side_effect=self.clock).start()
        patch.object(experiment.time,'sleep',side_effect=self.clock.sleep).start()
        patch.object(experiment,'LOGGER',Mock()).start()

    def ready_status(self, **changes: object) -> dict:
        """明确的机器状态夹具，单独的started/进程alive不足以证明ready。"""
        status = dict(schema_version=1,run_id=self.system.context.run_id,pid=123,monotonic_ns=self.clock(),
                      started=True,listening=True,connected_dpids=[s.dpid for s in config.NETWORK_CONFIG.switches],
                      monitoring_active=True,monitoring_status='RUNNING',last_complete_interval=1,
                      last_complete_monotonic_ns=self.clock())
        status.update(changes)
        return status

    def startup_patches(self) -> tuple:
        """显式替换所有真实资源边界；返回句柄供顺序/清理断言。"""
        process = Mock(pid=123)
        process.poll.return_value = None
        net = fake_network()
        service = Mock()
        patch.object(experiment,'_ensure_course_environment').start()
        patch.object(experiment.shutil,'which',return_value='/installed/ryu-manager').start()
        patch.object(experiment,'listener_is_ready',return_value=False).start()
        popen = patch.object(experiment.subprocess,'Popen',return_value=process).start()
        build = patch.object(experiment.topology,'build_network',return_value=net).start()
        start = patch.object(experiment.topology,'start_network').start()
        server_start = patch.object(experiment.tcp_server,'start_server',return_value=service).start()
        patch.object(experiment,'_stop_monitoring').start()
        patch.object(experiment.topology,'stop_network').start()
        patch.object(experiment.tcp_server,'stop_server').start()
        patch.object(experiment,'_stop_controller').start()
        return process,net,service,popen,build,start,server_start

    def test_startup_waits_listener_then_network_dpids_monitoring_then_server(self) -> None:
        """验证受控Popen参数/本run环境，以及每个startup阶段依赖真实状态字段。"""
        process,net,service,popen,build,start,server_start = self.startup_patches()
        trace = []
        build.side_effect = lambda:trace.append('build') or net
        start.side_effect = lambda network:trace.append('network_start')
        server_start.side_effect = lambda host,port:trace.append('server_ready') or service
        with patch.object(experiment,'_status',side_effect=lambda system:self.ready_status()):
            self.assertIs(experiment.start_system(self.system),self.system)
        self.assertEqual(trace,['build','network_start','server_ready'])
        self.assertEqual((self.system.controller,self.system.network,self.system.server),(process,net,service))
        command = popen.call_args.args[0]
        self.assertIn('--ofp-tcp-listen-port',command)
        self.assertIn('6633',command)
        self.assertFalse(popen.call_args.kwargs['shell'])
        self.assertEqual(popen.call_args.kwargs['env']['NETGUARDIAN_RUN_ID'],self.system.context.run_id)
        experiment.cleanup(self.system)
        self.assertTrue(self.system.controller_log.closed)

    def test_server_start_failure_releases_network_and_controller(self) -> None:
        """h7 READY失败由既有server接口回收其子进程，runner仍释放已拥有网络/Ryu/log。"""
        process,net,_,_,_,_,server_start = self.startup_patches()
        failure = TimeoutError('fixture server not ready')
        server_start.side_effect = failure
        with patch.object(experiment,'_status',side_effect=lambda system:self.ready_status()), \
                patch.object(experiment.topology,'stop_network') as stop_net, \
                patch.object(experiment,'_stop_controller') as stop_controller, \
                self.assertRaises(TimeoutError) as caught:
            experiment.start_system(self.system)
        self.assertIs(caught.exception,failure)
        self.assertIsNone(self.system.server)
        stop_net.assert_called_once_with(net)
        stop_controller.assert_called_once_with(process)
        self.assertTrue(self.system.controller_log.closed)

    def test_flow_table_evidence_requires_same_run_cookie_ingress_and_match(self) -> None:
        """真实schema的临时CSV核对匹配；只有Barrier或其他cookie的规则均不能冒充DROP证据。"""
        alert = dict(data=dict(cookie='0xunit',ingress_dpid=config.NETWORK_CONFIG.switches[-1].dpid))
        self.assertFalse(experiment._mitigation_rule_observed(self.system,alert))
        row = dict.fromkeys(monitoring.FLOW_COLUMNS,'')
        row.update(run_id=self.system.context.run_id,cookie='other-cookie',switch_id=alert['data']['ingress_dpid'],
                   priority=config.MITIGATION_PRIORITY,idle_timeout_s=config.DYNAMIC_IDLE_TIMEOUT,
                   match=json.dumps(dict(eth_type=2048,ip_proto=config.IDS_SETTINGS.target_protocol,
                                         ipv4_src=config.host_ip('h8'),ipv4_dst=config.host_ip('h7'))))
        path = self.system.context.directory/'flow_stats.csv'
        runtime.append_csv(path,monitoring.FLOW_COLUMNS,[row])
        self.assertFalse(experiment._mitigation_rule_observed(self.system,alert))
        row['cookie'] = alert['data']['cookie']
        runtime.append_csv(path,monitoring.FLOW_COLUMNS,[row])
        self.assertTrue(experiment._mitigation_rule_observed(self.system,alert))
        row['run_id'] = 'foreign-run'
        path.unlink()
        runtime.append_csv(path,monitoring.FLOW_COLUMNS,[row])
        with self.assertRaises(ValueError):
            experiment._mitigation_rule_observed(self.system,alert)

    def test_process_started_without_machine_ready_times_out_before_network(self) -> None:
        """进程存在不能代替listener/status；超时必须清理，不允许启动Mininet。"""
        _,_,_,_,build,_,server_start = self.startup_patches()
        with patch.object(experiment,'_status',return_value=None),self.assertRaises(TimeoutError):
            experiment.start_system(self.system)
        build.assert_not_called()
        server_start.assert_not_called()
        self.assertTrue(self.system.cleaned)
        self.assertTrue(self.system.controller_log.closed)

    def test_controller_start_failure_and_early_exit_do_not_build_network(self) -> None:
        """Popen异常或已退出的Ryu都不是就绪，不改系统服务、不安装依赖。"""
        process,_,_,popen,build,_,_ = self.startup_patches()
        failure = OSError('fixture spawn failed')
        popen.side_effect = failure
        with self.assertRaises(OSError) as caught:
            experiment.start_system(self.system)
        self.assertIs(caught.exception,failure)
        build.assert_not_called()
        self.system = experiment.create_run(self.directory,'early_exit',self.settings,'eval-fixture')
        popen.side_effect = None
        process.poll.return_value = 2
        with self.assertRaises(RuntimeError):
            experiment.start_system(self.system)
        build.assert_not_called()

    def test_network_failure_keeps_original_when_cleanup_also_fails(self) -> None:
        """已有net的start失败会清理该net；二次stop异常只记录，不能覆盖原异常对象。"""
        _,net,_,_,_,start,_ = self.startup_patches()
        original = RuntimeError('fixture original network start')
        start.side_effect = original
        with patch.object(experiment,'_status',return_value=self.ready_status()), \
             patch.object(experiment.topology,'stop_network',side_effect=OSError('fixture cleanup')) as stop, \
             self.assertRaises(RuntimeError) as caught:
            experiment.start_system(self.system)
        self.assertIs(caught.exception,original)
        stop.assert_called_once_with(net)
        self.assertTrue(self.system.cleanup_errors)
        self.assertTrue(self.system.controller_log.closed)

    def test_build_failure_has_no_unknown_network_to_stop(self) -> None:
        """build未返回句柄时交由topology内部清理；runner不假装拥有未知网络。"""
        _,_,_,_,build,_,_ = self.startup_patches()
        build.side_effect = OSError('fixture partial build')
        with patch.object(experiment,'_status',return_value=self.ready_status()), \
             patch.object(experiment.topology,'stop_network') as stop,self.assertRaises(OSError):
            experiment.start_system(self.system)
        stop.assert_not_called()

    def test_missing_dpids_or_monitor_samples_are_not_ready(self) -> None:
        """配置roster不能缩小成在线子集；旧完整采样也不能让失效监控假装ready。"""
        self.system.controller = Mock(pid=123)
        for changes in (dict(connected_dpids=['0000000000000001']),dict(monitoring_active=False),
                        dict(last_complete_interval=None),dict(last_complete_monotonic_ns=-10_000_000_000),dict(listening=False)):
            with self.subTest(changes=changes),patch.object(experiment,'_status',return_value=self.ready_status(**changes)):
                self.assertFalse(experiment._ready(self.system))

    def test_foreign_stale_or_future_status_not_accepted(self) -> None:
        """状态同时核对run/PID/clock，新进程不能读取前一次已完成文件当就绪。"""
        self.system.controller = Mock(pid=123)
        for changes,raises in ((dict(run_id='wrong'),True),(dict(pid=999),True),
                               (dict(monotonic_ns=99_000_000_000),False),(dict(monotonic_ns=0),False)):
            status = self.ready_status(**changes)
            if changes.get('monotonic_ns') == 0:
                self.clock.ns = 99_000_000_000
            runtime.write_json(self.system.context.directory/'controller_status.json',status)
            if raises:
                with self.assertRaises(ValueError):
                    experiment._status(self.system)
            else:
                self.assertIsNone(experiment._status(self.system))

    def test_cleanup_order_attempts_all_and_is_idempotent(self) -> None:
        """traffic -> h7 -> monitor -> net -> Ryu -> files；某一步失败也尝试后续所有步骤。"""
        trace = []
        job = SimpleNamespace(stop=lambda:trace.append('traffic'))
        self.system.jobs = [('fixture',job)]
        self.system.server,self.system.network,self.system.controller = object(),object(),object()
        self.system.controller_log = SimpleNamespace(close=lambda:trace.append('files'))
        def server_stop(handle: object) -> None:
            """模拟次要server清理错误，主测试检查其余资源仍被处理。"""
            trace.append('server')
            raise OSError('fixture close')
        with patch.object(experiment.tcp_server,'stop_server',side_effect=server_stop), \
             patch.object(experiment,'_stop_monitoring',side_effect=lambda system:trace.append('monitor')), \
             patch.object(experiment.topology,'stop_network',side_effect=lambda net:trace.append('net')), \
             patch.object(experiment,'_stop_controller',side_effect=lambda process:trace.append('controller')):
            errors = experiment.cleanup(self.system)
            experiment.cleanup(self.system)
        self.assertEqual(trace,['traffic','server','monitor','net','controller','files'])
        self.assertEqual(len(errors),1)

    def test_graceful_controller_stop_escalates_only_after_timeout(self) -> None:
        """先SIGINT有序close；仅等待失败才terminate/kill，成功时不强杀。"""
        process = Mock()
        process.poll.return_value = None
        experiment._stop_controller(process)
        process.send_signal.assert_called_once_with(experiment.signal.SIGINT)
        process.terminate.assert_not_called()
        process.kill.assert_not_called()
        process.reset_mock()
        process.wait.side_effect = [subprocess.TimeoutExpired('ryu',3),subprocess.TimeoutExpired('ryu',3),0]
        experiment._stop_controller(process)
        process.terminate.assert_called_once()
        process.kill.assert_called_once()

    def test_monitor_stop_waits_correct_control_ack(self) -> None:
        """监控stop必须关联命令ID，不能直接关闭net后假装已停采样。"""
        self.system.controller = Mock(pid=123)
        self.system.controller.poll.return_value = None
        statuses = [self.ready_status(),
                    self.ready_status(control_ack='wrong-command',monitoring_active=False,monitoring_status='STOPPED'),
                    self.ready_status(control_ack='cmd-fixture',monitoring_active=False,monitoring_status='STOPPED')]
        with patch.object(self.system.context,'request_stop_monitoring',return_value='cmd-fixture') as request, \
             patch.object(experiment,'_status',side_effect=statuses) as status:
            experiment._stop_monitoring(self.system)
        request.assert_called_once_with()
        self.assertEqual(status.call_count,3)
        self.assertGreater(self.clock(),1_000_000_000)

    def test_monitor_stop_rejects_wrong_command_ack_until_timeout(self) -> None:
        """T5-01：本run停止状态若ACK属于旧命令，也不能声称新停止命令已确认。"""
        self.system.controller = Mock(pid=123)
        self.system.controller.poll.return_value = None
        wrong = self.ready_status(control_ack='old-command',monitoring_active=False,monitoring_status='STOPPED')
        with patch.object(self.system.context,'request_stop_monitoring',return_value='current-command'), \
                patch.object(experiment,'_status',side_effect=[self.ready_status()]+[wrong]*10), \
                self.assertRaises(TimeoutError):
            experiment._stop_monitoring(self.system)

    def test_monitor_error_is_not_a_successful_stop(self) -> None:
        """监控已停止但ERROR也必须使清理失败可见，不能给五次完整评价放行。"""
        self.system.controller = Mock(pid=123)
        self.system.controller.poll.return_value = None
        with patch.object(experiment,'_status',return_value=self.ready_status(monitoring_active=False,monitoring_status='ERROR')), \
                self.assertRaisesRegex(RuntimeError,'ERROR'):
            experiment._stop_monitoring(self.system)

    def test_fresh_run_directory_is_never_reused(self) -> None:
        """同名run路径拒绝复用，新的run拥有不同UUID和独立manifest。"""
        with self.assertRaises(FileExistsError):
            experiment.create_run(self.directory,'run_fixture',self.settings,'eval-fixture')
        other = experiment.create_run(self.directory,'run_other',self.settings,'eval-fixture')
        self.assertNotEqual(other.context.run_id,self.system.context.run_id)
        self.assertNotEqual(other.context.directory,self.system.context.directory)

    def test_all_mode_functional_once_then_five_independent_state_objects(self) -> None:
        """all模式功能一次，随后五次fresh资源/UUID/目录；不复用累计控制器或IDS对象。"""
        trace,objects = [],[]
        def execute(system: experiment.SystemResources, index: int, functional: bool = False) -> experiment.RunResult:
            """明确替身执行，不生成网络证据；记录每次全新拥有者及状态。"""
            system.controller,system.network,system.server = object(),object(),object()
            objects.append((system,system.controller,system.network,system.server))
            trace.append((system.context.directory.name,index,functional))
            return experiment.RunResult(system.context.run_id,index,str(system.context.directory),'COMPLETE',
                                        average_rtt_ms=1,active_openflow_flows=2,mean_active_openflow_flows=1,
                                        intrusion_detection_time_ms=100,mitigation_response_time_ms=5)
        with patch.object(experiment,'_execute_run',side_effect=execute):
            report = experiment.run_evaluation('all',self.settings,self.directory)
        self.assertEqual(trace,[('functional',0,True)]+[(f'run_{i:02d}',i,False) for i in range(1,6)])
        self.assertEqual(len({id(values[0]) for values in objects}),6)
        self.assertEqual(len({id(values[1]) for values in objects}),6)
        self.assertEqual(len({row['run_id'] for row in report['runs']}),5)
        self.assertTrue(report['valid_five_run_evaluation'])

    def test_failed_run_remains_visible_and_prevents_summary_means(self) -> None:
        """五次中一次缺Barrier也保留该行，不悄悄计算其余四次的均值。"""
        def execute(system: experiment.SystemResources, index: int, functional: bool = False) -> experiment.RunResult:
            """第二次人为失败，其余合成值仅在temp验证汇总。"""
            if index == 2:
                return experiment.RunResult(system.context.run_id,index,str(system.context.directory),'FAILED',error='fixture missing Barrier')
            return experiment.RunResult(system.context.run_id,index,str(system.context.directory),'COMPLETE',
                                        average_rtt_ms=1,active_openflow_flows=2,intrusion_detection_time_ms=100,mitigation_response_time_ms=5)
        with patch.object(experiment,'_execute_run',side_effect=execute):
            report = experiment.run_evaluation('performance',self.settings,self.directory)
        self.assertEqual(len(report['runs']),5)
        self.assertEqual(report['runs'][1]['status'],'FAILED')
        self.assertFalse(report['valid_five_run_evaluation'])
        self.assertTrue(all(row['mean'] is None for row in report['summary']))

    def test_functional_failure_records_not_run_performance_attempts(self) -> None:
        """功能前置失败时不启动性能网络，但仍显式列出五个NOT_RUN而非伪称完成。"""
        with patch.object(experiment,'_execute_run',side_effect=lambda system,index,functional=False:
                          experiment.RunResult(system.context.run_id,index,str(system.context.directory),'FAILED',error='fixture functional failed')) as execute:
            report = experiment.run_evaluation('all',self.settings,self.directory)
        execute.assert_called_once()
        self.assertEqual([row['status'] for row in report['runs']],['NOT_RUN']*5)
        self.assertEqual(report['status'],'INCOMPLETE')

    def test_nonfive_requested_runs_are_trials_not_valid_coursework_evaluation(self) -> None:
        """允许配置run数，但3次不发布声称五次课程评价的mean。"""
        with patch.object(experiment,'_execute_run',side_effect=lambda system,index,functional=False:
                          experiment.RunResult(system.context.run_id,index,str(system.context.directory),'COMPLETE',
                                               average_rtt_ms=1,active_openflow_flows=2,intrusion_detection_time_ms=100,mitigation_response_time_ms=5)):
            report = experiment.run_evaluation('performance',replace(self.settings,runs=3),self.directory)
        self.assertEqual(len(report['runs']),3)
        self.assertFalse(report['valid_five_run_evaluation'])

    def test_windows_and_invalid_cli_do_not_launch_any_resources(self) -> None:
        """Windows真实入口拒绝；--help/非法runs在启动前退出，不创建运行结果。"""
        with patch.object(experiment.sys,'platform','win32'),self.assertRaises(RuntimeError):
            experiment._ensure_course_environment()
        with patch.object(experiment,'run_evaluation') as run,patch('sys.stderr',new=io.StringIO()),self.assertRaises(SystemExit):
            experiment.main(['--mode','performance','--runs','0'])
        run.assert_not_called()
        with patch('sys.stdout',new=io.StringIO()),self.assertRaises(SystemExit) as help_exit:
            experiment.main(['--help'])
        self.assertEqual(help_exit.exception.code,0)

    def test_pure_import_has_no_process_or_framework_side_effect(self) -> None:
        """T5-01：预载标准库后禁止框架/Popen，兼容Python3.8的uuid平台探测。"""
        code = """
# Python3.8 uuid会借platform执行uname -p；先完成标准库探测，再隔离项目导入。
# 不放行任何被测项目的Popen，也不把标准库探测误判为启动Ryu/Mininet。
import builtins,subprocess,uuid
original=builtins.__import__
def guard(name: str, *args: object, **kwargs: object) -> object:
    '''子进程导入守卫：只允许纯模块/标准库；网络框架导入抛AssertionError。'''
    if name.split('.')[0] in ('ryu','mininet'):
        raise AssertionError(name)
    return original(name,*args,**kwargs)
builtins.__import__=guard
def forbidden(*args: object, **kwargs: object) -> None:
    '''任何import期间的进程启动都失败；不创建子进程或伪造成功结果。'''
    raise AssertionError('import spawned a process')
subprocess.Popen=forbidden
import Codes.experiment, Codes.runtime
try:
    subprocess.Popen(['must-not-launch'])
except AssertionError as error:
    assert str(error)=='import spawned a process'
else:
    raise AssertionError('project process guard was disabled')
"""
        result = subprocess.run([sys.executable,'-B','-c',code],cwd=Path(__file__).resolve().parents[1],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)


class WorkflowTests(unittest.TestCase):
    """实际流程函数使用内存观测替身，专门检查顺序、缺证据失败和原始异常保留。"""

    def setUp(self) -> None:
        """创建独立临时run，测量时钟均可控，不调用真实启动接口。"""
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.system = experiment.create_run(self.directory,'workflow',config.EXPERIMENT_SETTINGS,'fixture-eval')
        self.system.network = fake_network()
        self.system.controller = Mock(pid=123)
        self.system.controller.poll.return_value = None
        self.clock = Clock()
        self.clock.ns = 4_000_000_000
        self.addCleanup(patch.stopall)
        patch.object(experiment.time,'monotonic_ns',side_effect=self.clock).start()
        patch.object(experiment.time,'sleep',side_effect=self.clock.sleep).start()
        patch.object(experiment,'LOGGER',Mock()).start()

    def traffic_result(self, success: bool = True, output: str = '') -> traffic.TrafficResult:
        """只为控制流建立标明fixture的汇总，不代表真实网络测量。"""
        return traffic.TrafficResult('tcp','fixture',ended_at='fixture',attempts=2,
                                     successful_connections=1 if success else 0,failed_connections=0 if success else 2,
                                     messages_sent=2 if success else 0,
                                     records=[dict(stdout=output,connect_attempted=True,connected=success)])

    def functional_patches(self, blocked_connects: bool = False, low_alert: bool = False,
                           blocked_bind_failure: bool = False) -> list:
        """按阶段切换模拟事件，保留完整verify_functionality函数实际分支。"""
        trace,events = [],[]
        patch.object(experiment,'_verify_nodes',side_effect=lambda system:trace.append('nodes')).start()
        patch.object(experiment,'_ready',return_value=True).start()
        patch.object(experiment,'_ping',side_effect=lambda system,src,dst,allowed,name:trace.append((src,dst,allowed))).start()
        patch.object(experiment,'_verify_mac_learning',return_value=True).start()
        patch.object(experiment,'_monitoring_evidence',return_value=True).start()
        patch.object(experiment,'_mitigation_rule_observed',return_value=True).start()
        def traffic_step(system: Any, name: str, *args: Any) -> traffic.TrafficResult:
            """按名字提供成功/阻断fixture，低速异常仅用于失败路径测试。"""
            trace.append(name)
            if name == 'low' and low_alert:
                events.append(sample_event('ALERT',self.clock(),{}))
            result = self.traffic_result(name != 'blocked_probe' or blocked_connects)
            if name == 'blocked_probe' and blocked_bind_failure:
                result.records[0]['connect_attempted'] = False
                result.records[0]['error'] = 'fixture bind failed before connect'
            return result
        patch.object(experiment,'_traffic',side_effect=traffic_step).start()
        patch.object(experiment,'_events',side_effect=lambda system:list(events)).start()
        alert = sample_event('ALERT',5_000_000_000,{'cookie':'fixture-cookie'})
        barrier = sample_event('BARRIER_CONFIRMED',5_100_000_000,{'cookie':'fixture-cookie'})
        def high(system: Any) -> tuple:
            """只在低速验证结束后出现高流量告警/Barrier。"""
            trace.append('high')
            events.extend([alert,barrier])
            return 4_500_000_000,alert,barrier
        patch.object(experiment,'_high_rate',side_effect=high).start()
        def wait(system: Any, predicate: Any, description: str, timeout: Any = None) -> Any:
            """推进settlement/expiry状态，不执行真实等待。"""
            trace.append(description)
            if description == 'low-rate no-alert settlement':
                self.clock.sleep(20)
            if description == 'actual mitigation FlowRemoved':
                events.append(sample_event('REMOVED',self.clock(),{'cookie':'fixture-cookie'}))
            value = predicate()
            if not value:
                raise AssertionError('fixture predicate not ready: '+description)
            return value
        patch.object(experiment,'_wait',side_effect=wait).start()
        return trace

    def test_complete_functional_sequence_uses_policy_probes_not_pingall(self) -> None:
        """一次流程包含h1/h3允许、h6拒绝/非保护允许、低/高、合法连续性和恢复。"""
        trace = self.functional_patches()
        report = experiment.verify_functionality(self.system)
        self.assertEqual(report['status'],'COMPLETE')
        self.assertEqual([value for value in trace if isinstance(value,tuple)],
                         [('h1','h7',True),('h3','h7',True),('h6','h7',False),('h6','h1',True)])
        self.assertLess(trace.index('normal'),trace.index('low'))
        self.assertLess(trace.index('low-rate no-alert settlement'),trace.index('high'))
        self.assertLess(trace.index('blocked_probe'),trace.index('legitimate_during_drop'))
        self.assertLess(trace.index('actual mitigation FlowRemoved'),trace.index('recovery'))
        self.assertNotIn('pingall',str(trace))

    def test_functional_block_or_low_rate_failure_is_not_passed(self) -> None:
        """实际看到h8仍连接成功即失败，低速告警也不能忽略继续声称功能完成。"""
        self.functional_patches(blocked_connects=True)
        with self.assertRaisesRegex(RuntimeError,'阻断'):
            experiment.verify_functionality(self.system)

    def test_local_bind_error_cannot_pass_as_observed_h8_blocking(self) -> None:
        """T5-07：即使attempts>0且connected=0，本地bind错误也不是DROP生效证据。"""
        self.functional_patches(blocked_bind_failure=True)
        with self.assertRaisesRegex(RuntimeError,'阻断'):
            experiment.verify_functionality(self.system)

    def test_low_rate_alert_stops_before_high_test(self) -> None:
        """低速settlement发现告警后终止，不能用之后的high成功掩盖该失败。"""
        trace = self.functional_patches(low_alert=True)
        with self.assertRaisesRegex(RuntimeError,'低速'):
            experiment.verify_functionality(self.system)
        self.assertNotIn('high',trace)

    def test_attack_event_matching_requires_target_and_same_barrier_cookie(self) -> None:
        """同run的无关/早期告警不能拿来缩短当前检测时间；Barrier必须匹配事件/cookie。"""
        source,destination = config.host_ip('h8'),config.host_ip('h7')
        data = dict(source_ip=source,destination_ip=destination,cookie='fixture-cookie',measured_new_flow_rate=10,threshold_new_flows_per_s=5)
        alert = sample_event('ALERT',2_000_000_000,data)
        barrier = sample_event('BARRIER_CONFIRMED',2_100_000_000,{'cookie':'fixture-cookie'})
        early = sample_event('ALERT',500_000_000,data,'early')
        with patch.object(experiment,'_events',return_value=[early,alert,barrier]):
            observed = experiment._await_attack_events(self.system,1_000_000_000)
        self.assertEqual(observed,(alert,barrier))

    def test_missing_barrier_times_out_instead_of_using_send_event(self) -> None:
        """只有ALERT/Flow_Mod请求而没有Barrier时必须缺项失败，不计算假响应时间。"""
        data = dict(source_ip=config.host_ip('h8'),destination_ip=config.host_ip('h7'),cookie='x',
                    measured_new_flow_rate=10,threshold_new_flows_per_s=5)
        alert = sample_event('ALERT',2_000_000_000,data)
        settings = replace(self.system.context.settings,startup_timeout_s=0.2)
        self.system.context.settings = settings
        with patch.object(experiment,'_events',return_value=[alert]),self.assertRaises(TimeoutError):
            experiment._await_attack_events(self.system,1_000_000_000)

    def test_performance_workflow_measures_rtt_before_abnormal_and_saves_samples(self) -> None:
        """实际evaluate_run函数先正常h1 RTT，再高流量计时，成功原始样本写temp。"""
        ping = self.traffic_result(output='icmp_seq=1 time=1.0 ms\nicmp_seq=3 time=3.0 ms\n3 packets transmitted, 2 received\n')
        alert = sample_event('ALERT',2_000_000_000,{'cookie':'x'})
        barrier = sample_event('BARRIER_CONFIRMED',2_200_000_000,{'cookie':'x'})
        snapshot = sample_event('MONITORING_SNAPSHOT',3_000_000_000,dict(complete=True))
        trace = []
        result = experiment.RunResult(self.system.context.run_id,1,str(self.system.context.directory))
        with patch.object(experiment,'_traffic',side_effect=lambda *args:trace.append('rtt') or ping), \
             patch.object(experiment,'_high_rate',side_effect=lambda system:trace.append('high') or (1_000_000_000,alert,barrier)), \
             patch.object(experiment,'_events',return_value=[snapshot]):
            experiment.evaluate_run(self.system,result)
        self.assertEqual(trace,['rtt','high'])
        self.assertEqual((result.average_rtt_ms,result.rtt_sample_count,result.rtt_failed_probes),(2,2,1))
        self.assertEqual((result.intrusion_detection_time_ms,result.mitigation_response_time_ms),(1000,200))
        self.assertTrue((self.system.context.directory/'rtt_samples.csv').exists())

    def test_failed_rtt_blocks_performance_attack_and_has_no_zero_mean(self) -> None:
        """无成功RTT时该run不可开始高流量测量，缺值不是0。"""
        ping = self.traffic_result(False,'5 packets transmitted, 0 received')
        result = experiment.RunResult(self.system.context.run_id,1,str(self.system.context.directory))
        with patch.object(experiment,'_traffic',return_value=ping),patch.object(experiment,'_high_rate') as high,self.assertRaises(RuntimeError):
            experiment.evaluate_run(self.system,result)
        high.assert_not_called()
        self.assertIsNone(result.average_rtt_ms)
        self.assertEqual(result.rtt_failed_probes,5)

    def test_launch_records_runner_clock_and_reserves_nonoverlapping_job_ports(self) -> None:
        """runner launch起点独立保留，后续同run任务从前次预留末端开始而非端口重用。"""
        first = SimpleNamespace(reserved_until=20010,launched_monotonic_ns=self.clock()+10)
        second = SimpleNamespace(reserved_until=20030,launched_monotonic_ns=self.clock()+20)
        with patch.object(experiment,'_ready',return_value=True), \
             patch.object(traffic,'start_traffic',side_effect=[first,second]) as launch:
            _,started = experiment._launch(self.system,'low','high-rate-tcp','h8','h7',1,10)
            experiment._launch(self.system,'high','high-rate-tcp','h8','h7',10,2)
        self.assertEqual(started,self.clock())
        self.assertEqual([call.args[-1] for call in launch.call_args_list],[20000,20010])
        self.assertEqual(self.system.next_source_port,20030)
        events = runtime.read_events(self.system.context.directory/'experiment_events.jsonl',self.system.context.run_id)
        self.assertEqual(events[0]['monotonic_ns'],started)
        self.assertEqual(events[0]['data']['host_dispatch_monotonic_ns'],started+10)

    def test_execute_run_preserves_original_failure_and_cleanup_errors(self) -> None:
        """测量异常是主错误，清理异常单列；没有快照不捏造active指标。"""
        with patch.object(experiment,'start_system'),patch.object(experiment,'evaluate_run',side_effect=RuntimeError('fixture primary')), \
             patch.object(experiment,'cleanup',return_value=['fixture cleanup']),patch.object(experiment,'_events',return_value=[]):
            result = experiment._execute_run(self.system,1)
        self.assertEqual(result.status,'FAILED')
        self.assertIn('fixture primary',result.error)
        self.assertEqual(result.cleanup_errors,['fixture cleanup'])
        self.assertIsNone(result.active_openflow_flows)


class AsyncTrafficTests(unittest.TestCase):
    """必要异步适配器测试，仍只用假Host/socket，不在Windows生成真实流量。"""

    def test_wait_keeps_cleanup_failure_on_repeated_calls(self) -> None:
        """T5-01：worker有JSON但清理失败时，重复wait必须仍报原错误，不能变成成功结果。"""
        process = Mock(returncode=0,stdout=io.StringIO(),stderr=io.StringIO())
        result = traffic.TrafficResult('tcp','fixture')
        process.communicate.return_value = (json.dumps(asdict(result)),'')
        job = traffic.TrafficJob(process,1,1)
        failure = OSError('fixture process cleanup failed')
        with patch.object(traffic,'_stop_process',side_effect=failure):
            for _ in range(2):
                with self.assertRaises(OSError) as caught:
                    job.wait()
                self.assertIs(caught.exception,failure)
        self.assertTrue(process.stdout.closed)

    def test_async_job_custom_ports_and_cached_result(self) -> None:
        """start只返回拥有句柄，wait解析同一worker，重复stop不重复发信号。"""
        expected = traffic.TrafficResult('high-rate-tcp','fixture',ended_at='fixture',attempts=4)
        process = Mock(returncode=0)
        process.poll.return_value = 0
        process.communicate.return_value = (json.dumps(asdict(expected)),'')
        host = SimpleNamespace(name='h8',popen=Mock(return_value=process))
        job = traffic.start_traffic(host,'high-rate-tcp','h7',2,2,source_port_start=21000)
        process.communicate.assert_not_called()
        self.assertEqual(job.reserved_until,21004)
        self.assertIn('--source-port-start',host.popen.call_args.args[0])
        self.assertEqual(job.wait(),expected)
        self.assertEqual(job.stop(),expected)
        process.communicate.assert_called_once()

    def test_graceful_async_stop_drains_json_before_waiting(self) -> None:
        """SIGTERM后用communicate排空大JSON，不先wait造成子进程管道堵塞。"""
        result = traffic.TrafficResult('high-rate-tcp','fixture',ended_at='fixture',interrupted=True)
        process = Mock(returncode=0)
        process.poll.side_effect = [None,0]
        process.communicate.return_value = (json.dumps(asdict(result)),'')
        job = traffic.TrafficJob(process,20,100)
        self.assertTrue(job.stop().interrupted)
        process.terminate.assert_called_once()
        process.communicate.assert_called_once_with(timeout=config.SERVER_SETTINGS.shutdown_timeout_s)
        process.wait.assert_not_called()

    def test_custom_source_port_budget_is_validated_before_launch(self) -> None:
        """越界/预算溢出或非逐连接模式使用预留参数都在Host.popen之前失败。"""
        host = SimpleNamespace(name='h8',popen=Mock())
        for mode,start in (('high-rate-tcp',19999),('high-rate-tcp',60999),('tcp',20000)):
            with self.subTest(mode=mode,start=start),self.assertRaises(ValueError):
                traffic.start_traffic(host,mode,'h7',2,2,source_port_start=start)
        host.popen.assert_not_called()

    def test_worker_uses_requested_distinct_source_port_start(self) -> None:
        """低/高/探测切换后仍按本次预留起点逐个新端口，不退回默认20000。"""
        clock,clients = SecondsClock(),[FakeSocket() for _ in range(4)]
        options = SimpleNamespace(mode='high-rate-tcp',source='h8',destination='h7',rate=2,duration=2,
                                  port=5001,payload_size=8,source_port_start=21000)
        import threading
        result = traffic._tcp_worker(options,threading.Event(),Mock(side_effect=clients),clock,clock.sleep)
        self.assertEqual([client.bound[1] for client in clients],[21000,21001,21002,21003])
        self.assertEqual(result.attempts,4)


class ControllerRuntimeTests(unittest.TestCase):
    """实际controller增量集成使用旧Ryu API替身；status/journal只写临时run。"""

    def setUp(self) -> None:
        """构造启用runtime的app，listener判断和clock显式mock，不触碰真实/proc。"""
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.context = runtime.RuntimeContext('controller-unit-fixture',self.directory,producer='controller',evaluation_id='fixture')
        self.module = _load_controller()
        self.clock = Clock()
        self.addCleanup(patch.stopall)
        patch.object(self.module.time,'monotonic_ns',side_effect=self.clock).start()
        patch.object(self.module,'listener_is_ready',return_value=True).start()
        with patch.object(self.module.RuntimeContext,'from_environment',return_value=self.context):
            self.app = self.module.NetGuardianController()
        self.app.logger = Mock()

    def test_start_status_is_machine_readable_and_dpids_are_actual(self) -> None:
        """只started/listening还没有三个switch；每个实际features事件才加入DPID状态。"""
        self.app.start()
        status = runtime.read_json(self.directory/'controller_status.json')
        self.assertEqual(status['connected_dpids'],[])
        self.assertTrue(status['listening'])
        for dpid in (1,2,3):
            self.app.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=FakeDatapath(dpid))))
        status = runtime.read_json(self.directory/'controller_status.json')
        self.assertEqual(status['connected_dpids'],[f'{i:016x}' for i in (1,2,3)])
        self.assertIsNone(status['last_complete_interval'])
        self.module.hub.spawn.assert_called_once()

    def test_stop_control_ack_precedes_network_teardown(self) -> None:
        """已有协程接受同run STOP，写ACK/STOPPED后结束，不另建线程或伪造采样。"""
        self.app.start()
        command = self.context.request_stop_monitoring()
        with patch.object(self.app,'_request_statistics') as request:
            self.app._monitor_loop()
        request.assert_not_called()
        status = runtime.read_json(self.directory/'controller_status.json')
        self.assertEqual((status['control_ack'],status['monitoring_status'],status['monitoring_active']),(command,'STOPPED',False))
        events = runtime.read_events(self.directory/'controller_events.jsonl',self.context.run_id)
        self.assertEqual(events[-1]['type'],'MONITORING_STOPPED')

    def test_runtime_monitoring_writes_into_run_and_emits_complete_network_snapshot(self) -> None:
        """复用真实Monitor产生完整行，controller记录run级CSV/entry快照，schema不复制。"""
        monitor = monitoring.Monitor(run_id=self.context.run_id)
        monitor.begin_interval((1,2,3),0)
        for dpid in (1,2,3):
            monitor.register_request(dpid,'flow',1)
            monitor.register_request(dpid,'port',2)
            monitor.receive(dpid,'flow',1,[flow(priority=0,cookie=0,match={}),flow()],False,0.5)
            monitor.receive(dpid,'port',2,[port(p) for p in monitor.selected[dpid]],False,0.5)
        batch = monitor.finalize(1)
        self.app.monitoring.interval_id = 1
        self.app._monitor_running = True
        def sleep(seconds: float) -> None:
            """一次采样后结束假协程，不使用实际时间等待。"""
            self.clock.sleep(seconds)
            if self.clock.ns >= 3_000_000_000:
                self.app._monitor_running = False
        with patch.object(self.app,'_request_statistics'),patch.object(self.app.monitoring,'finalize',return_value=batch), \
             patch.object(self.module.time,'monotonic',side_effect=lambda:self.clock()/1e9), \
             patch.object(self.module.hub,'sleep',side_effect=sleep):
            self.app._monitor_loop()
        events = runtime.read_events(self.directory/'controller_events.jsonl',self.context.run_id)
        snapshot = next(event for event in events if event['type']=='MONITORING_SNAPSHOT')
        self.assertEqual((snapshot['data']['complete'],snapshot['data']['active_openflow_flows']),(True,3))
        self.assertTrue((self.directory/'flow_stats.csv').exists())
        self.assertTrue((self.directory/'port_stats.csv').exists())
        self.assertEqual(self.app._results_directory(),self.directory)

    def test_alert_and_barrier_journal_capture_ns_at_callback_with_shared_event_id(self) -> None:
        """ns是事件现场捕获，不从float秒乘回；两进程可按同event/cookie做指定差值。"""
        dp = FakeDatapath(3)
        self.app.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=dp)))
        self.clock.ns = 2_000_000_000
        with patch.object(self.module.time,'monotonic',return_value=2):
            record = self.app._begin_mitigation(RateWindow(0,0,5,50,10,5,True),2)
        self.clock.ns = 2_200_000_000
        with patch.object(self.module.time,'monotonic',return_value=2.2):
            self.app.barrier_reply_handler(SimpleNamespace(msg=SimpleNamespace(datapath=dp,xid=record.barrier_xid)))
        events = runtime.read_events(self.directory/'controller_events.jsonl',self.context.run_id)
        alert = next(event for event in events if event['type']=='ALERT')
        barrier = next(event for event in events if event['type']=='BARRIER_CONFIRMED')
        self.assertEqual((alert['monotonic_ns'],barrier['monotonic_ns']),(2_000_000_000,2_200_000_000))
        self.assertEqual(alert['event_id'],barrier['event_id'])
        self.assertEqual(barrier['data']['detection_monotonic_ns'],alert['monotonic_ns'])
        self.assertEqual(experiment.timing_metrics(1_000_000_000,alert,barrier)['mitigation_response_time_ms'],200)

    def test_runtime_settings_change_poll_and_ids_windows_without_touching_old_defaults(self) -> None:
        """CLI窗口/轮询分别传递；未启用runtime时Phase4默认5/2仍不变。"""
        self.context.settings = replace(config.EXPERIMENT_SETTINGS,ids_interval_s=4,poll_interval_s=0.5)
        with patch.object(self.module.RuntimeContext,'from_environment',return_value=self.context):
            app = self.module.NetGuardianController()
        self.assertEqual(app.ids.settings.monitoring_interval_s,4)
        self.assertEqual((app.monitoring.settings.poll_interval_s,app.monitoring.settings.reply_timeout_s),(0.5,0.25))
        self.assertEqual(app.ids.grace,0.75)
        self.assertEqual((config.IDS_SETTINGS.monitoring_interval_s,config.MONITORING_SETTINGS.poll_interval_s),(5,2))
