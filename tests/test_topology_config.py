"""验证 Task 1 的 Mininet 参数与生命周期，而不启动任何真实网络组件。

依赖标准库 unittest/mock、子进程导入检查和 Codes.config/topology。
FakeMininet 仅记录 API 调用和故障，不实现转发、协议或替代网络模拟器。

RTM：T1-01..04及T1-05..09的构建前提；fake API不替代baseline pingall/协议/流表证据。
"""

from dataclasses import replace
from pathlib import Path
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from typing import Any
import unittest
from unittest.mock import Mock, patch

from Codes.config import NETWORK_CONFIG
from Codes import topology


class FakeRemoteController:
    """只作为 RemoteController 参数身份标记，不启动进程。"""


class FakeSwitch:
    """只作为 OVSSwitch 参数身份标记，不创建交换机。"""


class FakeHost:
    """只作为 Host 参数身份标记，不创建命名空间。"""


class FakeMininet:
    """API 调用记录器；calls 保存顺序，failures 用于注入指定阶段的异常。

    hosts/switches/controllers 仅保存名称对象，供 start_network 的清单检查使用。
    公开方法只记录输入并返回假对象/None，注入异常原样抛出，没有系统副作用。
    """

    def __init__(self) -> None:
        """建立空记录和假清单，避免触及真实 Mininet 依赖。"""
        self.calls = []
        self.failures = {}
        self.hosts = []
        self.switches = []
        self.controllers = []

    def _record(self, method: str, *args: Any, **kwargs: Any) -> None:
        """先记录调用再触发异常，以便断言失败路径确实尝试过清理。"""
        self.calls.append((method, args, kwargs))
        if method in self.failures:
            raise self.failures[method]

    def addController(self, name: str, **params: Any) -> SimpleNamespace:
        """记录控制器 name/params 并返回假节点；按 failures 注入错误。"""
        self._record("addController", name, **params)
        node = SimpleNamespace(name=name)
        self.controllers.append(node)
        return node

    def addSwitch(self, name: str, **params: Any) -> SimpleNamespace:
        """记录交换机 name/params 并返回假节点，不执行 OVS 命令。"""
        self._record("addSwitch", name, **params)
        node = SimpleNamespace(name=name)
        self.switches.append(node)
        return node

    def addHost(self, name: str, **params: Any) -> SimpleNamespace:
        """记录主机 name/params 并返回假节点，不创建接口或命名空间。"""
        self._record("addHost", name, **params)
        node = SimpleNamespace(name=name)
        self.hosts.append(node)
        return node

    def addLink(self, node1: str, node2: str, **ports: Any) -> None:
        """记录两个端点及端口，返回 None，不创建链路。"""
        self._record("addLink", node1, node2, **ports)

    def build(self) -> None:
        """记录 build，返回 None；可以注入构建异常，无网络副作用。"""
        self._record("build")

    def start(self) -> None:
        """记录 start，返回 None；可以注入启动异常，不启动任何进程。"""
        self._record("start")

    def stop(self) -> None:
        """记录 stop，返回 None；可以注入清理异常，不执行系统清理命令。"""
        self._record("stop")


class TopologyTests(unittest.TestCase):
    """以 fake 和 mock 验证构建/启动/清理边界；不把本地通过称作网络通过。

    每个测试返回 None，断言不满足时报告失败。net/factory/dependencies 是独立夹具，
    所有 mock 均在上下文结束后恢复，子进程也只执行阻断 Mininet 的导入检查。
    """

    def setUp(self) -> None:
        """每个测试创建新的调用记录器和注入依赖，返回 None，无真实网络副作用。"""
        self.net = FakeMininet()
        self.factory = Mock(return_value=self.net)
        self.dependencies = topology.TopologyDependencies(
            self.factory, FakeRemoteController, FakeSwitch, FakeHost,
        )

    def _build(self) -> FakeMininet:
        """通过注入依赖调用真实构建逻辑，返回该 fake 网络。"""
        return topology.build_network(dependencies=self.dependencies)

    def _calls(self, method: str) -> list:
        """从记录中选取一个 API 的调用，供参数和次数断言使用。"""
        return [(args, kwargs) for name, args, kwargs in self.net.calls if name == method]

    def test_modules_import_with_mininet_blocked(self) -> None:
        """在干净子进程阻断所有 Mininet/Ryu 导入，验证 Windows 模块导入独立性。"""
        guard = """
import builtins
original_import = builtins.__import__
def blocked(name: str, *args, **kwargs) -> object:
    '''测试用 import guard：返回导入结果，遇到网络依赖即抛出 AssertionError。'''
    if name.split('.')[0] in ('mininet', 'ryu'):
        raise AssertionError('unexpected network import: ' + name)
    return original_import(name, *args, **kwargs)
builtins.__import__ = blocked
"""
        root = Path(__file__).resolve().parents[1]
        # 两种 cwd 分别模拟 package 导入与直接脚本所在目录，不运行 main。
        for directory, imports in (
            (root, "import Codes.config\nimport Codes.topology\n"),
            (root / "Codes", "import config\nimport topology\n"),
        ):
            with self.subTest(directory=directory):
                result = subprocess.run(
                    [sys.executable, "-B", "-c", guard + imports],
                    cwd=directory, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_factory_injection_and_no_automatic_start(self) -> None:
        """网络必须 build=False 创建并单独 build，不能构造时或返回前自动启动。"""
        with patch.object(topology, "_load_dependencies", side_effect=AssertionError("real import")):
            self.assertIs(self._build(), self.net)
        self.factory.assert_called_once_with(
            controller=None, switch=FakeSwitch, host=FakeHost, build=False, waitConnected=False,
        )
        self.assertEqual(len(self._calls("build")), 1)
        self.assertEqual(self._calls("start"), [])
        self.assertEqual(self._calls("stop"), [])

    def test_controller_registration(self) -> None:
        """核对 Fig.1 的 c0 端点，并确认传入的是注入的 RemoteController 类。"""
        self._build()
        self.assertEqual(self._calls("addController"), [
            (("c0",), {"controller": FakeRemoteController, "ip": "127.0.0.1", "port": 6633})
        ])

    def test_switch_creation_dpid_and_protocol(self) -> None:
        """核对三个交换机、确定性 DPID 和 OpenFlow13 参数，不依赖 API 默认值。"""
        self._build()
        self.assertEqual(self._calls("addSwitch"), [
            (("s1",), {"cls": FakeSwitch, "dpid": "0000000000000001", "protocols": "OpenFlow13"}),
            (("s2",), {"cls": FakeSwitch, "dpid": "0000000000000002", "protocols": "OpenFlow13"}),
            (("s3",), {"cls": FakeSwitch, "dpid": "0000000000000003", "protocols": "OpenFlow13"}),
        ])

    def test_hosts_forward_exact_pdf_addresses(self) -> None:
        """预期数据独立取自 Table 1，验证所有 IP/MAC 原样交给 Mininet。"""
        self._build()
        expected = [
            ("h1", "10.0.1.11/16", "00:00:00:00:01:11"),
            ("h2", "10.0.1.12/16", "00:00:00:00:01:12"),
            ("h3", "10.0.2.21/16", "00:00:00:00:02:11"),
            ("h4", "10.0.2.22/16", "00:00:00:00:02:12"),
            ("h5", "10.0.2.23/16", "00:00:00:00:02:13"),
            ("h6", "10.0.3.31/16", "00:00:00:00:03:11"),
            ("h7", "10.0.3.40/16", "00:00:00:00:03:20"),
            ("h8", "10.0.3.99/16", "00:00:00:00:03:99"),
        ]
        self.assertEqual(self._calls("addHost"), [
            ((name,), {"cls": FakeHost, "ip": ip, "mac": mac}) for name, ip, mac in expected
        ])

    def test_links_forward_exact_ports_and_order(self) -> None:
        """核对十条链路及已冻结端口表；主机侧参数必须省略而非传 None。"""
        self._build()
        self.assertEqual(self._calls("addLink"), [
            (("s1", "s2"), {"port1": 1, "port2": 1}),
            (("s2", "s3"), {"port1": 2, "port2": 1}),
            (("s1", "h1"), {"port1": 2}), (("s1", "h2"), {"port1": 3}),
            (("s2", "h3"), {"port1": 3}), (("s2", "h4"), {"port1": 4}),
            (("s2", "h5"), {"port1": 5}), (("s3", "h6"), {"port1": 2}),
            (("s3", "h7"), {"port1": 3}), (("s3", "h8"), {"port1": 4}),
        ])

    def test_adapter_reads_supplied_configuration(self) -> None:
        """合成配置仅用于单测，证明 topology.py 没有藏着另一份地址或端口常量。"""
        config = replace(
            NETWORK_CONFIG,
            hosts=(replace(NETWORK_CONFIG.hosts[0], ip="10.0.1.111/16"),) + NETWORK_CONFIG.hosts[1:],
            switches=(replace(NETWORK_CONFIG.switches[0], dpid="000000000000000a"),)
            + NETWORK_CONFIG.switches[1:],
            controller=replace(NETWORK_CONFIG.controller, port=6644),
        )
        topology.build_network(config, self.dependencies)
        self.assertEqual(self._calls("addHost")[0][1]["ip"], "10.0.1.111/16")
        self.assertEqual(self._calls("addSwitch")[0][1]["dpid"], "000000000000000a")
        self.assertEqual(self._calls("addController")[0][1]["port"], 6644)

    def test_host_first_link_omits_host_port(self) -> None:
        """反向声明同一主机链路时，交换机端用 port2，host 端仍由 Mininet 分配。"""
        link = NETWORK_CONFIG.links[2]
        reversed_link = replace(
            link, node1=link.node2, node2=link.node1,
            node1_port=None, node2_port=link.node1_port,
        )
        config = replace(
            NETWORK_CONFIG,
            links=NETWORK_CONFIG.links[:2] + (reversed_link,) + NETWORK_CONFIG.links[3:],
        )
        topology.build_network(config, self.dependencies)
        self.assertEqual(self._calls("addLink")[2], (("h1", "s1"), {"port2": 2}))

    def test_validation_precedes_import_and_allocation(self) -> None:
        """无效配置必须在依赖加载和资源分配前失败。"""
        with patch.object(topology, "_load_dependencies") as loader:
            with self.assertRaises(ValueError):
                topology.build_network(replace(NETWORK_CONFIG, openflow_protocol="OpenFlow10"))
        loader.assert_not_called()
        self.factory.assert_not_called()

    def test_lazy_dependency_loading_with_fake_modules(self) -> None:
        """验证延迟加载映射，但 sys.modules 中全为 fake，不接触真实 Mininet。"""
        net_module, node_module = ModuleType("mininet.net"), ModuleType("mininet.node")
        net_module.Mininet = self.factory
        node_module.RemoteController = FakeRemoteController
        node_module.OVSSwitch = FakeSwitch
        node_module.Host = FakeHost
        with patch.dict(sys.modules, {
            "mininet": ModuleType("mininet"), "mininet.net": net_module, "mininet.node": node_module,
        }):
            self.assertIs(topology.build_network(), self.net)
        self.assertEqual(self._calls("addController")[0][1]["controller"], FakeRemoteController)

    def test_missing_dependencies_are_reported_without_allocation(self) -> None:
        """主动注入 ImportError，检查缺依赖诊断与异常链，不尝试真实安装/运行。"""
        error = ImportError("injected missing Mininet")
        with patch("builtins.__import__", side_effect=error):
            with self.assertRaisesRegex(RuntimeError, "Mininet.*不可用") as caught:
                topology._load_dependencies()
        self.assertIs(caught.exception.__cause__, error)
        self.factory.assert_not_called()

    def test_constructor_failure_is_preserved(self) -> None:
        """工厂尚未返回句柄时只能传播原始错误，不能伪称清理了未知资源。"""
        error = OSError("constructor failed")
        self.factory.side_effect = error
        with self.assertRaises(OSError) as caught:
            self._build()
        self.assertIs(caught.exception, error)
        self.assertEqual(self._calls("stop"), [])

    def test_partial_build_failures_stop_once(self) -> None:
        """覆盖每个资源创建阶段和 build 的异常，原始异常身份不应被包装替换。"""
        for method in ("addController", "addSwitch", "addHost", "addLink", "build"):
            with self.subTest(method=method):
                self.net = FakeMininet()
                self.factory.return_value = self.net
                error = RuntimeError(method + " failed")
                self.net.failures[method] = error
                with self.assertRaises(RuntimeError) as caught:
                    self._build()
                self.assertIs(caught.exception, error)
                self.assertEqual(len(self._calls("stop")), 1)

    def test_build_cleanup_error_does_not_hide_original(self) -> None:
        """构建与清理同时失败时，记录清理异常，继续传播先发生的错误。"""
        original = RuntimeError("build failed")
        self.net.failures.update(build=original, stop=OSError("cleanup failed"))
        with self.assertLogs(topology.LOGGER, level="ERROR") as logged:
            with self.assertRaises(RuntimeError) as caught:
                self._build()
        self.assertIs(caught.exception, original)
        self.assertIn("cleanup failed", "\n".join(logged.output))

    def test_start_checks_expected_inventory(self) -> None:
        """start 成功只表示假 API 返回且对象清单匹配，不表示 OpenFlow 已连接。"""
        self._build()
        self.assertIsNone(topology.start_network(self.net))
        self.assertEqual(len(self._calls("start")), 1)
        self.assertEqual(self._calls("stop"), [])

    def test_missing_or_extra_inventory_triggers_cleanup(self) -> None:
        """分别验证三类清单的缺失，以及名称重复/额外对象，不只检查总数量。"""
        for attribute, alteration in (
            ("hosts", "missing"), ("switches", "missing"), ("controllers", "missing"),
            ("hosts", "duplicate"), ("switches", "extra"),
        ):
            with self.subTest(attribute=attribute, alteration=alteration):
                self.net = FakeMininet()
                self.factory.return_value = self.net
                self._build()
                nodes = getattr(self.net, attribute)
                if alteration == "missing":
                    nodes.pop()
                elif alteration == "duplicate":
                    nodes[0] = nodes[1]
                else:
                    nodes.append(SimpleNamespace(name="unexpected"))
                with self.assertRaisesRegex(RuntimeError, attribute):
                    topology.start_network(self.net)
                self.assertEqual(len(self._calls("stop")), 1)

    def test_start_failure_preserves_original_and_stops(self) -> None:
        """底层 start 异常原样传播，并尝试一次清理部分启动的网络。"""
        self._build()
        original = OSError("startup failed")
        self.net.failures["start"] = original
        with self.assertRaises(OSError) as caught:
            topology.start_network(self.net)
        self.assertIs(caught.exception, original)
        self.assertEqual(len(self._calls("stop")), 1)

    def test_start_cleanup_error_preserves_original(self) -> None:
        """启动与 stop 同时失败，二次错误只写日志，不掩盖启动诊断。"""
        self._build()
        original = OSError("startup failed")
        self.net.failures.update(start=original, stop=RuntimeError("stop failed"))
        with self.assertLogs(topology.LOGGER, level="ERROR"):
            with self.assertRaises(OSError) as caught:
                topology.start_network(self.net)
        self.assertIs(caught.exception, original)

    def test_interrupt_also_cleans_partial_start(self) -> None:
        """注入 KeyboardInterrupt 而非真实键盘输入，验证中断也不能漏掉清理。"""
        self._build()
        original = KeyboardInterrupt()
        self.net.failures["start"] = original
        with self.assertRaises(KeyboardInterrupt) as caught:
            topology.start_network(self.net)
        self.assertIs(caught.exception, original)
        self.assertEqual(len(self._calls("stop")), 1)

    def test_stop_success_is_idempotent(self) -> None:
        """成功停止后再进入 finally 清理，不应重复调用底层 stop。"""
        self._build()
        topology.stop_network(self.net)
        topology.stop_network(self.net)
        self.assertEqual(len(self._calls("stop")), 1)

    def test_stop_failure_is_not_suppressed_or_retried(self) -> None:
        """正常路径 stop 错误向调用者传播；重复调用仍报告错误而非伪称成功。"""
        self._build()
        original = OSError("stop failed")
        self.net.failures["stop"] = original
        for attempt in range(2):
            with self.subTest(attempt=attempt), self.assertRaises(OSError) as caught:
                topology.stop_network(self.net)
            self.assertIs(caught.exception, original)
        self.assertEqual(len(self._calls("stop")), 1)

    def test_start_rejects_unowned_or_stopped_network(self) -> None:
        """拒绝无配置归属或已清理的对象，防止重用已销毁的接口。"""
        with self.assertRaisesRegex(ValueError, "build_network"):
            topology.start_network(self.net)
        self._build()
        topology.stop_network(self.net)
        with self.assertRaisesRegex(RuntimeError, "清理"):
            topology.start_network(self.net)
        self.assertEqual(self._calls("start"), [])

    def test_main_lifecycle_order_without_real_cli(self) -> None:
        """main 必须按 build/start/CLI/stop 顺序运行；CLI 边界完全替换为记录器。"""
        # 保存真实函数后再 patch 主入口，确保构建本身仍被实际执行且不会递归 mock。
        original_build = topology.build_network
        with patch.object(topology, "build_network", side_effect=lambda: original_build(
            dependencies=self.dependencies
        )), patch.object(topology, "_run_cli", side_effect=lambda net: net._record("cli")):
            topology.main()
        methods = [name for name, _, _ in self.net.calls]
        self.assertEqual(methods[-4:], ["build", "start", "cli", "stop"])

    def test_main_cli_error_and_cleanup_error_keep_original(self) -> None:
        """CLI 错误仍应进入 finally，且清理错误不能取代 CLI 错误。"""
        net = self._build()
        original = RuntimeError("CLI failed")
        net.failures["stop"] = OSError("cleanup failed")
        with patch.object(topology, "build_network", return_value=net), \
             patch.object(topology, "_run_cli", side_effect=original), \
             self.assertLogs(topology.LOGGER, level="ERROR"):
            with self.assertRaises(RuntimeError) as caught:
                topology.main()
        self.assertIs(caught.exception, original)
        self.assertEqual(len(self._calls("stop")), 1)

    def test_main_start_failure_does_not_repeat_stop(self) -> None:
        """start 自身已处理清理，main 的 finally 不应再销毁一次或进入 CLI。"""
        net = self._build()
        original = RuntimeError("start failed")
        net.failures.update(start=original, stop=OSError("cleanup failed"))
        with patch.object(topology, "build_network", return_value=net), \
             patch.object(topology, "_run_cli") as cli, \
             self.assertLogs(topology.LOGGER, level="ERROR"):
            with self.assertRaises(RuntimeError) as caught:
                topology.main()
        self.assertIs(caught.exception, original)
        cli.assert_not_called()
        self.assertEqual(len(self._calls("stop")), 1)

    def test_main_build_failure_never_starts_or_runs_cli(self) -> None:
        """没有返回句柄的构建失败由 build_network 负责，main 不操作虚构网络。"""
        original = RuntimeError("build failed")
        with patch.object(topology, "build_network", side_effect=original), \
             patch.object(topology, "start_network") as start, \
             patch.object(topology, "_run_cli") as cli, \
             patch.object(topology, "stop_network") as stop:
            with self.assertRaises(RuntimeError) as caught:
                topology.main()
        self.assertIs(caught.exception, original)
        start.assert_not_called()
        cli.assert_not_called()
        stop.assert_not_called()

    def test_main_normal_cleanup_failure_is_visible(self) -> None:
        """无先前异常时不能只记录 stop 错误并返回成功状态。"""
        net = self._build()
        original = OSError("stop failed")
        net.failures["stop"] = original
        with patch.object(topology, "build_network", return_value=net), \
             patch.object(topology, "_run_cli"):
            with self.assertRaises(OSError) as caught:
                topology.main()
        self.assertIs(caught.exception, original)

    def test_cli_is_loaded_lazily_using_fake_module(self) -> None:
        """直接验证 CLI 适配边界；注入的 CLI 只是 Mock，绝不打开真实交互界面。"""
        module = ModuleType("mininet.cli")
        module.CLI = Mock()
        with patch.dict(sys.modules, {"mininet": ModuleType("mininet"), "mininet.cli": module}):
            topology._run_cli(self.net)
        module.CLI.assert_called_once_with(self.net)
