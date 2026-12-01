"""Check Task 1 Mininet arguments and lifecycle without starting network components.

Uses unittest/mock, subprocess import checks and Codes.config/topology. FakeMininet records
API calls and failures without forwarding or protocol simulation. RTM: T1-01..04 and
construction prerequisites for T1-05..09. API doubles do not replace baseline pingall,
protocol or flow-table evidence.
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
    """Identify the injected RemoteController class without starting a process."""


class FakeSwitch:
    """Identify the injected OVSSwitch class without creating a switch."""


class FakeHost:
    """Identify the injected Host class without creating a namespace."""


class FakeMininet:
    """Record API calls in order and inject configured failures.

    hosts, switches and controllers contain named fixture objects for start_network inventory
    checks. Methods record input and return fake objects or None, propagating injected
    exceptions without system effects.
    """

    def __init__(self) -> None:
        """Initialize empty call records and fixture inventories without real Mininet
        dependencies.
        """
        self.calls = []
        self.failures = {}
        self.hosts = []
        self.switches = []
        self.controllers = []

    def _record(self, method: str, *args: Any, **kwargs: Any) -> None:
        """Record a call before injecting failure so cleanup attempts remain observable."""
        self.calls.append((method, args, kwargs))
        if method in self.failures:
            raise self.failures[method]

    def addController(self, name: str, **params: Any) -> SimpleNamespace:
        """Record controller name/parameters and return a fake node or inject a configured error."""
        self._record("addController", name, **params)
        node = SimpleNamespace(name=name)
        self.controllers.append(node)
        return node

    def addSwitch(self, name: str, **params: Any) -> SimpleNamespace:
        """Record switch name/parameters and return a fake node without OVS commands."""
        self._record("addSwitch", name, **params)
        node = SimpleNamespace(name=name)
        self.switches.append(node)
        return node

    def addHost(self, name: str, **params: Any) -> SimpleNamespace:
        """Record host name/parameters and return a fake node without interfaces or namespaces."""
        self._record("addHost", name, **params)
        node = SimpleNamespace(name=name)
        self.hosts.append(node)
        return node

    def addLink(self, node1: str, node2: str, **ports: Any) -> None:
        """Record link endpoints and ports without creating links; return None."""
        self._record("addLink", node1, node2, **ports)

    def build(self) -> None:
        """Record build or inject construction failure without network effects."""
        self._record("build")

    def start(self) -> None:
        """Record start or inject startup failure without launching processes."""
        self._record("start")

    def stop(self) -> None:
        """Record stop or inject cleanup failure without system cleanup commands."""
        self._record("stop")


class TopologyTests(unittest.TestCase):
    """Check construction, startup and cleanup boundaries with fakes and mocks rather than
    network acceptance.

    Tests return None and report assertion failures. net, factory and dependencies are
    independent fixtures; mock contexts restore state. Subprocesses only check imports with
    Mininet blocked.
    """

    def setUp(self) -> None:
        """Create a fresh recorder and injected dependencies without real network effects."""
        self.net = FakeMininet()
        self.factory = Mock(return_value=self.net)
        self.dependencies = topology.TopologyDependencies(
            self.factory, FakeRemoteController, FakeSwitch, FakeHost,
        )

    def _build(self) -> FakeMininet:
        """Invoke real construction with injected dependencies and return the fake network."""
        return topology.build_network(dependencies=self.dependencies)

    def _calls(self, method: str) -> list:
        """Select calls to one API for argument and count assertions."""
        return [(args, kwargs) for name, args, kwargs in self.net.calls if name == method]

    def test_modules_import_with_mininet_blocked(self) -> None:
        """Block Mininet/Ryu imports in a clean subprocess to check Windows import independence."""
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
        # The two working directories represent package import and direct-script location; neither runs main.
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
        """Require build=False construction followed by explicit build without automatic startup."""
        with patch.object(topology, "_load_dependencies", side_effect=AssertionError("real import")):
            self.assertIs(self._build(), self.net)
        self.factory.assert_called_once_with(
            controller=None, switch=FakeSwitch, host=FakeHost, build=False, waitConnected=False,
        )
        self.assertEqual(len(self._calls("build")), 1)
        self.assertEqual(self._calls("start"), [])
        self.assertEqual(self._calls("stop"), [])

    def test_controller_registration(self) -> None:
        """Check the Figure 1 c0 endpoint and injected RemoteController class."""
        self._build()
        self.assertEqual(self._calls("addController"), [
            (("c0",), {"controller": FakeRemoteController, "ip": "127.0.0.1", "port": 6633})
        ])

    def test_switch_creation_dpid_and_protocol(self) -> None:
        """Check three switches, deterministic DPIDs and OpenFlow13 without API-default
        assumptions.
        """
        self._build()
        self.assertEqual(self._calls("addSwitch"), [
            (("s1",), {"cls": FakeSwitch, "dpid": "0000000000000001", "protocols": "OpenFlow13"}),
            (("s2",), {"cls": FakeSwitch, "dpid": "0000000000000002", "protocols": "OpenFlow13"}),
            (("s3",), {"cls": FakeSwitch, "dpid": "0000000000000003", "protocols": "OpenFlow13"}),
        ])

    def test_hosts_forward_exact_pdf_addresses(self) -> None:
        """Verify exact IP/MAC arguments against independent Table 1 expectations."""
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
        """Check all ten links and frozen switch ports while omitting host port arguments rather
        than passing None.
        """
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
        """Use a synthetic configuration to detect hidden duplicate address or port constants in
        topology.py.
        """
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
        """Use port2 for a reversed switch endpoint while leaving host port allocation to
        Mininet.
        """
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
        """Reject invalid configuration before dependency loading or resource allocation."""
        with patch.object(topology, "_load_dependencies") as loader:
            with self.assertRaises(ValueError):
                topology.build_network(replace(NETWORK_CONFIG, openflow_protocol="OpenFlow10"))
        loader.assert_not_called()
        self.factory.assert_not_called()

    def test_lazy_dependency_loading_with_fake_modules(self) -> None:
        """Check lazy dependency mappings using only fake sys.modules entries."""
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
        """Inject ImportError to check diagnostics and exception chaining without installing or
        running dependencies.
        """
        error = ImportError("injected missing Mininet")
        with patch("builtins.__import__", side_effect=error):
            with self.assertRaisesRegex(RuntimeError, "Mininet.*不可用") as caught:
                topology._load_dependencies()
        self.assertIs(caught.exception.__cause__, error)
        self.factory.assert_not_called()

    def test_constructor_failure_is_preserved(self) -> None:
        """Propagate the original factory error when no resource handle was returned."""
        error = OSError("constructor failed")
        self.factory.side_effect = error
        with self.assertRaises(OSError) as caught:
            self._build()
        self.assertIs(caught.exception, error)
        self.assertEqual(self._calls("stop"), [])

    def test_partial_build_failures_stop_once(self) -> None:
        """Stop once after each resource/build failure and preserve the original exception
        object.
        """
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
        """Log secondary cleanup failure while propagating the original construction error."""
        original = RuntimeError("build failed")
        self.net.failures.update(build=original, stop=OSError("cleanup failed"))
        with self.assertLogs(topology.LOGGER, level="ERROR") as logged:
            with self.assertRaises(RuntimeError) as caught:
                self._build()
        self.assertIs(caught.exception, original)
        self.assertIn("cleanup failed", "\n".join(logged.output))

    def test_start_checks_expected_inventory(self) -> None:
        """Treat successful fake start and matching inventory separately from real OpenFlow
        readiness.
        """
        self._build()
        self.assertIsNone(topology.start_network(self.net))
        self.assertEqual(len(self._calls("start")), 1)
        self.assertEqual(self._calls("stop"), [])

    def test_missing_or_extra_inventory_triggers_cleanup(self) -> None:
        """Check missing, duplicate and extra names in all three inventories rather than totals
        alone.
        """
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
        """Propagate the original start error and attempt cleanup of the partially started
        network once.
        """
        self._build()
        original = OSError("startup failed")
        self.net.failures["start"] = original
        with self.assertRaises(OSError) as caught:
            topology.start_network(self.net)
        self.assertIs(caught.exception, original)
        self.assertEqual(len(self._calls("stop")), 1)

    def test_start_cleanup_error_preserves_original(self) -> None:
        """Log secondary stop failure without obscuring the original startup diagnosis."""
        self._build()
        original = OSError("startup failed")
        self.net.failures.update(start=original, stop=RuntimeError("stop failed"))
        with self.assertLogs(topology.LOGGER, level="ERROR"):
            with self.assertRaises(OSError) as caught:
                topology.start_network(self.net)
        self.assertIs(caught.exception, original)

    def test_interrupt_also_cleans_partial_start(self) -> None:
        """Inject KeyboardInterrupt to verify partial-start cleanup without real keyboard input."""
        self._build()
        original = KeyboardInterrupt()
        self.net.failures["start"] = original
        with self.assertRaises(KeyboardInterrupt) as caught:
            topology.start_network(self.net)
        self.assertIs(caught.exception, original)
        self.assertEqual(len(self._calls("stop")), 1)

    def test_stop_success_is_idempotent(self) -> None:
        """Avoid repeating the underlying stop after successful cleanup."""
        self._build()
        topology.stop_network(self.net)
        topology.stop_network(self.net)
        self.assertEqual(len(self._calls("stop")), 1)

    def test_stop_failure_is_not_suppressed_or_retried(self) -> None:
        """Propagate stop errors and keep repeated calls failed rather than claiming success."""
        self._build()
        original = OSError("stop failed")
        self.net.failures["stop"] = original
        for attempt in range(2):
            with self.subTest(attempt=attempt), self.assertRaises(OSError) as caught:
                topology.stop_network(self.net)
            self.assertIs(caught.exception, original)
        self.assertEqual(len(self._calls("stop")), 1)

    def test_start_rejects_unowned_or_stopped_network(self) -> None:
        """Reject unowned or already stopped networks to prevent reuse of destroyed interfaces."""
        with self.assertRaisesRegex(ValueError, "build_network"):
            topology.start_network(self.net)
        self._build()
        topology.stop_network(self.net)
        with self.assertRaisesRegex(RuntimeError, "清理"):
            topology.start_network(self.net)
        self.assertEqual(self._calls("start"), [])

    def test_main_lifecycle_order_without_real_cli(self) -> None:
        """Require build/start/CLI/stop order with the CLI replaced by a recorder."""
        # Save the real constructor before patching the entry point so construction executes without recursive mocking.
        original_build = topology.build_network
        with patch.object(topology, "build_network", side_effect=lambda: original_build(
            dependencies=self.dependencies
        )), patch.object(topology, "_run_cli", side_effect=lambda net: net._record("cli")):
            topology.main()
        methods = [name for name, _, _ in self.net.calls]
        self.assertEqual(methods[-4:], ["build", "start", "cli", "stop"])

    def test_main_cli_error_and_cleanup_error_keep_original(self) -> None:
        """Run finally after CLI failure and preserve that error if cleanup also fails."""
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
        """Avoid repeated stop or CLI entry after start has already handled its failure."""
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
        """Leave handle-free construction failure to build_network without operating on an
        invented network.
        """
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
        """Expose ordinary stop failure instead of logging it and returning success."""
        net = self._build()
        original = OSError("stop failed")
        net.failures["stop"] = original
        with patch.object(topology, "build_network", return_value=net), \
             patch.object(topology, "_run_cli"):
            with self.assertRaises(OSError) as caught:
                topology.main()
        self.assertIs(caught.exception, original)

    def test_cli_is_loaded_lazily_using_fake_module(self) -> None:
        """Check lazy CLI adaptation with an injected Mock rather than opening an interactive
        interface.
        """
        module = ModuleType("mininet.cli")
        module.CLI = Mock()
        with patch.dict(sys.modules, {"mininet": ModuleType("mininet"), "mininet.cli": module}):
            topology._run_cli(self.net)
        module.CLI.assert_called_once_with(self.net)
