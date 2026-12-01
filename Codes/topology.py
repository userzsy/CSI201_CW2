"""Adapt Task 1 Mininet construction and lifecycle without implementing forwarding.

Use config.py as the configuration source and dependency injection for Windows unit tests.
Real Mininet and CLI imports are deferred until needed. experiment.py calls build/start/stop
in order and separately owns Ryu and connectivity checks.
"""

from dataclasses import dataclass
import logging
import sys
from typing import Any, Callable, Optional

if __package__:
    from .config import NETWORK_CONFIG, NetworkConfig, validate_network_config
else:
    # Support direct scripts in Codes without changing sys.path or system Python settings.
    from config import NETWORK_CONFIG, NetworkConfig, validate_network_config


LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class TopologyDependencies:
    """Group Mininet dependencies, allowing recording test doubles at the API boundary.

    mininet_factory creates the network; the other fields hold RemoteController, OVSSwitch and
    Host classes. Any is confined to external API boundaries so type annotations do not import
    Mininet.
    """

    mininet_factory: Callable[..., Any]
    remote_controller_class: type
    switch_class: type
    host_class: type


def _load_dependencies() -> TopologyDependencies:
    """Load real dependencies only for construction; preserve the import cause when Ubuntu
    dependencies are unavailable.
    """
    try:
        from mininet.net import Mininet
        from mininet.node import Host, OVSSwitch, RemoteController
    except ImportError as error:
        raise RuntimeError(
            "Mininet 依赖不可用：请在课程 Ubuntu 环境运行，或注入 TopologyDependencies"
        ) from error
    return TopologyDependencies(Mininet, RemoteController, OVSSwitch, Host)


def _cleanup_after_failure(net: Any) -> None:
    """Attempt failure cleanup once and log secondary errors without replacing the primary
    exception.
    """
    if getattr(net, "_netguardian_stop_attempted", False):
        return
    try:
        stop_network(net)
    except BaseException:
        # Include interruptions during cleanup; bare raise must preserve the original build/start/CLI failure.
        LOGGER.exception("网络失败后的清理也失败；保留原始异常")


def build_network(
    config: NetworkConfig = NETWORK_CONFIG,
    dependencies: Optional[TopologyDependencies] = None,
) -> Any:
    """Create and build a configured network without starting it or probing connectivity.

    config supplies Task 1 settings; dependencies may inject an API bundle, otherwise real
    dependencies load lazily. Return a built, unstarted Mininet object owned by the caller,
    who must stop it. Invalid configuration raises ValueError, missing dependencies raise
    RuntimeError, and API exceptions propagate. Real construction allocates resources; partial
    failures attempt cleanup and log secondary errors.
    """
    # Validate before importing dependencies or allocating resources to avoid partial invalid networks.
    validate_network_config(config)
    deps = dependencies if dependencies is not None else _load_dependencies()
    net = deps.mininet_factory(
        controller=None, switch=deps.switch_class, host=deps.host_class,
        build=False, waitConnected=False,
    )
    try:
        net._netguardian_config = config
        net._netguardian_stop_attempted = False
        net._netguardian_stop_error = None
        # T1-02, PDF p.2 Fig.1: RemoteController describes external Ryu; it does not start Ryu.
        controller = config.controller
        net.addController(
            controller.name, controller=deps.remote_controller_class,
            ip=controller.ip, port=controller.port,
        )
        for switch in config.switches:
            net.addSwitch(
                switch.name, cls=deps.switch_class, dpid=switch.dpid,
                protocols=config.openflow_protocol,
            )
        for host in config.hosts:
            net.addHost(host.name, cls=deps.host_class, ip=host.ip, mac=host.mac)
        for link in config.links:
            ports = {}
            # Omit None host ports so Mininet assigns h*-eth0; specify switch ports explicitly.
            if link.node1_port is not None:
                ports["port1"] = link.node1_port
            if link.node2_port is not None:
                ports["port2"] = link.node2_port
            net.addLink(link.node1, link.node2, **ports)
        net.build()
    except BaseException:
        _cleanup_after_failure(net)
        raise
    return net


def start_network(net: Any) -> None:
    """Start a built network and verify its object inventory, not OpenFlow or ping results.

    net must come from build_network and must not have entered cleanup. Return None after
    start succeeds and host/switch/controller names and counts match. Missing configuration
    raises ValueError; stopped or mismatched networks raise RuntimeError. API errors
    propagate. Failed startup/inventory checks attempt stop while preserving the primary
    exception.
    """
    config = getattr(net, "_netguardian_config", None)
    if not isinstance(config, NetworkConfig):
        raise ValueError("start_network 需要 build_network 返回的网络对象")
    if net._netguardian_stop_attempted:
        raise RuntimeError("网络已尝试清理，不能重新启动")
    try:
        net.start()
        inventories = (
            ("hosts", tuple(host.name for host in config.hosts)),
            ("switches", tuple(switch.name for switch in config.switches)),
            ("controllers", (config.controller.name,)),
        )
        for attribute, expected in inventories:
            actual = tuple(getattr(node, "name", None) for node in getattr(net, attribute, ()))
            if len(actual) != len(expected) or set(actual) != set(expected):
                raise RuntimeError(f"{attribute} 清单不符：期望 {expected!r}，实际 {actual!r}")
    except BaseException:
        _cleanup_after_failure(net)
        raise


def stop_network(net: Any) -> None:
    """Stop an owned network through a single idempotent cleanup boundary.

    Accept a complete or partially built object. Return None after successful cleanup;
    subsequent calls do not repeat net.stop(). A normal caller receives the original stop
    exception, and later calls re-raise that recorded failure. Each object makes at most one
    underlying stop attempt.
    """
    if getattr(net, "_netguardian_stop_attempted", False):
        error = getattr(net, "_netguardian_stop_error", None)
        if error is not None:
            raise error
        return
    net._netguardian_stop_attempted = True
    try:
        net.stop()
    except BaseException as error:
        net._netguardian_stop_error = error
        raise


def _run_cli(net: Any) -> None:
    """Load real Mininet CLI only at the interactive boundary, which tests replace."""
    try:
        from mininet.cli import CLI
    except ImportError as error:
        raise RuntimeError("Mininet CLI 不可用，请在课程 Ubuntu 环境运行") from error
    CLI(net)


def main() -> None:
    """Build, start and enter CLI, reaching finally cleanup on every exit path.

    Use NETWORK_CONFIG and lazily loaded dependencies; take no arguments. Return None only
    after CLI and cleanup succeed. Construction/startup/CLI/normal cleanup errors propagate
    for a nonzero script exit. Real execution creates network resources; secondary failure
    cleanup errors are logged without masking the primary failure.
    """
    net = None
    try:
        net = build_network()
        start_network(net)
        _run_cli(net)
    finally:
        if net is not None:
            if sys.exc_info()[0] is not None:
                _cleanup_after_failure(net)
            else:
                stop_network(net)


if __name__ == "__main__":
    main()
