"""Task 1 的 Mininet 构建与生命周期适配层，不实现任何控制器转发行为。

读取 config.py 的唯一配置，使用 Dependency Injection（依赖注入）支持 Windows
单元测试；真实 Mininet 和 CLI 仅在运行入口需要时延迟导入。未来 experiment.py
依次调用 build_network/start_network/stop_network，独立管理 Ryu 进程和连通性验证。
"""

from dataclasses import dataclass
import logging
import sys
from typing import Any, Callable, Optional

if __package__:
    from .config import NETWORK_CONFIG, NetworkConfig, validate_network_config
else:
    # 支持课程 Codes 目录中的直接脚本运行，不改动 sys.path 或系统 Python 设置。
    from config import NETWORK_CONFIG, NetworkConfig, validate_network_config


LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class TopologyDependencies:
    """Mininet API 依赖集合，可替换为只记录调用的测试对象。

    mininet_factory 创建网络；其余三个属性分别是 RemoteController、OVSSwitch、
    Host 类。Any 只用于外部 API 边界，避免类型注解触发 Mininet 导入。
    """

    mininet_factory: Callable[..., Any]
    remote_controller_class: type
    switch_class: type
    host_class: type


def _load_dependencies() -> TopologyDependencies:
    """仅真实构建时导入依赖；缺失时报告课程 Ubuntu 环境要求并保留异常链。"""
    try:
        from mininet.net import Mininet
        from mininet.node import Host, OVSSwitch, RemoteController
    except ImportError as error:
        raise RuntimeError(
            "Mininet 依赖不可用：请在课程 Ubuntu 环境运行，或注入 TopologyDependencies"
        ) from error
    return TopologyDependencies(Mininet, RemoteController, OVSSwitch, Host)


def _cleanup_after_failure(net: Any) -> None:
    """异常路径只清理一次；次要清理错误写入日志，不能覆盖正在传播的原始异常。"""
    if getattr(net, "_netguardian_stop_attempted", False):
        return
    try:
        stop_network(net)
    except BaseException:
        # 包括清理期间的中断；外层 bare raise 仍应保留原始构建/启动/CLI 异常。
        LOGGER.exception("网络失败后的清理也失败；保留原始异常")


def build_network(
    config: NetworkConfig = NETWORK_CONFIG,
    dependencies: Optional[TopologyDependencies] = None,
) -> Any:
    """按配置创建并 build 网络，不调用 start，也不探测连通性。

    参数: config 为 Task 1 配置；dependencies 为可注入 API 集合，None 时延迟导入。
    返回: 已构建但未启动的原生 Mininet 对象，由调用方负责 stop_network。
    异常: ValueError 表示配置无效；RuntimeError 表示依赖缺失；API 原始异常原样传播。
    副作用: 真实依赖下会创建网络资源；部分构建失败时尽力清理并记录次要错误。
    """
    # 在导入真实依赖和申请资源前校验，避免无效配置留下半成品网络。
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
        # T1-02，PDF p.2 Fig.1；RemoteController 仅描述外部 Ryu 端点，不启动 Ryu。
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
            # 不传 host 端的 None，让 Mininet 自己分配 h*-eth0；交换机端明确指定。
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
    """启动已构建的网络并核对对象清单，不宣称 OpenFlow 或 ping 验证成功。

    参数: net 必须由 build_network 返回，且尚未进入清理。
    返回: None；start() 返回且 hosts/switches/controllers 名称与数量均符合配置。
    异常: ValueError 表示无配置归属；RuntimeError 表示已清理或清单不符；API 异常原样传播。
    副作用: 调用 net.start()；启动或清单检查失败时尽力 stop，保留原始异常。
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
    """统一停止入口，避免 finally 与失败处理重复销毁同一网络。

    参数: net 为本模块构建的完整或部分网络对象。
    返回: None；已成功停止时再次调用不执行底层 stop。
    异常: 原始 stop 异常向正常调用方传播；后续调用重抛已记录的清理异常。
    副作用: 每个对象最多尝试一次 net.stop()，并保存结果供后续清理入口判断。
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
    """仅交互入口加载 Mininet CLI；测试会替换此边界，绝不启动真实 CLI。"""
    try:
        from mininet.cli import CLI
    except ImportError as error:
        raise RuntimeError("Mininet CLI 不可用，请在课程 Ubuntu 环境运行") from error
    CLI(net)


def main() -> None:
    """构建、启动并进入 CLI，任何退出路径都进入 finally 清理。

    参数: 无，使用 NETWORK_CONFIG 和延迟加载的真实依赖。
    返回: None，CLI 正常退出且清理成功。
    异常: 构建/启动/CLI/正常清理异常向脚本调用者传播，产生非零退出状态。
    副作用: 真实运行会操作 Mininet；异常清理错误仅记日志，不掩盖先发生的异常。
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
