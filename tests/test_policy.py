"""Task 2 策略单测：独立核对 PDF p.3 Table 2，不需要 Ryu 或 Mininet。

仅依赖 unittest、dataclasses 和 Codes.policy；IPv4 决策的实际转发/ARP 分流由
test_controller.py 的适配器单测另行检查，不能把此模块通过称为网络已连通。

RTM：T2-06/07/08/09；纯IPv4决策与实际连通性分开。
"""

from dataclasses import FrozenInstanceError
from pathlib import Path
import subprocess
import sys
import unittest

from Codes.policy import PolicyAction, check_policy


class PolicyTests(unittest.TestCase):
    """测试均返回 None，断言失败时报错；只计算策略，不产生真实网络副作用。"""

    def test_h1_allowed(self) -> None:
        """Table 2：Administrator 1 被明确允许访问服务器。"""
        self.assertEqual(check_policy("10.0.1.11", "10.0.3.40").action, PolicyAction.ALLOW)

    def test_h2_allowed(self) -> None:
        """Table 2：Administrator 2 被明确允许访问服务器。"""
        self.assertEqual(check_policy("10.0.1.12", "10.0.3.40").action, PolicyAction.ALLOW)

    def test_h3_allowed(self) -> None:
        """Table 2：Staff 1 被明确允许访问服务器。"""
        self.assertEqual(check_policy("10.0.2.21", "10.0.3.40").action, PolicyAction.ALLOW)

    def test_h4_allowed(self) -> None:
        """Table 2：Staff 2 被明确允许访问服务器。"""
        self.assertEqual(check_policy("10.0.2.22", "10.0.3.40").action, PolicyAction.ALLOW)

    def test_h5_allowed(self) -> None:
        """Table 2：Engineering 被明确允许访问服务器。"""
        decision = check_policy("10.0.2.23", "10.0.3.40")
        self.assertEqual(decision.action, PolicyAction.ALLOW)
        self.assertEqual((decision.source_host, decision.destination_host), ("h5", "h7"))
        self.assertEqual(decision.reason, "table2_authorized")

    def test_h6_to_h7_denied(self) -> None:
        """拒绝项限定为 Guest 到受保护服务器，不扩大到全部通信。"""
        decision = check_policy("10.0.3.31", "10.0.3.40")
        self.assertEqual(decision.action, PolicyAction.DENY)
        self.assertEqual((decision.source_host, decision.destination_host), ("h6", "h7"))

    def test_h6_to_each_other_host_allowed(self) -> None:
        """T2-09：h6 到所有非受保护主机仍可正常转发。"""
        for ip in ("10.0.1.11", "10.0.1.12", "10.0.2.21", "10.0.2.22", "10.0.2.23", "10.0.3.99"):
            with self.subTest(destination=ip):
                self.assertEqual(check_policy("10.0.3.31", ip).action, PolicyAction.ALLOW)

    def test_h8_not_accidentally_blocked(self) -> None:
        """h8 不在 Table 2 拒绝项中，须保留后续安全实验的正常初始路径。"""
        self.assertEqual(check_policy("10.0.3.99", "10.0.3.40").action, PolicyAction.ALLOW)

    def test_unknown_valid_addresses_preserve_default_forwarding(self) -> None:
        """未知但合法的 IPv4 不自动变成未授权拒绝，身份日志使用 None。"""
        decision = check_policy("192.0.2.1", "10.0.3.40")
        self.assertEqual(decision.action, PolicyAction.ALLOW)
        self.assertIsNone(decision.source_host)
        self.assertEqual(decision.destination_host, "h7")
        self.assertEqual(check_policy("10.0.3.31", "192.0.2.2").action, PolicyAction.ALLOW)

    def test_reverse_direction_is_not_an_extra_deny(self) -> None:
        """Table 2 的源/目的有方向，不人为增加 h7 到 h6 的拒绝项。"""
        self.assertEqual(check_policy("10.0.3.40", "10.0.3.31").action, PolicyAction.ALLOW)

    def test_malformed_input_is_explicit_error(self) -> None:
        """ARP/非 IPv4 数据不得被伪装成 IPv4 授权；控制器必须先分流协议。"""
        for value in (None, "ARP", "::1", "10.0.3.31/16", "10.0.999.1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                check_policy(value, "10.0.3.40")
            with self.subTest(destination=value), self.assertRaises(ValueError):
                check_policy("10.0.3.31", value)

    def test_decision_is_immutable_and_deterministic(self) -> None:
        """相同输入产生相同不可变结果，调用方不能修改共享决策动作。"""
        decision = check_policy("10.0.3.31", "10.0.3.40")
        self.assertEqual(decision, check_policy("10.0.3.31", "10.0.3.40"))
        with self.assertRaises(FrozenInstanceError):
            decision.action = PolicyAction.ALLOW

    def test_policy_import_does_not_load_network_libraries(self) -> None:
        """干净子进程禁止 Ryu/Mininet 导入，核对纯策略依赖边界。"""
        code = """
import builtins
original = builtins.__import__
def guard(name: str, *args, **kwargs) -> object:
    '''测试导入守卫：返回导入结果，遇到网络库时抛出 AssertionError。'''
    if name.split('.')[0] in ('ryu', 'mininet'):
        raise AssertionError(name)
    return original(name, *args, **kwargs)
builtins.__import__ = guard
import Codes.policy
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", code], cwd=Path(__file__).resolve().parents[1],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
