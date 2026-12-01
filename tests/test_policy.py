"""Check Task 2 policy independently against PDF page 3 Table 2 without Ryu or Mininet.

Uses unittest, dataclasses and Codes.policy. Controller adapter tests separately cover
forwarding and ARP dispatch. Pure IPv4 decisions do not prove connectivity. RTM:
T2-06/07/08/09.
"""

from dataclasses import FrozenInstanceError
from pathlib import Path
import subprocess
import sys
import unittest

from Codes.policy import PolicyAction, check_policy


class PolicyTests(unittest.TestCase):
    """Compute pure policy decisions without network effects; tests return None and report
    assertion failures.
    """

    def test_h1_allowed(self) -> None:
        """Allow Administrator 1 access to the server as required by Table 2."""
        self.assertEqual(check_policy("10.0.1.11", "10.0.3.40").action, PolicyAction.ALLOW)

    def test_h2_allowed(self) -> None:
        """Allow Administrator 2 access to the server as required by Table 2."""
        self.assertEqual(check_policy("10.0.1.12", "10.0.3.40").action, PolicyAction.ALLOW)

    def test_h3_allowed(self) -> None:
        """Allow Staff 1 access to the server as required by Table 2."""
        self.assertEqual(check_policy("10.0.2.21", "10.0.3.40").action, PolicyAction.ALLOW)

    def test_h4_allowed(self) -> None:
        """Allow Staff 2 access to the server as required by Table 2."""
        self.assertEqual(check_policy("10.0.2.22", "10.0.3.40").action, PolicyAction.ALLOW)

    def test_h5_allowed(self) -> None:
        """Allow Engineering access to the server as required by Table 2."""
        decision = check_policy("10.0.2.23", "10.0.3.40")
        self.assertEqual(decision.action, PolicyAction.ALLOW)
        self.assertEqual((decision.source_host, decision.destination_host), ("h5", "h7"))
        self.assertEqual(decision.reason, "table2_authorized")

    def test_h6_to_h7_denied(self) -> None:
        """Restrict denial to Guest access to the protected server rather than all communication."""
        decision = check_policy("10.0.3.31", "10.0.3.40")
        self.assertEqual(decision.action, PolicyAction.DENY)
        self.assertEqual((decision.source_host, decision.destination_host), ("h6", "h7"))

    def test_h6_to_each_other_host_allowed(self) -> None:
        """Check T2-09: allow h6 access to every other unprotected host."""
        for ip in ("10.0.1.11", "10.0.1.12", "10.0.2.21", "10.0.2.22", "10.0.2.23", "10.0.3.99"):
            with self.subTest(destination=ip):
                self.assertEqual(check_policy("10.0.3.31", ip).action, PolicyAction.ALLOW)

    def test_h8_not_accidentally_blocked(self) -> None:
        """Keep the initial h8 path available because Table 2 does not deny h8."""
        self.assertEqual(check_policy("10.0.3.99", "10.0.3.40").action, PolicyAction.ALLOW)

    def test_unknown_valid_addresses_preserve_default_forwarding(self) -> None:
        """Preserve default forwarding for valid unknown IPv4 identities and use None in identity
        logging.
        """
        decision = check_policy("192.0.2.1", "10.0.3.40")
        self.assertEqual(decision.action, PolicyAction.ALLOW)
        self.assertIsNone(decision.source_host)
        self.assertEqual(decision.destination_host, "h7")
        self.assertEqual(check_policy("10.0.3.31", "192.0.2.2").action, PolicyAction.ALLOW)

    def test_reverse_direction_is_not_an_extra_deny(self) -> None:
        """Preserve directional policy without adding an unsupported h7-to-h6 denial."""
        self.assertEqual(check_policy("10.0.3.40", "10.0.3.31").action, PolicyAction.ALLOW)

    def test_malformed_input_is_explicit_error(self) -> None:
        """Reject malformed/non-IPv4 input and require protocol dispatch before IPv4
        authorization.
        """
        for value in (None, "ARP", "::1", "10.0.3.31/16", "10.0.999.1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                check_policy(value, "10.0.3.40")
            with self.subTest(destination=value), self.assertRaises(ValueError):
                check_policy("10.0.3.31", value)

    def test_decision_is_immutable_and_deterministic(self) -> None:
        """Return deterministic immutable decisions for identical inputs."""
        decision = check_policy("10.0.3.31", "10.0.3.40")
        self.assertEqual(decision, check_policy("10.0.3.31", "10.0.3.40"))
        with self.assertRaises(FrozenInstanceError):
            decision.action = PolicyAction.ALLOW

    def test_policy_import_does_not_load_network_libraries(self) -> None:
        """Check the pure policy dependency boundary in a clean subprocess that forbids
        Ryu/Mininet imports.
        """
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
