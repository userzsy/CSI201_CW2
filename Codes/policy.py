"""Evaluate Task 2 IPv4 enterprise policies before controller forwarding.

This pure module uses only the standard library and config.py host identities. It imports
neither Ryu nor Mininet, processes no ARP and sends no FlowMod or PacketOut. Policies follow
PDF p.3 Table 2 (T2-06/07/08).
"""

from dataclasses import dataclass
from enum import Enum
from ipaddress import IPv4Address, IPv4Interface
from typing import Optional

if __package__:
    from . import config
else:
    import config


class PolicyAction(str, Enum):
    """Represent policy decisions: DENY becomes controller DROP; only ALLOW may forward."""

    ALLOW = "ALLOW"
    DENY = "DENY"


@dataclass(frozen=True)
class PolicyDecision:
    """Return an immutable action/reason and host identities for explanatory logs.

    A valid but unknown IPv4 address maps to host None; that alone does not create an
    additional denial policy.
    """

    action: PolicyAction
    reason: str
    source_host: Optional[str]
    destination_host: Optional[str]


# Derive addresses from Table 1 configuration instead of duplicating IP/MAC constants.
_HOST_BY_IP = {str(IPv4Interface(h.ip).ip): h.name for h in config.NETWORK_CONFIG.hosts}


def check_policy(source_ip: str, destination_ip: str) -> PolicyDecision:
    """Decide policy for two bare IPv4 strings before any IPv4 forwarding or PacketOut.

    Return a PolicyDecision; only the Table 2 guest-to-server case is DENY. Inputs are
    addresses without CIDR, not ARP objects. Invalid bare IPv4 inputs raise ValueError rather
    than appearing authorized. No configuration, network or file is modified.
    """
    if not isinstance(source_ip, str) or not isinstance(destination_ip, str):
        raise ValueError("策略输入必须是裸 IPv4 字符串")
    source = _HOST_BY_IP.get(str(IPv4Address(source_ip)))
    destination = _HOST_BY_IP.get(str(IPv4Address(destination_ip)))
    if destination == config.PROTECTED_SERVER_HOST:
        if source in config.SERVER_DENIED_HOSTS:
            # Deny only h6->h7; do not extend this block to h6's other destinations or normal h8 traffic.
            return PolicyDecision(PolicyAction.DENY, "table2_guest_denied", source, destination)
        if source in config.SERVER_ALLOWED_HOSTS:
            # Table 2 explicitly permits Administrator, Staff and Engineering access to h7.
            return PolicyDecision(PolicyAction.ALLOW, "table2_authorized", source, destination)
    # Other valid addresses retain normal L2 behavior. ARP bypasses this IPv4-only policy API.
    return PolicyDecision(PolicyAction.ALLOW, "default_allow", source, destination)
