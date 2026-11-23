"""Task 2 的纯 Python IPv4 企业策略，供 controller.py 在转发前查询。

只依赖标准库与 config.py，通过集中配置解析主机身份；不导入 Ryu/Mininet，
不处理 ARP，不发送 Flow_Mod/Packet_Out。策略依据 PDF p.3 Table 2（T2-06/07/08）。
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
    """纯策略动作；controller.py 将 DENY 转成 DROP，ALLOW 才继续转发。"""

    ALLOW = "ALLOW"
    DENY = "DENY"


@dataclass(frozen=True)
class PolicyDecision:
    """不可变决策：action/reason 供控制器使用，两个 host 字段用于可解释日志。

    未知但合法 IPv4 的 host 为 None；它不会自动变成额外的拒绝策略。
    """

    action: PolicyAction
    reason: str
    source_host: Optional[str]
    destination_host: Optional[str]


# 地址由 Table 1 配置派生，不在策略或控制器中复制 IP/MAC 常量。
_HOST_BY_IP = {str(IPv4Interface(h.ip).ip): h.name for h in config.NETWORK_CONFIG.hosts}


def check_policy(source_ip: str, destination_ip: str) -> PolicyDecision:
    """查询一对 IPv4 地址的确定性策略，必须在 IPv4 转发规则与 Packet_Out 前调用。

    参数: source_ip/destination_ip 是不带 CIDR 的 IPv4 字符串，不是 ARP 对象。
    返回: PolicyDecision，只有 Table 2 指定的 Guest 到服务器通信为 DENY。
    异常: ValueError，输入不是合法的裸 IPv4；不将解析错误伪装成正常授权。
    副作用: 无，不修改配置或创建网络资源。
    """
    if not isinstance(source_ip, str) or not isinstance(destination_ip, str):
        raise ValueError("策略输入必须是裸 IPv4 字符串")
    source = _HOST_BY_IP.get(str(IPv4Address(source_ip)))
    destination = _HOST_BY_IP.get(str(IPv4Address(destination_ip)))
    if destination == config.PROTECTED_SERVER_HOST:
        if source in config.SERVER_DENIED_HOSTS:
            # 仅拒绝 h6 -> h7；h6 到非受保护主机和 h8 的正常通信均不能被扩大封锁。
            return PolicyDecision(PolicyAction.DENY, "table2_guest_denied", source, destination)
        if source in config.SERVER_ALLOWED_HOSTS:
            # Table 2 的 Administrator、Staff、Engineering 明确允许访问服务器。
            return PolicyDecision(PolicyAction.ALLOW, "table2_authorized", source, destination)
    # 其余合法地址保留 L2 正常行为。ARP 不进入本 IPv4 API，由控制器单独转发。
    return PolicyDecision(PolicyAction.ALLOW, "default_allow", source, destination)
