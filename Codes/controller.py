"""Task 2 的 Ryu OpenFlow 1.3 学习交换机和 IPv4 策略适配层。

依赖课程环境的真实 Ryu，使用 config.py 的常量和 policy.py 的纯策略；Windows
测试只在测试上下文注入 Ryu API 替身。本模块不提供假 Ryu 回退，不实现 IDS/Task 5。
依据 PDF p.3 Task 2；完整 TCP 匹配是为未来 Task 4 保留观察能力的工程选择。
"""

from datetime import datetime, timezone
from pathlib import Path
import time
from typing import Any, Dict, List, Optional

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib.packet import ether_types, ethernet, in_proto, ipv4, packet, tcp
from ryu.lib import hub
from ryu.ofproto import ofproto_v1_3

if __package__:
    from . import config
    from .policy import PolicyAction, check_policy
    from .monitoring import Monitor, record_csv
else:
    # ryu-manager 从 Codes 目录按文件加载时，仍使用同目录配置而不改系统路径。
    import config
    from policy import PolicyAction, check_policy
    from monitoring import Monitor, record_csv


def _timestamp() -> str:
    """产生 UTC ISO 8601 日志时间；不用于后续性能计时或伪造实验结果。"""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class NetGuardianController(app_manager.RyuApp):
    """单个 Ryu 应用，拥有 datapaths 与按 DPID 隔离的 mac_to_port。

    datapaths 保存当前连接对象，防止旧连接的迟到事件清除新连接状态；
    mac_to_port[dpid][mac] 保存入口端口，不在不同交换机之间共享学习结果。
    策略仅查询 policy.py；统计委托 monitoring.py，IDS 和自动缓解留待后续阶段。
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """初始化应用状态；参数转交 RyuApp，返回 None，框架异常原样传播。

        副作用仅为建立内存表；轮询由框架 start 启动，不在构造时创建文件或网络。
        """
        super().__init__(*args, **kwargs)
        self.datapaths: Dict[int, Any] = {}
        self.mac_to_port: Dict[int, Dict[str, int]] = {}
        self.monitoring = Monitor()
        self._monitor_running = False
        self._monitor_thread = None

    def start(self) -> Any:
        """Ryu 生命周期启动唯一 hub 轮询协程；返回框架结果，无每交换机独立线程。"""
        if self._monitor_running:
            return None
        result = super().start()
        if not self._monitor_running:
            self._monitor_running = True
            self._monitor_thread = hub.spawn(self._monitor_loop)
        return result

    def stop(self) -> None:
        """停止并等待唯一轮询协程，再交回 Ryu；未完成分片不作为完整采样导出。"""
        self._monitor_running = False
        if self._monitor_thread is not None:
            hub.kill(self._monitor_thread)
            hub.joinall([self._monitor_thread])
            self._monitor_thread = None
        super().stop()

    def _request_statistics(self) -> None:
        """为完整配置 roster 开始一个周期，仅向在线 datapath 发送 flow/port 请求。

        set_xid/register 在 send_msg 前执行；发送失败保留缺失状态而不伪造空回复。
        """
        self.monitoring.begin_interval(self.datapaths)
        for dpid in self.monitoring.required:
            datapath = self.datapaths.get(dpid)
            if datapath is None:
                continue
            parser = datapath.ofproto_parser
            for kind in ("flow", "port"):
                try:
                    request = (parser.OFPFlowStatsRequest(datapath) if kind == "flow" else
                               parser.OFPPortStatsRequest(datapath, 0, datapath.ofproto.OFPP_ANY))
                    datapath.set_xid(request)
                    self.monitoring.register_request(dpid, kind, request.xid)
                    datapath.send_msg(request)
                except Exception:
                    self.logger.exception("stats_request_failed dpid=%016x kind=%s", dpid, kind)

    def _monitor_loop(self) -> None:
        """一个 hub 协程协调 polling/deadline；事件 handler 不等待、写盘或生成图表。

        CSV 仅在此协程写入，磁盘错误记日志并停止采集，避免把失败输出当成功；
        图表由显式离线 CLI 生成，不占用控制器循环。实际高负载延迟须 Ubuntu 测量。
        """
        try:
            while self._monitor_running:
                started = time.monotonic()
                self._request_statistics()
                hub.sleep(self.monitoring.settings.reply_timeout_s)
                snapshots = self.monitoring.finalize()
                record_csv(Path(__file__).resolve().parent / self.monitoring.settings.results_directory, snapshots)
                hub.sleep(max(0.0, self.monitoring.settings.poll_interval_s - (time.monotonic() - started)))
        except Exception:
            self._monitor_running = False
            self.logger.exception("monitoring_stopped_after_error")

    def _statistics_reply(self, event: Any, kind: str) -> None:
        """只接受当前连接的 multipart 回复，委托收集器；不在事件 handler 写 CSV。"""
        msg = event.msg
        if self.datapaths.get(msg.datapath.id) is msg.datapath:
            self.monitoring.receive(msg.datapath.id, kind, msg.xid, msg.body,
                                    bool(msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE))

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, event: Any) -> None:
        """Flow Statistics Reply 入口（T3-06）；关联 XID，最后一片前不完成 snapshot。"""
        self._statistics_reply(event, "flow")

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, event: Any) -> None:
        """Port Statistics Reply 入口（T3-07）；原始累积 counter 委托模块计算增量。"""
        self._statistics_reply(event, "port")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, event: Any) -> None:
        """为 features 事件建立状态并安装持久 table-miss（T2-05，PDF p.3）。

        参数: event.msg.datapath 是该交换机连接；返回 None。
        异常: Ryu 构造/发送错误向框架传播；副作用: 清空此 DPID 的旧学习表并发送规则。
        """
        datapath = event.msg.datapath
        if self.datapaths.get(datapath.id) is not None:
            self.monitoring.disconnect(datapath.id)
        self.datapaths[datapath.id] = datapath
        self.mac_to_port[datapath.id] = {}
        parser, ofp = datapath.ofproto_parser, datapath.ofproto
        self._add_flow(
            datapath, config.TABLE_MISS_PRIORITY, parser.OFPMatch(),
            [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)],
            cookie=config.TABLE_MISS_COOKIE, idle_timeout=0,
        )
        self.logger.info("switch_features timestamp=%s dpid=%016x", _timestamp(), datapath.id)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change_handler(self, event: Any) -> None:
        """跟踪连接/断开事件，仅清理对应连接的内存表。

        参数: event.datapath/event.state；返回 None；框架异常原样传播。
        副作用: 更新当前连接和学习表，不发删除流表命令，不影响 table-miss。
        """
        datapath = event.datapath
        if event.state == MAIN_DISPATCHER:
            if self.datapaths.get(datapath.id) is not datapath:
                self.monitoring.disconnect(datapath.id)
                self.datapaths[datapath.id] = datapath
                self.mac_to_port[datapath.id] = {}
            self.logger.info("switch_connected timestamp=%s dpid=%016x", _timestamp(), datapath.id)
        elif event.state == DEAD_DISPATCHER and self.datapaths.get(datapath.id) is datapath:
            self.monitoring.disconnect(datapath.id)
            del self.datapaths[datapath.id]
            self.mac_to_port.pop(datapath.id, None)
            self.logger.info("switch_disconnected timestamp=%s dpid=%016x", _timestamp(), datapath.id)

    def _add_flow(
        self, datapath: Any, priority: int, match: Any, actions: List[Any], *,
        cookie: int, buffer_id: Optional[int] = None,
        idle_timeout: int = config.DYNAMIC_IDLE_TIMEOUT,
    ) -> None:
        """统一 ADD 路径；动态规则默认 idle5，只有 table-miss 显式传入 0。"""
        parser, ofp = datapath.ofproto_parser, datapath.ofproto
        instructions = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)] if actions else []
        fields = dict(
            datapath=datapath, command=ofp.OFPFC_ADD, table_id=config.FLOW_TABLE_ID,
            cookie=cookie, priority=priority, match=match, instructions=instructions,
            idle_timeout=idle_timeout, hard_timeout=0,
        )
        # buffer_id=0 也是有效缓存；不能用 truthiness，否则可能重复释放同一包。
        if buffer_id is not None:
            fields["buffer_id"] = buffer_id
        datapath.send_msg(parser.OFPFlowMod(**fields))

    def _learn_mac(self, datapath: Any, mac: str, port: int) -> None:
        """更新本 DPID 的源 MAC；移动时仅清除该 MAC 的 forwarding-cookie 规则。"""
        table = self.mac_to_port[datapath.id]
        old_port = table.get(mac)
        if old_port == port:
            return
        table[mac] = port
        if old_port is not None:
            parser, ofp = datapath.ofproto_parser, datapath.ofproto
            # 旧的目的输出和旧的源入口都可能失效；cookie 过滤保护策略与 table-miss。
            for field in ("eth_src", "eth_dst"):
                datapath.send_msg(parser.OFPFlowMod(
                    datapath=datapath, command=ofp.OFPFC_DELETE,
                    table_id=config.FLOW_TABLE_ID, cookie=config.FORWARDING_COOKIE,
                    cookie_mask=config.COOKIE_EXACT_MASK,
                    out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
                    match=parser.OFPMatch(**{field: mac}),
                ))
        self.logger.info(
            "mac_learning timestamp=%s dpid=%016x mac=%s port=%d old_port=%s",
            _timestamp(), datapath.id, mac, port, old_port,
        )

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, event: Any) -> None:
        """处理 Packet_In：先学习、再 IPv4 策略、最后安装规则或发 Packet_Out。

        参数: event.msg 提供 datapath、match/in_port、buffer_id 和 data；返回 None。
        异常: OpenFlow 构造/发送错误原样传播；不完整 IPv4 或无效地址记日志并丢弃。
        副作用: 更新本交换机 MAC 表并按允许的策略发送 Flow_Mod/Packet_Out；无 IDS。
        """
        msg = event.msg
        datapath = msg.datapath
        if self.datapaths.get(datapath.id) is not datapath:
            return  # 旧连接的迟到 Packet_In 不得污染重新连接后的学习表。
        parser, ofp = datapath.ofproto_parser, datapath.ofproto
        in_port = msg.match["in_port"]
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        self._learn_mac(datapath, eth.src, in_port)
        ip = None
        if eth.ethertype == ether_types.ETH_TYPE_IP:
            ip = pkt.get_protocol(ipv4.ipv4)
            if ip is None:
                self.logger.warning("incomplete_ipv4 dpid=%016x", datapath.id)
                return
            try:
                decision = check_policy(ip.src, ip.dst)
            except ValueError:
                self.logger.warning("invalid_ipv4 dpid=%016x", datapath.id)
                return
            if decision.action is PolicyAction.DENY:
                # T2-08：L3 DROP 不带 TCP/MAC 限制，但明确匹配 IPv4，绝不误伤 ARP。
                self._add_flow(
                    datapath, config.POLICY_DROP_PRIORITY,
                    parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ipv4_src=ip.src, ipv4_dst=ip.dst),
                    [], cookie=config.POLICY_DROP_COOKIE, buffer_id=msg.buffer_id,
                )
                self.logger.info(
                    "policy_drop timestamp=%s dpid=%016x source=%s destination=%s reason=%s",
                    _timestamp(), datapath.id, ip.src, ip.dst, decision.reason,
                )
                return  # DENY 绝不能落入广播/未知目的的 Packet_Out 路径。

        # Flood 只用于这份无环树拓扑中的未知/组播目的，不缓存 FLOOD 规则。
        multicast = bool(int(eth.dst.split(":")[0], 16) & 1)
        out_port = ofp.OFPP_FLOOD if multicast else self.mac_to_port[datapath.id].get(eth.dst, ofp.OFPP_FLOOD)
        if out_port == in_port:
            return  # 不将流量沿其入口端口送回，避免不必要的回送。
        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofp.OFPP_FLOOD:
            match = self._forwarding_match(parser, pkt, eth, ip, in_port)
            if match is not None:
                self._add_flow(
                    datapath, config.FORWARDING_PRIORITY, match, actions,
                    cookie=config.FORWARDING_COOKIE, buffer_id=msg.buffer_id,
                )
                if msg.buffer_id != ofp.OFP_NO_BUFFER:
                    return  # Flow_Mod 已释放缓存包，不再发送第二份 Packet_Out。
        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        datapath.send_msg(parser.OFPPacketOut(
            datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port, actions=actions, data=data,
        ))

    def _forwarding_match(
        self, parser: Any, pkt: Any, eth: Any, ip: Any, in_port: int,
    ) -> Optional[Any]:
        """按 EtherType/IPv4 协议构造窄匹配；缺 TCP 头时只逐包转发，不装宽规则。"""
        fields = dict(in_port=in_port, eth_src=eth.src, eth_dst=eth.dst, eth_type=eth.ethertype)
        if ip is not None:
            fields.update(ipv4_src=ip.src, ipv4_dst=ip.dst, ip_proto=ip.proto)
            if ip.proto == in_proto.IPPROTO_TCP:
                segment = pkt.get_protocol(tcp.tcp)
                if segment is None:
                    return None
                # C-04 工程约定：每个新 TCP 五元组均不命中旧连接的缓存转发规则。
                fields.update(tcp_src=segment.src_port, tcp_dst=segment.dst_port)
        return parser.OFPMatch(**fields)
