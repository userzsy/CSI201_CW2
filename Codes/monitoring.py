"""Task 3 纯标准库统计收集、CSV 与 SVG（PDF pp.3-4，T3-06..12）。

controller.py 唯一拥有 Ryu handlers/轮询；本模块按 DPID/kind/XID 组装 multipart。
固定 required roster 与在线子集分离（审计 F-06）。未完整回复不当作零值，累积
flow counter 只是快照；流量图只用 host-facing RX byte delta，不重复合并链路观察。
导入/构造无文件副作用；只有显式 record_csv/generate_graphs 才写文件，无 IDS。
"""

import argparse
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from html import escape
import json
import math
from pathlib import Path
import time
from typing import Any, Optional
import uuid

if __package__:
    from . import config
else:
    import config


IDENTITY = ("run_id", "interval_id", "timestamp", "sample_mono_s", "switch_id")
FLOW_COLUMNS = IDENTITY + ("flow_id", "table_id", "priority", "cookie", "match", "rule_role",
                           "packet_count", "byte_count", "flow_duration_s", "idle_timeout_s", "active_flows")
COUNTERS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped")
PORT_COLUMNS = IDENTITY + ("port_no",) + COUNTERS + ("duration_s", "host_facing", "delta_rx_bytes",
                                                  "delta_tx_bytes", "delta_elapsed_s", "delta_status")
INTERVAL_COLUMNS = IDENTITY + ("window_start_mono_s", "window_end_mono_s", "elapsed_s", "sample_status",
                               "flow_status", "port_status", "packet_count", "byte_count", "flow_duration_s_max",
                               "active_flows", "host_ingress_volume_bytes", "host_ingress_mbps", "volume_status")
CSV_SCHEMAS = {"flow_stats.csv": FLOW_COLUMNS, "port_stats.csv": PORT_COLUMNS,
               "monitoring_intervals.csv": INTERVAL_COLUMNS}


def network_active_snapshot(interval_rows: list) -> dict:
    """复用已排除 table-miss 的 switch-local 计数；仅完整配置 roster 才有网络总数。

    返回完整标志/各交换机计数/总数；重复或非法完整行抛 ValueError，不用缺失值补0。
    Task 5 与现有图表共用此处，不再次按逻辑 TCP tuple 去重实际交换机条目。
    """
    required = {f"{int(s.dpid,16):016x}" for s in config.NETWORK_CONFIG.switches}
    counts, seen = {}, set()
    complete = True
    for row in interval_rows:
        switch = row["switch_id"]
        if switch in seen:
            raise ValueError("重复 switch-local interval 行")
        seen.add(switch)
        if row["sample_status"] != "COMPLETE":
            complete = False
            continue
        value = row["active_flows"]
        if isinstance(value, str) and value.isdecimal():
            value = int(value)
        if type(value) is not int or value < 0:
            raise ValueError("完整 snapshot 的 active_flows 必须为非负整数")
        counts[switch] = value
    complete = complete and seen == required and set(counts) == required
    return dict(complete=complete, switch_counts=counts,
                active_openflow_flows=sum(counts.values()) if complete else None)


def _utc() -> str:
    """记录 UTC 时区时间；增量计算只用同一进程的 monotonic 时间。"""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _duration(record: Any) -> float:
    """将 OpenFlow duration_sec/nsec 合成秒；负数或非法纳秒抛 ValueError。"""
    seconds, nanos = record.duration_sec, record.duration_nsec
    if type(seconds) is not int or type(nanos) is not int or seconds < 0 or not 0 <= nanos < 1_000_000_000:
        raise ValueError("无效 OpenFlow duration")
    return seconds + nanos / 1_000_000_000


def _counter(value: int) -> Optional[int]:
    """OF 全 1 表示计数器不支持，写空值而非巨量流量；其余值须为合法 uint64。"""
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("无效 OpenFlow counter")
    return None if value == 0xFFFFFFFFFFFFFFFF else value


def host_ports() -> dict:
    """无参数，从Phase1链路返回 {DPID int: host-facing端口set}，无状态变化/I/O。

    T3-07/12：仅这些接入端口参与流量图，排除重复观察的交换机间链路。
    """
    switches = {s.name: int(s.dpid, 16) for s in config.NETWORK_CONFIG.switches}
    hosts = {h.name for h in config.NETWORK_CONFIG.hosts}
    result = {dpid: set() for dpid in switches.values()}
    for link in config.NETWORK_CONFIG.links:
        if link.node1 in switches and link.node2 in hosts:
            result[switches[link.node1]].add(link.node1_port)
        elif link.node2 in switches and link.node1 in hosts:
            result[switches[link.node2]].add(link.node2_port)
    return result


@dataclass
class _Reply:
    """单一 DPID/kind/request 的分片状态；最后一片前 complete 为 False。"""

    xid: int
    records: list = field(default_factory=list)
    complete: bool = False
    sample_time: float = 0.0


class Monitor:
    """单轮询周期状态机；一次只允许一个 interval，因此截止后迟到片不会混入下一轮。

    required/selected 来自完整配置；connected 是每周期在线子集。previous 保存端口
    的连续样本而非全网流量；disconnect、missing reply/port 和 reset 打断可比性。
    """

    def __init__(self, settings: config.MonitoringSettings = config.MONITORING_SETTINGS,
                 run_id: Optional[str] = None) -> None:
        """校验设置并建立内存表，无 Ryu/文件 I/O；非法间隔抛 ValueError。"""
        if (not all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v > 0
                    for v in (settings.poll_interval_s, settings.reply_timeout_s))
                or settings.reply_timeout_s >= settings.poll_interval_s):
            raise ValueError("要求 0 < reply_timeout_s < poll_interval_s，且均有限")
        self.settings, self.run_id = settings, run_id or str(uuid.uuid4())
        self.selected = host_ports()
        self.required = tuple(sorted(self.selected))
        self.interval_id = 0
        self.previous = {}
        self.active = False
        self.replies = {}
        self.disconnected = set()

    def begin_interval(self, connected_dpids: Any, now: Optional[float] = None) -> None:
        """用 connected_dpids 在线集合与可选monotonic秒 now 建立全roster周期，返回None。

        已有活动周期抛RuntimeError；更新deadline/replies内存状态，不发请求或写盘。
        T3-06/08要求离线交换机仍保留在required roster。
        """
        if self.active:
            raise RuntimeError("上一监控周期尚未 finalize")
        self.active = True
        self.interval_id += 1
        self.started = time.monotonic() if now is None else now
        self.deadline = self.started + self.settings.reply_timeout_s
        self.connected = set(connected_dpids) & set(self.required)
        self.disconnected = set(self.required) - self.connected
        self.replies = {}

    def register_request(self, dpid: int, kind: str, xid: int) -> None:
        """在发送前登记 dpid/kind(flow或port)/xid，返回None，只更新内存关联表。

        非活动/非在线/非法kind或重复请求抛ValueError，避免T3-06/07分片混入其他请求。
        """
        if not self.active or dpid not in self.connected or kind not in ("flow", "port"):
            raise ValueError("request 不属于当前在线周期")
        key = (dpid, kind)
        if key in self.replies:
            raise ValueError("同周期重复 request")
        self.replies[key] = _Reply(xid)

    def receive(self, dpid: int, kind: str, xid: int, records: Any, more: bool,
                now: Optional[float] = None) -> bool:
        """组装同 request 的 multipart；返回是否接纳，迟到/重复/错 XID 返回 False。

        仅最后一片置 complete；此处不写 CSV、不发送请求、不产生检测决策。
        dpid/kind/xid关联请求，records为本片条目，more表示还有后续片，now为可选秒时钟。
        """
        sample_time = time.monotonic() if now is None else now
        reply = self.replies.get((dpid, kind))
        if (not self.active or dpid in self.disconnected or not self.started <= sample_time <= self.deadline
                or reply is None or reply.xid != xid or reply.complete):
            return False
        reply.records.extend(records)
        reply.sample_time = sample_time
        reply.complete = not more
        return True

    def disconnect(self, dpid: int) -> None:
        """使 dpid 的旧端口基线失效并标记当前周期断连，返回None，只修改内存。

        T3-08/12：重连后不得跨缺口计算delta，也不能把缺少一个交换机当完整网络。
        """
        self.previous = {key: value for key, value in self.previous.items() if key[0] != dpid}
        if self.active:
            self.disconnected.add(dpid)

    def _flows(self, records: list, identity: dict) -> list:
        """归一化完整 flow 回复；稳定 ID 区分规则，table-miss 用角色三条件识别。"""
        rows, seen = [], set()
        for record in records:
            match = dict(record.match.items())
            canonical = json.dumps(match, sort_keys=True, separators=(",", ":"))
            role = "unknown"
            if (record.table_id == config.FLOW_TABLE_ID and record.priority == config.TABLE_MISS_PRIORITY
                    and record.cookie == config.TABLE_MISS_COOKIE and not match):
                role = "table_miss"
            elif record.cookie == config.FORWARDING_COOKIE:
                role = "forwarding"
            elif record.cookie == config.POLICY_DROP_COOKIE:
                role = "policy_drop"
            key = json.dumps([record.table_id, record.priority, record.cookie, canonical])
            flow_id = hashlib.sha256(key.encode("utf-8")).hexdigest()
            if flow_id in seen:
                raise ValueError("multipart 含重复 flow entry")
            seen.add(flow_id)
            rows.append(dict(identity, flow_id=flow_id, table_id=record.table_id, priority=record.priority,
                             cookie=hex(record.cookie), match=canonical, rule_role=role,
                             packet_count=_counter(record.packet_count), byte_count=_counter(record.byte_count),
                             flow_duration_s=_duration(record), idle_timeout_s=record.idle_timeout))
        active_count = sum(row["rule_role"] != "table_miss" for row in rows)
        for row in rows:
            row["active_flows"] = active_count
        return rows

    def _ports(self, dpid: int, reply: _Reply, identity: dict) -> list:
        """原始 port counters 全保留；仅相邻、递增、未 reset 样本产生 byte delta。

        不把首次/重置/missing 当 0；port duration 回退或任一受支持 counter 下降也重置。
        """
        rows, seen, current = [], set(), {}
        for record in reply.records:
            port = record.port_no
            if port in seen:
                raise ValueError("multipart 含重复 port")
            seen.add(port)
            values = {name: _counter(getattr(record, name)) for name in COUNTERS}
            duration = _duration(record)
            prior = self.previous.get((dpid, port))
            elapsed, rx, tx, status = None, None, None, "FIRST_OR_GAP"
            if any(value is None for value in values.values()):
                status = "UNSUPPORTED"
            elif prior is not None and prior[0] == self.interval_id - 1:
                _, before, previous_duration, previous_time = prior
                elapsed = reply.sample_time - previous_time
                if duration < previous_duration or any(before[k] is None or values[k] < before[k] for k in COUNTERS):
                    status = "RESET"
                elif elapsed <= 0:
                    status = "INVALID_TIME"
                else:
                    rx, tx, status = values["rx_bytes"] - before["rx_bytes"], values["tx_bytes"] - before["tx_bytes"], "VALID"
            current[(dpid, port)] = (self.interval_id, values, duration, reply.sample_time)
            rows.append(dict(identity, sample_mono_s=reply.sample_time, port_no=port, **values,
                             duration_s=duration, host_facing=port in self.selected[dpid],
                             delta_rx_bytes=rx, delta_tx_bytes=tx, delta_elapsed_s=elapsed, delta_status=status))
        # 当前缺失的 port 不保留旧基线，避免跨缺口的累计量被当成单个采样间隔。
        self.previous = {key: value for key, value in self.previous.items() if key[0] != dpid}
        self.previous.update(current)
        return rows

    def finalize(self, now: Optional[float] = None, timestamp: Optional[str] = None) -> dict:
        """截止时产生 flow/port/interval 行；缺失交换机也有状态行，不写伪造数值。

        返回按 CSV 文件名组织的 rows；无活动周期抛 RuntimeError。格式错误的完整
        回复标 INVALID 并清掉端口基线；未完整分片永不导出为完整 snapshot。
        now为可选monotonic秒，timestamp为可选UTC显示时间；截止前抛ValueError。
        修改周期/端口基线内存，文件输出仍由record_csv负责（T3-08/09）。
        """
        if not self.active:
            raise RuntimeError("无活动监控周期")
        end = time.monotonic() if now is None else now
        if end < self.deadline:
            raise ValueError("必须到达 reply deadline 后 finalize")
        output = {name: [] for name in CSV_SCHEMAS}
        for dpid in self.required:
            identity = dict(run_id=self.run_id, interval_id=self.interval_id, timestamp=timestamp or _utc(),
                            sample_mono_s=end, switch_id=f"{dpid:016x}")
            flow_rows, port_rows = [], []
            statuses = {}
            for kind in ("flow", "port"):
                reply = self.replies.get((dpid, kind))
                status = "DISCONNECTED" if dpid in self.disconnected else "MISSING_OR_PARTIAL"
                if status != "DISCONNECTED" and reply is not None and reply.complete:
                    try:
                        if kind == "flow":
                            flow_rows = self._flows(reply.records, dict(identity, sample_mono_s=reply.sample_time))
                        else:
                            port_rows = self._ports(dpid, reply, identity)
                        status = "COMPLETE"
                    except (ValueError, TypeError, AttributeError, KeyError):
                        status = "INVALID"
                statuses[kind] = status
            if statuses["port"] != "COMPLETE":
                self.previous = {key: value for key, value in self.previous.items() if key[0] != dpid}
            relevant = [row for row in flow_rows if row["rule_role"] != "table_miss"]
            selected = [row for row in port_rows if row["host_facing"]]
            valid_volume = (statuses["port"] == "COMPLETE" and {row["port_no"] for row in selected} == self.selected[dpid]
                            and all(row["delta_status"] == "VALID" for row in selected))
            complete = all(status == "COMPLETE" for status in statuses.values())
            summary = dict(identity, window_start_mono_s=self.started, window_end_mono_s=end,
                           elapsed_s=end - self.started,
                           sample_status="COMPLETE" if complete else ("DISCONNECTED" if dpid in self.disconnected else "INCOMPLETE"),
                           flow_status=statuses["flow"], port_status=statuses["port"],
                           active_flows=len(relevant) if statuses["flow"] == "COMPLETE" else None,
                           packet_count=None, byte_count=None, flow_duration_s_max=None,
                           host_ingress_volume_bytes=None, host_ingress_mbps=None,
                           volume_status="VALID" if valid_volume else "FIRST_RESET_OR_MISSING")
            if statuses["flow"] == "COMPLETE":
                for counter in ("packet_count", "byte_count"):
                    values = [row[counter] for row in relevant]
                    summary[counter] = sum(values) if all(v is not None for v in values) else None
                summary["flow_duration_s_max"] = max((row["flow_duration_s"] for row in relevant), default=None)
            if valid_volume:
                summary["host_ingress_volume_bytes"] = sum(row["delta_rx_bytes"] for row in selected)
                summary["host_ingress_mbps"] = sum(row["delta_rx_bytes"] * 8 / row["delta_elapsed_s"] / 1_000_000 for row in selected)
            output["flow_stats.csv"].extend(flow_rows)
            output["port_stats.csv"].extend(port_rows)
            output["monitoring_intervals.csv"].append(summary)
        self.active = False
        self.replies = {}
        return output


def record_csv(directory: Path, snapshots: dict) -> None:
    """单 writer 安全追加 UTF-8 CSV；先检查所有现有 header/尾换行，错误抛出不静默修复。

    directory 可由测试指定临时目录；生产默认 Codes/results。无跨进程锁，必须保持
    controller 单 writer；磁盘故障不能保证跨三个文件事务，应停止并报告失败。
    snapshots为finalize返回的文件名到行列表dict；成功返回None，schema错误抛ValueError，
    文件错误传播，创建目录并追加实际记录（T3-09）。
    """
    directory = Path(directory)
    for name, columns in CSV_SCHEMAS.items():
        path = directory / name
        if path.exists() and path.stat().st_size:
            with path.open("r", encoding="utf-8", newline="") as stream:
                if next(csv.reader(stream)) != list(columns):
                    raise ValueError(f"CSV header 不匹配: {name}")
            with path.open("rb") as stream:
                stream.seek(-1, 2)
                if stream.read(1) != b"\n":
                    raise ValueError(f"CSV 尾行不完整: {name}")
        for row in snapshots[name]:
            if set(row) != set(columns):
                raise ValueError(f"CSV row schema 不匹配: {name}")
    directory.mkdir(parents=True, exist_ok=True)
    for name, columns in CSV_SCHEMAS.items():
        path = directory / name
        needs_header = not path.exists() or path.stat().st_size == 0
        with path.open("a", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=columns)
            if needs_header:
                writer.writeheader()
            writer.writerows({key: (str(value).lower() if isinstance(value, bool) else value)
                              for key, value in row.items()} for row in snapshots[name])


def _svg(title: str, unit: str, series: dict, note: str) -> str:
    """标准库折线图：None 打断路径，保留真实零值，标签转义；输入只能来自 CSV。"""
    points = [point for values in series.values() for point in values if point[1] is not None]
    all_times = [point[0] for values in series.values() for point in values]
    xmin, xmax = min(all_times), max(all_times)
    ymax = (max((point[1] for point in points), default=0) or 1) * 1.1
    width = max(xmax - xmin, 1)
    colors = ("#2563eb", "#dc2626", "#059669", "#7c3aed")
    output = ['<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="540" viewBox="0 0 1000 540">',
              '<rect width="1000" height="540" fill="white"/>',
              f'<text x="500" y="32" text-anchor="middle" font-size="22">{escape(title)}</text>',
              '<path d="M90 65 V400 H930" fill="none" stroke="#333"/>',
              f'<text x="20" y="55" font-size="14">{escape(unit)}</text>',
              '<text x="510" y="445" text-anchor="middle">Elapsed time (s, monotonic from first CSV interval)</text>']
    for step in range(6):
        y = 400 - step * 330 / 5
        value = ymax * step / 5
        x = 90 + step * 840 / 5
        output.extend([f'<text x="82" y="{y+5:.2f}" text-anchor="end">{value:.3g}</text>',
                       f'<text x="{x:.2f}" y="423" text-anchor="middle">{width*step/5:.3g}</text>'])
    for index, (label, values) in enumerate(series.items()):
        color = colors[index % len(colors)]
        path, open_segment = [], False
        for x, y in values:
            if y is None:
                open_segment = False
                continue
            px, py = 90 + (x-xmin)*840/width, 400-y*330/ymax
            path.append(f'{"L" if open_segment else "M"}{px:.2f},{py:.2f}')
            output.append(f'<circle cx="{px:.2f}" cy="{py:.2f}" r="3" fill="{color}"/>')
            open_segment = True
        output.extend([f'<path d="{" ".join(path)}" fill="none" stroke="{color}" stroke-width="2"/>',
                       f'<text x="{90+index*260}" y="475" fill="{color}">{escape(label)}</text>'])
    output.extend([f'<text x="90" y="507" font-size="12">{escape(note)}</text>', '</svg>'])
    return "\n".join(output)


def generate_graphs(directory: Path, run_id: Optional[str] = None) -> tuple:
    """从实际 monitoring_intervals.csv 生成两个 SVG；多 run 必须显式选择，空数据报错。

    网络 active point 要求完整 s1-s3 三行；volume 按 switch 保留 host-ingress Mbps，
    缺失/首次/reset 为断点，不补零，不把重复链路观察当成独立网络 payload。
    directory为CSV目录，run_id可选；返回两个输出Path组成的tuple。
    输入缺失/I/O错误传播，schema/run/重复/非法数据抛ValueError；只写两张SVG（T3-10..12）。
    """
    directory = Path(directory)
    with (directory / "monitoring_intervals.csv").open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != list(INTERVAL_COLUMNS):
            raise ValueError("monitoring CSV header 不匹配")
        rows = list(reader)
    runs = {row["run_id"] for row in rows}
    if run_id is None:
        if len(runs) != 1:
            raise ValueError("CSV 必须含一个 run，或通过 run_id 选择")
        run_id = next(iter(runs))
    rows = [row for row in rows if row["run_id"] == run_id]
    if not rows:
        raise ValueError("所选 run 无 CSV 数据")
    groups = {}
    required = {f"{int(s.dpid,16):016x}" for s in config.NETWORK_CONFIG.switches}
    for row in rows:
        key = int(row["interval_id"])
        group = groups.setdefault(key, {})
        if row["switch_id"] in group:
            raise ValueError("CSV 含重复 switch/interval")
        group[row["switch_id"]] = row
    active, traffic = [], {switch: [] for switch in sorted(required)}
    previous_time = None
    for _, group in sorted(groups.items()):
        times = [float(row["sample_mono_s"]) for row in group.values()]
        if not all(math.isfinite(value) for value in times):
            raise ValueError("CSV 时间不是有限数")
        x = max(times)
        if previous_time is not None and x <= previous_time:
            raise ValueError("CSV interval 时间必须递增")
        previous_time = x
        count = network_active_snapshot(list(group.values()))["active_openflow_flows"]
        active.append((x, count))
        for switch in traffic:
            row = group.get(switch)
            value = float(row["host_ingress_mbps"]) if row and row["volume_status"] == "VALID" else None
            if value is not None and (not math.isfinite(value) or value < 0):
                raise ValueError("CSV Mbps 非法")
            traffic[switch].append((x, value))
    outputs = (directory/config.MONITORING_SETTINGS.active_graph, directory/config.MONITORING_SETTINGS.traffic_graph)
    outputs[0].write_text(_svg("Active OpenFlow Flows Over Time", "Flow entries (table-miss excluded)",
                               {"s1+s2+s3 switch-local entries": active}, f"Run {run_id}; only complete required-roster intervals; gaps are not zero."), encoding="utf-8")
    outputs[1].write_text(_svg("Traffic Volume Over Time", "Mbps (host-facing RX byte deltas)", traffic,
                               f"Run {run_id}; separate switch host-ingress series; no unique end-to-end payload claim."), encoding="utf-8")
    return outputs


def main(argv: Optional[list] = None) -> None:
    """解析可选argv（None读取命令行）并从已有CSV写两张图，返回None。

    输出限Codes/results；参数/越界由argparse以SystemExit报告，CSV/I/O错误传播。
    不启动网络、不生成样例数据，遵守T3-10..12和S-26真实证据边界。
    """
    parser = argparse.ArgumentParser(description="Generate Task 3 SVGs from collected monitoring CSV")
    parser.add_argument("--results", type=Path, default=Path(__file__).resolve().parent/config.MONITORING_SETTINGS.results_directory)
    parser.add_argument("--run-id")
    options = parser.parse_args(argv)
    root = (Path(__file__).resolve().parent/config.MONITORING_SETTINGS.results_directory).resolve()
    try:
        options.results.resolve().relative_to(root)
    except ValueError:
        parser.error("results 必须位于 Codes/results 内")
    for path in generate_graphs(options.results, options.run_id):
        print(path)


if __name__ == "__main__":
    main()
