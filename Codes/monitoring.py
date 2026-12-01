"""Collect Task 3 statistics and produce CSV/SVG using the standard library (PDF pp.3-4,
T3-06..12).

controller.py owns Ryu handlers/polling; this module correlates multipart replies by
DPID/kind/XID. Keep the required roster separate from online switches (F-06). Incomplete
replies are not zero. Flow counters are cumulative snapshots; volume uses only host-facing
RX-byte deltas, avoiding repeated inter-switch observations. Import/construction writes
nothing; only record_csv/generate_graphs write files. This module implements no IDS.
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
    """Aggregate switch-local non-table-miss counts only for a complete configured roster.

    Return completeness, per-switch counts and network total. Duplicate/invalid complete rows
    raise ValueError; missing counts are not zero. Task 5 and graphs share this aggregation
    without deduplicating actual entries by logical TCP tuple.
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
    """Return UTC display time; counter deltas use the same process's monotonic clock."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _duration(record: Any) -> float:
    """Convert OpenFlow seconds/nanoseconds to seconds; reject negative/invalid components with
    ValueError.
    """
    seconds, nanos = record.duration_sec, record.duration_nsec
    if type(seconds) is not int or type(nanos) is not int or seconds < 0 or not 0 <= nanos < 1_000_000_000:
        raise ValueError("无效 OpenFlow duration")
    return seconds + nanos / 1_000_000_000


def _counter(value: int) -> Optional[int]:
    """Return None for unsupported all-ones OpenFlow counters; otherwise require a valid uint64."""
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("无效 OpenFlow counter")
    return None if value == 0xFFFFFFFFFFFFFFFF else value


def host_ports() -> dict:
    """Return {DPID int: host-facing port set} from configured links, without state or I/O.

    Only these access ports contribute to traffic-volume graphs; exclude inter-switch links
    that would repeat observations (T3-07/12).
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
    """Track one DPID/kind/request's multipart state; complete stays False until the final part."""

    xid: int
    records: list = field(default_factory=list)
    complete: bool = False
    sample_time: float = 0.0


class Monitor:
    """Own one polling interval at a time so deadline-expired replies cannot enter the next
    interval.

    required/selected come from complete configuration; connected is the online subset.
    previous holds consecutive port samples, not network-wide volume. Disconnection, missing
    replies/ports and counter resets break comparability.
    """

    def __init__(self, settings: config.MonitoringSettings = config.MONITORING_SETTINGS,
                 run_id: Optional[str] = None) -> None:
        """Validate intervals and initialize memory; invalid settings raise ValueError without
        Ryu/file I/O.
        """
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
        """Begin a full-roster interval from connected_dpids and optional monotonic now; return
        None.

        An active prior interval raises RuntimeError. Update deadlines/reply memory only,
        without requests or disk writes. Offline switches remain required (T3-06/08).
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
        """Register dpid/kind(flow or port)/xid before sending; return None and update memory
        only.

        Inactive/offline/invalid/duplicate requests raise ValueError, preventing multipart
        replies from being mixed across requests (T3-06/07).
        """
        if not self.active or dpid not in self.connected or kind not in ("flow", "port"):
            raise ValueError("request 不属于当前在线周期")
        key = (dpid, kind)
        if key in self.replies:
            raise ValueError("同周期重复 request")
        self.replies[key] = _Reply(xid)

    def receive(self, dpid: int, kind: str, xid: int, records: Any, more: bool,
                now: Optional[float] = None) -> bool:
        """Assemble matching multipart replies; return False for late, duplicate or wrong-XID
        data.

        dpid/kind/xid identify the request, records holds this part, more indicates another
        part, and optional now uses monotonic seconds. Only the final part sets complete. Do
        not write CSV, send requests or make detection decisions here.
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
        """Invalidate dpid port baselines and mark this interval disconnected; return None.

        Update memory only. Never derive deltas across gaps or call a missing-switch snapshot
        complete (T3-08/12).
        """
        self.previous = {key: value for key, value in self.previous.items() if key[0] != dpid}
        if self.active:
            self.disconnected.add(dpid)

    def _flows(self, records: list, identity: dict) -> list:
        """Normalize complete flow replies, assign stable entry IDs and identify table-miss by
        its three role conditions.
        """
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
        """Retain raw port counters and derive byte deltas only across consecutive increasing
        samples.

        First/reset/missing samples are not zero. A decreasing port duration or any supported
        counter also resets the baseline.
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
        # Discard baselines for currently missing ports; do not turn cross-gap totals into one-interval deltas.
        self.previous = {key: value for key, value in self.previous.items() if key[0] != dpid}
        self.previous.update(current)
        return rows

    def finalize(self, now: Optional[float] = None, timestamp: Optional[str] = None) -> dict:
        """Finalize flow/port/interval rows at the deadline, retaining explicit missing-switch
        states.

        Return rows keyed by CSV filename. No active interval raises RuntimeError; calling
        before deadline raises ValueError. Optional now uses monotonic seconds and timestamp
        is UTC display text. Malformed complete replies become INVALID and clear port
        baselines; unfinished multipart data never appears complete. Mutate interval/port
        memory only; record_csv owns file output (T3-08/09).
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
    """Append UTF-8 CSV through one writer after validating every header and complete tail.

    directory may be temporary in tests; production uses Codes/results. snapshots maps
    filenames to finalize rows. Create directories and append actual records; return None.
    Schema errors raise ValueError and I/O errors propagate without silent repair. There is no
    cross-process lock or three-file transaction: preserve the single controller writer and
    report disk failures (T3-09).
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
    """Draw standard-library SVG lines from CSV-derived data: None breaks paths, real zeros
    remain and labels are escaped.
    """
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
    """Generate two SVGs from actual monitoring_intervals.csv; require a run choice for mixed
    runs.

    directory holds CSV and optional run_id selects its data. Return a tuple of output Paths.
    Empty/missing input and I/O errors propagate; schema/run/duplicate/invalid data raises
    ValueError. Active points require all three switches. Volume retains separate host-ingress
    Mbps series, leaving missing/first/reset samples as gaps rather than zero or unique
    end-to-end payload. Write only the two SVGs (T3-10..12).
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
    """Parse optional argv and generate two SVGs from existing CSV; return None.

    None reads the command line. Outputs must stay inside Codes/results; argparse reports
    invalid/out-of-scope parameters. CSV/I/O errors propagate. Start no network and generate
    no substitute data (T3-10..12, S-26).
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
