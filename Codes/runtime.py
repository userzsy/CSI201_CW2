"""Coordinate Task 5 processes with isolated runs, atomic state and single-writer journals/CSV.

controller and experiment share monotonic_ns in the same Ubuntu boot/time namespace; UTC is
display-only. Importing or constructing RuntimeContext starts no process, file or network
connection.
"""

import csv
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Optional
import uuid

if __package__:
    from . import config
else:
    import config


def utc_now() -> str:
    """Return UTC ISO 8601 display text; never use this wall-clock string for experiment
    durations.
    """
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write_json(path: Path, value: dict) -> None:
    """Atomically write value to path using a same-directory temporary file and os.replace;
    return None.

    The parent must exist. Serialization/I/O errors propagate and the owned temporary file is
    cleaned up. Cross-file transactions and power-loss durability are not promised.
    """
    path = Path(path)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, sort_keys=True, allow_nan=False)
            stream.write("\n")
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def read_json(path: Path) -> Optional[dict]:
    """Read a complete atomic JSON object from path; return None only if it is not yet present.

    Perform no writes. Malformed/non-object data raises ValueError; other I/O errors
    propagate. Corrupt state must not establish readiness (T5-01).
    """
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    if not isinstance(value, dict):
        raise ValueError("runtime JSON 必须为对象")
    return value


def read_events(path: Path, run_id: str) -> list:
    """Return complete JSONL events belonging to run_id, or an empty list if path is absent.

    Defer an unfinished trailing line while its writer appends. Malformed complete lines,
    mixed run IDs or wrong producers raise ValueError; other I/O errors propagate.
    """
    try:
        content = Path(path).read_bytes()
    except FileNotFoundError:
        return []
    result = []
    for line in content.splitlines(keepends=True):
        if not line.endswith(b"\n"):
            break
        event = json.loads(line.decode("utf-8"))
        if (not isinstance(event, dict) or event.get("schema_version") != 1 or event.get("run_id") != run_id
                or type(event.get("monotonic_ns")) is not int or event["monotonic_ns"] < 0
                or not isinstance(event.get("type"), str) or not isinstance(event.get("data"), dict)):
            raise ValueError("runtime event schema/run/clock 不匹配")
        expected_producer = Path(path).name[:-len("_events.jsonl")]
        if Path(path).name.endswith("_events.jsonl") and event.get("producer") != expected_producer:
            raise ValueError("runtime journal writer 不匹配")
        result.append(event)
    return result


def append_csv(path: Path, columns: tuple, rows: list) -> None:
    """Append rows with exact columns to UTF-8 CSV; create parents/header as needed and return
    None.

    Invalid header/schema/incomplete tail raises ValueError; I/O errors propagate. Keep None
    empty rather than zero. The caller must isolate writers; this function does not provide
    concurrent cross-process append safety.
    """
    path = Path(path)
    present = path.exists() and path.stat().st_size > 0
    if present:
        with path.open(encoding="utf-8", newline="") as stream:
            if next(csv.reader(stream)) != list(columns):
                raise ValueError(f"CSV header 不匹配: {path.name}")
        with path.open("rb") as stream:
            stream.seek(-1, 2)
            if stream.read(1) != b"\n":
                raise ValueError(f"CSV 尾行不完整: {path.name}")
    if any(set(row) != set(columns) for row in rows):
        raise ValueError("CSV row schema 不匹配")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        if not present:
            writer.writeheader()
        writer.writerows(rows)


def parse_listener_table(text: str, socket_inodes: Optional[set] = None) -> bool:
    """Parse Linux /proc/net/tcp text for the configured IPv4 LISTEN endpoint without I/O.

    Optional socket_inodes limits ownership to the selected process. Invalid numeric fields
    raise ValueError.
    """
    address = int.from_bytes(IPv4Address(config.NETWORK_CONFIG.controller.ip).packed, sys.byteorder)
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        host, port = fields[1].split(":")
        if (fields[3] == "0A" and int(port, 16) == config.NETWORK_CONFIG.controller.port
                and int(host, 16) in (0, address) and (socket_inodes is None or fields[9] in socket_inodes)):
            return True
    return False


def listener_is_ready(pid: Optional[int] = None) -> bool:
    """Read Linux proc state without probe packets, optionally requiring listener ownership by
    pid.

    Return False if unreadable or not listening. Process existence or Ryu log messages alone
    do not establish an actual listener.
    """
    try:
        inodes = None
        if pid is not None:
            inodes = set()
            for descriptor in (Path("/proc") / str(pid) / "fd").iterdir():
                try:
                    target = os.readlink(descriptor)
                except OSError:
                    continue
                if target.startswith("socket:[") and target.endswith("]"):
                    inodes.add(target[8:-1])
        return parse_listener_table(Path("/proc/net/tcp").read_text(encoding="ascii"), inodes)
    except OSError:
        return False


@dataclass
class RuntimeContext:
    """Own one run's files/configuration; each producer writes its own journal and run_id
    prevents cross-run mixing.
    """

    run_id: str
    directory: Path
    settings: config.ExperimentConfig = config.EXPERIMENT_SETTINGS
    producer: str = "experiment"
    evaluation_id: str = ""
    _sequence: int = field(default=0, init=False)

    @classmethod
    def from_environment(cls) -> Optional["RuntimeContext"]:
        """Return this run's RuntimeContext from the Ryu environment/manifest, or None in manual
        mode.

        Take no arguments. Both keys absent returns None; invalid run/path/schema raises
        ValueError and read errors propagate. Read only: do not start resources or publish
        state, preserving manual controller behavior (T5-01/09).
        """
        run_id, directory = os.environ.get("NETGUARDIAN_RUN_ID"), os.environ.get("NETGUARDIAN_RUN_DIR")
        if run_id is None and directory is None:
            return None
        if not run_id or not directory:
            raise ValueError("runtime 环境必须同时包含 run ID/directory")
        path = Path(directory).resolve()
        root = (Path(__file__).resolve().parent / config.MONITORING_SETTINGS.results_directory).resolve()
        try:
            path.relative_to(root)
        except ValueError as error:
            raise ValueError("runtime directory 必须位于 Codes/results") from error
        manifest = read_json(path / "run_manifest.json")
        if manifest is None or manifest.get("run_id") != run_id or manifest.get("schema_version") != 1:
            raise ValueError("runtime manifest/run 不匹配")
        return cls(run_id, path, config.ExperimentConfig(**manifest["settings"]), "controller", manifest["evaluation_id"])

    def emit(self, kind: str, data: dict, event_id: Optional[str] = None,
             monotonic_ns: Optional[int] = None) -> dict:
        """Append kind/data/event_id to this producer's journal and return the recorded event
        dict.

        Capture integer monotonic time if monotonic_ns is omitted. Write one complete UTF-8
        line; serialization/I/O errors propagate.
        """
        self._sequence += 1
        event = dict(schema_version=1, run_id=self.run_id, producer=self.producer,
                     sequence=self._sequence, type=kind, event_id=event_id, timestamp=utc_now(),
                     monotonic_ns=time.monotonic_ns() if monotonic_ns is None else monotonic_ns, data=data)
        with (self.directory / (self.producer + "_events.jsonl")).open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n")
        return event

    def status(self, data: dict) -> None:
        """Atomically publish data with PID/run/UTC/ns; return None and propagate
        serialization/I/O errors.

        Only the controller calls this method; experiment must not publish controller
        readiness.
        """
        write_json(self.directory / "controller_status.json", dict(data, schema_version=1,
                   run_id=self.run_id, pid=os.getpid(), timestamp=utc_now(), monotonic_ns=time.monotonic_ns()))

    def manifest(self) -> None:
        """Write actual settings to an already-created fresh run directory; return None or
        propagate I/O errors.

        The runner writes this manifest, not a complete environment or any credentials.
        """
        write_json(self.directory / "run_manifest.json", dict(schema_version=1, run_id=self.run_id,
                   evaluation_id=self.evaluation_id, settings=asdict(self.settings), timestamp=utc_now()))

    def request_stop_monitoring(self) -> str:
        """Atomically request this run's STOP_MONITORING and return its command ID for ACK
        correlation.

        Do not kill the controller here. Control-file I/O errors propagate while the outer
        owner continues remaining cleanup steps.
        """
        command_id = str(uuid.uuid4())
        write_json(self.directory / "control.json", dict(schema_version=1, run_id=self.run_id,
                   command="STOP_MONITORING", command_id=command_id, monotonic_ns=time.monotonic_ns()))
        return command_id
