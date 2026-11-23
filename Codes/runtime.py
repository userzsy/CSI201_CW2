"""Task 5 标准库跨进程协调：独占 run、原子状态、单写者 JSONL 与安全 CSV 追加。

controller 与 experiment 共享同一 Ubuntu/boot/time namespace 的 monotonic_ns；
UTC 仅供阅读。模块导入/RuntimeContext 构造不启动进程、不创建文件或网络连接。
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
    """返回 UTC ISO 8601；禁止用此墙钟字符串计算实验耗时。"""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write_json(path: Path, value: dict) -> None:
    """将 value 原子写入已有父目录的 path，返回 None；同目录临时文件+os.replace。

    序列化/I/O 错误传播并清理自己的临时文件；不承诺跨文件事务或断电持久性。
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
    """从path只读完整原子JSON并返回dict，文件尚未出现返回None，无写入副作用。

    损坏/非对象数据抛ValueError，其他I/O错误传播，不把坏状态当作就绪（T5-01）。
    """
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    if not isinstance(value, dict):
        raise ValueError("runtime JSON 必须为对象")
    return value


def read_events(path: Path, run_id: str) -> list:
    """读取 path 内属于 run_id 的完整 JSONL，返回事件列表，文件不存在返回空列表。

    正在写入的末尾半行暂不接纳；完整坏行/混 run/错误 writer 抛 ValueError，其他 I/O 传播。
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
    """按 columns 将 rows 追加到 path，创建父目录/必要header，返回 None。

    单 writer UTF-8；header/完整尾行/schema 不符抛 ValueError，I/O 错误传播。
    None 保留空值，不代入零；调用方负责隔离并发写者。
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
    """纯解析 Linux /proc/net/tcp 的 text，返回配置IPv4端点是否处于 LISTEN。

    socket_inodes 可限制本进程所有权；不读文件，非法数字格式抛 ValueError。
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
    """读取 Linux proc 而非发探测包；指定 pid 时确认 listener 是该进程所拥有。

    不可读取/没有 LISTEN 返回 False；不会把进程存在或 Ryu 日志文字当作监听证明。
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
    """一个 run 的文件/配置归属；producer 只写自己的 journal，run_id 防跨运行混用。"""

    run_id: str
    directory: Path
    settings: config.ExperimentConfig = config.EXPERIMENT_SETTINGS
    producer: str = "experiment"
    evaluation_id: str = ""
    _sequence: int = field(default=0, init=False)

    @classmethod
    def from_environment(cls) -> Optional["RuntimeContext"]:
        """无参数，从Ryu子进程环境/已有manifest返回本run的RuntimeContext或None。

        两个环境键均缺失时返回None；run/路径/schema非法抛ValueError，读取错误传播。
        只读文件，不启动资源或写状态；保留原手动控制器行为（T5-01/09）。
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
        """将 kind/data/event_id 追加到本 producer journal，返回实际事件 dict。

        未给 monotonic_ns 时捕获整数时钟；写UTF-8完整行，序列化/I/O 错误传播。
        """
        self._sequence += 1
        event = dict(schema_version=1, run_id=self.run_id, producer=self.producer,
                     sequence=self._sequence, type=kind, event_id=event_id, timestamp=utc_now(),
                     monotonic_ns=time.monotonic_ns() if monotonic_ns is None else monotonic_ns, data=data)
        with (self.directory / (self.producer + "_events.jsonl")).open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n")
        return event

    def status(self, data: dict) -> None:
        """将 data 加上 PID/run/UTC/ns 原子发布，返回 None；序列化/I/O 错误传播。

        仅 controller 调用；experiment 不代写 controller ready。
        """
        write_json(self.directory / "controller_status.json", dict(data, schema_version=1,
                   run_id=self.run_id, pid=os.getpid(), timestamp=utc_now(), monotonic_ns=time.monotonic_ns()))

    def manifest(self) -> None:
        """runner 在 fresh run 目录写本实例实际配置，返回 None，I/O 错误传播。

        不复制整个环境或任何凭据；目录必须已由拥有者创建。
        """
        write_json(self.directory / "run_manifest.json", dict(schema_version=1, run_id=self.run_id,
                   evaluation_id=self.evaluation_id, settings=asdict(self.settings), timestamp=utc_now()))

    def request_stop_monitoring(self) -> str:
        """runner 原子写本 run STOP_MONITORING，返回命令 ID 供等待 ACK。

        不直接杀控制器；创建控制文件的 I/O 错误传播，由外层继续其余清理。
        """
        command_id = str(uuid.uuid4())
        write_json(self.directory / "control.json", dict(schema_version=1, run_id=self.run_id,
                   command="STOP_MONITORING", command_id=command_id, monotonic_ns=time.monotonic_ns()))
        return command_id
