"""h7 的标准库并发 TCP 服务（T3-03，PDF p.3），不导入 Mininet/Ryu。

start_server 用 h7.popen 启动本文件并等待真实 listen 就绪行；TCPService 仅在
namespace 子进程或测试注入的 socketserver 中工作。每行一个 payload，每行回复
OK；每客户端一个线程，连接记录写 stderr，停止时关闭所有持有 socket 并等待线程。
"""

import argparse
import json
import logging
from pathlib import Path
import queue
import signal
import socket
import socketserver
import subprocess
import threading
from typing import Any, Optional

if __package__:
    from . import config
    from .traffic_generator import _stop_process, ensure_namespace, utc_now
else:
    import config
    from traffic_generator import _stop_process, ensure_namespace, utc_now


LOGGER = logging.getLogger(__name__)


class _Handler(socketserver.BaseRequestHandler):
    """每客户端线程读取有界换行帧；连接断开/超时只结束本客户端。"""

    def handle(self) -> None:
        """无参数，从框架self.request消费帧并响应，返回None，登记/清理本客户端socket。

        T3-03：按换行重组拆包/粘包，socket错误记日志并结束本连接，不伪造接收量。
        """
        service = self.server.service
        received, error, buffer = 0, "", b""
        self.request.settimeout(config.SERVER_SETTINGS.socket_timeout_s)
        with service.lock:
            service.clients.add(self.request)
        try:
            while not service.stopping.is_set():
                try:
                    data = self.request.recv(4096)
                except socket.timeout:
                    continue  # 空闲不关闭持久连接；stop 会主动唤醒/关闭这个 socket。
                if not data:
                    if buffer:
                        error = "客户端断开时存在不完整 payload"
                    break
                buffer += data
                while b"\n" in buffer:
                    frame, buffer = buffer.split(b"\n", 1)
                    if len(frame) > config.SERVER_SETTINGS.max_payload_size:
                        raise OSError("客户端 payload 超过分帧上限")
                    received += len(frame)
                    self.request.sendall(config.SERVER_SETTINGS.response)
                if len(buffer) > config.SERVER_SETTINGS.max_payload_size:
                    raise OSError("客户端 payload 超过分帧上限")
        except OSError as caught:
            error = str(caught)
        finally:
            with service.lock:
                service.clients.discard(self.request)
            LOGGER.info(json.dumps(dict(timestamp=utc_now(), client=self.client_address,
                                        payload_bytes=received, error=error), ensure_ascii=False))


class _ThreadedServer(socketserver.ThreadingTCPServer):
    """每个客户端独立处理；非 daemon 线程配合显式 shutdown/close，避免静默丢任务。"""

    allow_reuse_address = True
    daemon_threads = False
    block_on_close = True


class TCPService:
    """单个 listener 生命周期；构造不监听，start 后 server.server_address 为绑定地址。

    clients/lock 跟踪本服务 socket，停止不影响其他进程；重复 stop 安全。
    测试可注入 server_factory，不需要在 Windows 打开监听端口。
    """

    def __init__(self, bind_ip: str, port: int, server_factory: Any = _ThreadedServer) -> None:
        """保存绑定参数；非法 port 抛 ValueError；无 socket 或线程副作用。"""
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("TCP port 必须为 1..65535")
        self.bind_ip, self.port, self.factory = bind_ip, port, server_factory
        self.server = None
        self.thread = None
        self.clients = set()
        self.lock = threading.Lock()
        self.stopping = threading.Event()

    def start(self) -> "TCPService":
        """绑定/监听后启动一个 accept 线程，返回 self；绑定错误原样传播并清理。

        每客户端由 ThreadingTCPServer 启动处理线程；不能重复启动同一对象。
        """
        if self.server is not None or self.stopping.is_set():
            raise RuntimeError("TCPService 已启动或已停止")
        self.server = self.factory((self.bind_ip, self.port), _Handler)
        self.server.service = self
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1})
        try:
            self.thread.start()
        except BaseException:
            try:
                self.server.server_close()
            except BaseException:
                LOGGER.exception("accept线程启动后listener清理失败，保留原始启动异常")
            finally:
                self.server = None
                self.stopping.set()
            raise
        return self

    def stop(self) -> None:
        """无参数，先停止accept，再关闭本服务客户端并等待线程，成功返回None。

        只处理本实例资源；底层关闭错误或线程未退出的RuntimeError传播，重复stop不重复执行。
        """
        if self.stopping.is_set():
            return
        self.stopping.set()
        if self.server is None:
            return
        self.server.shutdown()
        with self.lock:
            clients = tuple(self.clients)
        for client in clients:
            try:
                client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # 已断开的客户端仍会由各自 handler finally 清理。
            client.close()
        self.server.server_close()
        self.thread.join(timeout=config.SERVER_SETTINGS.shutdown_timeout_s)
        if self.thread.is_alive():
            raise RuntimeError("TCP accept 线程未按期退出")


def start_server(h7_host: Any, port: int = config.SERVER_SETTINGS.port) -> Any:
    """在 h7 namespace 启动服务，读取 READY 后返回拥有的 Popen；错误时终止该进程。

    参数必须是 h7 Host 和合法 port；等待有界，stdout 只含就绪记录，不靠 sleep 猜测。
    返回Popen由调用方stop_server回收；非法参数抛ValueError，READY/reader/超时错误
    传播并清理进程/输出句柄，二次清理错误仅日志记录，不覆盖原异常（T3-03/T5-01）。
    """
    if h7_host.name != config.PROTECTED_SERVER_HOST or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("server 必须由 h7 Host 启动并使用合法 TCP port")
    process = h7_host.popen([config.TRAFFIC_SETTINGS.python_command, str(Path(__file__).resolve()),
                             "--port", str(port)], shell=False, stdout=subprocess.PIPE,
                            stderr=None, text=True, encoding="utf-8")
    ready = queue.Queue(maxsize=1)

    def read_ready() -> None:
        """只读取一条就绪行；失败/EOF 也传给等待方，不在子线程吞异常。"""
        try:
            ready.put(process.stdout.readline())
        except Exception as error:
            ready.put(error)

    reader = None
    reader_started = False
    try:
        # popen已成功，连reader创建/启动失败也必须回收拥有的h7进程。
        reader = threading.Thread(target=read_ready, daemon=True)
        reader.start()
        reader_started = True
        line = ready.get(timeout=config.SERVER_SETTINGS.shutdown_timeout_s)
        if isinstance(line, Exception):
            raise RuntimeError("读取服务就绪失败") from line
        message = json.loads(line)
        if message != dict(status="READY", host="h7", port=port):
            raise RuntimeError("服务未确认 listen 就绪")
        return process
    except BaseException:
        try:
            _stop_process(process)
        except BaseException:
            LOGGER.exception("服务启动后清理失败，保留原始READY/reader异常")
        finally:
            try:
                process.stdout.close()
            except BaseException:
                LOGGER.exception("服务stdout关闭失败，保留原始启动异常")
        raise
    finally:
        if reader_started:
            reader.join(timeout=config.SERVER_SETTINGS.shutdown_timeout_s)


def stop_server(server_handle: Any) -> None:
    """结束start_server返回的server_handle并finally关闭stdout，成功返回None。

    仅清理拥有的进程，可重复调用；超时/进程错误传播，不按名称杀其他服务（T5-01）。
    """
    try:
        _stop_process(server_handle)
    finally:
        if server_handle.stdout is not None:
            server_handle.stdout.close()


def main(argv: Optional[list] = None) -> None:
    """解析可选argv（None读取命令行）在h7 namespace监听，退出成功返回None。

    listen后才输出READY；SIGINT/SIGTERM触发有序停止。参数错误由argparse退出，
    namespace/绑定/线程错误传播，finally关闭服务；宿主不能误启动实验（T3-03）。
    """
    parser = argparse.ArgumentParser(description="Task 3 h7 TCP server (Mininet namespace only)")
    parser.add_argument("--port", type=int, default=config.SERVER_SETTINGS.port)
    options = parser.parse_args(argv)
    ensure_namespace(config.PROTECTED_SERVER_HOST)
    service = TCPService(config.host_ip(config.PROTECTED_SERVER_HOST), options.port)
    stopped = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    logging.basicConfig(level=logging.INFO)
    try:
        service.start()
        print(json.dumps(dict(status="READY", host="h7", port=options.port)), flush=True)
        stopped.wait()
    finally:
        service.stop()


if __name__ == "__main__":
    main()
