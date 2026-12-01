"""Serve concurrent line-framed TCP on h7 using the standard library (T3-03, PDF p.3).

No Mininet/Ryu imports are needed. start_server uses h7.popen and waits for actual listen
readiness. TCPService runs in that namespace or an injected test server. Each payload line
receives OK; clients use separate threads, log to stderr, and their owned sockets/threads are
closed/joined on stop.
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
    """Read bounded newline frames in each client thread; client failure affects only that
    connection.
    """

    def handle(self) -> None:
        """Consume/respond to self.request frames and track/clean the client socket; return None.

        Take no arguments. Reassemble split/coalesced stream data by newline. Log socket
        errors and end the connection without fabricating received-byte counts (T3-03).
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
                    continue  # Keep idle persistent connections open; stop explicitly wakes/closes the socket.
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
    """Use independent non-daemon client threads with explicit shutdown/close so unfinished work
    is not silently discarded.
    """

    allow_reuse_address = True
    daemon_threads = False
    block_on_close = True


class TCPService:
    """Own one listener lifecycle; construction does not listen, start binds
    server.server_address.

    clients/lock track this service's sockets. Stop affects no unrelated process and is
    idempotent. Tests may inject server_factory without opening a Windows listener.
    """

    def __init__(self, bind_ip: str, port: int, server_factory: Any = _ThreadedServer) -> None:
        """Store binding settings; invalid port raises ValueError without socket or thread side
        effects.
        """
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("TCP port 必须为 1..65535")
        self.bind_ip, self.port, self.factory = bind_ip, port, server_factory
        self.server = None
        self.thread = None
        self.clients = set()
        self.lock = threading.Lock()
        self.stopping = threading.Event()

    def start(self) -> "TCPService":
        """Bind/listen, start one accept thread and return self; propagate binding errors with
        cleanup.

        ThreadingTCPServer starts per-client handlers. An instance cannot be started twice.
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
        """Stop accepts, close owned clients and join threads; take no arguments and return None
        on success.

        Repeated calls do not repeat cleanup. Underlying close errors or RuntimeError for an
        unjoined accept thread propagate; no unrelated resources are affected.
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
                pass  # Each handler's finally block still cleans clients that already disconnected.
            client.close()
        self.server.server_close()
        self.thread.join(timeout=config.SERVER_SETTINGS.shutdown_timeout_s)
        if self.thread.is_alive():
            raise RuntimeError("TCP accept 线程未按期退出")


def start_server(h7_host: Any, port: int = config.SERVER_SETTINGS.port) -> Any:
    """Start h7's namespace service and return its owned Popen only after a READY record.

    Require h7 Host and a valid port. Readiness waits are bounded; stdout contains the
    readiness record, not a guessed sleep. The caller must pass the handle to stop_server.
    Invalid parameters raise ValueError. READY/reader/timeout failures propagate after
    process/pipe cleanup; secondary cleanup errors are logged without replacing the primary
    exception (T3-03/T5-01).
    """
    if h7_host.name != config.PROTECTED_SERVER_HOST or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("server 必须由 h7 Host 启动并使用合法 TCP port")
    process = h7_host.popen([config.TRAFFIC_SETTINGS.python_command, str(Path(__file__).resolve()),
                             "--port", str(port)], shell=False, stdout=subprocess.PIPE,
                            stderr=None, text=True, encoding="utf-8")
    ready = queue.Queue(maxsize=1)

    def read_ready() -> None:
        """Read one readiness line and deliver errors/EOF to the waiting owner instead of hiding
        reader-thread failures.
        """
        try:
            ready.put(process.stdout.readline())
        except Exception as error:
            ready.put(error)

    reader = None
    reader_started = False
    try:
        # popen already succeeded, so reader creation/startup failures must also reclaim h7's process.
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
    """Stop the owned server_handle and close stdout in finally; return None on success.

    Only handles returned by start_server are owned. Repeat calls are safe; timeout/ process
    errors propagate. Do not kill other services by name (T5-01).
    """
    try:
        _stop_process(server_handle)
    finally:
        if server_handle.stdout is not None:
            server_handle.stdout.close()


def main(argv: Optional[list] = None) -> None:
    """Parse optional argv and listen in h7's namespace; return None on successful shutdown.

    None reads command-line arguments. Emit READY only after listening. SIGINT/SIGTERM request
    orderly stop. argparse reports parameter errors; namespace/bind/thread errors propagate
    and finally closes the service. The namespace guard prevents accidental host execution
    (T3-03).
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
