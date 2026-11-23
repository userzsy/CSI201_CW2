"""Task 3 TCP 服务测试：使用内存客户端与假 listener，不打开真实监听端口。

RTM：T3-03/04及T5-01；内存协议/线程与mock进程清理，不证明真实h7可达。
"""

import io
import json
import socket
import subprocess
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from Codes import tcp_server as server


class FakeListener:
    """用 Event 表示 accept 生命周期，不创建 socket；客户端 handler 单独验证。"""

    def __init__(self, address: tuple, handler: type) -> None:
        """保存绑定参数，创建内存停止事件。"""
        self.server_address, self.handler = address, handler
        self.done = threading.Event()
        self.closed = False

    def serve_forever(self, poll_interval: float) -> None:
        """测试线程等待 shutdown，不执行 accept 或网络 I/O。"""
        self.done.wait()

    def shutdown(self) -> None:
        """唤醒本 listener 的测试线程。"""
        self.done.set()

    def server_close(self) -> None:
        """记录资源释放，供生命周期断言。"""
        self.closed = True


class ServerTests(unittest.TestCase):
    """用假 socket 检查协议、并发与清理，不能据此宣称 Ubuntu 服务可达。"""

    def service(self) -> server.TCPService:
        """建立可测试生命周期；不调用真实 socketserver 工厂。"""
        return server.TCPService('10.0.3.40',5001,FakeListener)

    def handle(self, service: server.TCPService, chunks: list) -> Mock:
        """直接调用实际 handler，recv 完全由内存夹具驱动。"""
        client = Mock()
        client.recv.side_effect = chunks
        handler = server._Handler.__new__(server._Handler)
        handler.request, handler.server, handler.client_address = client,SimpleNamespace(service=service),('10.0.1.11',12345)
        handler.handle()
        return client

    def test_start_and_idempotent_stop(self) -> None:
        """start 返回已建立 listener 的对象，stop 结束 accept 并可重复调用。"""
        service = self.service()
        self.assertIs(service.start(),service)
        self.assertEqual(service.server.server_address,('10.0.3.40',5001))
        service.stop()
        service.stop()
        self.assertFalse(service.thread.is_alive())
        self.assertTrue(service.server.closed)

    def test_invalid_port_and_repeated_start(self) -> None:
        """非法端口在监听前失败，同一对象不能重复启动或停止后重用。"""
        for port in (0,65536,True):
            with self.assertRaises(ValueError):
                server.TCPService('10.0.3.40',port,FakeListener)
        service = self.service().start()
        try:
            with self.assertRaises(RuntimeError):
                service.start()
        finally:
            service.stop()
        with self.assertRaises(RuntimeError):
            service.start()

    def test_listener_and_thread_start_failures(self) -> None:
        """绑定/线程启动失败向调用方报告并关闭拥有资源，不遗留后台线程。"""
        with self.assertRaises(OSError):
            server.TCPService('10.0.3.40',5001,Mock(side_effect=OSError('bind failed'))).start()
        listener = FakeListener(('10.0.3.40',5001),server._Handler)
        service = server.TCPService('10.0.3.40',5001,Mock(return_value=listener))
        with patch.object(server.threading.Thread,'start',side_effect=RuntimeError('start failed')), self.assertRaises(RuntimeError):
            service.start()
        self.assertTrue(listener.closed)
        service.stop()

    def test_payload_framing_and_response(self) -> None:
        """TCP 的拆包/粘包都按换行分帧，一条消息一条 OK 响应。"""
        service = self.service()
        with self.assertLogs(server.LOGGER,level='INFO') as logs:
            client = self.handle(service,[b'ab',b'c\nx\ny',b'z\n',b''])
        self.assertEqual(client.sendall.call_args_list,[unittest.mock.call(b'OK\n')]*3)
        self.assertIn('"payload_bytes": 6','\n'.join(logs.output))
        self.assertEqual(service.clients,set())

    def test_accept_thread_error_survives_listener_cleanup_failure(self) -> None:
        """T3-03：accept线程启动与listener关闭同时失败，保留原始启动异常并记录清理错误。"""
        listener = FakeListener(('10.0.3.40',5001),server._Handler)
        listener.server_close = Mock(side_effect=OSError('fixture listener cleanup failed'))
        service = server.TCPService('10.0.3.40',5001,Mock(return_value=listener))
        failure = RuntimeError('fixture accept thread start failed')
        with patch.object(server.threading.Thread,'start',side_effect=failure), \
                self.assertLogs(server.LOGGER,level='ERROR'), self.assertRaises(RuntimeError) as caught:
            service.start()
        self.assertIs(caught.exception,failure)
        self.assertTrue(service.stopping.is_set())

    def test_idle_timeout_preserves_persistent_client(self) -> None:
        """低速持久连接空闲时继续等待，socket timeout 不破坏下一次消息。"""
        client = self.handle(self.service(),[socket.timeout(),b'x\n',b''])
        client.sendall.assert_called_once_with(b'OK\n')

    def test_sequential_clients_are_independent(self) -> None:
        """多个顺序连接均能得到响应，旧客户端状态不会污染新客户端。"""
        service = self.service()
        for _ in range(4):
            client = self.handle(service,[b'payload\n',b''])
            client.sendall.assert_called_once_with(b'OK\n')
        self.assertEqual(service.clients,set())

    def test_concurrent_client_handlers(self) -> None:
        """并行调用真实 handler 检查锁与客户端清理，不依赖实际网络调度。"""
        service, clients, errors = self.service(),[],[]
        def worker() -> None:
            """运行一项内存客户端，线程异常收集后由主测试断言。"""
            try:
                clients.append(self.handle(service,[b'x\n',b'']))
            except BaseException as error:
                errors.append(error)
        threads = [threading.Thread(target=worker) for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=2)
        self.assertEqual(errors,[])
        self.assertEqual(len(clients),5)
        self.assertEqual(service.clients,set())
        self.assertTrue(all(not t.is_alive() for t in threads))

    def test_disconnect_socket_error_and_oversize_logged(self) -> None:
        """客户端断开/错误/过长帧只结束本客户端，保留可解释连接日志。"""
        for chunks in ([b'partial',b''],[OSError('reset')],[b'x'*65537]):
            service = self.service()
            with self.subTest(chunks=str(chunks)[:30]), self.assertLogs(server.LOGGER,level='INFO') as logs:
                self.handle(service,chunks)
            self.assertIn('"error":','\n'.join(logs.output))
            self.assertEqual(service.clients,set())

    def test_shutdown_closes_owned_active_clients(self) -> None:
        """stop 关闭本 listener 已登记的客户端 socket，不执行全局进程/socket 清理。"""
        service, first, disconnected = self.service().start(),Mock(),Mock()
        disconnected.shutdown.side_effect = OSError('already closed')
        service.clients.update([first,disconnected])
        service.stop()
        first.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        first.close.assert_called_once()
        disconnected.close.assert_called_once()

    def test_host_namespace_start_waits_for_ready(self) -> None:
        """h7.popen 的 READY 来自 worker listen 之后；不是定时 sleep 猜测就绪。"""
        process = Mock(stdout=io.StringIO(json.dumps(dict(status='READY',host='h7',port=5001))+'\n'))
        host = SimpleNamespace(name='h7',popen=Mock(return_value=process))
        self.assertIs(server.start_server(host),process)
        call = host.popen.call_args
        self.assertIsInstance(call.args[0],list)
        self.assertFalse(call.kwargs['shell'])
        self.assertEqual(call.args[0][-2:],['--port','5001'])

    def test_bad_host_and_readiness_failure_cleanup(self) -> None:
        """错误 Host 在进程启动前失败，EOF/错误 READY 时清理拥有的子进程。"""
        host = SimpleNamespace(name='h1',popen=Mock())
        with self.assertRaises(ValueError):
            server.start_server(host)
        host.popen.assert_not_called()
        for value in ('',json.dumps(dict(status='READY',host='h8',port=5001))):
            process = Mock(stdout=io.StringIO(value))
            process.poll.return_value = None
            host = SimpleNamespace(name='h7',popen=Mock(return_value=process))
            with self.assertRaises((ValueError,RuntimeError)):
                server.start_server(host)
            process.terminate.assert_called_once()
            self.assertTrue(process.stdout.closed)

    def test_process_stop_bounded_and_stdout_closed(self) -> None:
        """服务 worker 对 terminate 不响应时才 kill；仅针对传入进程句柄。"""
        process = Mock(stdout=io.StringIO())
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired('server',3),0]
        server.stop_server(process)
        process.terminate.assert_called_once()
        process.kill.assert_called_once()
        self.assertTrue(process.stdout.closed)

    def test_ready_thread_start_failure_still_reaps_owned_process(self) -> None:
        """T3-03/T5-01：READY reader无法启动时，已popen的h7服务仍须终止并关闭stdout。"""
        failure = RuntimeError('fixture reader start failed')
        process = Mock(stdout=io.StringIO())
        process.poll.return_value = None
        host = SimpleNamespace(name='h7',popen=Mock(return_value=process))
        with patch.object(server.threading.Thread,'start',side_effect=failure), self.assertRaises(RuntimeError) as caught:
            server.start_server(host)
        self.assertIs(caught.exception,failure)
        process.terminate.assert_called_once()
        self.assertTrue(process.stdout.closed)

    def test_readiness_error_survives_secondary_process_cleanup_failure(self) -> None:
        """T3-03：损坏READY是原始错误，终止失败不得覆盖它，stdout仍须关闭。"""
        process = Mock(stdout=io.StringIO('not-json'))
        host = SimpleNamespace(name='h7',popen=Mock(return_value=process))
        with patch.object(server,'_stop_process',side_effect=OSError('fixture cleanup failed')), \
                self.assertLogs(server.LOGGER,level='ERROR'), self.assertRaises(json.JSONDecodeError):
            server.start_server(host)
        self.assertTrue(process.stdout.closed)

    def test_stop_closes_stdout_when_process_cleanup_raises(self) -> None:
        """T3-03/T5-01：子进程停止失败仍要关闭拥有的输出句柄，并传播清理错误。"""
        process = Mock(stdout=io.StringIO())
        failure = OSError('fixture stop failed')
        with patch.object(server,'_stop_process',side_effect=failure), self.assertRaises(OSError) as caught:
            server.stop_server(process)
        self.assertIs(caught.exception,failure)
        self.assertTrue(process.stdout.closed)
