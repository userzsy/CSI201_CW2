"""Test the Task 3 TCP service with in-memory clients and a fake listener, without opening ports.
RTM: T3-03/04 and T5-01; protocol/thread and mocked process cleanup do not prove real h7
reachability.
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
    """Represent the accept lifecycle with an Event; test client handlers separately without
    sockets.
    """

    def __init__(self, address: tuple, handler: type) -> None:
        """Store binding arguments and create an in-memory stop event."""
        self.server_address, self.handler = address, handler
        self.done = threading.Event()
        self.closed = False

    def serve_forever(self, poll_interval: float) -> None:
        """Wait for shutdown in the test thread without accept or network I/O."""
        self.done.wait()

    def shutdown(self) -> None:
        """Wake this listener test thread."""
        self.done.set()

    def server_close(self) -> None:
        """Record resource release for lifecycle assertions."""
        self.closed = True


class ServerTests(unittest.TestCase):
    """Check protocol, concurrency and cleanup with socket doubles without claiming native
    service reachability.
    """

    def service(self) -> server.TCPService:
        """Create a testable lifecycle without calling the real socketserver factory."""
        return server.TCPService('10.0.3.40',5001,FakeListener)

    def handle(self, service: server.TCPService, chunks: list) -> Mock:
        """Invoke the real handler directly with fixture-driven recv."""
        client = Mock()
        client.recv.side_effect = chunks
        handler = server._Handler.__new__(server._Handler)
        handler.request, handler.server, handler.client_address = client,SimpleNamespace(service=service),('10.0.1.11',12345)
        handler.handle()
        return client

    def test_start_and_idempotent_stop(self) -> None:
        """Return an established listener from start and support repeated stop after ending
        accept.
        """
        service = self.service()
        self.assertIs(service.start(),service)
        self.assertEqual(service.server.server_address,('10.0.3.40',5001))
        service.stop()
        service.stop()
        self.assertFalse(service.thread.is_alive())
        self.assertTrue(service.server.closed)

    def test_invalid_port_and_repeated_start(self) -> None:
        """Reject invalid ports, repeated starts and reuse after stop before listening."""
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
        """Report bind/thread startup failures and close owned resources without leaving
        background threads.
        """
        with self.assertRaises(OSError):
            server.TCPService('10.0.3.40',5001,Mock(side_effect=OSError('bind failed'))).start()
        listener = FakeListener(('10.0.3.40',5001),server._Handler)
        service = server.TCPService('10.0.3.40',5001,Mock(return_value=listener))
        with patch.object(server.threading.Thread,'start',side_effect=RuntimeError('start failed')), self.assertRaises(RuntimeError):
            service.start()
        self.assertTrue(listener.closed)
        service.stop()

    def test_payload_framing_and_response(self) -> None:
        """Frame fragmented or coalesced TCP data by newline and return one OK response per
        message.
        """
        service = self.service()
        with self.assertLogs(server.LOGGER,level='INFO') as logs:
            client = self.handle(service,[b'ab',b'c\nx\ny',b'z\n',b''])
        self.assertEqual(client.sendall.call_args_list,[unittest.mock.call(b'OK\n')]*3)
        self.assertIn('"payload_bytes": 6','\n'.join(logs.output))
        self.assertEqual(service.clients,set())

    def test_accept_thread_error_survives_listener_cleanup_failure(self) -> None:
        """Check T3-03: preserve the accept-thread startup error and record a secondary
        listener-close failure.
        """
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
        """Keep a slow persistent client alive across socket timeouts for later messages."""
        client = self.handle(self.service(),[socket.timeout(),b'x\n',b''])
        client.sendall.assert_called_once_with(b'OK\n')

    def test_sequential_clients_are_independent(self) -> None:
        """Keep sequential clients independent of previous connection state."""
        service = self.service()
        for _ in range(4):
            client = self.handle(service,[b'payload\n',b''])
            client.sendall.assert_called_once_with(b'OK\n')
        self.assertEqual(service.clients,set())

    def test_concurrent_client_handlers(self) -> None:
        """Call real handlers concurrently to check locking and cleanup without real network
        scheduling.
        """
        service, clients, errors = self.service(),[],[]
        def worker() -> None:
            """Run one in-memory client and collect thread exceptions for the main assertion."""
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
        """End only the affected client on disconnect, socket error or oversized frames and
        retain explanatory logs.
        """
        for chunks in ([b'partial',b''],[OSError('reset')],[b'x'*65537]):
            service = self.service()
            with self.subTest(chunks=str(chunks)[:30]), self.assertLogs(server.LOGGER,level='INFO') as logs:
                self.handle(service,chunks)
            self.assertIn('"error":','\n'.join(logs.output))
            self.assertEqual(service.clients,set())

    def test_shutdown_closes_owned_active_clients(self) -> None:
        """Close only active clients registered to this listener without global socket/process
        cleanup.
        """
        service, first, disconnected = self.service().start(),Mock(),Mock()
        disconnected.shutdown.side_effect = OSError('already closed')
        service.clients.update([first,disconnected])
        service.stop()
        first.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        first.close.assert_called_once()
        disconnected.close.assert_called_once()

    def test_host_namespace_start_waits_for_ready(self) -> None:
        """Wait for h7 worker READY emitted after listen rather than guessing readiness from
        sleep.
        """
        process = Mock(stdout=io.StringIO(json.dumps(dict(status='READY',host='h7',port=5001))+'\n'))
        host = SimpleNamespace(name='h7',popen=Mock(return_value=process))
        self.assertIs(server.start_server(host),process)
        call = host.popen.call_args
        self.assertIsInstance(call.args[0],list)
        self.assertFalse(call.kwargs['shell'])
        self.assertEqual(call.args[0][-2:],['--port','5001'])

    def test_bad_host_and_readiness_failure_cleanup(self) -> None:
        """Reject an invalid Host before launch and reap owned children on EOF or invalid READY."""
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
        """Escalate from terminate to kill only when the supplied service process fails to exit."""
        process = Mock(stdout=io.StringIO())
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired('server',3),0]
        server.stop_server(process)
        process.terminate.assert_called_once()
        process.kill.assert_called_once()
        self.assertTrue(process.stdout.closed)

    def test_ready_thread_start_failure_still_reaps_owned_process(self) -> None:
        """Check T3-03/T5-01: reap the launched h7 service and close stdout when the READY reader
        cannot start.
        """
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
        """Check T3-03: preserve invalid READY as the primary error despite termination failure
        and close stdout.
        """
        process = Mock(stdout=io.StringIO('not-json'))
        host = SimpleNamespace(name='h7',popen=Mock(return_value=process))
        with patch.object(server,'_stop_process',side_effect=OSError('fixture cleanup failed')), \
                self.assertLogs(server.LOGGER,level='ERROR'), self.assertRaises(json.JSONDecodeError):
            server.start_server(host)
        self.assertTrue(process.stdout.closed)

    def test_stop_closes_stdout_when_process_cleanup_raises(self) -> None:
        """Check T3-03/T5-01: close owned output handles and propagate process cleanup errors."""
        process = Mock(stdout=io.StringIO())
        failure = OSError('fixture stop failed')
        with patch.object(server,'_stop_process',side_effect=failure), self.assertRaises(OSError) as caught:
            server.stop_server(process)
        self.assertIs(caught.exception,failure)
        self.assertTrue(process.stdout.closed)
