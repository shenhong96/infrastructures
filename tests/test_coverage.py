import importlib.util, subprocess, sys, unittest, threading, time, urllib.request, urllib.error
from http.server import ThreadingHTTPServer
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ansible/roles/vpn/files/coverage"))
spec = importlib.util.spec_from_file_location("coverage_app", Path(sys.path[0]) / "coverage.py")
coverage_app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(coverage_app)

SCRIPT = Path(__file__).resolve().parent.parent / "ansible/roles/vpn/files/coverage/coverage.py"


class CoverageSelftest(unittest.TestCase):
    def test_api_key_never_in_process_arguments(self):
        canary = "test-canary-" + "x" * 20
        with patch.object(coverage_app, "_key", return_value=canary), \
             patch.object(coverage_app.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '{}\n200', '')) as run:
            self.assertEqual(coverage_app.api("sonarr", 8989, "/api/v3/series"), {})
        args, kwargs = run.call_args
        self.assertNotIn(canary, repr(args))
        self.assertIn(canary, kwargs["input"])

    def test_api_timeout_does_not_expose_subprocess_output(self):
        canary = "canary-" + "z" * 18
        failure = subprocess.TimeoutExpired(["curl", canary], 1, output=canary, stderr=canary)
        with patch.object(coverage_app, "_key", return_value=canary), \
             patch.object(coverage_app.subprocess, "run", side_effect=failure):
            with self.assertRaises(RuntimeError) as caught:
                coverage_app.api("sonarr", 8989, "/api/v3/series")
        self.assertNotIn(canary, str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__)

    def test_post_key_never_in_process_arguments(self):
        canary = "test-canary-" + "y" * 20
        with patch.object(coverage_app, "_key", return_value=canary), \
             patch.object(coverage_app.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '{}\n200', '')) as run:
            self.assertEqual(coverage_app.sonarr_post({"name": "test"}), {})
        args, kwargs = run.call_args
        self.assertNotIn(canary, repr(args))
        self.assertIn(canary, kwargs["input"])

    def test_writer_credential_fails_closed_and_compares_distinct_identity(self):
        canary = "writer-" + "x" * 25
        with patch.object(coverage_app, "config", return_value={}):
            self.assertFalse(coverage_app.writer_authorized("Bearer " + canary))
        with patch.object(coverage_app, "config", return_value={"writer_token": canary}):
            self.assertFalse(coverage_app.writer_authorized("Bearer " + canary))
        with patch.object(coverage_app, "config", return_value={"writer_token": canary, "writer_transport_verified": True}):
            self.assertFalse(coverage_app.writer_authorized(""))
            self.assertFalse(coverage_app.writer_authorized("Bearer wrong"))
            self.assertTrue(coverage_app.writer_authorized("Bearer " + canary))

    def test_busy_ordinary_route_does_not_queue_more_work(self):
        servers, entered, release = [], threading.Event(), threading.Event()
        def factory(address, handler):
            server = ThreadingHTTPServer(address, handler)
            servers.append(server)
            return server
        def held_read(path, query):
            entered.set()
            release.wait(3)
            return "ok"
        with patch("http.server.ThreadingHTTPServer", side_effect=factory), \
             patch.object(coverage_app, "api_read", side_effect=held_read):
            thread = threading.Thread(target=coverage_app.cmd_serve, args=(SimpleNamespace(
                bind="127.0.0.1", port=0, allow=["127.0.0.1"]), None), daemon=True)
            thread.start()
            try:
                deadline = time.monotonic() + 3
                while not servers and time.monotonic() < deadline:
                    time.sleep(.01)
                url = f"http://127.0.0.1:{servers[0].server_address[1]}/coverage/seeding"
                first = threading.Thread(target=lambda: urllib.request.urlopen(url, timeout=5).close(), daemon=True)
                first.start()
                self.assertTrue(entered.wait(2))
                with self.assertRaises(urllib.error.HTTPError) as refused:
                    urllib.request.urlopen(url, timeout=1)
                self.assertEqual(refused.exception.code, 503)
            finally:
                release.set()
                if servers:
                    servers[0].shutdown()
                    servers[0].server_close()
                thread.join(5)
                if 'first' in locals():
                    first.join(5)

    def test_connection_admission_is_bounded(self):
        import socket
        servers = []
        def factory(address, handler):
            server = ThreadingHTTPServer(address, handler)
            servers.append(server)
            return server
        with patch("http.server.ThreadingHTTPServer", side_effect=factory):
            thread = threading.Thread(target=coverage_app.cmd_serve, args=(SimpleNamespace(
                bind="127.0.0.1", port=0, allow=["127.0.0.1"]), None), daemon=True)
            thread.start()
            clients = []
            try:
                deadline = time.monotonic() + 3
                while not servers and time.monotonic() < deadline:
                    time.sleep(.01)
                address = servers[0].server_address
                for _ in range(16):
                    s = socket.create_connection(address, timeout=2)
                    s.sendall(b"GET / HTTP/1.1\r\n")
                    clients.append(s)
                deadline = time.monotonic() + 3
                while sum('bounded_thread' in t.name for t in threading.enumerate()) < 16 and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertEqual(sum('bounded_thread' in t.name for t in threading.enumerate()), 16)
                extra = socket.create_connection(address, timeout=2)
                extra.settimeout(2)
                extra.sendall(b"GET / HTTP/1.1\r\n")
                try:
                    self.assertEqual(extra.recv(1), b"")
                except ConnectionResetError:
                    pass
                finally:
                    extra.close()
            finally:
                for s in clients:
                    s.close()
                if servers:
                    servers[0].shutdown()
                    servers[0].server_close()
                thread.join(5)

    def test_partial_header_has_absolute_connection_deadline(self):
        import socket
        servers = []
        def factory(address, handler):
            server = ThreadingHTTPServer(address, handler)
            servers.append(server)
            return server
        with patch("http.server.ThreadingHTTPServer", side_effect=factory), \
             patch.object(coverage_app, "HTTP_CONNECTION_DEADLINE", .3):
            thread = threading.Thread(target=coverage_app.cmd_serve, args=(SimpleNamespace(
                bind="127.0.0.1", port=0, allow=["127.0.0.1"]), None), daemon=True)
            thread.start()
            try:
                deadline = time.monotonic() + 3
                while not servers and time.monotonic() < deadline:
                    time.sleep(.01)
                with socket.create_connection(servers[0].server_address, timeout=2) as client:
                    client.settimeout(2)
                    client.sendall(b"GET / HTTP/1.1\r\n")
                    time.sleep(.45)
                    self.assertEqual(client.recv(1), b"")
            finally:
                if servers:
                    servers[0].shutdown()
                    servers[0].server_close()
                thread.join(5)

    def test_unexpected_coverage_paths_refused_before_database_access(self):
        with patch.object(coverage_app, "db", side_effect=AssertionError("unexpected database access")):
            with self.assertRaises(coverage_app.Refused):
                coverage_app.api_read("/coverage/other/missing", {"show": "test"})

    def test_api_subprocess_budget_cannot_exceed_request_deadline(self):
        coverage_app.REQUEST_CONTEXT.deadline = time.monotonic() + 1
        try:
            with patch.object(coverage_app, "_key", return_value="not-a-key"), \
                 patch.object(coverage_app.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '{}\n200', '')) as run:
                coverage_app.api("sonarr", 8989, "/api/v3/series", timeout=150)
            self.assertLessEqual(run.call_args.kwargs["timeout"], 1)
        finally:
            del coverage_app.REQUEST_CONTEXT.deadline

    def test_fast_read_stays_available_while_other_route_is_busy(self):
        servers, entered, release = [], threading.Event(), threading.Event()
        def factory(address, handler):
            server = ThreadingHTTPServer(address, handler)
            servers.append(server)
            return server
        def read(path, query):
            if path == "/coverage/seeding":
                entered.set()
                release.wait(3)
            return "ok"
        with patch("http.server.ThreadingHTTPServer", side_effect=factory), \
             patch.object(coverage_app, "api_read", side_effect=read):
            thread = threading.Thread(target=coverage_app.cmd_serve, args=(SimpleNamespace(
                bind="127.0.0.1", port=0, allow=["127.0.0.1"]), None), daemon=True)
            thread.start()
            try:
                deadline = time.monotonic() + 3
                while not servers and time.monotonic() < deadline:
                    time.sleep(.01)
                url = f"http://127.0.0.1:{servers[0].server_address[1]}"
                first = threading.Thread(target=lambda: urllib.request.urlopen(url + '/coverage/seeding', timeout=5).close(), daemon=True)
                first.start()
                self.assertTrue(entered.wait(2))
                with urllib.request.urlopen(url + '/coverage/shows', timeout=1) as response:
                    self.assertEqual(response.status, 200)
            finally:
                release.set()
                if servers:
                    servers[0].shutdown()
                    servers[0].server_close()
                thread.join(5)
                if 'first' in locals():
                    first.join(5)

    def test_selftest(self):
        r = subprocess.run([sys.executable, str(SCRIPT), "selftest"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
