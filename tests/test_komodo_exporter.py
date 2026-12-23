"""komodo-exporter (stacks/monitoring-server/komodo-exporter): a fake Komodo Core with secrets in every
place it can hold one; none of them is served or logged, only allowed reads are asked, and the metrics
say what is deployed, pending and failed, and why. Run: python3 -m unittest tests.test_komodo_exporter"""
import contextlib
import importlib.util
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
FILE = ROOT / "stacks/monitoring-server/komodo-exporter/exporter.py"
spec = importlib.util.spec_from_file_location("komodo_exporter", FILE)
exporter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exporter)
sys.path.insert(0, str(ROOT / "ansible/roles/semaphore/files"))
import reporter  # noqa: E402

CANARY = "Canary s3cr3t=Zx9 {}"  # spaces, capitals and '=' match no allowed pattern
SERVER, AIO, WEB, ODD, PROC, SYNC = ("a" * 24, "b" * 24, "c" * 24, "d" * 24, "e" * 24, "f" * 24)
FAILED, OLDER, RUNNING = "1" * 24, "2" * 24, "3" * 24


def c(where):
    return CANARY.format(where)


def log(stage, success, stderr="", stdout=""):
    return {"stage": stage, "success": success, "command": c("command"), "stdout": stdout, "stderr": stderr}


def files(contents, requires="Redeploy"):
    return [{"path": "compose.yaml", "contents": contents, "requires": requires, "services": []}]


def stack_info(deployed, remote, **extra):
    return {"deployed_contents": deployed, "remote_contents": remote, "deployed_config": c("deployed_config"),
            "environment": c("environment"), **extra}


def item(sid, name, **info):
    base = {"server_id": SERVER, "state": "running", "status": c("status"), "project_missing": False,
            "missing_files": [], "deployed_hash": "abc1234", "latest_hash": "def5678",
            "services": [{"service": c("service"), "image": c("image")}]}
    return {"id": sid, "name": name, "info": {**base, **info}}


def update(uid, stack, start, success, operation="DeployStack", status="Complete"):
    return {"id": uid, "operation": operation, "start_ts": start, "success": success, "status": status,
            "username": c("username"), "operator": c("operator"), "other_data": c("other_data"),
            "target": {"type": "Stack", "id": stack}}


def komodo():
    """What each read answers, in Komodo 2.2's shapes."""
    return {
        "ListServers": [{"id": SERVER, "name": "apps", "info": {
            "state": "NotOk", "version": "2.2.0", "err": {"error": c("server err")}, "address": c("address"),
            "public_key": c("public_key")}}],
        "ListStacks": [
            item(AIO, "aio", state="unhealthy", missing_files=[c("missing")]),
            item(WEB, "web", latest_hash=c("hash"), deployed_hash=None, project_missing=True),
            item(ODD, c("stack name"), server_id="9" * 24, state=c("state")),
        ],
        "ListFullStacks": [
            {"_id": {"$oid": AIO}, "name": "aio", "config": {"environment": c("environment")},
             "info": stack_info(files(c("old file")), files(c("new file")))},
            {"_id": {"$oid": WEB}, "name": "web", "info": stack_info(files(c("same")), files(c("same")))},
        ],
        "ListStackServices": [
            {"service": "x", "image": c("image"), "container": {"state": "running", "status": "Up 2 days (unhealthy)",
                                                                "name": c("container")}},
            {"service": "y", "container": None},
        ],
        "ListUpdates": {"updates": [
            update(RUNNING, AIO, 9_000_000, False, status="InProgress"),
            update(FAILED, AIO, 8_000_000, False),
            update(OLDER, AIO, 7_000_000, True),
            update("4" * 24, WEB, 6_000_000, True, "RestartStack"),
        ], "next_page": None},
        "GetUpdate": {"logs": [
            log("Compose Config", True, stdout=c("config stdout")),
            log("Compose Up", False, stderr=c("stderr") + "\nError response from daemon: port is already allocated",
                stdout=c("stdout")),
        ]},
        "ListProcedures": [{"id": PROC, "name": "reconcile", "info": {"state": "Failed", "last_run_at": 5_000_000}},
                           {"id": "8" * 24, "name": c("procedure"), "info": {"state": "Running", "last_run_at": None}}],
        "ListResourceSyncs": [{"id": SYNC, "name": "infrastructures", "info": {
            "state": "Ok", "last_sync_message": c("commit message"), "repo": c("repo")}}],
        "ListAlerts": {"next_page": None, "alerts": [
            {"level": "CRITICAL", "target": {"type": "Server", "id": SERVER},
             "data": {"type": "ServerUnreachable", "data": {"name": c("alert name"), "err": c("alert err")}}},
            {"level": c("level"), "target": {"type": "Stack", "id": "7" * 24},
             "data": {"type": c("alert type"), "data": {}}},
        ]},
    }


class FakeCore(BaseHTTPRequestHandler):
    answers, asked, status = {}, [], 200

    def log_message(self, *args):
        pass

    def do_POST(self):
        sent = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeCore.asked.append(self.path)
        answer = FakeCore.answers.get(self.path.removeprefix("/read/"), c("error"))
        body = json.dumps(answer(sent) if callable(answer) else answer).encode()
        self.send_response(FakeCore.status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class WithCore(unittest.TestCase):
    def setUp(self):
        FakeCore.answers, FakeCore.asked, FakeCore.status = komodo(), [], 200
        server = ThreadingHTTPServer(("127.0.0.1", 0), FakeCore)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.key = Path(tmp.name, "key.json")
        self.key.write_text(json.dumps({"key": "K-fake", "secret": "S-fake"}))
        for name, value in (("URL", f"http://127.0.0.1:{server.server_port}"), ("KEY_FILE", str(self.key))):
            patcher = mock.patch.object(exporter, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.exporter = exporter.Exporter()

    def poll(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.exporter.poll()
        self.logged = err.getvalue()
        return self.exporter.text

    def series(self, text):
        """{'name{labels}': value} of an exposition; a repeated series would fail Prometheus's scrape."""
        rows = [x.rsplit(" ", 1) for x in text.splitlines() if not x.startswith("#")]
        self.assertEqual(len(rows), len({k for k, _ in rows}))
        return {k: float(v) for k, v in rows}


class Metrics(WithCore):
    def test_what_is_served(self):
        got = self.series(self.poll())
        self.assertGreater(got.pop("komodo_last_success_timestamp_seconds"), 0)
        self.assertEqual(got, {
            "komodo_up": 1,
            'komodo_server_up{host="apps"}': 0,
            'komodo_server_info{host="apps",version="2.2.0"}': 1,
            'komodo_stack_info{stack="aio",host="apps",deployed="abc1234",latest="def5678"}': 1,
            'komodo_stack_info{stack="web",host="apps",deployed="",latest="other"}': 1,
            'komodo_stack_info{stack="other",host="other",deployed="abc1234",latest="def5678"}': 1,
            'komodo_stack_state{stack="aio",host="apps",state="unhealthy"}': 1,
            'komodo_stack_state{stack="web",host="apps",state="running"}': 1,
            'komodo_stack_state{stack="other",host="other",state="other"}': 1,
            'komodo_stack_pending{stack="aio"}': 1,
            'komodo_stack_pending{stack="web"}': 0,
            'komodo_stack_missing_files{stack="aio"}': 1,
            'komodo_stack_missing_files{stack="web"}': 0,
            'komodo_stack_missing_files{stack="other"}': 0,
            'komodo_stack_project_missing{stack="aio"}': 0,
            'komodo_stack_project_missing{stack="web"}': 1,
            'komodo_stack_project_missing{stack="other"}': 0,
            'komodo_stack_unhealthy_services{stack="aio"}': 1,
            'komodo_stack_unhealthy_services{stack="web"}': 1,
            'komodo_stack_unhealthy_services{stack="other"}': 1,
            # The update still running is not the last result.
            'komodo_stack_last_deploy_timestamp_seconds{stack="aio",operation="DeployStack"}': 8000,
            'komodo_stack_last_deploy_timestamp_seconds{stack="web",operation="RestartStack"}': 6000,
            'komodo_stack_last_deploy_success{stack="aio"}': 0,
            'komodo_stack_last_deploy_success{stack="web"}': 1,
            f'komodo_stack_last_deploy_failure_info{{stack="aio",stage="Compose Up",reason="port_in_use",update="{FAILED}"}}': 1,
            'komodo_procedure_last_run_success{procedure="reconcile"}': 0,
            'komodo_procedure_last_run_timestamp_seconds{procedure="reconcile"}': 5000,
            'komodo_sync_state{sync="infrastructures",state="ok"}': 1,
            'komodo_alerts_open{type="ServerUnreachable",level="critical",target="apps"}': 1,
            'komodo_alerts_open{type="other",level="other",target="other"}': 1,
        })

    def test_no_secret_is_served_or_logged(self):
        text = self.poll()
        for bad in ("canary", "s3cr3t", "Zx9", "K-fake", "S-fake", "127.0.0.1"):
            self.assertNotIn(bad.lower(), (text + self.logged).lower())

    def paged(self, *pages):
        """ListUpdates as Core pages it, newest first; the last page given repeats for ever."""
        self.pages = []

        def answer(sent):
            number = sent.get("page", 0)
            self.pages.append(number)
            last = number >= len(pages) - 1
            return {"updates": pages[min(number, len(pages) - 1)], "next_page": None if last else number + 1}
        FakeCore.answers["ListUpdates"] = answer

    def test_older_pages_are_read_until_every_stack_has_its_deploy(self):
        self.paged([update(FAILED, AIO, 8_000_000, False)], [update(OLDER, AIO, 7_000_000, True)],
                   [update("4" * 24, WEB, 6_000_000, True)],
                   [update("5" * 24, ODD, 5_000_000, True)], [update("6" * 24, ODD, 4_000_000, False)])
        got = self.series(self.poll())
        self.assertEqual(self.pages, [0, 1, 2, 3])  # not the fifth: nothing is missing
        self.assertEqual(got['komodo_stack_last_deploy_success{stack="aio"}'], 0)  # the newest one
        self.assertEqual(got['komodo_stack_last_deploy_success{stack="web"}'], 1)
        self.assertEqual(got['komodo_stack_last_deploy_success{stack="other"}'], 1)

    def test_a_stack_never_deployed_stops_at_the_page_cap(self):
        self.paged(*[[update(FAILED, AIO, 8_000_000, False)]] * 30)
        self.assertEqual(self.series(self.poll())["komodo_up"], 1)
        self.assertEqual(self.pages, list(range(exporter.UPDATE_PAGES)))

    def test_a_failed_updates_log_is_read_once(self):
        self.poll()
        self.poll()
        self.assertEqual(FakeCore.asked.count("/read/GetUpdate"), 1)

    def test_only_allowed_reads_are_asked(self):
        self.poll()
        self.assertEqual({p.rsplit("/", 1)[0] for p in FakeCore.asked}, {"/read"})
        self.assertLessEqual({p.rsplit("/", 1)[1] for p in FakeCore.asked}, exporter.READS)
        for request in ("CreateApiKey", "../write/CreateServiceUser", "ListUsers", "GetStack"):
            with self.subTest(request), self.assertRaises(ValueError):
                exporter.read(request)
        self.assertTrue(all(x.startswith(("List", "Get")) for x in exporter.READS))
        self.assertNotRegex(FILE.read_text(), r"/(write|execute|terminal|auth)\b")

    def test_core_refusing_the_key_drops_the_stacks(self):
        self.poll()
        FakeCore.status = 401
        got = self.series(self.poll())
        self.assertEqual(set(got), {"komodo_up", "komodo_last_success_timestamp_seconds"})
        self.assertEqual(got["komodo_up"], 0)
        # startswith: newer Pythons may add a ResourceWarning for the unread error answer.
        self.assertTrue(self.logged.startswith("ListServers: HTTPError 401\npoll failed: HTTPError\n"), self.logged)

    def test_core_down_or_no_key_yet_says_so_without_the_error_text(self):
        for name, broken in (("down", mock.patch.object(urllib.request, "urlopen",
                                                        side_effect=urllib.error.URLError(c("reason")))),
                             ("no key", mock.patch.object(exporter, "KEY_FILE", str(self.key) + c("path")))):
            with self.subTest(name), broken:
                text = self.poll()
                self.assertEqual(self.series(text), {"komodo_up": 0})
                self.assertNotIn("canary", (text + self.logged).lower())

    def test_a_new_answer_shape_is_down_not_half_served(self):
        FakeCore.answers["ListAlerts"] = {"surprise": c("surprise")}
        self.assertEqual(self.series(self.poll()), {"komodo_up": 0})
        self.assertNotIn("canary", self.logged.lower())

    def test_get_metrics_serves_the_last_poll(self):
        self.poll()
        with mock.patch.object(exporter.Handler, "exporter", self.exporter):
            server = ThreadingHTTPServer(("127.0.0.1", 0), exporter.Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            base = f"http://127.0.0.1:{server.server_port}"
            with urllib.request.urlopen(base + "/metrics") as answer:
                self.assertEqual(answer.read().decode(), self.exporter.text)
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(base + "/key")
            caught.exception.close()
            self.assertEqual(caught.exception.code, 404)


class Reasons(unittest.TestCase):
    def test_each_reason(self):
        for stage, stderr, reason in (
            ("Pre Deploy", "komodo-decrypt-env: cannot decrypt secrets.sops.env", "decrypt_failed"),
            ("Pre Deploy", "komodo-decrypt-files: the lab key is missing", "decrypt_failed"),
            ("Compose Up", 'invalid mount config for type "bind": bind source path does not exist: /opt/x/token',
             "bind_source_missing"),
            ("Compose Config", "env file /etc/komodo/stacks/x/secrets.env not found: stat: no such file",
             "bind_source_missing"),
            ("Compose Up", "manifest for busybox:nope not found: manifest unknown: manifest unknown", "image_pull"),
            ("Compose Up", 'failed to resolve reference "docker.io/library/x:nope": not found', "image_pull"),
            ("Compose Up", "Bind for 0.0.0.0:9090 failed: port is already allocated", "port_in_use"),
            ("Compose Up", 'Conflict. The container name "/sonarr" is already in use by container "ab"', "name_conflict"),
            ("Compose Up", "dependency failed to start: container scrutiny-influxdb is unhealthy", "unhealthy"),
            ("Compose Up", "write /var/lib/docker/tmp/x: no space left on device", "disk_full"),
            ("Compose Up", "unable to apply apparmor profile: apparmor failed to apply profile", "apparmor"),
            ("Write Stack", "Cloning\nfatal: repository not found", "git"),
            ("Git pull", "anything at all", "git"),
            ("Compose Config", "yaml: line 3: mapping values are not allowed in this context", "compose_invalid"),
            ("Compose Config", "validating x: services.a Additional property imge is not allowed", "compose_invalid"),
            ("Compose Up", "something new went wrong", "other"),
        ):
            with self.subTest(stderr):
                self.assertEqual(exporter.classify([log("Compose Config", True), log(stage, False, stderr=stderr)]),
                                 (stage, reason))

    def test_only_the_first_failed_log_counts_and_unknown_stages_are_other(self):
        self.assertEqual(exporter.classify([log(c("stage"), False, stdout="no space left on device"),
                                            log("Compose Up", False, stderr="port is already allocated")]),
                         ("other", "disk_full"))
        self.assertEqual(exporter.classify([log("Compose Up", True)]), ("other", "other"))


class Pending(unittest.TestCase):
    def test_agrees_with_the_reporter(self):
        for info in (
            {}, {"deployed_contents": None, "remote_contents": files("a")},
            {"deployed_contents": files("a"), "remote_contents": files("a")},
            {"deployed_contents": files("a"), "remote_contents": files("b")},
            {"deployed_contents": files("a"), "remote_contents": files("b", "Restart")},
            {"deployed_contents": files("a"), "remote_contents": files("b", "None")},
            {"deployed_contents": files("a"), "remote_contents": [{"path": "compose.yaml", "contents": "b"}]},
            {"deployed_contents": files("a"), "remote_contents": [{"path": "new", "contents": "b"}]},
            {"deployed_contents": files("a"), "remote_contents": None},
            {"deployed_contents": [], "remote_contents": []},
        ):
            with self.subTest(info=info):
                self.assertEqual(exporter.pending(info), reporter.pending(info))


# The role's include of api.yml, with Core's answers given and every request printed.
FAKE_API = """- ansible.builtin.debug:
    msg: "ASKED {{ api_path }}"
- ansible.builtin.set_fact:
    komodo_api:
      json: "{{ users if api_path == '/read/ListUsers' else created }}"
"""


@unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook is needed")
class ServiceUsers(unittest.TestCase):
    """metrics.yml and reporter.yml (ansible/roles/komodo/tasks): who gets their read permissions."""

    # task file and user name -> how many resource types it may read
    USERS = {"metrics": 4, "reporter": 2}

    def run_tasks(self, name, found):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            tasks = (ROOT / f"ansible/roles/komodo/tasks/{name}.yml").read_text()
            # reporter.yml goes on to make a key on control: not run here.
            (tmp / "tasks.yml").write_text(tasks.split("- name: The reporter's key file on control")[0])
            (tmp / "api.yml").write_text(FAKE_API)
            (tmp / "play.yml").write_text("- hosts: localhost\n  gather_facts: false\n  tasks:\n"
                                          "    - ansible.builtin.include_tasks: tasks.yml\n")
            given = {"users": found, "created": user(name, "Service")}
            done = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", "-e", json.dumps(given),
                                   "play.yml"], cwd=tmp, capture_output=True, text=True, timeout=120)
        asked = re.findall(r"ASKED (\S+?)\"", done.stdout)
        return done.returncode, done.stdout, asked

    def test_a_service_user_gets_the_permissions_found_or_new(self):
        for name, count in self.USERS.items():
            grants = ["/write/UpdatePermissionOnResourceType"] * count
            for found, asked in (([user(name, "Service")], ["/read/ListUsers", *grants]),
                                 ([], ["/read/ListUsers", "/write/CreateServiceUser", *grants])):
                with self.subTest((name, asked)):
                    code, out, got = self.run_tasks(name, found)
                    self.assertEqual((code, got), (0, asked), out)

    def test_a_person_or_an_unknown_shape_with_the_name_gets_nothing(self):
        for name in self.USERS:
            for found in (user(name, "Local"), user(name, "Oidc"), {"_id": {"$oid": "a" * 24}, "username": name}):
                with self.subTest(found):
                    code, out, asked = self.run_tasks(name, [found])
                    self.assertNotEqual(code, 0, out)
                    self.assertIn("is not a service user", out)
                    self.assertEqual(asked, ["/read/ListUsers"])


def user(name, kind):
    """Komodo 2.2's User, as ListUsers and CreateServiceUser give it."""
    return {"_id": {"$oid": "a" * 24}, "username": name, "admin": False, "config": {"type": kind, "data": {}}}


if __name__ == "__main__":
    unittest.main()
