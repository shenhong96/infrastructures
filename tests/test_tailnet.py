import contextlib
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tailscale"))
import tailnet  # noqa: E402

OLD = '{\n\t// everyone\n\t"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],\n}\n'
NEW = OLD.replace('"*:*"', '"192.0.2.1:22"')


class Fake(tailnet.Tailnet):
    def __init__(self, invalid=False, stored=None, **state):
        self.state, self.invalid, self.stored, self.writes = state, invalid, stored, []

    def call(self, method, path, body=None, media="application/json", etag=None):
        if path == "acl/validate":
            return json.dumps({"message": "test(s) failed"} if self.invalid else {}), None
        area = next(a for a, spec in tailnet.AREAS.items() if spec[0] == path)
        if method != "GET":
            self.writes.append((method, body, etag))
            self.state[area] = json.dumps({**json.loads(self.state[area]), **json.loads(body)}) if method == "PATCH" else body
            if self.stored:
                self.state[area] = self.stored(body)
        return self.state[area], f'"{hash(self.state[area])}"' if area == "policy" else None


def confirm(net, area, want):
    return tailnet.plan_id(area, *net.live(area), want)


class Apply(unittest.TestCase):
    def apply(self, net, area, want, plan):
        with contextlib.redirect_stdout(io.StringIO()), tempfile.TemporaryDirectory() as d, \
                mock.patch.object(tempfile, "tempdir", d):
            tailnet.apply(net, area, want, plan)
            return [f.read_text() for f in Path(d).iterdir()]

    def refused(self, message, net, area, want, plan):
        with self.assertRaisesRegex(SystemExit, message):
            self.apply(net, area, want, plan)
        self.assertEqual(net.writes, [])

    def test_the_policy_is_written_with_the_etag_of_the_plan(self):
        net = Fake(policy=OLD)
        etag = net.live("policy")[1]
        backups = self.apply(net, "policy", NEW, confirm(net, "policy", NEW))
        self.assertEqual(net.writes, [("POST", NEW, etag)])
        self.assertEqual(backups, [OLD])

    def test_a_change_since_the_plan_is_refused(self):
        net = Fake(policy=OLD)
        plan = confirm(net, "policy", NEW)
        self.refused("current plan", net, "policy", NEW + "\n", plan)
        net.state["policy"] = OLD + "// edited in the console\n"
        self.refused("current plan", net, "policy", NEW, plan)

    def test_a_policy_that_fails_its_tests_is_not_written(self):
        net = Fake(policy=OLD, invalid=True)
        self.refused("not valid", net, "policy", NEW, confirm(net, "policy", NEW))

    def test_a_policy_stored_with_another_layout_counts_as_applied(self):
        want = NEW.replace('["192.0.2.1:22"]', '["192.0.2.1:22" // ssh\n]')
        stored = NEW.replace('["192.0.2.1:22"]', '[\r\n\t"192.0.2.1:22", // ssh\r\n]')
        self.assertNotEqual(tailnet.tokens(want), tailnet.tokens(OLD))
        net = Fake(policy=OLD, stored=lambda _: stored)
        self.apply(net, "policy", want, confirm(net, "policy", want))
        self.assertEqual(net.state["policy"], stored)

    def test_a_policy_stored_with_other_content_is_an_error(self):
        want = NEW.replace("{", '{"note": "a, ] // b \\" /* c */",', 1)
        for old, new in (("192.0.2.1", "192.0.2.2"), ("// everyone", "// every one"), ('"accept"', '"acc ept"'), ('"src": ["*"], ', ""),
                         ("a, ]", "a ]"), ("// b", "// d"), ("/* c", "/*c"), ('\\" /*', '\\"  /*')):
            self.assertIn(old, want)
            net = Fake(policy=OLD, stored=lambda text: text.replace(old, new))
            with self.subTest(new), self.assertRaisesRegex(SystemExit, "still differs"):
                self.apply(net, "policy", want, confirm(net, "policy", want))

    def test_settings_send_only_what_differs(self):
        net = Fake(settings='{"readOnly": "x", "days": 180}')
        want = tailnet.canonical("settings", '{"days": 90, "readOnly": "x"}')
        self.apply(net, "settings", want, confirm(net, "settings", want))
        self.assertEqual(net.writes, [("PATCH", '{"days": 90}', None)])
        want = tailnet.canonical("settings", '{"days": 90}')
        net.writes.clear()
        self.refused("must keep readOnly", net, "settings", want, confirm(net, "settings", want))

    def test_settings_leave_out_the_read_only_twin_of_route_selection(self):
        live = tailnet.canonical("settings", '{"regionalRoutingOn": true, "routeSelection": "regional-routing", "on": false}')
        want = tailnet.canonical("settings", '{"regionalRoutingOn": false, "routeSelection": "active-passive-failover", "on": 0}')
        self.assertEqual(json.loads(tailnet.body("settings", live, want)), {"routeSelection": "active-passive-failover", "on": 0})

    def test_a_token_of_two_lines_is_refused_without_showing_it(self):
        with mock.patch.dict("os.environ", clear=True), mock.patch.object(tailnet.getpass, "getpass", return_value="made-up\nb"), \
                self.assertRaises(SystemExit) as e:
            tailnet.token()
        self.assertNotIn("made-up", str(e.exception))

    def test_a_change_of_line_endings_is_shown(self):
        self.assertTrue(tailnet.diff(OLD, OLD.rstrip()))

    def test_a_policy_changed_during_the_write_is_refused(self):
        net = tailnet.Tailnet("t")
        net.opener = mock.Mock()
        net.opener.open.side_effect = urllib.error.HTTPError("u", 412, "", {}, None)
        with self.assertRaisesRegex(SystemExit, "changed since the plan"):
            net.call("POST", "acl", NEW, etag='"1"')
        self.assertEqual(net.opener.open.call_args.args[0].get_header("If-match"), '"1"')


if __name__ == "__main__":
    unittest.main()
