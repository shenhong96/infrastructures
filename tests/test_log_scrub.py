"""The secret scrub every Alloy runs before Loki (loki.process "scrub"): the guests' and the host's
copies match, and canary secrets in common shapes don't survive it. Python's re stands in for RE2;
the expressions use only syntax both share. Run from the repo root: python3 -m unittest tests.test_log_scrub"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIGS = [ROOT / "stacks/monitoring/config.alloy", ROOT / "ansible/roles/proxmox_host/files/alloy/config.alloy"]
BLOCK = re.compile(r'^loki\.process "scrub" \{.*?^\}', re.M | re.S)

C = "Zq7Xw2Lp9Rt4Kv8M"  # canary: random-looking
SHORT = "hunter22"  # canary: short and low-entropy
FAKE = "fakePw123"  # canary: the shapes below slipped past every stage

LEAKY = [
    f"\x1b[32mpassword\x1b[0m={FAKE}",
    f"\x1b[1;31mpassword\x1b[0m: \x1b[33m{FAKE}\x1b[0m",
    f"A temporary password is provided for this session: {FAKE}",
    f"Your initial password is {FAKE}",
    f"default admin passwd is: {FAKE}",
    # A quoted value is masked whole, not only its first word.
    f'Your initial password is "correct {SHORT}"',
    f"default admin passwd is: 'battery {FAKE}'",
    f'A temporary password is provided for this session: "horse {SHORT}"',
    f"password is provided for this session: {FAKE}",
    f"A password was set for this session: 'staple {SHORT}'",
    f"password={SHORT}",
    f'{{"password": "{SHORT}"}}',
    f"login ok passwd: {SHORT} user=bob",
    f"Authorization: Bearer {C}",
    f"authorization=Basic {C}",
    f"api_key={C}&page=2",
    f"GET /api/v3/series?apikey={C} 200",
    f"https://tracker.example/announce?passkey={C}",
    f"connecting to postgres://app:{SHORT}@db:5432/app",
    f"notify generic://10.0.96.1:18864/scrutiny?@Authorization=Bearer+{C}",
    "token ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "aws AKIA" + "ABCDEFGHIJKLMNOP",
    "bot 123456789:" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawZ",
    "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3In0.c2lnbmF0dXJlLXZhbHVl",  # gitleaks:allow (fake canary)
    "-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXktdjE",
    f'password="my {SHORT} & more"',
    f"Authorization: Token {C}",
    f"Authorization: PVEAPIToken=root@pam!mon={C}",
    f"Cookie: theme=dark; sid={SHORT}",
    f"run --password {SHORT} --verbose",
    f'run --password "correct {SHORT}" --verbose',
    f"run --token 'battery {FAKE}' --verbose",
    f"access_key={SHORT}",
    f"GET /hook?x-sig={SHORT}",
    "aws ASIA" + "ABCDEFGHIJKLMNOP",
    "AGE-SECRET-KEY-1" + "Q" * 58,
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
]
CANARIES = [C, SHORT, "ghp_a1B2", "AKIAABCD", "ASIAABCD", "AAHdqTcv", "eyJhbGci", "b3BlbnNz", "QQQQQQQQ", "MIIEvQIB", FAKE]

CLEAN = [
    "Started sanoid-prune.service - Prune ZFS snapshots.",
    "cannot destroy snapshot tank/media@autosnap_2026-12-21_00:00:01_daily: dataset is busy",
    "sanoid-prune.service: Main process exited, code=exited, status=1/FAILURE",
    "GET /api/v1/query?query=up 200 tokens=5",
    "known password issue, see the changelog",
    "Failed password for root from 192.168.9.5 port 51000 ssh2",
    "password authentication failed for user admin: connection refused",
]


def stages(text):
    return re.findall(r'expression = `([^`]*)`\s+replace\s+= "([^"]*)"', BLOCK.search(text).group(0))


def scrub(line, stages):
    for expr, replace in stages:
        out, last = [], 0
        for m in re.finditer(expr, line):
            for g in range(1, (m.lastindex or 0) + 1):
                if m.start(g) >= last:
                    out += [line[last:m.start(g)], replace]
                    last = m.end(g)
        line = "".join(out) + line[last:]
    return line


class Scrub(unittest.TestCase):
    def setUp(self):
        self.texts = [p.read_text() for p in CONFIGS]
        self.stages = stages(self.texts[0])

    def test_guest_and_host_blocks_match(self):
        a, b = (BLOCK.search(t).group(0) for t in self.texts)
        self.assertEqual(a, b)

    def test_every_log_source_goes_through_scrub(self):
        for path, text in zip(CONFIGS, self.texts):
            with self.subTest(path.name):
                outside = BLOCK.sub("", text)
                self.assertNotIn("forward_to    = [loki.write.default.receiver]", outside)
                self.assertNotIn("forward_to = [loki.write.default.receiver]", outside)
                self.assertIn("loki.process.scrub.receiver", outside)

    def test_ansi_codes_are_stripped_first(self):
        self.assertEqual(self.stages[0][1], "")
        self.assertEqual(scrub("\x1b[32mINFO\x1b[0m \x1b[1;4mstarted\x1b[m", self.stages), "INFO started")

    def test_canaries_do_not_survive(self):
        for line in LEAKY:
            with self.subTest(line):
                out = scrub(line, self.stages)
                for canary in CANARIES:
                    self.assertNotIn(canary, out)

    def test_ordinary_lines_pass_unchanged(self):
        for line in CLEAN:
            with self.subTest(line):
                self.assertEqual(scrub(line, self.stages), line)


if __name__ == "__main__":
    unittest.main()
