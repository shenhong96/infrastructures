"""container_restarts.py with every pct and docker command faked, and the scrape setting its labels need.
Run from the repo root: python3 -m unittest tests.test_container_restarts"""
import importlib.util
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'ansible/roles/proxmox_host/files/container_restarts.py'
sys.path.insert(0, str(SOURCE.parent))  # it imports apt_evidence, installed beside it

PCT_LIST = '''VMID       Status     Lock         Name
111        running                 Portainer
118        running    backup       PrivateVPN
121        stopped                 diag
123        running                 new
'''


class ContainerRestarts(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('container_restarts', SOURCE)
        module = self.c = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        module.ROOT = Path(tmp.name)
        self.asked = []
        self.answers = {'111': '/speedtest 4862 restarting\n/homepage 0 running\n', '118': '/sonarr 1 exited\n',
                        '123': ''}

        def fake_run(args):
            if args == ['pct', 'list']:
                return 0, PCT_LIST
            self.asked.append(args[2])
            self.assertEqual(args[3:], ['--', 'sh', '-c', module.INSPECT])
            answer = self.answers[args[2]]
            return (0, answer) if isinstance(answer, str) else answer
        module.run = fake_run

    def text(self):
        return (self.c.ROOT / 'container-restarts.prom').read_text()

    def test_every_running_guest_is_asked_and_a_stopped_one_has_no_series(self):
        self.assertEqual(self.c.main(), 0)
        self.assertEqual(self.asked, ['111', '118', '123'])
        self.assertEqual(self.text(), 'homelab_container_restarts{host="apps",container="speedtest"} 4862\n'
                                      'homelab_container_restarts{host="apps",container="homepage"} 0\n'
                                      'homelab_container_restarts{host="vpn",container="sonarr"} 1\n'
                                      'homelab_container_state{host="apps",container="speedtest",state="restarting"} 1\n'
                                      'homelab_container_state{host="apps",container="homepage",state="running"} 1\n'
                                      'homelab_container_state{host="vpn",container="sonarr",state="exited"} 1\n'
                                      'homelab_container_collect_success{host="apps"} 1\n'
                                      'homelab_container_collect_success{host="vpn"} 1\n'
                                      'homelab_container_collect_success{host="ct123"} 1\n')
        self.assertEqual([p.name for p in self.c.ROOT.iterdir()], ['container-restarts.prom'])
        self.assertEqual((self.c.ROOT / 'container-restarts.prom').stat().st_mode & 0o777, 0o644)

    def test_a_recreated_container_reports_its_new_count(self):
        self.c.main()
        self.answers['111'] = '/speedtest 0 running\n'
        self.c.main()
        self.assertIn('container="speedtest"} 0\n', self.text())
        self.assertNotIn('4862', self.text())

    def test_a_guest_that_does_not_answer_loses_its_series_and_says_so(self):
        self.c.main()
        # No answer (hung or too much output), then pct exec or docker ps failing with nothing printed.
        for answer in (None, (255, ''), (1, 'Error response from daemon: gone\n')):
            with self.subTest(answer):
                self.answers['111'] = answer
                self.assertEqual(self.c.main(), 1)
                self.assertNotIn('homelab_container_restarts{host="apps"', self.text())
                self.assertIn('homelab_container_collect_success{host="apps"} 0\n', self.text())
                self.assertIn('homelab_container_collect_success{host="vpn"} 1\n', self.text())
                self.assertIn('homelab_container_restarts{host="vpn"', self.text())

    def test_a_container_removed_between_ps_and_inspect_is_not_a_failed_guest(self):
        self.answers['111'] = (1, '/homepage 0 running\n')
        self.assertEqual(self.c.main(), 0)
        self.assertIn('homelab_container_collect_success{host="apps"} 1\n', self.text())

    def test_the_guest_command_fails_when_docker_ps_does(self):
        bin = self.c.ROOT / 'bin'
        bin.mkdir()
        (bin / 'docker').write_text('#!/bin/sh\n'
                                    'if [ "$1" = ps ]; then [ -z "$PS_FAILS" ] || exit 1; printf %s "$IDS"; exit; fi\n'
                                    'shift 3; for id; do echo "/$id 0 running"; done\n')
        (bin / 'docker').chmod(0o755)

        def inside(path=f'{bin}:/usr/bin:/bin', **env):
            done = subprocess.run(['/bin/sh', '-c', self.c.INSPECT], capture_output=True, text=True,
                                  env={'PATH': path, 'IDS': '', 'PS_FAILS': '', **env})
            return done.returncode, done.stdout
        self.assertEqual(inside(IDS='a\nb\n'), (0, '/a 0 running\n/b 0 running\n'))
        self.assertEqual(inside(), (0, ''))  # no containers: inspect is not run
        self.assertNotEqual(inside(PS_FAILS='1')[0], 0)
        self.assertEqual(inside(path=str(self.c.ROOT)), (0, ''))  # a guest without Docker

    def test_a_guest_that_writes_too_much_is_not_read(self):
        spec = importlib.util.spec_from_file_location('container_restarts_real', SOURCE)
        real = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(real)
        self.assertEqual(real.run(['sh', '-c', 'echo out; exit 3']), (3, 'out\n'))
        with patch.object(sys.modules['apt_evidence'], 'MAX_OUTPUT', 1000):
            self.assertIsNone(real.run(['head', '-c', '1001', '/dev/zero']))

    def test_nothing_collected_is_a_failure(self):
        self.answers = dict.fromkeys(self.answers, '')
        self.assertEqual(self.c.main(), 1)
        self.c.run = lambda args: None
        self.assertEqual(self.c.main(), 1)
        self.assertEqual(self.text(), '')

    def test_hostile_output_is_dropped(self):
        output = ('/a"} 1\n/b"}evil 1 running\n/c{x="y"} 1 running\n/d -1 running\n/e 1e9 running\n'
                  '/f 1 UntrustedState\n/g 1 running extra\n/' + 'h' * 129 + ' 1 running\n'
                  'Error response from daemon: No such object\n/ok 2 running\n/ok 3 running\n')
        self.assertEqual(self.c.containers(output), {'ok': (3, 'running')})
        many = ''.join(f'/c{i} 0 running\n' for i in range(self.c.MAX_CONTAINERS + 5))
        self.assertEqual(len(self.c.containers(many)), self.c.MAX_CONTAINERS)

    def test_guest_names_are_the_host_labels_of_their_other_metrics(self):
        script = (ROOT / 'stacks/host-monitoring/lxc-cpu/metrics.sh').read_text()
        named = dict(re.findall(r'(\d+)=([\w-]+)', re.search(r'-v map="([^"]*)"', script).group(1)))
        self.assertEqual({vmid: self.c.NAMES.get(vmid) for vmid in named}, named)

    def test_prometheus_keeps_the_textfile_host_label(self):
        prom = (ROOT / 'stacks/monitoring-server/prometheus.yml').read_text()
        job = prom.split('- job_name: "node-exporter"')[1].split('- job_name:')[0]
        self.assertIn('honor_labels: true', job)


if __name__ == '__main__':
    unittest.main()
