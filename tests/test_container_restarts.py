"""container_restarts.py with every pct and docker command faked, and the scrape setting its labels need.
Run from the repo root: python3 -m unittest tests.test_container_restarts"""
import importlib.util
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'ansible/roles/proxmox_host/files/container_restarts.py'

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
                return PCT_LIST
            self.asked.append(args[2])
            self.assertEqual(args[3:], ['--', 'sh', '-c', module.INSPECT])
            return self.answers[args[2]]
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
                                      'homelab_container_state{host="vpn",container="sonarr",state="exited"} 1\n')
        self.assertEqual([p.name for p in self.c.ROOT.iterdir()], ['container-restarts.prom'])
        self.assertEqual((self.c.ROOT / 'container-restarts.prom').stat().st_mode & 0o777, 0o644)

    def test_a_recreated_container_reports_its_new_count(self):
        self.c.main()
        self.answers['111'] = '/speedtest 0 running\n'
        self.c.main()
        self.assertIn('container="speedtest"} 0\n', self.text())
        self.assertNotIn('4862', self.text())

    def test_a_guest_that_does_not_answer_loses_its_series_and_fails_the_run(self):
        self.c.main()
        self.answers['111'] = None
        self.assertEqual(self.c.main(), 1)
        self.assertNotIn('host="apps"', self.text())
        self.assertIn('host="vpn"', self.text())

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
