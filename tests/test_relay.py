"""The syslog relay (lib/relay.py): the device list, the generated script, and what the relay does to a line.
When this machine has rsyslogd, the generated configuration runs in a copy of it (a copy, because the
distribution's AppArmor profile follows the path) and render() must give the same lines."""
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, '.vendor'))
from lib import relay  # noqa: E402

# (line a device sends, how "auto" treats it, what must be in the result after "<time> NAME ")
LINES = [
    ('<38>Dec 22 10:00:00 oldname sshd[311]: Failed password for root from 203.0.113.9 port 22 ssh2', 'syslog',
     'sshd[311]: Failed password for root from 203.0.113.9 port 22 ssh2'),
    ('<166>Dec 22 10:00:01 %ASA-6-302013: Built outbound TCP connection 1 for outside:203.0.113.9/443', 'cisco',
     '%ASA-6-302013: Built outbound TCP connection 1 for outside:203.0.113.9/443'),
    ('<166>%ASA-6-302013: Built outbound TCP connection 1', 'cisco', '%ASA-6-302013: Built outbound TCP connection 1'),
    ('<189>date=2026-12-22 time=10:00:00 devname="FG" devid="FGT1" logid="0000000013" type="traffic" action="deny"', 'raw',
     'date=2026-12-22 time=10:00:00 devname="FG" devid="FGT1" logid="0000000013" type="traffic" action="deny"'),
    ('<14>Dec 22 10:00:00 PA-220 1,2026/12/22 10:00:00,0123,THREAT,url,2560,2026/12/22', 'syslog',
     '1,2026/12/22 10:00:00,0123,THREAT,url,2560,2026/12/22'),
    ('<189>45: Dec 22 10:00:00.123: %SYS-5-CONFIG_I: Configured from console by admin on vty0 (192.0.2.7)', 'cisco',
     '%SYS-5-CONFIG_I: Configured from console by admin on vty0 (192.0.2.7)'),
    ('<189>46: sw1: *Dec 22 10:00:00.123 UTC: %LINK-3-UPDOWN: Interface Gi0/1, changed state to down', 'cisco',
     '%LINK-3-UPDOWN: Interface Gi0/1, changed state to down'),
    ('<134>{"event":"login","user":"alice","detail":{"ok":true}}', 'json',
     '{"event":"login","user":"alice","detail":{"ok":true}}'),
    ('<134>Dec 22 10:00:00 app1 suricata[12]: {"event_type":"alert","src_ip":"203.0.113.9"}', 'json',
     '{"event_type":"alert","src_ip":"203.0.113.9"}'),
    ('<134>Dec 22 10:00:00 app1 {"event_type":"alert","src_ip":"203.0.113.9"}', 'json',
     '{"event_type":"alert","src_ip":"203.0.113.9"}'),
    ('<134>Dec 22 10:00:00 app1 {"a_key_that_is_longer_than_a_program_name_may_be":"x: y","b":1}', 'json',
     '{"a_key_that_is_longer_than_a_program_name_may_be":"x: y","b":1}'),
    ('<134>Dec 22 10:00:00 app1 a-program-name-longer-than-thirty-two-characters[1234]: hello', 'syslog',
     'a-program-name-longer-than-thirty-two-characters[1234]: hello'),
    ('<134>2026-12-22T10:00:00.123456+08:00 app1 sudo: alice : TTY=pts/0', 'syslog', 'sudo: alice : TTY=pts/0'),
    ('<30>Dec 22 10:00:00 dhcpd: DHCPACK on 192.0.2.9 to 00:00:5e:00:53:01', 'syslog',
     'dhcpd: DHCPACK on 192.0.2.9 to 00:00:5e:00:53:01'),
    ('<30>Dec 22 10:00:00 dhcpd[77]: DHCPACK on 192.0.2.9', 'syslog', 'dhcpd[77]: DHCPACK on 192.0.2.9'),
    ('<165>1 2026-12-22T10:00:00.003Z host.example evntslog 811 ID47 [ex@32473 iut="3" src="a b"] An application event', 'syslog',
     'evntslog[811]: [ex@32473 iut="3" src="a b"] An application event'),
    ('<165>1 2026-12-22T10:00:00.003Z host.example filterlog - - - 4,,,100,igb0,match,block,in,4', 'syslog',
     'filterlog: 4,,,100,igb0,match,block,in,4'),
    ('<134>Dec 22 10:00:00 web1 app: user=alice data {"a":1}', 'syslog', 'app: user=alice data {"a":1}'),
    ('<134>hello world without a header', 'raw', 'hello world without a header'),
    ('<14>CEF:0|Vendor|Product|1.0|100|Login failed|5|src=203.0.113.9', 'raw',
     'CEF:0|Vendor|Product|1.0|100|Login failed|5|src=203.0.113.9'),
    ('<134>Dec  2 10:00:00 web1 app: tab\there "quotes" 100% \\back', 'syslog', 'app: tab\there "quotes" 100% \\back'),
]


class TestDeviceList(unittest.TestCase):
    def test_the_name_may_come_first(self):
        a = relay.parse_devices('192.0.2.1 fw-hq raw 30\n2001:db8::7, core-sw')
        b = relay.parse_devices('fw-hq 192.0.2.1 raw 30\ncore-sw, 2001:db8::7')
        self.assertEqual(a, b)
        self.assertEqual([d['name'] for d in b], ['fw-hq', 'core-sw'])

    def test_words_in_any_order_and_comments(self):
        got = relay.parse_devices('# offices\n192.0.2.1  fw-hq\n192.0.2.2,sw-1,json,120\n2001:DB8::1 r1 0 raw # core\n\n', 60)
        self.assertEqual(got, [
            {'ip': '192.0.2.1', 'name': 'fw-hq', 'format': 'auto', 'silent': 60},
            {'ip': '192.0.2.2', 'name': 'sw-1', 'format': 'json', 'silent': 120},
            {'ip': '2001:db8::1', 'name': 'r1', 'format': 'raw', 'silent': 0}])

    def test_two_addresses_of_one_device_share_the_format(self):
        got = relay.parse_devices('192.0.2.1 fw json\n192.0.2.2 fw')
        self.assertEqual([d['format'] for d in got], ['json', 'json'])

    def test_every_bad_line_is_named(self):
        bad = ('fw sw-1\n192.0.2.0/24 net\n192.0.2.3\n192.0.2.4 ../etc\n192.0.2.5 a..b\n192.0.2.6 a yaml\n'
               '192.0.2.7 a\n192.0.2.7 b\n127.0.0.1 me\n192.0.2.8 $(id)\n192.0.2.9 -x\n192.0.2.10 _relay\n192.0.2.11 A')
        with self.assertRaises(relay.RelayError) as e:
            relay.parse_devices(bad)
        for n in (1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12):
            self.assertIn('Line %d:' % n, str(e.exception))
        self.assertIn('upper and lower case', str(e.exception))
        with self.assertRaises(relay.RelayError):
            relay.parse_devices('# nothing\n')
        with self.assertRaises(relay.RelayError):
            relay.parse_devices('\n'.join('10.0.%d.%d d%d' % (i // 250, i % 250 + 1, i) for i in range(501)))

    def test_options(self):
        self.assertEqual(relay.options({})['port'], 514)
        for bad in ({'port': 0}, {'port': '514;id'}, {'port': True}, {'keep_days': 0}, {'udp': False, 'tcp': False},
                    {'silent': -1}, {'max_mb': None}):
            with self.assertRaises(relay.RelayError, msg=str(bad)):
                relay.options(bad)
        self.assertEqual(relay.options({'lang': '../x'})['lang'], 'en')


class TestScript(unittest.TestCase):
    def make(self, lang='en', text='192.0.2.1 fw-hq\n192.0.2.2 fw-hq 0\n192.0.2.3 api json 30', **kw):
        o = relay.options(dict(kw, lang=lang))
        return relay.script({'devices': relay.parse_devices(text, o['silent']), 'options': o})

    def test_complete_and_parses_in_every_language(self):
        for lang in ('en', 'zh-TW', 'ja'):
            s = self.make(lang)
            self.assertFalse(re.findall(r'@[A-Z_]{3,}@', s))
            r = subprocess.run(['bash', '-n'], input=s.encode(), capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_every_message_the_script_uses_exists_with_its_placeholders(self):
        with open(os.path.join(ROOT, 'lib', 'relay_script.sh'), encoding='utf-8') as fh:
            used = set(re.findall(r'(?<![\w./-])m ([a-z_]{3,})', fh.read()))
        self.assertEqual(used - set(relay._TEXT), set())
        self.assertEqual(set(relay._TEXT) - used, set())
        for k, v in relay._TEXT.items():
            self.assertEqual(len(v), 3, k)
            self.assertEqual(len({t.count('%s') for t in v}), 1, k)

    def test_devices_are_merged_by_name(self):
        s = self.make()
        self.assertIn('\nfw-hq|192.0.2.1,192.0.2.2|auto|60\n', s)
        self.assertIn('\napi|192.0.2.3|json|30\n', s)

    def test_only_the_chosen_protocols(self):
        s = self.make(tcp=False, port=5514)
        self.assertIn('input(type="imudp" port="5514"', s)
        self.assertNotIn('input(type="imtcp"', s)

    def test_saved_definitions(self):
        old = os.environ.get('JTWM_AI_DIR')
        os.environ['JTWM_AI_DIR'] = tempfile.mkdtemp()
        try:
            self.assertEqual(relay.load_all(), {})
            relay.save('003', 'relay1', '192.0.2.1 fw', {'port': 5514})
            self.assertEqual(relay.load_all()['003']['options']['port'], 5514)
            with self.assertRaises(relay.RelayError):
                relay.save('003', 'relay1', 'x', {})
            self.assertEqual(relay.load_all()['003']['text'], '192.0.2.1 fw')
            self.assertTrue(relay.delete('003'))
            self.assertFalse(relay.delete('003'))
        finally:
            shutil.rmtree(os.environ['JTWM_AI_DIR'])
            os.environ.pop('JTWM_AI_DIR')
            if old is not None:
                os.environ['JTWM_AI_DIR'] = old


class TestRender(unittest.TestCase):
    def test_auto(self):
        for line, how, body in LINES:
            text, got = relay.render(line, 'auto', 'fw-hq')
            self.assertEqual((got, re.sub(r'^\w{3} [ \d]\d [\d:]{8} fw-hq ', '', text)), (how, body), line)

    def test_what_5x_needs_differently(self):
        asa = '%ASA-4-106023: Deny tcp src outside:192.0.2.5/1234'
        for sent in ('<164>' + asa, '<164>Dec 22 10:00:00 asa1 : ' + asa, '<164>Dec 22 2026 10:00:00: ' + asa):
            text, how = relay.render(sent, 'auto', 'fw', major=5)
            self.assertEqual((text[15:], how), (' fw : ' + asa, 'cisco'), sent)
        for kv in ('date=2026-12-22 time=10:00:00 devname="FG"', 'device="SFW" date=2026-12-22 time=10:00:00',
                   'device_name="SFW" timestamp="2026-12-22T10:00:00+0800"'):
            self.assertEqual(relay.render('<189>' + kv, 'auto', 'fw', major=5), (kv, 'as-is'))
            self.assertEqual(relay.render('<189>' + kv, 'auto', 'fw')[1], 'raw')

    def test_forced_formats(self):
        line = '<134>Dec 22 10:00:00 app1 suricata[12]: {"a":1}'
        self.assertTrue(relay.render(line, 'syslog', 'x')[0].endswith(' x suricata[12]: {"a":1}'))
        self.assertTrue(relay.render(line, 'raw', 'x')[0].endswith(' x Dec 22 10:00:00 app1 suricata[12]: {"a":1}'))
        self.assertEqual(relay.render('<134>no object', 'json', 'x')[1], 'raw')


RSYSLOGD = shutil.which('rsyslogd', path='/usr/sbin:/sbin:/usr/bin')


@unittest.skipUnless(RSYSLOGD and shutil.which('ss'), 'rsyslogd is not installed here')
class TestRealRsyslog(unittest.TestCase):
    """The generated configuration in a real rsyslogd, on a free port of the loopback addresses."""

    MAJOR = 4

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='jtrelay')
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            cls.port = s.getsockname()[1]
        cls.formats = {'127.0.0.%d' % (i + 2): f for i, f in enumerate(relay.FORMATS)}
        devices = [{'ip': ip, 'name': 'dev-' + f, 'format': f, 'silent': 0} for ip, f in cls.formats.items()]
        conf = relay.rsyslog_conf(devices, relay.options({'port': cls.port, 'major': cls.MAJOR})).replace(relay.LOG_DIR, cls.tmp)
        with open(cls.tmp + '/rsyslog.conf', 'w') as fh:
            fh.write(conf)
        shutil.copy(RSYSLOGD, cls.tmp + '/rsyslogd-copy')
        check = subprocess.run([cls.tmp + '/rsyslogd-copy', '-N1', '-f', cls.tmp + '/rsyslog.conf'], capture_output=True, text=True)
        cls.check = check.stdout + check.stderr
        cls.log = open(cls.tmp + '/daemon.txt', 'w')
        cls.proc = subprocess.Popen([cls.tmp + '/rsyslogd-copy', '-n', '-iNONE', '-f', cls.tmp + '/rsyslog.conf'],
                                    stdout=cls.log, stderr=cls.log)
        for _ in range(50):
            time.sleep(0.1)
            try:
                socket.create_connection(('127.0.0.1', cls.port), 1).close()
                break
            except OSError:
                pass

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(10)
        cls.log.close()
        shutil.rmtree(cls.tmp)

    def send(self, line, source, tcp=False):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
            s.bind((source, 0))
            s.connect(('127.0.0.1', self.port))
            s.sendall(line.encode() + (b'\n' if tcp else b''))

    def lines(self, name, want):
        got = []
        for _ in range(50):
            if os.path.exists('%s/%s' % (self.tmp, name)):
                with open('%s/%s' % (self.tmp, name), encoding='utf-8') as fh:
                    got = fh.read().split('\n')[:-1]
                if len(got) >= want:
                    break
            time.sleep(0.1)
        return got

    def test_configuration_is_accepted_without_a_complaint(self):
        self.assertNotRegex(self.check, r'(?i)error|warning|invalid')

    def test_same_lines_as_render(self):
        cut = re.compile(r'^[A-Z][a-z]{2} [ \d]\d [\d:]{8} ')
        for ip, fmt in self.formats.items():
            for i, (line, _how, _body) in enumerate(LINES):
                self.send(line, ip, tcp=True)
                got = self.lines('dev-%s.log' % fmt, i + 1)
                self.assertEqual(len(got), i + 1, (fmt, line))
                want = relay.render(line, fmt, 'dev-' + fmt, major=self.MAJOR)[0]
                self.assertEqual(cut.sub('', got[-1]), cut.sub('', want), (fmt, line))

    def test_test_records_and_unlisted_senders(self):
        self.send('<134>jt-relay-test: id=AB12CD34 device="dev-nobody" proto=udp', '127.0.0.1')
        self.send('<134>Dec 22 10:00:00 dev-json x: from an address that is not in the list', '127.0.0.77')
        got = self.lines('unlisted.txt', 1)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split()[3], '127.0.0.77')
        self.assertFalse(os.path.exists(self.tmp + '/dev-nobody.log'))


class TestRealRsyslogFor5x(TestRealRsyslog):
    MAJOR = 5


if __name__ == '__main__':
    unittest.main()
