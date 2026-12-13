"""CVE lookup (lib/ai_cve.py): only CVE ids leave, per-source failures."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tests'))
from lib import ai_cases, ai_cve, ai_tools  # noqa: E402
from test_ai import AIDirs  # noqa: E402

NVD = {'vulnerabilities': [{'cve': {
    'id': 'CVE-2021-44228', 'published': '2021-12-10', 'vulnStatus': 'Analyzed',
    'descriptions': [{'lang': 'en', 'value': 'Apache Log4j2 JNDI features ... remote code execution'}],
    'metrics': {'cvssMetricV31': [{'type': 'Primary', 'cvssData': {'baseScore': 10.0, 'baseSeverity': 'CRITICAL',
                                                                    'vectorString': 'CVSS:3.1/AV:N'}}]},
    'weaknesses': [{'description': [{'value': 'CWE-502'}]}],
    'configurations': [{'nodes': [{'cpeMatch': [
        {'vulnerable': True, 'criteria': 'cpe:2.3:a:siemens:firmware:-:*:*:*:*:*:*:*'},
        {'vulnerable': True, 'criteria': 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*', 'versionEndExcluding': '2.15.0'}]}]}],
    'references': [{'url': 'https://logging.apache.org/log4j/2.x/security.html', 'tags': ['Vendor Advisory']}],
    'cisaExploitAdd': '2021-12-10', 'cisaActionDue': '2021-12-24', 'cisaVulnerabilityName': 'Log4Shell'}}]}
KEV = {'catalogVersion': '2026.12.13', 'vulnerabilities': [{'cveID': 'CVE-2021-44228', 'vulnerabilityName': 'Log4Shell',
                                                             'dateAdded': '2021-12-10', 'knownRansomwareCampaignUse': 'Known'}]}


class TestCve(AIDirs):
    CFG = {'enabled': True, 'nvd': True, 'kev': True, 'msrc': True, 'timeout_seconds': 20}

    def setUp(self):
        super().setUp()
        ai_cve._kev.update(at=0.0, by_id=None, version='', error='')

    def test_only_cve_ids_are_accepted(self):
        ok, bad = ai_cve.normalize_ids('cve-2021-44228, CVE-2021-44228 192.168.0.5 evil.example')
        self.assertEqual(ok, ['CVE-2021-44228'])
        self.assertEqual(bad, ['192.168.0.5', 'EVIL.EXAMPLE'])
        with self.assertRaises(ai_cve.CveError):
            ai_cve.lookup(self.CFG, ['CVE-2021-%d' % (40000 + i) for i in range(6)])     # at most 5

    def test_parse_nvd_puts_named_products_first(self):
        r = ai_cve.parse_nvd(NVD, 'CVE-2021-44228')
        self.assertTrue(r['found'])
        self.assertEqual(r['cvss'][0]['score'], 10.0)
        self.assertTrue(r['products'][0].startswith('apache log4j'))
        self.assertEqual(r['cisa_kev']['added'], '2021-12-10')
        self.assertEqual(ai_cve.parse_nvd({'vulnerabilities': []}, 'x'), {'found': False})

    def test_lookup_reports_each_source_and_never_calls_a_failure_unknown(self):
        def fake(cfg, src, url, params=None, headers=None):
            if src == 'nvd':
                self.assertEqual(params, {'cveId': 'CVE-2021-44228'})          # only the id goes out
                return NVD
            if src == 'kev':
                return KEV
            raise ai_cve.CveError('MSRC did not answer in time')
        with mock.patch.object(ai_cve, '_get_json', side_effect=fake):
            out = ai_cve.lookup(self.CFG, ['CVE-2021-44228'])
        r = out['results'][0]
        self.assertEqual(r['found_in'], ['nvd', 'kev'])
        self.assertIn('error', r['msrc'])
        self.assertNotIn('note', r)
        b = ai_cve.brief(out)[0]
        self.assertEqual((b['id'], b['score'], b['kev']), ('CVE-2021-44228', 10.0, True))
        self.assertIn('https://nvd.nist.gov/vuln/detail/CVE-2021-44228', b['links'])
        self.assertNotIn('description', b)

    def test_unknown_only_when_every_source_answered(self):
        with mock.patch.object(ai_cve, '_get_json', side_effect=lambda cfg, src, url, params=None, headers=None:
                               {'vulnerabilities': []} if src == 'nvd' else KEV if src == 'kev' else {'value': []}):
            r = ai_cve.lookup(self.CFG, ['CVE-2099-0001'])['results'][0]
        self.assertEqual(r['found_in'], [])
        self.assertIn('No source knows', r['note'])

    def test_nvd_is_asked_again_after_a_timeout(self):
        calls = []

        def fake(cfg, src, url, params=None, headers=None):
            calls.append(src)
            if len(calls) == 1:
                raise ai_cve.CveError('NVD did not answer in time')
            return NVD
        with mock.patch.object(ai_cve, '_get_json', side_effect=fake):
            self.assertTrue(ai_cve.nvd(self.CFG, 'CVE-2021-44228')['found'])
        self.assertEqual(calls, ['nvd', 'nvd'])

    def test_kev_keeps_the_last_catalog_when_a_refresh_fails(self):
        with mock.patch.object(ai_cve, '_get_json', return_value=KEV):
            self.assertTrue(ai_cve.kev(self.CFG, 'CVE-2021-44228')['listed'])
        ai_cve._kev['at'] -= ai_cve.KEV_TTL + 1
        with mock.patch.object(ai_cve, '_get_json', side_effect=ai_cve.CveError('KEV could not be reached')):
            r = ai_cve.kev(self.CFG, 'CVE-2021-44228')
        self.assertTrue(r['listed'])
        self.assertIn('could not be reached', r['warning'])

    def test_settings_mask_and_clear_the_nvd_key(self):
        s = ai_cve.clean({'enabled': True, 'nvd_api_key': 'k1'}, {})
        self.assertEqual(ai_cve.public(s)['nvd_api_key'], ai_cve.MASK)
        self.assertEqual(ai_cve.clean({'nvd_api_key': ai_cve.MASK}, s)['nvd_api_key'], 'k1')
        self.assertEqual(ai_cve.clean({'nvd_api_key_clear': True}, s)['nvd_api_key'], '')
        with self.assertRaises(ValueError):
            ai_cve.clean({'enabled': True, 'nvd': False, 'kev': False, 'msrc': False}, {})
        self.assertFalse(ai_cve.ready(ai_cve.DEFAULTS))                     # off by default

    def test_the_tool_is_offered_only_when_on(self):
        ctx = ai_tools.Ctx(settings={'cve_lookup': dict(self.CFG, enabled=False)})
        ctx.allow_cve = True
        self.assertIn('turned off', ai_tools.call_tool('cve_lookup', {'ids': ['CVE-2021-44228']}, ctx)['error'])
        ctx2 = ai_tools.Ctx(settings={'cve_lookup': self.CFG})
        self.assertIn('no tool', ai_tools.call_tool('cve_lookup', {'ids': ['CVE-2021-44228']}, ctx2)['error'])
        ctx2.allow_cve = True
        with mock.patch.object(ai_cve, 'lookup', return_value={'results': []}):
            self.assertTrue(ai_tools.call_tool('cve_lookup', {'ids': ['CVE-2021-44228']}, ctx2)['ok'])


class TestCaseFileNames(unittest.TestCase):
    def test_temporary_copies_read_as_their_name(self):
        self.assertEqual(ai_cases._file_name('/tmp/jt-zbr-ai.jar10404145223386861949.jar'), 'jt-zbr-ai.jar')
        self.assertEqual(ai_cases._file_name('C:\\Temp\\x\\setup.exe'), 'setup.exe')


if __name__ == '__main__':
    unittest.main()
