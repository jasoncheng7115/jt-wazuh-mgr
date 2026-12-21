"""jt-rustdesk on Wazuh 5.x (beta): the home-country list script is not used.

The 5.x decoder places a client address with the engine's geoip() (packs/jt-rustdesk/v5/PORTING.md),
so jt-rustdesk-geo.py has no 5.x mode and is not declared in v5/manager.yml (jt-wazuh-mgr does not
install it on 5.x). Run there by hand or by a copied cron line, it does nothing: no download, no files.
"""

import importlib.util
import io
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, 'packs', 'jt-rustdesk')
SCRIPT = os.path.join(PACK, 'scripts', 'jt-rustdesk-geo.py')


def load():
    spec = importlib.util.spec_from_file_location('jt_rustdesk_geo_v5', SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = previous
    return mod


class TestRustdeskGeoOn5x(unittest.TestCase):
    def setUp(self):
        self.geo = load()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        os.makedirs(os.path.join(self.d, 'bin'))
        open(os.path.join(self.d, 'bin', 'wazuh-manager-analysisd'), 'w').close()

        def no_download(*_a, **_k):
            raise AssertionError('no download on 5.x')
        self.geo.fetch = no_download

    def test_does_nothing_on_a_5x_tree(self):
        for extra in ([], ['--force'], ['--reload-if-changed']):
            err = io.StringIO()
            with redirect_stderr(err):
                self.assertEqual(self.geo.main(['--wazuh-path', self.d] + extra), 0)
            self.assertIn('Wazuh 5.x manager: nothing to do', err.getvalue())
        self.assertEqual(sorted(os.listdir(self.d)), ['bin'])

    def test_not_declared_for_5x(self):
        self.assertFalse(os.path.exists(os.path.join(PACK, 'v5', 'manager.yml')))

    def test_the_5x_rules_use_geoip_not_the_list(self):
        with open(os.path.join(PACK, 'v5', 'decoders', '10-jt-rustdesk.yml'), encoding='utf-8') as fh:
            text = fh.read()
        self.assertIn('geoip(', text)
        code = '\n'.join(l for l in text.splitlines() if not l.lstrip().startswith('#'))
        self.assertNotIn('jt-rustdesk-home', code)


if __name__ == '__main__':
    unittest.main()
