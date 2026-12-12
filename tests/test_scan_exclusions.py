"""The source code scanning (SAST) scope is the same in every scanner's settings file.

A customer's third-party source scan has to know which paths are tests, development tools, generated
files and unmodified third-party code. The one list is below; it is written into the settings of
SonarQube, Semgrep, Snyk Code, Bandit, CodeQL and GitHub linguist, and into SECURITY.md (three
languages) for scanners set up by hand. Several copies of one list drift, so every copy is read back
here -- and product source (lib/, packs/, the install scripts) must never be left out.
"""
import glob
import os
import re
import tomllib
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# the repository root: github/ when run from the working tree, the tree itself when run from github/
PUB = os.path.join(ROOT, 'github') if os.path.isfile(
    os.path.join(ROOT, 'github', 'sonar-project.properties')) else ROOT

#: the one list (change it here, then in every settings file and in SECURITY*.md)
EXCLUDED_DIRS = ['tests', 'tools', 'docs', 'lib/vendor']
EXCLUDED_FILES = ['lib/ai_assets/mermaid.min.js', 'lib/ai_assets/chart.umd.min.js',
                  'packs/*/dashboards/*.ndjson', 'packs/INDEX']
#: CodeQL reads tests and tools too: only generated files, the website and third-party code
CODEQL_IGNORED = ['docs', 'lib/vendor', 'lib/ai_assets/mermaid.min.js', 'lib/ai_assets/chart.umd.min.js',
                  'packs/*/dashboards']
NEVER_EXCLUDED = ['lib', 'lib/static', 'lib/ai_assets/mermaid_run.js', 'lib/web_ui.py', 'packs',
                  'packs5-base', 'wazuh_agent_mgr.py', 'create_api_user.py', 'install.sh', 'uninstall.sh',
                  'jt-wazuh-mgr.service']
EXTRA_OK = {'**/__pycache__'}          # never product source, never in the tree


def _read(name):
    with open(os.path.join(PUB, name), encoding='utf-8') as fh:
        return fh.read()


def _norm(p):
    p = p.strip().rstrip('/')
    while p.endswith('/**'):
        p = p[:-3]
    return p.rstrip('/')


def _sonar():
    txt = _read('sonar-project.properties').replace('\\\n', '')
    m = re.search(r'^sonar\.exclusions=(.+)$', txt, re.M)
    return [x for x in (s.strip() for s in m.group(1).split(',')) if x]


def _lines(name):
    return [x.strip() for x in _read(name).splitlines() if x.strip() and not x.strip().startswith('#')]


def _snyk():
    return [x.strip()[2:].strip() for x in _read('.snyk').splitlines() if x.strip().startswith('- ')]


def _codeql():
    body = _read('.github/codeql/codeql-config.yml')
    part = body[body.index('paths-ignore:'):]
    return [x.strip()[2:].strip() for x in part.splitlines()[1:] if x.strip().startswith('- ')]


def _covers(pattern, path):
    """Whether an exclusion (a path, or a glob) leaves this product path out."""
    if '*' in pattern:
        return any(os.path.relpath(p, PUB) == path or path.startswith(os.path.relpath(p, PUB) + '/')
                   for p in glob.glob(os.path.join(PUB, pattern)))
    return path == pattern or path.startswith(pattern + '/')


class TestScanExclusions(unittest.TestCase):

    def _check(self, name, got, want):
        have = {_norm(x) for x in got}
        for x in want:
            self.assertIn(x, have, '%s is missing %s' % (name, x))
        self.assertEqual(set(), have - set(want) - EXTRA_OK,
                         '%s leaves out paths that are not on the list in this test' % name)
        for keep in NEVER_EXCLUDED:
            for h in have:
                self.assertFalse(_covers(h, keep), '%s leaves out product source %s (via %s)' % (name, keep, h))

    def test_every_scanner_lists_the_same_exclusions(self):
        want = EXCLUDED_DIRS + EXCLUDED_FILES
        self._check('sonar-project.properties', _sonar(), want)
        self._check('.semgrepignore', _lines('.semgrepignore'), want)
        self._check('.snyk', _snyk(), want)

    def test_sonar_marks_the_tests_as_tests(self):
        txt = _read('sonar-project.properties')
        self.assertRegex(txt, r'(?m)^sonar\.tests=tests$')
        self.assertRegex(txt, r'(?m)^sonar\.test\.inclusions=tests/\*\*$')

    def test_bandit_excludes_the_same_directories(self):
        cfg = tomllib.loads(_read('pyproject.toml'))
        self.assertEqual(set(EXCLUDED_DIRS), set(cfg['tool']['bandit']['exclude_dirs']))
        self.assertNotIn('project', cfg, 'pyproject.toml is for tool settings only, not a package')

    def test_codeql_ignores_only_generated_and_third_party_files(self):
        self._check('codeql-config.yml', _codeql(), CODEQL_IGNORED)
        self.assertNotIn('tests', {_norm(x) for x in _codeql()})

    def test_linguist_marks_vendored_and_generated_files(self):
        ga = _read('.gitattributes')
        for line in ('lib/vendor/** linguist-vendored', 'lib/ai_assets/mermaid.min.js linguist-vendored',
                     'lib/ai_assets/chart.umd.min.js linguist-vendored',
                     'packs/*/dashboards/*.ndjson linguist-generated', 'packs/INDEX linguist-generated',
                     'docs/** linguist-documentation'):
            self.assertIn(line, ga)
        for keep in NEVER_EXCLUDED:
            for m in re.finditer(r'^(\S+)\s+linguist-(?:vendored|generated|documentation)', ga, re.M):
                self.assertFalse(_covers(_norm(m.group(1)), keep), '.gitattributes hides %s' % keep)

    def test_security_md_lists_the_scope_in_every_language(self):
        for name, start, end in (('SECURITY.md', '## Source code scanning scope', '## Disclaimer'),
                                 ('SECURITY-zh-TW.md', '## 原碼掃描範圍', '## 免責聲明'),
                                 ('SECURITY-ja.md', '## ソースコードスキャンの範囲', '## 免責事項')):
            body = _read(name)
            part = body[body.index(start):body.index(end)]
            for x in EXCLUDED_DIRS + EXCLUDED_FILES:
                self.assertTrue('`%s/`' % x in part or '`%s`' % x in part, '%s does not list %s' % (name, x))
            for f in ('sonar-project.properties', '.semgrepignore', '.snyk', 'pyproject.toml', '.gitattributes',
                      '.github/codeql/codeql-config.yml'):
                self.assertIn('`%s`' % f, part, '%s does not name %s' % (name, f))

    def test_excluded_and_product_paths_exist(self):
        for d in EXCLUDED_DIRS:
            self.assertTrue(os.path.isdir(os.path.join(PUB, d)), d)
        for f in EXCLUDED_FILES:
            self.assertTrue(glob.glob(os.path.join(PUB, f)), f)
        for keep in NEVER_EXCLUDED:
            self.assertTrue(os.path.exists(os.path.join(PUB, keep)), keep)

    def test_the_service_does_not_load_the_excluded_tools(self):
        # tools/ is left out because the service never imports it; a lib/ import of tools.* would
        # put scanned-out code on the running path
        for path in glob.glob(os.path.join(PUB, 'lib', '**', '*.py'), recursive=True) + \
                [os.path.join(PUB, 'wazuh_agent_mgr.py')]:
            with open(path, encoding='utf-8') as fh:
                src = fh.read()
            self.assertNotRegex(src, r'(?m)^\s*(?:from|import)\s+(?:tools|tests)\b', path)


if __name__ == '__main__':
    unittest.main()
