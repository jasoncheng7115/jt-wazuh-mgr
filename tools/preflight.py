#!/usr/bin/env python3
"""Pre-release checks for JT Wazuh Manager.

Everything here exists because it was missed at least once. A checklist that
relies on memory fails quietly -- the version badge in the READMEs sat at 1.6.0
for nine releases while the checklist said to update it, and a decoder comment
carrying a real hostname and client IP shipped in a published pack despite a
written rule against exactly that.

Run from the project root:

    python3 tools/preflight.py

Exits non-zero if any check fails. Warnings do not fail the run but are worth
reading before tagging a release.

Standard library only, so it runs on the development host without the offline
wheels. It checks what can be checked mechanically; the steps it cannot cover --
the ZAP baseline scan, deploying, and verifying the cluster -- are listed at the
end as a reminder.
"""

import glob
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GITHUB = os.path.join(ROOT, 'github')

FAILURES = []
WARNINGS = []


def fail(check, detail):
    FAILURES.append((check, detail))


def warn(check, detail):
    WARNINGS.append((check, detail))


def read(path, binary=False):
    mode, enc = ('rb', None) if binary else ('r', 'utf-8')
    with io.open(path, mode, encoding=enc, errors=None if binary else 'ignore') as fh:
        return fh.read()


def current_version():
    m = re.search(r'__version__\s*=\s*[\'"]([^\'"]+)[\'"]',
                  read(os.path.join(ROOT, 'lib', '__init__.py')))
    return m.group(1) if m else None


# ---------------------------------------------------------------------------

def check_version_consistency(version):
    """The badge in the READMEs and on the Pages site must match lib/__init__."""
    gh_init = os.path.join(GITHUB, 'lib', '__init__.py')
    if os.path.isfile(gh_init):
        m = re.search(r'__version__\s*=\s*[\'"]([^\'"]+)[\'"]', read(gh_init))
        if not m or m.group(1) != version:
            fail('version', 'github/lib/__init__.py is %s, expected %s'
                 % (m.group(1) if m else 'unreadable', version))

    for rel in ('README.md', 'README-zh-TW.md',
                'github/README.md', 'github/README-zh-TW.md',
                'github/docs/index.html'):
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            continue
        badges = set(re.findall(r'version-([0-9]+\.[0-9]+\.[0-9]+)', read(path)))
        stale = badges - {version}
        if stale:
            fail('version', '%s carries badge %s, expected %s'
                 % (rel, ', '.join(sorted(stale)), version))


# Every translation of a document that exists, found rather than listed, so a
# language added later is covered without editing this file.
TRANSLATED_DOCS = ('CHANGELOG', 'README', 'TEST-PLAN', 'SECURITY')


def doc_variants(stem):
    """Every language variant of a document present in github/."""
    return sorted(os.path.relpath(x, ROOT)
                  for x in glob.glob(os.path.join(GITHUB, stem + '.md'))
                  + glob.glob(os.path.join(GITHUB, stem + '-*.md')))


def check_changelog(version):
    variants = doc_variants('CHANGELOG')
    if not variants:
        fail('changelog', 'no CHANGELOG in github/')
        return
    for rel in variants:
        path = os.path.join(ROOT, rel)
        if not re.search(r'^##\s*v' + re.escape(version) + r'\b', read(path), re.M):
            fail('changelog', '%s has no entry for v%s' % (rel, version))


def check_translations_link_each_other():
    """A translation nobody can reach from the others is a translation nobody
    reads. Each variant must link to every sibling, by file name."""
    for stem in TRANSLATED_DOCS:
        variants = doc_variants(stem)
        if len(variants) < 2:
            continue
        names = [os.path.basename(v) for v in variants]
        for rel in variants:
            body = read(os.path.join(ROOT, rel))
            me = os.path.basename(rel)
            missing = [n for n in names if n != me and ('(%s)' % n) not in body]
            if missing:
                fail('i18n-docs', '%s does not link to %s'
                     % (rel, ', '.join(missing)))


# Directories that are not expected to match, or are not published at all.
MIRROR_SKIP_DIRS = {
    '.git', '.vendor', '__pycache__', 'node_modules',
    'offline_packages', 'deploy', 'tmp', 'wazuh-rules',
    'docs', 'screenshots', 'images',   # binary assets, compared by name elsewhere
}
MIRROR_SKIP_SUFFIX = ('.pyc', '.pyo', '.log')


def _mirror_files(base, exclude=None):
    """Every publishable file under base, keyed by its path relative to base."""
    found = {}
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames
                       if d not in MIRROR_SKIP_DIRS and not d.startswith('.')]
        if exclude and os.path.abspath(dirpath).startswith(exclude):
            continue
        for name in filenames:
            if name.startswith('.') or name.endswith(MIRROR_SKIP_SUFFIX):
                continue
            full = os.path.join(dirpath, name)
            found[os.path.relpath(full, base)] = full
    return found


def check_github_mirror():
    """Files that exist in both trees must be identical.

    This used to compare a hardcoded list of twelve filenames, which meant it
    reported "github/ mirrors the working tree" while saying nothing about
    tools/, tests/test_ui_operations.py, TEST-PLAN.md or half of lib/. An edit
    to tools/preflight.py sat unmirrored and the check still passed -- a check
    that claims more coverage than it has is worse than no check, because it
    stops anyone looking. It now walks both trees and compares everything
    present in both.
    """
    src = _mirror_files(ROOT, exclude=os.path.abspath(GITHUB))
    dst = _mirror_files(GITHUB)
    for rel in sorted(set(src) & set(dst)):
        if read(src[rel], True) != read(dst[rel], True):
            fail('mirror', '%s differs between the working tree and github/' % rel)

    # every file under packs/, at any depth: the 5.x packs keep theirs in v5/decoders/ and the like,
    # and a fixed depth both missed those and tripped over the directories at that depth
    def pack_files(base):
        return {os.path.relpath(p, base)
                for p in glob.glob(os.path.join(base, 'packs', '**', '*'), recursive=True)
                if os.path.isfile(p) and '__pycache__' not in p}
    src = pack_files(ROOT)
    dst = pack_files(GITHUB)
    for rel in sorted(src ^ dst):
        fail('mirror', 'packs/ differs: %s' % rel)
    for rel in sorted(src & dst):
        if read(os.path.join(ROOT, rel), True) != read(os.path.join(GITHUB, rel), True):
            fail('mirror', '%s differs between the working tree and github/' % rel)


# A dotted quad, all four octets present and in range, not part of a longer
# dotted string. Without the length guard a version like 10.1.20 reads as an
# address and every Zimbra manifest trips the check.
_OCTET = r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'
INTERNAL = re.compile(
    r'(?<![\w.])(?:'
    r'192\.168\.' + _OCTET + r'\.' + _OCTET +
    r'|10\.' + _OCTET + r'\.' + _OCTET + r'\.' + _OCTET +
    r'|172\.(?:1[6-9]|2\d|3[01])\.' + _OCTET + r'\.' + _OCTET +
    r')(?![\w.])'
    r'|\b(?:edr1|edr2|dnsp1|revproxy1)\b'  # preflight:allow-example
    # jt-glogarch is a published product (and a pack here) as well as one of our hosts, so only
    # the places where it can only be the host count: a syslog header, user@host, host.domain.
    r'|(?<=:\d\d )jt-glogarch(?= )|(?<=@)jt-glogarch\b|\bjt-glogarch\.(?:jason|lan|local)\b'  # preflight:allow-example
    # A mailbox, except documentation domains (anything under example.),
    # docker-jitsi-meet's fixed internal XMPP domain meet.jitsi, and systemd's
    # template units (user@0.service), none of which name anyone. The local
    # part cannot end with a dot, so a field name such as ms-graph.@odata.type
    # (in Wazuh's alerts template) is not a mailbox.
    r'|\b[\w.+-]*[\w+-]@(?!(?:[\w-]+\.)*example\.)(?!(?:[\w-]+\.)*meet\.jitsi\b)(?![\w-]+\.service\b)(?![\w-]+\.example\b)'
    r'[\w-]+\.[a-z]{2,}\b'
)
# Addresses conventionally used as documentation placeholders, not real hosts.
# 172.31.255.x is the top of 172.16.0.0/12: pack test cases use it to check the
# edge of the private ranges.
PLACEHOLDER = re.compile(
    r'^(?:192\.168\.1\.(?:1|10|100)|192\.168\.0\.\d{1,3}|10\.0\.\d{1,3}\.\d{1,3}'
    r'|172\.31\.255\.\d{1,3})$')


def internal_names(line):
    """Every internal host, address or mailbox in a line, not only the first one: a placeholder
    early in the line would otherwise hide a real address after it."""
    # A CIDR suffix makes it a range definition, not a host. Rules that classify RFC 1918
    # sources have to name those ranges to do their job.
    return [m.group(0) for m in INTERNAL.finditer(line)
            if not PLACEHOLDER.match(m.group(0)) and not re.match(r'/\d{1,2}\b', line[m.end():])]


def check_no_internal_data():
    """Nothing published may name a real host, address or mailbox."""
    for path in glob.glob(os.path.join(GITHUB, '**', '*'), recursive=True):
        if not os.path.isfile(path):
            continue
        rel = os.path.relpath(path, GITHUB)
        if rel.startswith(('.git' + os.sep, 'screenshots' + os.sep, 'images' + os.sep)):
            continue
        if rel.startswith('CHANGELOG'):
            continue  # release notes legitimately quote measurements
        if os.path.splitext(rel)[1] not in ('.py', '.js', '.xml', '.json', '.md',
                                            '.sh', '.html', '.yaml', '.yml', '.txt', ''):
            continue
        try:
            body = read(path)
        except Exception:
            continue
        for lineno, line in enumerate(body.split('\n'), 1):
            # A line may opt out with an explicit marker. Used by this file and
            # by the tests that pin the pattern, which have to contain real-
            # looking values to be worth anything. Deliberately per-line rather
            # than per-file, so exempting tests/ wholesale is not an option.
            if ALLOW_MARKER in line:
                continue
            for name in internal_names(line):
                fail('privacy', '%s:%d names %s' % (rel, lineno, name))


ALLOW_MARKER = 'preflight' + ':allow-example'

SUBDIR = {'rule': 'rules', 'list': 'lists', 'decoder': 'decoders'}


def check_packs():
    manifests = sorted(glob.glob(os.path.join(ROOT, 'packs', '*', 'manifest.json')))
    if not manifests:
        warn('packs', 'no packs found')
        return
    seen_ids = {}
    claimed = []      # (pack, (lo, hi)) rule ID blocks already declared
    for mf in manifests:
        pdir = os.path.dirname(mf)
        pack = os.path.basename(pdir)
        try:
            m = json.loads(read(mf))
        except Exception as e:
            fail('packs', '%s: manifest is not valid JSON (%s)' % (pack, e))
            continue

        for field in ('id', 'name', 'name_zh', 'version', 'summary', 'summary_zh',
                      'notes', 'notes_zh', 'author', 'license', 'files'):
            if field not in m:
                fail('packs', '%s: manifest has no %s' % (pack, field))

        # "lo-hi", or a list of them once a pack outgrows its first block
        declared = m.get('rule_id_range', '')
        blocks = []
        for part in (declared if isinstance(declared, list) else [declared]):
            rng = re.match(r'^(\d+)\s*-\s*(\d+)$', str(part).strip())
            if rng:
                blocks.append((int(rng.group(1)), int(rng.group(2))))
            elif part:
                fail('packs', '%s: rule_id_range entry %r is not "lo-hi"' % (pack, part))
        for blo, bhi in blocks:
            for other, (olo, ohi) in claimed:
                if other != pack and blo <= ohi and olo <= bhi:
                    fail('packs', '%s: rule ID block %d-%d overlaps %s (%d-%d)'
                         % (pack, blo, bhi, other, olo, ohi))
            claimed.append((pack, (blo, bhi)))
        declared = ', '.join(declared) if isinstance(declared, list) else declared

        for entry in m.get('files', []):
            name, etype = entry.get('name', ''), entry.get('type', '')
            if etype not in SUBDIR:
                fail('packs', '%s: unknown file type %r' % (pack, etype))
                continue
            path = os.path.join(pdir, SUBDIR[etype], name)
            if not os.path.isfile(path):
                fail('packs', '%s: %s is listed but missing' % (pack, name))
                continue
            digest = hashlib.sha256(read(path, True)).hexdigest()
            if digest != entry.get('sha256'):
                fail('packs', '%s: %s has a stale sha256 in the manifest' % (pack, name))
            dest = entry.get('dest', '')
            if '..' in dest or dest.startswith('/') or not dest.startswith('etc/'):
                fail('packs', '%s: unsafe dest %r' % (pack, dest))
            elif not dest.startswith('etc/%s/' % SUBDIR[etype]):
                fail('packs', '%s: %s installs to %s, which does not match its type'
                     % (pack, name, dest))

            if etype in ('rule', 'decoder'):
                import xml.etree.ElementTree as ET
                wrapper = 'rules' if etype == 'rule' else 'decoders'
                try:
                    ET.fromstring('<%s>%s</%s>' % (wrapper, read(path), wrapper))
                except Exception as e:
                    fail('packs', '%s: %s is not well-formed XML (%s)' % (pack, name, e))

            if etype == 'rule':
                body = read(path)
                for rid in re.findall(r'<rule id="(\d+)"', body):
                    if rid in seen_ids and seen_ids[rid] != pack:
                        fail('packs', 'rule %s appears in both %s and %s'
                             % (rid, seen_ids[rid], pack))
                    seen_ids[rid] = pack
                    if blocks and not any(blo <= int(rid) <= bhi for blo, bhi in blocks):
                        fail('packs', '%s: rule %s is outside the declared range %s'
                             % (pack, rid, declared))
                for desc in re.findall(r'<description>(.*?)</description>', body, re.S):
                    if re.search(r'[一-鿿]', desc):
                        fail('i18n', '%s: %s has a non-English description: %s'
                             % (pack, name, ' '.join(desc.split())[:60]))
                check_correlation_levels(pack, name, body)

        check_pack_extras(pack, pdir, m)


# A pattern two packs must agree on. Packs install independently, so neither
# can rely on the other's rules being present, and the duplication is the price
# of that. What is not acceptable is the duplication drifting apart silently,
# which is what this check exists to prevent.
#
# Empty since jt-zimbra 3.8: its temporary-directory rules, with the build
# scratch exclusion 100810 that had to match jt-portable-detect 906234, moved
# into jt-portable-detect. Add a pair here if two packs ever share a pattern.
SHARED_PATTERNS = ()


def check_shared_patterns():
    """Rules duplicated across packs must stay identical."""
    for label, copies in SHARED_PATTERNS:
        seen = {}
        for pack, filename, rule_id in copies:
            path = os.path.join(ROOT, 'packs', pack, 'rules', filename)
            if not os.path.isfile(path):
                fail('packs', '%s: %s is missing, so %s cannot be compared'
                     % (pack, filename, label))
                continue
            block = re.search(r'<rule id="%s".*?</rule>' % rule_id, read(path), re.S)
            if not block:
                fail('packs', '%s: rule %s is gone, but %s still expects it here'
                     % (pack, rule_id, label))
                continue
            field = re.search(r'<field name="file" type="pcre2">(.*?)</field>',
                              block.group(0), re.S)
            if not field:
                fail('packs', '%s: rule %s has no file pattern to compare'
                     % (pack, rule_id))
                continue
            seen['%s/%s' % (pack, rule_id)] = field.group(1).strip()
        if len(set(seen.values())) > 1:
            fail('packs', '%s: the copies have drifted apart: %s'
                 % (label, ', '.join(sorted(seen))))


def check_pack_extras(pack, pdir, m):
    """Scripts and agent groups a pack installs are checked like its files.

    A pack that schedules an executable as root, or that creates an agent group,
    is doing more than dropping XML into etc/rules. Those parts get the same
    hash and validity checks as everything else.
    """
    import xml.etree.ElementTree as ET
    for entry in (m.get('scripts') or []):
        name = entry.get('name', '')
        path = os.path.join(pdir, 'scripts', name)
        if not os.path.isfile(path):
            fail('packs', '%s: script %s is listed but missing' % (pack, name))
            continue
        if hashlib.sha256(read(path, True)).hexdigest() != entry.get('sha256'):
            fail('packs', '%s: script %s has a stale sha256' % (pack, name))
        dest = entry.get('dest', '')
        if not dest.startswith('etc/jt-packs/bin/') or '..' in dest:
            fail('packs', '%s: script installs to %r, outside the pack bin directory'
                 % (pack, dest))
        schedule = (entry.get('cron') or '').strip()
        if schedule and not re.match(r'^[\d*/,\- ]{5,64}$', schedule):
            fail('packs', '%s: cron schedule %r is not a plain crontab expression'
                 % (pack, schedule))
        if schedule and len(schedule.split()) != 5:
            fail('packs', '%s: cron schedule %r does not have five fields'
                 % (pack, schedule))
        body = read(path)
        if not body.startswith('#!'):
            fail('packs', '%s: script %s has no shebang' % (pack, name))
        if re.search(r'[一-鿿]', body):
            fail('i18n', '%s: script %s contains non-English text' % (pack, name))

    grp = m.get('agent_group')
    if grp:
        gname = grp.get('name', '')
        if not re.match(r'^[A-Za-z0-9_-]{1,64}$', gname):
            fail('packs', '%s: agent group name %r is not a safe group name' % (pack, gname))
        cfg = os.path.join(pdir, 'agent', grp.get('config', 'agent.conf'))
        if not os.path.isfile(cfg):
            fail('packs', '%s: agent group config is missing' % pack)
        else:
            try:
                # agent.conf is a fragment, not a document: several
                # <agent_config> blocks with different os or profile
                # attributes is the normal shape, so wrap before parsing.
                ET.fromstring('<root>' + read(cfg) + '</root>')
            except Exception as e:
                fail('packs', '%s: agent group config is not well-formed XML (%s)' % (pack, e))
        for extra in (grp.get('files') or []):
            if not os.path.isfile(os.path.join(pdir, 'agent', str(extra))):
                fail('packs', '%s: agent group file %r is missing' % (pack, extra))


def check_correlation_levels(pack, name, body):
    """<if_matched_sid> does not fire against a level 0 rule.

    Measured on Wazuh 4.14.7: with the parent at level 0 the frequency rule never
    triggers however many events arrive. Level 0 means "stop processing", not
    merely "do not alert", so a silent parent must be level 1 or 2.
    """
    levels = {rid: int(lv) for rid, lv in
              re.findall(r'<rule id="(\d+)"[^>]*level="(\d+)"', body)}
    for block in re.findall(r'<rule id="(\d+)".*?</rule>', body, re.S):
        pass
    for m in re.finditer(r'<rule id="(\d+)"[^>]*>(.*?)</rule>', body, re.S):
        for parent in re.findall(r'<if_matched_sid>(\d+)</if_matched_sid>', m.group(2)):
            if levels.get(parent) == 0:
                fail('rules', '%s: rule %s correlates on %s, which is level 0 and '
                              'therefore never fires' % (pack, m.group(1), parent))


def check_index():
    idx = os.path.join(ROOT, 'packs', 'INDEX')
    if not os.path.isfile(idx):
        fail('packs', 'packs/INDEX is missing')
        return
    listed = sorted(l.strip() for l in read(idx).split('\n') if l.strip())
    actual = sorted(
        os.path.relpath(p, ROOT)
        for p in glob.glob(os.path.join(ROOT, 'packs', '**', '*'), recursive=True)
        if os.path.isfile(p) and os.path.basename(p) != 'INDEX'
        and '__pycache__' not in p.split(os.sep))   # left by the unit tests, never published
    if listed != actual:
        missing = set(actual) - set(listed)
        extra = set(listed) - set(actual)
        if missing:
            fail('packs', 'packs/INDEX omits: %s' % ', '.join(sorted(missing)))
        if extra:
            fail('packs', 'packs/INDEX lists files that do not exist: %s'
                 % ', '.join(sorted(extra)))
    gh_idx = os.path.join(GITHUB, 'packs', 'INDEX')
    if os.path.isfile(gh_idx) and read(gh_idx) != read(idx):
        fail('packs', 'github/packs/INDEX differs from packs/INDEX')


def check_i18n_build():
    """web_ui.py embeds i18n_engine.js; a stale copy silently ships old strings."""
    engine = os.path.join(ROOT, 'lib', 'i18n_engine.js')
    web = os.path.join(ROOT, 'lib', 'web_ui.py')
    if not (os.path.isfile(engine) and os.path.isfile(web)):
        return
    src, embedded = read(engine), read(web)
    keys = re.findall(r"^\s{6}'([^']{4,80})':\s*'", src, re.M)
    missing = [k for k in keys if ("'%s':" % k) not in embedded]
    if missing:
        fail('i18n', 'web_ui.py is missing %d dictionary key(s) -- run '
                     'tools/build_i18n.py (e.g. %r)' % (len(missing), missing[0]))


def check_template_js():
    """The front end lives in a non-raw Python string; one bad escape breaks it."""
    import ast
    try:
        tree = ast.parse(read(os.path.join(ROOT, 'lib', 'web_ui.py')))
    except SyntaxError as e:
        fail('syntax', 'lib/web_ui.py does not parse: %s' % e)
        return
    if subprocess.run(['which', 'node'], capture_output=True).returncode != 0:
        warn('js', 'node is not installed, template JavaScript was not checked')
        return
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if (isinstance(target, ast.Name)
                    and target.id in ('HTML_TEMPLATE', 'LOGIN_TEMPLATE')
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)):
                html = re.sub(r'\{\{.*?\}\}', '0', node.value.value)
                html = re.sub(r'\{%.*?%\}', '', html)
                js = '\n'.join(x for x in re.findall(
                    r'<script[^>]*>(.*?)</script>', html, re.S) if x.strip())
                with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False,
                                                 encoding='utf-8') as fh:
                    fh.write(js)
                    tmp = fh.name
                res = subprocess.run(['node', '--check', tmp],
                                     capture_output=True, text=True)
                os.unlink(tmp)
                if res.returncode != 0:
                    fail('js', '%s does not parse: %s'
                         % (target.id, res.stderr.strip().split('\n')[0]))


def check_screenshots():
    for rel in ('README.md', 'README-zh-TW.md'):
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            continue
        for shot in sorted(set(re.findall(r'\((screenshots/[^)]+)\)', read(path)))):
            if not os.path.isfile(os.path.join(ROOT, shot)):
                fail('docs', '%s references %s, which does not exist' % (rel, shot))
            if not os.path.isfile(os.path.join(GITHUB, shot)):
                fail('docs', '%s is not present under github/' % shot)


def check_placeholder_lists():
    """A rule matching an all-zero CDB list is coverage that cannot fire."""
    for path in sorted(glob.glob(os.path.join(ROOT, 'packs', '*', 'lists', '*'))):
        entries = [l for l in read(path).split('\n')
                   if l.strip() and not l.startswith('#')]
        if entries and all(re.match(r'^[^:]*[:=]?0{16,}', e) or re.match(r'^0{16,}', e)
                           for e in entries):
            pack = path.split(os.sep)[-3]
            warn('coverage', '%s/%s holds only placeholder entries, so the rules '
                             'matching it can never fire' % (pack, os.path.basename(path)))


def _tracked_files():
    """What git would actually publish. Anything ignored is not our problem."""
    try:
        res = subprocess.run(['git', '-C', GITHUB, 'ls-files'],
                             capture_output=True, text=True, timeout=30)
    except Exception:
        return None
    if res.returncode != 0:
        return None
    return {l.strip() for l in res.stdout.split('\n') if l.strip()}


def _install_fetches():
    """The repository paths install.sh downloads through its *_FILES lists."""
    body = read(os.path.join(ROOT, 'install.sh'))
    out = []
    for var, prefix in (('LIB_FILES', 'lib/'), ('STATIC_FILES', 'lib/static/'), ('ASSET_FILES', 'lib/ai_assets/'),
                        ('VENDOR_FILES', 'lib/vendor/')):
        m = re.search(r'^%s="([^"]+)"' % var, body, re.M)
        if m:
            out += [prefix + f for f in m.group(1).split()]
    return out


def check_publish_hygiene():
    # Only flag junk that git would actually publish. A check that fires on
    # ignored build litter every single run teaches people to skim past the
    # whole report.
    tracked = _tracked_files()
    if tracked is None:
        warn('publish', 'github/ is not a git checkout, skipped the junk-file check')
    else:
        for rel in sorted(tracked):
            base = os.path.basename(rel)
            if (base.endswith(('.pyc', '.log', '.tar.gz', '.swp'))
                    or base == '.DS_Store' or '__pycache__' in rel.split(os.sep)):
                fail('publish', 'github/ tracks %s' % rel)
        for rel in ('README.md', 'README-zh-TW.md', 'LICENSE', 'SECURITY.md',
                    'CHANGELOG.md', 'CHANGELOG-zh-TW.md', 'install.sh'):
            if rel not in tracked:
                fail('publish', 'github/%s is not tracked by git' % rel)
        # every file install.sh downloads must be in the repository it downloads from (v1.50.0
        # shipped lib/vendor/ untracked: ".gitignore: vendor/" matched it, and installs failed)
        for rel in _install_fetches():
            if rel not in tracked:
                fail('publish', 'install.sh fetches %s, but github/ does not track it (.gitignore?)' % rel)
    cfg = os.path.join(GITHUB, 'config.yaml')
    if os.path.isfile(cfg):
        body = read(cfg)
        for m in re.finditer(r'^\s*password:\s*(\S+)', body, re.M):
            value = m.group(1).strip('\'"')
            if value and not value.startswith('#') and value.lower() not in (
                    'null', '~', 'your_password', 'changeme', ''):
                fail('publish', 'github/config.yaml carries a password value')



def check_heading_version(version):
    """The README heading carries the version too, and it is not a badge.

    The badge check passed for nine releases while the heading above it still
    said v1.6.0, because nothing looked at the heading. It is the first thing
    anyone reads on the GitHub project page.
    """
    for rel in ('README.md', 'README-zh-TW.md',
                'github/README.md', 'github/README-zh-TW.md'):
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            continue
        m = re.search(r'^#\s+\S+\s+v([0-9]+\.[0-9]+\.[0-9]+)', read(path), re.M)
        if not m:
            fail('heading', '%s has no "# <name> v<version>" heading' % rel)
        elif m.group(1) != version:
            fail('heading', '%s heading says v%s, expected v%s'
                 % (rel, m.group(1), version))


def check_licence():
    """One licence, stated the same way everywhere.

    A project that says AGPL in the badge, GPL in the README and Apache in a
    pack manifest has told three different people three different things.
    """
    lic = os.path.join(GITHUB, 'LICENSE')
    if not os.path.isfile(lic):
        fail('licence', 'github/LICENSE is missing')
        return
    body = read(lic)
    if 'GNU AFFERO GENERAL PUBLIC LICENSE' not in body:
        fail('licence', 'github/LICENSE is not the AGPL text')

    stale = ('Apache-2.0', 'Apache License', 'GPL-3.0-or-later',
             'license-GPL--3.0', 'license-Apache--2.0')
    for rel in ('github/README.md', 'github/README-zh-TW.md', 'github/docs/index.html'):
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            continue
        text = read(path)
        for token in stale:
            # AGPL-3.0-or-later legitimately contains GPL-3.0-or-later.
            hits = [m.start() for m in re.finditer(re.escape(token), text)]
            hits = [h for h in hits if not text[max(0, h - 1):h + len(token)].startswith('A')]
            if hits:
                fail('licence', '%s still mentions %s' % (rel, token))

    for man in sorted(glob.glob(os.path.join(ROOT, 'packs', '*', 'manifest.json'))):
        try:
            data = json.loads(read(man))
        except Exception:
            continue
        if data.get('license') not in (None, 'AGPL-3.0-or-later'):
            fail('licence', '%s declares %s'
                 % (os.path.relpath(man, ROOT), data.get('license')))


def check_project_name():
    """The published name is jt-wazuh-mgr, lower case, everywhere.

    It had been written three ways at once -- the repository name, a title-cased
    product name in the UI, and an older one still carrying the word Agent.
    """
    wrong = ('JT Wazuh Agent Manager', 'JT Wazuh Manager', 'Jt-Wazuh-Mgr', 'JT-Wazuh-Mgr')
    # Widened 2026-09-14: this used to name five files, so the old product name
    # survived in SECURITY.md and in both changelog headers for a fortnight
    # after the rename. Everything published is checked now, not a list someone
    # has to remember to extend.
    targets = ['lib/web_ui.py', 'lib/i18n_engine.js']
    for pat in ('*.md', 'docs/*.html'):
        targets += [os.path.relpath(x, ROOT)
                    for x in sorted(glob.glob(os.path.join(GITHUB, pat)))]
    for rel in targets:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            continue
        text = read(path)
        for token in wrong:
            if token in text:
                fail('name', '%s uses "%s"; the name is jt-wazuh-mgr' % (rel, token))


def check_icons():
    """The icon set has to exist, and the pages have to point at it."""
    needed = ('icon.svg', 'favicon.ico', 'icon-16.png', 'icon-32.png',
              'icon-180.png', 'icon-192.png', 'icon-512.png')
    for name in needed:
        for base in (os.path.join(ROOT, 'images'), os.path.join(GITHUB, 'images')):
            if not os.path.isfile(os.path.join(base, name)):
                fail('icons', '%s is missing from %s'
                     % (name, os.path.relpath(base, ROOT)))
    ui = read(os.path.join(ROOT, 'lib', 'web_ui.py'))
    if 'images/icon.svg' not in ui:
        fail('icons', 'web_ui.py does not reference the project icon')
    if 'logo-1.png' in ui:
        fail('icons', 'web_ui.py still uses the company logo as its icon')


def check_agpl_source_offer():
    """AGPL section 13: a network user must be offered the source.

    For a hosted console that link in the interface is the offer, so losing it
    is a licence problem, not a cosmetic one.
    """
    ui = read(os.path.join(ROOT, 'lib', 'web_ui.py'))
    if 'AGPL-3.0' not in ui or 'github.com/jasoncheng7115/jt-wazuh-mgr' not in ui:
        fail('agpl', 'the interface does not offer its source to network users')



def check_readme_has_no_release_notes():
    """The READMEs must not carry a per-version list of changes.

    They had one. It said 1.6.1 while the badge above it said 1.6.19,
    because a second place to record releases is a second place to forget.
    The changelog is the one place; the README links to it.
    """
    banned = ("what's new", '新功能', 'release notes', '更新記錄', 'changelog entries')
    for rel in ('README.md', 'README-zh-TW.md',
                'github/README.md', 'github/README-zh-TW.md'):
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            continue
        for line in read(path).splitlines():
            if not line.startswith('##'):
                continue
            head = line.lstrip('#').strip().lower()
            if any(b in head for b in banned):
                fail('readme', '%s has a %r section; release notes belong in the changelog'
                     % (rel, line.strip()))


def _count_unittest_tests():
    # Read as syntax trees, because a class also runs the tests it inherits from a class in the
    # same file; counting the lines that say "def test_" missed those.
    import ast
    total = 0
    for path in sorted(glob.glob(os.path.join(ROOT, 'tests', 'test_*.py'))):
        classes = {n.name: n for n in ast.parse(read(path)).body if isinstance(n, ast.ClassDef)}

        def names(cls):
            found = set()
            for base in cls.bases:
                if isinstance(base, ast.Name) and base.id in classes:
                    found |= names(classes[base.id])
            # "test_x = None" switches an inherited test off
            found -= {n.id for a in cls.body if isinstance(a, ast.Assign) for t in a.targets for n in ast.walk(t) if isinstance(n, ast.Name)}
            return found | {f.name for f in cls.body if isinstance(f, ast.FunctionDef) and f.name.startswith('test_')}
        total += sum(len(names(c)) for c in classes.values())
    return total


def _count_preflight_checks():
    body = read(os.path.abspath(__file__))
    block = body[body.index('def main():'):]
    return len(re.findall(r"^\s+\('.*?',\s*(?:lambda|check_)", block, re.M))


def _count_e2e_journeys():
    path = os.path.join(ROOT, 'tests', 'e2e', 'journeys.js')
    return len(re.findall(r'await journey\(', read(path))) if os.path.isfile(path) else 0


# Each entry: label, how to count it, the unit that must follow the number, and
# a word that must appear on the line. The unit is what disambiguates -- "17
# journeys, 65 checks" sits on one line, and only the 17 is a journey count.
COUNTED = (
    ('unittest tests', _count_unittest_tests, r'項|tests?\b', ('unittest',)),
    ('preflight checks', _count_preflight_checks, r'項|checks?\b', ('preflight',)),
    ('e2e journeys', _count_e2e_journeys, r'條旅程|journeys?\b', ('e2e', 'journey', '旅程')),
)

COUNT_DOCS = ('CLAUDE.md', 'github/TEST-PLAN.md', 'github/TEST-PLAN-zh-TW.md')

# Text just before a number that makes it an item number rather than a total:
# "第 1、2、12 項", "item 12", "#12". The list may run a few numbers long.
ORDINAL_BEFORE = re.compile(r'(?:第|#|\bitems?|\bno\.)[\s\d、,，]*$', re.I)


def check_documented_counts():
    """Counts quoted in the documentation must match what actually exists.

    These drift as a family. CLAUDE.md claimed 118 tests in one section and 146
    in another while 178 existed; the published TEST-PLAN said 146 tests, 11
    preflight checks and 17 journeys when the real figures were 178, 19 and 19.
    Nothing compared any of them to the code, so every one of them was wrong at
    the same time -- and a stale number is worse than no number, because it
    invites "the suite is fine, it says 146" from someone who never ran it.

    Counted statically, by reading the source. That keeps this script
    standard-library-only: importing the suite would pull in Flask, which is not
    installed on the development host. The static count is exact for unittest --
    a subTest block reports as one test, which is what unittest counts too.

    Numbers that cannot be counted without running something -- the e2e
    assertion total needs a browser and the docker images -- are deliberately
    left alone; claiming to verify them would be worse than not checking.
    """
    for label, counter, unit, words in COUNTED:
        try:
            actual = counter()
        except (OSError, ValueError):
            continue
        if not actual:
            continue
        # A few words may sit between the number and its unit --
        # "11 mechanical pre-release checks" is the English phrasing.
        pattern = re.compile(r'(\d{2,4})[^\n]{0,24}?(?:%s)' % unit)
        for rel in COUNT_DOCS:
            path = os.path.join(ROOT, rel)
            if not os.path.isfile(path):
                continue
            body = read(path)
            for m in pattern.finditer(body):
                line = body[body.rfind('\n', 0, m.start()) + 1:
                            body.find('\n', m.end())].lower()
                if not any(w in line for w in words):
                    continue
                if label != 'e2e journeys' and ('journey' in line or '旅程' in line):
                    continue
                # "第 1、2、12 項" / "item 12" names a check, it does not count them.
                if ORDINAL_BEFORE.search(body[max(0, m.start() - 24):m.start()]):
                    continue
                if int(m.group(1)) != actual:
                    fail('counts', '%s claims %s %s on line %r, but there are %d'
                         % (rel, m.group(1), label, line.strip()[:64], actual))


def _version_tuple(v):
    return tuple(int(p) for p in v.split('.'))


# The standalone repo begins at v1.4.0 (commit "Initial release"). Everything
# older lived in the it-scripts monorepo, so those releases have no commit here
# and can never be tagged -- do not report them as missing.
REPO_FIRST_RELEASE = (1, 4, 0)


def check_sbom(version):
    """Every release ships an SBOM (owner, 2026-11-16: "every version must produce an SBOM"):
    sbom.cdx.json in the tree and in github/, for this version, and not stale."""
    import importlib.util
    path = os.path.join(ROOT, 'tools', 'make_sbom.py')
    if not os.path.exists(path):
        fail('sbom', 'tools/make_sbom.py is missing')
        return
    spec = importlib.util.spec_from_file_location('make_sbom', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for rel in ('sbom.cdx.json', 'github/sbom.cdx.json'):
        full = os.path.join(ROOT, rel)
        if not os.path.exists(full):
            fail('sbom', '%s is missing: run tools/make_sbom.py' % rel)
            continue
        try:
            bom = json.loads(read(full))
        except ValueError as e:
            fail('sbom', '%s is not JSON: %s' % (rel, e))
            continue
        if (bom.get('metadata') or {}).get('component', {}).get('version') != version:
            fail('sbom', '%s is for another version: run tools/make_sbom.py' % rel)
    if os.path.isdir(os.path.join(ROOT, 'offline_packages')):
        if read(os.path.join(ROOT, 'sbom.cdx.json')) != mod.render():
            fail('sbom', 'sbom.cdx.json is stale: run tools/make_sbom.py')


def check_vendored_mcp():
    """lib/vendor/mcp_wazuh.py is the owner's published file, unmodified and the newest on GitHub
    (owner, 2026-12-10: every release takes the latest mcp_wazuh, as the Graylog archive tool does)."""
    import contextlib
    import importlib.util
    path = os.path.join(ROOT, 'tools', 'check_mcp_wazuh.py')
    spec = importlib.util.spec_from_file_location('check_mcp_wazuh', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = mod.main([])
    text = out.getvalue().strip()
    if code:
        fail('mcp_wazuh', text)
    elif 'WARN' in text:
        warn('mcp_wazuh', text)


def check_release_tags(version):
    """Every shipped release should be reachable by tag.

    Twenty-nine were not: v1.4.1 through v1.7.0 had commits but no tags, so
    `git checkout v1.7.0` failed and GitHub could not offer a single Release.
    Nothing caught it because tagging was not on the checklist at all.

    The version being prepared is exempt -- it is tagged at the end of the
    release, after this script runs -- so a missing tag for it is a reminder,
    not a failure.
    """
    changelog = os.path.join(GITHUB, 'CHANGELOG.md')
    if not os.path.isdir(os.path.join(GITHUB, '.git')) or not os.path.isfile(changelog):
        return
    try:
        out = subprocess.run(['git', '-C', GITHUB, 'tag'],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        warn('tags', 'could not list tags: %s' % exc)
        return
    if out.returncode != 0:
        warn('tags', 'could not list tags: %s' % out.stderr.strip()[:80])
        return
    tags = set(out.stdout.split())

    released = re.findall(r'^##\s+v([0-9]+\.[0-9]+\.[0-9]+)', read(changelog), re.M)
    missing = [v for v in released
               if _version_tuple(v) >= REPO_FIRST_RELEASE
               and v != version
               and ('v' + v) not in tags]
    if missing:
        fail('tags', '%d released version(s) have no tag: %s'
             % (len(missing), ', '.join('v' + v for v in missing[:6])
                + (' ...' if len(missing) > 6 else '')))
    if ('v' + version) not in tags:
        warn('tags', 'v%s is not tagged yet -- tag it at the end of the release: '
                     "git -C github tag -a v%s -m 'jt-wazuh-mgr v%s' && "
                     'git -C github push --tags origin' % (version, version, version))


def main():
    version = current_version()
    if not version:
        print('cannot read __version__ from lib/__init__.py')
        return 2
    print('jt-wazuh-mgr pre-release checks -- v%s\n' % version)

    for label, fn in (
            ('version and badges', lambda: check_version_consistency(version)),
            ('changelog entries', lambda: check_changelog(version)),
            ('github/ mirrors the working tree', check_github_mirror),
            ('no internal hosts or addresses published', check_no_internal_data),
            ('pack manifests, hashes, rule IDs, descriptions', check_packs),
            ('packs/INDEX', check_index),
            ('i18n dictionary is embedded', check_i18n_build),
            ('template JavaScript parses', check_template_js),
            ('screenshots referenced by the READMEs', check_screenshots),
            ('CDB lists that are still placeholders', check_placeholder_lists),
            ('publishing hygiene', check_publish_hygiene),
            ('README heading version', lambda: check_heading_version(version)),
            ('release notes live only in the changelog', check_readme_has_no_release_notes),
            ('one licence, stated the same everywhere', check_licence),
            ('the project name is jt-wazuh-mgr', check_project_name),
            ('icon set present and referenced', check_icons),
            ('AGPL source offer in the interface', check_agpl_source_offer),
            ('documented counts match reality', check_documented_counts),
            ('SBOM for this version (sbom.cdx.json)', lambda: check_sbom(version)),
            ('vendored mcp_wazuh is the published version', check_vendored_mcp),
            ('every released version is tagged', lambda: check_release_tags(version)),
            ('translations link to each other', check_translations_link_each_other),
            ('patterns duplicated across packs agree', check_shared_patterns),
    ):
        before = len(FAILURES), len(WARNINGS)
        fn()
        f, w = len(FAILURES) - before[0], len(WARNINGS) - before[1]
        mark = 'FAIL' if f else ('warn' if w else ' ok ')
        print('  [%s] %s' % (mark, label))

    if WARNINGS:
        print('\nWarnings (%d):' % len(WARNINGS))
        for check, detail in WARNINGS:
            print('  %-9s %s' % (check, detail))
    if FAILURES:
        print('\nFailures (%d):' % len(FAILURES))
        for check, detail in FAILURES:
            print('  %-9s %s' % (check, detail))

    print('\nNot checked here, still required before tagging a release:')
    print('  - python3 -m unittest discover -s tests')
    print('  - tests/e2e/run.sh   (browser journeys through a real browser)')
    print('  - OWASP ZAP baseline scan, compared against the recorded baseline')
    print('  - deploy, then read the version back from the target path itself')
    print('  - on a cluster, sync rules to the worker and reload both nodes')

    if FAILURES:
        print('\n%d check(s) failed.' % len(FAILURES))
        return 1
    print('\nAll mechanical checks passed.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
