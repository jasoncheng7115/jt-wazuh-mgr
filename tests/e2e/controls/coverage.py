#!/usr/bin/env python3
"""Which controls of the web console the control tests operated.

    python3 tests/e2e/controls/coverage.py RESULT.json...     compare results of harness.js with the source
    python3 tests/e2e/controls/coverage.py --list             list the controls found in the source

The controls come from the source itself (lib/web_ui.py and lib/static/ai_chat.js): inline handlers, data-act
names, fields, links, folds, and the ones listed in bound.json that a script binds. A control passes when a test
operated it with a real event in every Wazuh version (4.x, 5.x) that showed it. A control no test ever showed is
reported too. exceptions.json names the few that a browser test cannot operate, each with the reason.
"""
import collections
import html
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
EVENTS = 'click|change|input|keydown|submit|drop|dragover|dblclick|toggle'
SOURCES = ('lib/web_ui.py', 'lib/static/ai_chat.js')


def load(name):
    with open(os.path.join(HERE, name), encoding='utf-8') as fh:
        return json.load(fh)


def attribute(text, start):
    """The attribute value that starts at `start`, with everything a script fills in replaced by a NUL."""
    out, i = [], start
    while i < len(text) and i - start < 1500:
        if text.startswith('${', i):
            depth, i = 1, i + 2
            while depth and i < len(text):
                depth += {'{': 1, '}': -1}.get(text[i], 0)
                i += 1
            out.append('\0')
            continue
        m = re.compile(r"(?<!\\)'\s*\+\s*(?:\n\s*)?(.*?)\+\s*(?:\n\s*)?'", re.S).match(text, i)
        if m and '>' not in m.group(1)[:-1].replace('=>', '').replace('> ', ''):
            quoted = re.fullmatch(r'\s*"\'"\s*\+.*\+\s*"\'"\s*', m.group(1), re.S)      # "'" + value + "'"
            fixed = re.fullmatch(r'\s*"([^"\\]*)"\s*', m.group(1))      # a value the script puts in as it stands
            out.append(fixed.group(1) if fixed else "'\0'" if quoted else '\0')
            i = m.end()
            continue
        if text[i] == '\\':
            while text[i] == '\\':
                i += 1
            out.append(text[i])
        elif text[i] == '"':
            break
        else:
            out.append(text[i])
        i += 1
    return html.unescape(re.sub(r'\s+', ' ', ''.join(out)).strip())


def generic(value):
    """The name of a control without the row, record or address it stands for."""
    value = re.sub(r'(https?://)?127\.0\.0\.1:\d+', '', value)
    value = re.sub(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{32}', '*', value)
    value = re.sub(r"'jt-[a-z0-9-]+'", "'jt-*'", value)
    return re.sub(r'\d+', 'N', value)


def matcher(pattern):
    return re.compile('.*?'.join(re.escape(p) for p in pattern.split('\0')) + r'\Z', re.S)


def shown(pattern):
    return pattern.replace('\0', '*')


def tag_end(text, start):
    """Index after the tag that opens at `start`; `>` inside an attribute does not end it."""
    i, quoted = start, False
    while i < len(text) and i - start < 3000:
        if text[i] == '"':
            quoted = not quoted
        elif text[i] == '>' and not quoted:
            return i
        i += 1
    return i


class Control:
    def __init__(self, kind, key, /, **want):
        self.kind, self.key, self.want = kind, key, want
        self.places = []
        self.literal = sum(len(v.replace('\0', '')) for v in want.values())
        main = want.get('id') or want.get('code') or want.get('bound') or want.get('link') or ''
        self.wide = kind == 'bound' or '\0' in main and (kind == 'field' or len(main.replace('\0', '')) < 7)
        self.match = {k: matcher(v) for k, v in want.items()}

    def fits(self, record):
        if self.kind == 'field' and ('id' in record) != ('id' in self.want):
            return False
        for k, rx in self.match.items():
            value = record.get(k, '')
            if k == 'cls':
                if not set(self.want[k].replace('\0', ' ').split()) <= set(value.split()):
                    return False
            elif not rx.match(re.sub(r'\s+', ' ', value).strip()):
                return False
        return True

    def __str__(self):
        return '%-7s %s   (%s)' % (self.kind, shown(self.key), ', '.join(self.places[:4]))


def inventory():
    found = {}

    def add(kind, key, place, /, **want):
        c = found.setdefault((kind, key), Control(kind, key, **want))
        c.places.append(place)

    for path in SOURCES:
        with open(os.path.join(ROOT, path), encoding='utf-8') as fh:
            text = re.sub(r'(?m)^ \* .*$', lambda m: ' ' * len(m.group()), fh.read())      # comment blocks
        name = os.path.basename(path)
        starts = [0] + [m.end() for m in re.finditer('\n', text)]

        def place(pos):
            import bisect
            return '%s:%d' % (name, bisect.bisect_right(starts, pos))

        for m in re.finditer(r'(?<![\w.-])on(%s)="' % EVENTS, text):
            code = attribute(text, m.end())
            add(m.group(1), code, place(m.start()), on=m.group(1), code=code)
        for m in re.finditer(r'data-act(-change|-input)?="(\w+)"', text):
            on = (m.group(1) or '-click')[1:]
            add('act', '%s %s' % (on, m.group(2)), place(m.start()), on=on, act=m.group(2))
        for m in re.finditer(r'<(input|select|textarea)\b(?=[\s>])', text):
            tag = text[m.start():tag_end(text, m.start())]
            get = {}
            for attr, key in (('id', 'id'), ('type', 'type'), ('name', 'name'), ('data-col', 'col'), ('data-key', 'key'), ('class', 'cls'),
                              ('onchange', 'code'), ('oninput', 'code'), ('onclick', 'code')):
                a = re.search(r'(?<![\w-])%s="' % attr, tag)
                if a and key not in get:
                    get[key] = attribute(text, m.start() + a.end())
            if get.get('type') == 'hidden':
                continue
            want = {'field': m.group(1)}
            want.update({'id': get['id']} if 'id' in get else {k: v for k, v in get.items() if v})
            if 'id' not in want and 'cls' in want:
                want['cls'] = want['cls'].strip()
            if len(want) == 1 and '=' not in tag:
                continue   # the word in a comment or a style sheet
            add('field', ' '.join('%s=%s' % kv for kv in sorted(want.items()) if kv[0] != 'field') or m.group(1), place(m.start()), **want)
        table = re.search(r'\nconst ACT = \{(.*?)\};', text, re.S)
        for act in re.findall(r'\w+', table.group(1)) if table else ():
            if not any(k[0] == 'act' and k[1].split()[1] == act for k in found):
                add('act', '* ' + act, place(table.start()), act=act)
        for m in re.finditer(r'<summary\b([^>]*)>', text):
            cls = re.search(r'class="([^"]*)"', m.group(1))
            add('summary', cls.group(1) if cls else 'summary', place(m.start()), summary=cls.group(1) if cls else 'summary')
        for m in re.finditer(r'<a\b[^>]*?href="', text):
            href = attribute(text, m.end())
            if href and not href.startswith(('#', 'javascript:')):
                add('link', href, place(m.start()), link=href)
    for name in load('bound.json'):
        add('bound', name, 'bound.json', bound=name + '\0')
    return sorted(found.values(), key=lambda c: (-c.literal, c.key.count('\0')))


def listeners():
    """Every handler a script binds, so that a new one is noticed and gets a name in bound.json."""
    out = set()
    for path in SOURCES:
        with open(os.path.join(ROOT, path), encoding='utf-8') as fh:
            for line in fh:
                for m in re.finditer(r"([\w$.()'\"#\[\]-]*)\.addEventListener\(\s*'(%s|pointerdown|wheel|keyup|mousedown)'" % EVENTS, line):
                    out.add('%s %s' % (m.group(1), m.group(2)))
                for m in re.finditer(r"([\w$.]+)\.on(%s)\s*=[^=]" % EVENTS, line):
                    out.add('%s on%s' % (m.group(1), m.group(2)))
    return out


def text(key):
    return '%s %s' % (key[0].kind, key[1])


def label(record):
    return json.dumps(record, ensure_ascii=False)


def main(argv):
    controls = inventory()
    if argv[:1] == ['--list']:
        for c in sorted(controls, key=lambda c: (c.kind, c.key)):
            print(c)
        print(len(controls), 'controls', dict(collections.Counter(c.kind for c in controls)))
        return 0
    known = load('exceptions.json')
    excused = {e['control']: e['reason'] for e in known['controls']}
    seen, used, unnamed, dialogs = {}, {}, {}, {}
    checks = failed = 0
    for path in argv:
        with open(path, encoding='utf-8') as fh:
            result = json.load(fh)
        checks += len(result['results'])
        failed += sum(not r['ok'] for r in result['results'])
        major = result['major']
        for kind, target in (('seen', seen), ('used', used)):
            for record, section in result[kind]:
                c = next((c for c in controls if c.fits(record)), None)
                if c is None:
                    unnamed.setdefault(label(record), '%s %d.x, %s' % (result['area'], major, section))
                    continue
                target.setdefault(c, {}).setdefault(major, section)
                if record.get('dialog') and not re.search('[\u3040-\u30ff\u4e00-\u9fff]', record['dialog']):   # the same dialog in English is tested
                    dialogs.setdefault((record['dialog'], major), {})[kind] = section
                if c.wide:   # the source does not say which controls these are, so each one counts
                    target.setdefault((c, generic(record.get('id') or record.get('bound') or record.get('code') or label(record))), {}).setdefault(major, section)
    problems = []
    for c in controls:
        name = '%s %s' % (c.kind, shown(c.key))
        if name in excused:
            continue
        if c not in used:
            problems.append(('never operated' if c in seen else 'never on screen', c, ''))
        else:
            for v in sorted(set(seen.get(c, ())) - set(used[c])):
                problems.append(('not operated in %d.x' % v, c, seen[c][v]))
    for key, versions in seen.items():
        if isinstance(key, tuple) and text(key) not in excused and '%s %s' % (key[0].kind, shown(key[0].key)) not in excused:
            for v in sorted(set(versions) - set(used.get(key, ()))):
                problems.append(('not operated in %d.x' % v, text(key), versions[v]))
    for (title, v), kinds in sorted(dialogs.items()):
        if 'used' not in kinds:
            problems.append(('Close or Cancel not pressed in %d.x' % v, 'dialog ' + title, kinds['seen']))
    for record, where in unnamed.items():
        problems.append(('not found in the source', record, where))
    for name in sorted(listeners() ^ set(known['listeners'])):
        problems.append(('handler bound by a script: update bound.json and exceptions.json', name, ''))
    for why, what, where in sorted(problems, key=lambda p: (p[0], str(p[1]))):
        print('%s: %s%s' % (why, what, '   [%s]' % where if where else ''))
    passed = [c for c in controls if c in used]
    print('%d of %d controls operated (4.x %d, 5.x %d), %d excused, %d open points; %d checks, %d failed' % (
        len(passed), len(controls), sum(4 in used[c] for c in passed), sum(5 in used[c] for c in passed),
        len(excused), len(problems), checks, failed))
    return 1 if problems or failed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
