"""Lucene query strings as the AI writes them, brought into the form the indexer reads the way it was meant.

Many mistakes in a query string raise no error: the indexer answers with a wrong number. Every correction
here was measured on OpenSearch with the options this tool uses (default_operator AND, analyze_wildcard,
lenient). `a OR b AND c` counts only b AND c, `a OR NOT b` counts a AND NOT b, `field:/x/i` finds nothing,
`>=` on a keyword field compares letters. The query is parsed, and written again only when something had to
change, so a correct query stays exactly as it was. A form with no clear meaning is refused with a
QueryProblem that says how to write it. Text this parser does not know raises Unparsed: leave it alone."""

import ipaddress
import re

NUMBER = ('long', 'integer', 'short', 'byte', 'double', 'float', 'half_float', 'scaled_float', 'unsigned_long')
TEXT = ('text', 'match_only_text')
DATE = ('date', 'date_nanos')
# several values in one alert: field:(a b) can really mean both
MULTI = re.compile(r'^((?:wazuh\.)?rule\.(groups|tags|mitre|compliance|pci_dss|gdpr|hipaa|nist_800_53|tsc|gpg13)|'
                   r'(?:wazuh\.)?agent\.(groups|labels)|decoder\.parent|related\.)')
PATH_FIELD = re.compile(r'(path|file|image|url|directory|location|exe|cwd|commandline|command)$', re.I)
MAX_PARTS = 64          # so many wildcards an address range may become on a keyword field


class Unparsed(Exception):
    """Not a form this parser knows; the text is passed on as it is."""


class QueryProblem(Exception):
    """The query would be answered with a wrong number; the text says how to write it."""


# ---- reading -----------------------------------------------------------------------------

_WS = re.compile(r'\s+')
_OP = re.compile(r'(?:(and|or|not)(?=[\s(]|$)|(&&)|(\|\|))', re.I)
_FIELD = re.compile(r'([A-Za-z_@](?:[\w.@-]|\\.)*(?:\*|\\\*)?)\s*(:|>=|<=|==|!=|=|>|<)\s*')
_IN = re.compile(r'([A-Za-z_@][\w.@-]*)\s+(not\s+)?in\s*([(\[])', re.I)
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"((?:~\d*)?(?:\^[\d.]+)?)')
_SINGLE = re.compile(r"'([^']*)'(?=[\s)]|$)")
_RANGE = re.compile(r'[\[{]([^\]}]*)[\]}]')
_REGEX = re.compile(r'/((?:[^/\\\s]|\\.|(?<=[^/]) (?=[^/]*/))*)/([a-z]{0,3})(?=[\s)]|$)')
_BARE = re.compile(r'(?:\\.|[^\s()"])+')
_COMPARE = re.compile(r'(>=|<=|>|<)\s*("(?:[^"\\]|\\.)*"|[^\s()]+)')


class _Reader:
    def __init__(self, text):
        self.s, self.i, self.changed = text, 0, False
        self.last_field = None

    def ws(self):
        m = _WS.match(self.s, self.i)
        if m:
            self.i = m.end()

    def take(self, rx):
        m = rx.match(self.s, self.i)
        if m:
            self.i = m.end()
        return m

    def peek_op(self):
        self.ws()
        m = _OP.match(self.s, self.i)
        if not m:
            return None, None
        word = (m.group(1) or '').upper() or ('AND' if m.group(2) else 'OR')
        return word, m

    def sequence(self, field, depth):
        """Clauses up to the closing bracket or the end, with ordinary precedence: NOT, AND, OR."""
        if depth > 30:
            raise Unparsed('brackets too deep')
        ors, ands, seen, explicit = [], [], set(), False
        want = True         # a clause has to follow
        while True:
            op, m = self.peek_op()
            if op in ('AND', 'OR') and not (m.group(1) and self._is_word_clause(m)):
                if want:
                    raise QueryProblem('%s has nothing before it' % op)
                if m.group(1) and m.group(1) != op:
                    self.changed = True
                self.i = m.end()
                op2, m2 = self.peek_op()
                if op2 == op:
                    raise QueryProblem('%s stands twice' % op)
                seen.add(op)
                explicit = True
                if op == 'OR':
                    ors.append(ands)
                    ands = []
                want = True
                continue
            self.ws()
            if self.i >= len(self.s) or self.s[self.i] == ')':
                if want and (ands or ors):
                    raise QueryProblem('the last AND / OR / NOT has nothing after it')
                break
            if not want:
                seen.add('AND')
            ands.append(self.unary(field, depth))
            want = False
        if len(ors) and 'AND' in seen:
            self.changed = True     # without brackets the indexer reads AND and OR in one row its own way
        ors.append(ands)
        parts = [a[0] if len(a) == 1 else ('and', a) for a in ors if a]
        if not parts:
            raise QueryProblem('empty brackets')
        node = parts[0] if len(parts) == 1 else ('or', parts)
        return node, explicit

    def _is_word_clause(self, m):
        """`or:x` is a field named or."""
        return self.s[m.end():m.end() + 1] == ':'

    def unary(self, field, depth):
        op, m = self.peek_op()
        if op == 'NOT':
            if m.group(1) != 'NOT':
                self.changed = True
            self.i = m.end()
            self.ws()
            if self.i >= len(self.s) or self.s[self.i] == ')':
                raise QueryProblem('the last NOT has nothing after it')
            return ('not', self.unary(field, depth))
        c = self.s[self.i]
        nxt = self.s[self.i + 1:self.i + 2]
        if c in '!-+' and nxt and not nxt.isspace() and not (c == '-' and field and nxt.isdigit()):
            self.i += 1
            inner = self.unary(field, depth)
            return inner if c == '+' else ('not', inner)
        return self.primary(field, depth)

    def group(self, field, depth):
        self.i += 1
        node, explicit = self.sequence(field, depth + 1)
        if self.s[self.i:self.i + 1] != ')':
            raise QueryProblem('a bracket is opened and not closed')
        self.i += 1
        if self.s[self.i:self.i + 1] in ('^', '~'):
            raise Unparsed('boosted group')
        return node, explicit

    def primary(self, field, depth):
        c = self.s[self.i]
        if c == '(':
            node, _ = self.group(field, depth)
            return ('group', node)
        if field is None:
            m = _IN.match(self.s, self.i)
            if m:
                return self.in_list(m)
            m = _FIELD.match(self.s, self.i)
            if m:
                return self.clause(m, depth)
            m = _COMPARE.match(self.s, self.i)
            if m:
                if not self.last_field:
                    raise QueryProblem('%s%s has no field in front of it' % m.groups())
                self.i = m.end()
                self.changed = True     # level:>=10 AND <=12
                return ('leaf', self.last_field, 'cmp', (m.group(1), m.group(2)))
        return self.value(field)

    def in_list(self, m):
        close = ')' if m.group(3) == '(' else ']'
        end = self.s.find(close, m.end())
        if end < 0:
            raise QueryProblem('a bracket is opened and not closed')
        items = [x.strip().strip('\'"') for x in re.split(r'\s*,\s*|\s+OR\s+', self.s[m.end():end])]
        items = [x for x in items if x]
        if not items:
            raise QueryProblem('empty list after %s in' % m.group(1))
        self.i = end + 1
        self.changed = True
        node = ('group', ('or', [('leaf', m.group(1), 'quoted' if re.search(r'\s', x) else 'bare', x) for x in items]), m.group(1))
        return ('not', node) if m.group(2) else node

    def clause(self, m, depth):
        name, op = m.group(1), m.group(2)
        self.i = m.end()
        self.last_field = name
        if op in ('=', '==', '!='):
            self.changed = True
        neg = op == '!='
        if op in ('>', '<', '>=', '<='):
            v = _COMPARE.match(op + self.s[self.i:])
            if not v:
                raise QueryProblem('%s%s has no value' % (name, op))
            self.i += v.end() - len(op)
            self.changed = True
            return ('leaf', name, 'cmp', (op, v.group(2)))
        rest = self.s[self.i:self.i + 1]
        if not rest:
            raise QueryProblem('%s: has no value' % name)
        if rest in '!-' and not re.match(r'-\d', self.s[self.i:]) and re.match(r'[!-][\w"(*]', self.s[self.i:]):
            self.i += 1             # field:!x, field:-x
            self.changed, neg = True, not neg
            rest = self.s[self.i:self.i + 1]
        m2 = re.compile(r'in\s*\(', re.I).match(self.s, self.i)
        if m2:
            node = self.in_list(_InHere(name, m2))
        elif rest == '(':
            inner, explicit = self.group(name, depth)
            node = ('group', inner, name, explicit)
        else:
            node = self.value(name)
        return ('not', node) if neg else node

    def value(self, field):
        s, i = self.s, self.i
        c = s[i]
        if c == '"':
            m = self.take(_QUOTED)
            if not m:
                raise QueryProblem('a quotation mark is opened and not closed')
            return ('leaf', field, 'quoted', m.group(1), m.group(2))
        if c == "'":
            m = self.take(_SINGLE)
            if m:
                self.changed = True
                return ('leaf', field, 'quoted', m.group(1).replace('\\', '\\\\').replace('"', '\\"'), '')
        if c in '[{':
            m = self.take(_RANGE)
            if not m:
                raise QueryProblem('a bracket is opened and not closed')
            return ('leaf', field, 'range', m.group(0))
        if field and c in '<>':
            m = self.take(_COMPARE)
            if not m:
                raise QueryProblem('%s:%s has no value' % (field, c))
            return ('leaf', field, 'cmp', (m.group(1), m.group(2)))
        if c == '/':
            m = _REGEX.match(s, i)
            if m and not re.search(r'(?<!\\)/', m.group(1)):
                self.i = m.end()
                return ('leaf', field, 'regex', (m.group(1), m.group(2)))
        m = self.take(_BARE)
        if not m:
            raise Unparsed('unknown text at %d' % i)
        if s[self.i:self.i + 1] == '"':
            raise Unparsed('quotation mark inside a word')
        return ('leaf', field, 'bare', m.group(0))


class _InHere:
    """`field:in(a,b)` read like `field in (a,b)`."""

    def __init__(self, name, m):
        self._name, self._end = name, m.end()

    def group(self, n):
        return {1: self._name, 2: None, 3: '('}[n]

    def end(self):
        return self._end


# ---- putting right -----------------------------------------------------------------------

def _regex(field, body, flags):
    """(body, changed) of a regular expression in Lucene's own dialect."""
    old = body
    fold = 'i' in flags
    if body.startswith('(?i)'):
        fold, body = True, body[4:]
    body = body.replace('(?:', '(')
    if re.search(r'\(\?', body) or re.search(r'(?<!\\)\\[1-9bBAZz]', body):
        raise QueryProblem('the regular expression /%s/ uses a form the indexer does not have (look-ahead, \\b, '
                           'back references). Use wildcards (field:*part*) or a plain expression' % old[:120])
    body = re.sub(r'(?<!\\)\\d', '[0-9]', body)
    body = re.sub(r'(?<!\\)\\w', '[A-Za-z0-9_]', body)
    body = re.sub(r'(?<!\\)\\s', '[ ]', body)
    body = re.sub(r'\[([^\]]*)\[(0-9|A-Za-z0-9_| )\]', r'[\1\2', body)      # it stood inside a class
    start, end = body.startswith('^'), bool(re.search(r'(?<!\\)\$$', body))
    if start or end:            # written for an engine that looks anywhere in the value
        body = body[1:] if start else '.*' + body
        body = body[:-1] if end else body + '.*'
        body = re.sub(r'^(\.\*){2,}', '.*', body)
        body = re.sub(r'(\.\*){2,}$', '.*', body)
    if fold:
        out, i, incls = [], 0, False
        while i < len(body):
            c = body[i]
            if c == '\\' and i + 1 < len(body):
                out.append(body[i:i + 2])
                i += 2
                continue
            if not incls and c == '[':
                j = body.find(']', i + 2)
                if j > 0:
                    cls = body[i + 1:j]
                    low, up = cls.lower(), cls.upper()
                    neg = '^' if cls.startswith('^') else ''
                    out.append('[' + (cls if low == up else neg + low.lstrip('^') + up.lstrip('^')) + ']')
                    i = j + 1
                    continue
            out.append('[%s%s]' % (c.lower(), c.upper()) if c.isalpha() and c.lower() != c.upper() else c)
            i += 1
        body = ''.join(out)
    return body, body != old or bool(flags)


_V4 = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')
_CIDR = re.compile(r'^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$')
_V4_WILD = re.compile(r'^(\d{1,3})\.(?:(\d{1,3})\.)?(?:(\d{1,3})\.)?\*(?:\.\*)*$')


def _net_texts(net):
    """The IPv4 network as whole addresses and prefixes with `*`, for a field that keeps text."""
    p = net.prefixlen
    if p == 0:
        return ['*']
    step = (p + 7) // 8 * 8
    count = 2 ** (step - p)
    if count > MAX_PARTS:
        raise QueryProblem('%s is too large to search in a field that keeps addresses as text; use a network '
                           'on a /8, /16 or /24 border, or prefixes such as 10.1.*' % net)
    out = []
    for sub in net.subnets(new_prefix=step):
        octets = str(sub.network_address).split('.')[:step // 8]
        out.append('.'.join(octets) + ('.*' if step < 32 else ''))
    return out


def _esc(v):
    """Backslashes that escape nothing are doubled: DOMAIN\\root would be read as DOMAINroot."""
    if '\\\\' not in v and re.search(r'\\\w', v):
        # a Windows path written with single backslashes: the one before * is a separator too
        return re.sub(r'\\(?!")', r'\\\\', v)
    return re.sub(r'\\(\\|[^\w\s]|$)|\\', lambda m: m.group(0) if m.group(1) else '\\\\', v)


def _interval(lo, hi):
    return '/<%d-%d>/' % (lo, hi)


def _int(v):
    v = str(v).strip().strip('"')
    return int(v) if re.fullmatch(r'\d{1,12}', v) else None


_DATE_SPACE = re.compile(r'(\d{4}-\d\d-\d\d) (\d\d:\d\d(?::\d\d(?:\.\d+)?)?)')
_TOP_INT = 999999999


class _Fixer:
    def __init__(self, resolve, type_of):
        self.resolve, self.type_of = resolve, type_of
        self.changed = False
        self.names = {}

    def name(self, f):
        if f not in self.names:
            self.names[f] = self.resolve(f) or f
        if self.names[f] != f:
            self.changed = True
        return self.names[f]

    def leaf(self, field, kind, val):
        return ('leaf', field, kind, val)

    def any_of(self, field, values, kind='bare'):
        self.changed = True
        nodes = [self.leaf(field, kind, v) for v in values]
        return nodes[0] if len(nodes) == 1 else ('group', ('or', nodes), field)

    def node(self, n):
        k = n[0]
        if k in ('and', 'or'):
            return (k, [self.node(x) for x in n[1]])
        if k == 'not':
            return ('not', self.node(n[1]))
        if k == 'group':
            field = self.name(n[2]) if len(n) > 2 else None
            inner = n[1]
            if len(n) > 3 and not n[3] and inner[0] == 'and' and self.type_of(field) not in TEXT + ('',) \
                    and not MULTI.match(field) and all(x[0] == 'leaf' for x in inner[1]):
                inner = ('or', inner[1])        # one value cannot be two values
                self.changed = True
            inner = self.node(inner)
            if inner[0] in ('leaf', 'group'):
                return inner
            return ('group', inner, field) if field else ('group', inner)
        return self.fix(n)

    def fix(self, n):
        field, kind, val = n[1], n[2], n[3]
        suffix = n[4] if len(n) > 4 else ''
        if field is None:
            if kind == 'bare':
                return self.words(None, val)
            if kind == 'regex' and '/' not in val[0] and not re.search(r'[.*+?|\[(\\]', val[0]):
                self.changed = True
                return self.leaf(None, 'bare', '*%s*' % val[0])
            if kind == 'regex':
                body, ch = _regex(field, *val)
                self.changed |= ch
                return self.leaf(None, 'regex', (body, ''))
            return n
        if field == '_exists_':
            if kind in ('bare', 'quoted'):
                return self.leaf('_exists_', 'bare', self.name(val.strip()))
            return n
        f = self.name(field)
        t = self.type_of(f)
        fn = getattr(self, 'fix_' + kind)
        return fn(f, t, val, suffix)

    def words(self, field, v):
        """A word for a text field (or for every field): cut at - and the like, so it is a phrase."""
        e = _esc(v)
        if e != v:
            self.changed = True
        if re.search(r'\$\w+\$', v):
            raise QueryProblem('%s is a placeholder, not a value; write the value itself' % v)
        if re.search(r'[*?]', v) or re.search(r'[~^][\d.]*$', v):
            return self.leaf(field, 'bare', e)
        if re.search(r'[A-Za-z0-9][^\w\s*?\\.]+[A-Za-z0-9]|^/|^[A-Za-z]:|\\', v) and '"' not in v:
            self.changed = True
            return self.leaf(field, 'quoted', re.sub(r'\\([^\\\w\s])', r'\1', e))
        return self.leaf(field, 'bare', e)

    # -- one kind of value each ----------------------------------------------------------

    def fix_quoted(self, f, t, v, suffix):
        node = ('leaf', f, 'quoted', v, suffix)
        e = _esc(v)
        if e != v:
            self.changed = True
            node = ('leaf', f, 'quoted', e, suffix)
        if t in DATE:
            d = _DATE_SPACE.sub(r'\1T\2', v)
            if d != v:
                self.changed = True
                return ('leaf', f, 'quoted', d, suffix)
        if t == 'keyword' and _CIDR.match(v):
            return self.network(f, t, v)
        if re.search(r'\$\w+\$', v):
            raise QueryProblem('%s is a placeholder, not a value; write the value itself' % v)
        if t == 'ip' and _V4_WILD.match(v):
            return self.network(f, t, v)
        if re.search(r'(?<!\\)\*', v) and not suffix and (t not in TEXT or not re.search(r'\s', v)):
            # inside quotation marks * is only a character
            self.changed = True
            return self.leaf(f, 'bare', self.wild(e))
        if t in NUMBER and _int(v) is None and not re.fullmatch(r'-?\d+(\.\d+)?', v.strip()):
            return self.number(f, v)
        return node

    @staticmethod
    def wild(v):
        """A value with wildcards, every other special character escaped."""
        return re.sub(r'(\\.)|([+\-!(){}\[\]^"~:/=&|<>\s])', lambda m: m.group(1) or '\\' + m.group(2), v)

    def network(self, f, t, v):
        m = _V4_WILD.match(v)
        if m:
            parts = [x for x in m.groups() if x]
            net = '.'.join(parts + ['0'] * (4 - len(parts))) + '/%d' % (8 * len(parts))
        else:
            net = v
        try:
            n = ipaddress.ip_network(net, strict=False)
        except ValueError:
            raise QueryProblem('%s is not an address range' % v)
        self.changed = True
        if t == 'keyword':
            return self.any_of(f, _net_texts(n))
        return self.leaf(f, 'quoted', str(n))

    def number(self, f, v):
        raise QueryProblem('%s is a number: write %s:12, %s:>=10 or %s:[10 TO 15], not %s'
                           % (f, f, f, f, str(v)[:60]))

    def fix_range(self, f, t, v, suffix):
        inner = v[1:-1].strip()
        m = re.match(r'^("[^"]*"|\S+(?: \d\d:\d\d(?::\d\d)?)?)\s+to\s+("[^"]*"|\S+(?: \d\d:\d\d(?::\d\d)?)?)$', inner, re.I)
        if not m:
            m2 = re.match(r'^(\S+)\s+to$', inner, re.I) or re.match(r'^(\d+)\s*(?:\.\.|-|,)\s*(\d+)$', inner)
            if m2 and (m2.lastindex == 1 or t in NUMBER):
                lo, hi = m2.group(1), m2.group(2) if m2.lastindex > 1 else '*'
                self.changed = True
                return self.bounds(f, t, lo, hi, '[', ']', v)
            items = [x.strip().strip('\'"') for x in inner.split(',') if x.strip().strip('\'"')]
            if not items or any(re.search(r'\s', x) and t in TEXT for x in items):
                raise QueryProblem('%s:%s is not a range; write %s:[from TO to], or %s:(a OR b) for several values'
                                   % (f, v[:80], f, f))
            self.changed = True
            return self.any_of(f, [x for x in items], 'quoted' if any(re.search(r'\W', x) for x in items) else 'bare')
        if ' TO ' not in inner:
            self.changed = True
        return self.bounds(f, t, m.group(1), m.group(2), v[0], v[-1], v)

    def bounds(self, f, t, lo, hi, a, b, orig):
        if t in DATE:
            l2, h2 = (_DATE_SPACE.sub(r'\1T\2', x) for x in (lo, hi))
            if (l2, h2) != (lo, hi):
                self.changed, lo, hi = True, l2, h2
        if t in TEXT:
            raise QueryProblem('%s is a text field: a range compares letters there. Search words or a "phrase"' % f)
        if t == 'keyword':
            nl, nh = _int(lo), _int(hi)
            if (nl is not None or lo == '*') and (nh is not None or hi == '*') and (nl is not None or nh is not None):
                nl = 0 if nl is None else nl + (a == '{')
                nh = _TOP_INT if nh is None else nh - (b == '}')
                self.changed = True     # numbers kept as text: 9 comes after 10
                return self.leaf(f, 'raw', _interval(nl, max(nl, nh)))
            if _V4.match(lo.strip('"')) and _V4.match(hi.strip('"')):
                try:
                    nets = list(ipaddress.summarize_address_range(*(ipaddress.IPv4Address(x.strip('"')) for x in (lo, hi))))
                except (ValueError, TypeError):
                    raise QueryProblem('%s is not an address range' % orig)
                vals = [x for n in nets for x in _net_texts(n)]
                if len(vals) > MAX_PARTS:
                    raise QueryProblem('%s:%s is too wide for a field that keeps addresses as text; use prefixes such '
                                       'as 10.1.*' % (f, orig))
                return self.any_of(f, vals)
        if t in NUMBER:
            for x in (lo, hi):
                if x != '*' and not re.fullmatch(r'"?-?\d+(\.\d+)?"?', x):
                    self.number(f, orig)
        return self.leaf(f, 'raw', '%s%s TO %s%s' % (a, lo, hi, b))

    def fix_cmp(self, f, t, v, suffix):
        op, x = v
        if t in TEXT:
            raise QueryProblem('%s is a text field: %s compares letters there. Search words or a "phrase"' % (f, op))
        if t == 'keyword' and _int(x) is not None:
            n = _int(x)
            lo, hi = {'>=': (n, _TOP_INT), '>': (n + 1, _TOP_INT), '<=': (0, n), '<': (0, max(0, n - 1))}[op]
            self.changed = True
            return self.leaf(f, 'raw', _interval(lo, hi))
        if t in NUMBER and not re.fullmatch(r'"?-?\d+(\.\d+)?"?', x):
            self.number(f, op + x)
        if t in DATE and _DATE_SPACE.search(x):
            self.changed = True
            x = _DATE_SPACE.sub(r'\1T\2', x)
        return self.leaf(f, 'raw', op + x)

    def fix_regex(self, f, t, v, suffix):
        body, flags = v
        if t in NUMBER:
            self.number(f, '/%s/' % body)
        if not flags and re.fullmatch(r'[\w.\- ]*[\w\-][\w.\- ]*', body) and not re.search(r'\.$', body):
            # a regular expression has to match the whole value; this one means "contains"
            self.changed = True
            if PATH_FIELD.search(f) and re.fullmatch(r'\w+', body):
                return self.leaf(f, 'bare', '\\/%s\\/*' % body)
            return self.leaf(f, 'bare', '*%s*' % self.wild(body))
        body, ch = _regex(f, body, flags)
        self.changed |= ch
        return self.leaf(f, 'regex', (body, ''))

    def fix_bare(self, f, t, v, suffix):
        if t in TEXT:
            return self.words(f, v)
        if re.search(r'\$\w+\$', v):
            raise QueryProblem('%s is a placeholder, not a value; write the value itself' % v)
        if v in ('*',) or not t:
            return self.leaf(f, 'bare', v)
        parts = [x for x in re.split(r'(?<!\\)[,|]', v) if x]
        if len(parts) > 1:
            self.changed = True
            return ('group', ('or', [self.fix_bare(f, t, x, '') for x in parts]), f)
        if t in ('ip', 'keyword') and (_CIDR.match(v) or (t == 'ip' and _V4_WILD.match(v))):
            return self.network(f, t, v)
        if t in NUMBER:
            m = re.match(r'^(\d+)(?:-|\.\.)(\d+)$', v)
            if m:
                self.changed = True
                return self.leaf(f, 'raw', '[%s TO %s]' % m.groups())
            m = re.match(r'^(\d+)\+$', v)
            if m:
                self.changed = True
                return self.leaf(f, 'raw', '>=' + m.group(1))
            if not re.fullmatch(r'-?\d+(\.\d+)?', v):
                self.number(f, v)
            return self.leaf(f, 'bare', v)
        e = _esc(v)
        if e != v:
            self.changed = True
        if re.search(r'(?<!\\)[:/=]', e):
            self.changed = True
            if re.search(r'(?<!\\)[*?]', e):
                return self.leaf(f, 'bare', self.wild(e))
            return self.leaf(f, 'quoted', re.sub(r'\\([^\\\w\s])', r'\1', e))
        return self.leaf(f, 'bare', e)


# ---- writing -----------------------------------------------------------------------------

def _value(leaf):
    kind, v = leaf[2], leaf[3]
    if kind == 'quoted':
        return '"%s"%s' % (v, leaf[4] if len(leaf) > 4 else '')
    if kind == 'regex':
        return '/%s/%s' % v
    if kind == 'cmp':
        return '%s%s' % v
    return v


def _leaf_text(leaf):
    return (leaf[1] + ':' if leaf[1] else '') + _value(leaf)


def _flat(kind, node):
    """The members of an and / or node, with brackets that add nothing opened."""
    out = []
    for x in node[1]:
        inner = x
        while inner[0] == 'group':
            inner = inner[1]
        if inner[0] == kind and not (x[0] == 'group' and len(x) > 2):
            out += _flat(kind, inner)
        else:
            out.append(x)
    return out


def _bare_not(n):
    while n[0] == 'group':
        n = n[1]
    return n[0] == 'not' or (n[0] == 'and' and all(_bare_not(x) for x in n[1]))


def write(node, leaf_text=_leaf_text, collapse=True, top=True):
    """The query string of a tree. Brackets around every AND inside OR and the other way round, and a
    NOT that stands alone in its brackets gets `*:*` to be taken away from."""
    k = node[0]
    if k == 'leaf':
        return leaf_text(node)
    if k == 'group':
        field = node[2] if len(node) > 2 else None
        inner = node[1]
        if collapse and field and inner[0] in ('and', 'or') and all(x[0] == 'leaf' and x[1] == field for x in inner[1]):
            return '%s:(%s)' % (field, (' %s ' % inner[0].upper()).join(_value(x) for x in inner[1]))
        return write(inner, leaf_text, collapse, top)
    if k == 'not':
        inner = node[1]
        while inner[0] == 'group' and inner[1][0] in ('group', 'not', 'leaf'):
            inner = inner[1]
        if inner[0] == 'not':
            return write(inner[1], leaf_text, collapse, top)
        text = write(inner, leaf_text, collapse, False)
        plain = inner[0] == 'leaf' or (inner[0] == 'group' and re.match(r'^[\w.@-]+:\([^()]*\)$', text))
        text = 'NOT ' + (text if plain or text.startswith('(') and _one_group(text) else '(%s)' % text)
        return text if top else '(*:* AND %s)' % text
    parts = _flat(k, node)
    out = []
    for p in parts:
        if k == 'and' and _bare_not(p):
            # NOT inside an AND needs no `*:*` of its own
            t = write(p, leaf_text, collapse, True)
        else:
            t = write(p, leaf_text, collapse, False)
            q = p
            while q[0] == 'group':
                q = q[1]
            if q[0] in ('and', 'or') and not _one_group(t) and not re.match(r'^[\w.@-]+:\([^()]*\)$', t):
                t = '(%s)' % t
        out.append(t)
    if k == 'and' and not top and all(_bare_not(p) for p in parts):
        out.insert(0, '*:*')
    return (' %s ' % k.upper()).join(out)


def _one_group(t):
    """Whether one pair of brackets holds the whole text."""
    if not t.startswith('('):
        return False
    depth, quote, i = 0, False, 0
    while i < len(t):
        c = t[i]
        if c == '\\':
            i += 2
            continue
        if c == '"':
            quote = not quote
        elif not quote:
            depth += (c == '(') - (c == ')')
            if depth == 0:
                return i == len(t) - 1
        i += 1
    return False


def parse(text):
    """(tree, changed) of a query string; Unparsed or QueryProblem when it cannot be read."""
    r = _Reader(text)
    try:
        node, _ = r.sequence(None, 0)
    except IndexError:
        raise Unparsed('unexpected end')
    if r.i < len(r.s):
        raise QueryProblem('a bracket is closed that was never opened')
    return node, r.changed or _lost_not(node)


def _lost_not(node, parent='top'):
    """NOT where the indexer does not read it as written: beside OR, or alone in brackets."""
    k = node[0]
    if k == 'leaf':
        return False
    if k == 'group':
        return (parent != 'top' and _bare_not(node)) or _lost_not(node[1], 'group')
    if k == 'not':
        return parent in ('or', 'not') or _lost_not(node[1], 'not')
    return any(_lost_not(x, k) for x in node[1])


def repair(text, resolve=lambda f: f, type_of=lambda f: ''):
    """The query with every known mistake corrected; the text itself when nothing was wrong.
    resolve(name) -> the real field, type_of(field) -> its mapping type ('' = not known)."""
    node, changed = parse(text)
    fx = _Fixer(resolve, type_of)
    node = fx.node(node)
    return write(node) if changed or fx.changed else text


def translate(text, leaf_text):
    """The query with every single clause written by leaf_text(field, kind, value text)."""
    node, _ = parse(text)
    return write(node, lambda n: leaf_text(n[1], n[2], n[3], _leaf_text(n)), collapse=False)


GUIDE = '''How to write a query (Lucene, as in the Wazuh dashboard):
- Always put brackets when AND and OR meet: (a OR b) AND c. "Everything that is not b, or a" is a OR (*:* AND NOT b).
- Several values: field:(a OR b). Upper-case AND, OR, NOT. Phrases in "double quotation marks".
- * and ? work only outside quotation marks: agent.name:web*, never agent.name:"web*".
- Keyword fields match the whole value, upper and lower case included; part of a value is field:*part*.
- Numbers: rule.level:>=12, rule.level:[10 TO 12]. Address ranges: data.srcip:"10.1.0.0/16".
- Regular expressions /.../ must match the whole value; no ^, $ or flags.
- full_log is a text field: words and "phrases in order"; a word cannot be cut in the middle except with *.'''
