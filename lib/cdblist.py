"""Reading and changing CDB lists of any size, one page or one entry at a time.

A list can hold a million entries (a malware hash list is about 100 MB), so nothing
here returns a whole file: a page is read through an index of line offsets, a search
keeps only the offsets of its matches, and a change copies the file next to itself in
blocks and moves the copy into place.
"""
import collections
import os
import re
import threading

BLOCK = 4 << 20
STEP = 1000               # one remembered offset per this many lines
MAX_PAGE = 500
MAX_MATCHES = 100000      # a search stops here; nobody pages further than that
MAX_FIELD = 4096
SCOPES = ('both', 'key', 'value')

_index = {}               # path -> (signature, line count, [offset of line 0, STEP, 2*STEP...])
_found = collections.OrderedDict()   # (path, signature, needle, scope) -> (offsets, complete)
_lock = threading.Lock()
_write_lock = threading.Lock()


class ListError(Exception):
    """A request that cannot be done; the text is shown to the user."""


class ListChanged(ListError):
    """The file is no longer the one the caller saw."""


def signature(path):
    st = os.stat(path)
    return '%d-%d' % (st.st_size, st.st_mtime_ns)


def split(line):
    """(key, value) of one line, without the quotes Wazuh allows around either."""
    line = line.rstrip('\r\n')
    if line.startswith('"'):
        end = line.find('"', 1)
        if end > 0:
            key, rest = line[1:end], line[end + 1:]
            value = rest[1:] if rest.startswith(':') else rest
        else:
            key, _, value = line.partition(':')
    else:
        key, _, value = line.partition(':')
    if len(value) > 1 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return key, value


def join(key, value, quote_key=False, quote_value=False):
    """The line for an entry. A colon inside a key or a value needs the quotes."""
    for name, text in (('key', key), ('value', value)):
        if len(text) > MAX_FIELD:
            raise ListError('The %s is longer than %d characters' % (name, MAX_FIELD))
        if any(c in text for c in '"\r\n\0'):
            raise ListError('The %s cannot contain a quotation mark or a line break' % name)
    if not key.strip():
        raise ListError('A key is required')
    k = '"%s"' % key if quote_key or ':' in key or key.startswith('#') else key
    v = '"%s"' % value if value and (quote_value or ':' in value) else value
    return '%s:%s' % (k, v)


def _text(raw):
    return raw.decode('utf-8', 'replace')


def _lines(fh, start=0):
    """(offset, block of whole lines), so a search never holds more than a few MB."""
    fh.seek(start)
    offset, rest = start, b''
    while True:
        block = fh.read(BLOCK)
        if not block:
            break
        block = rest + block
        cut = block.rfind(b'\n') + 1
        rest = block[cut:]
        if cut:
            yield offset, block[:cut]
            offset += cut
    if rest:
        yield offset, rest


def index(path):
    """(signature, number of lines, remembered offsets) of the file as it is now."""
    sig = signature(path)
    with _lock:
        hit = _index.get(path)
        if hit and hit[0] == sig:
            return hit
    count, offsets = 0, [0]
    with open(path, 'rb') as fh:
        for base, block in _lines(fh):
            n = block.count(b'\n') + (0 if block.endswith(b'\n') else 1)
            mark = len(offsets) * STEP
            if mark == count:                      # the block starts with a marked line
                offsets.append(base)
                mark += STEP
            if mark < count + n:
                for i, m in enumerate(re.finditer(b'\n', block), count + 1):
                    if i == mark and i < count + n:
                        offsets.append(base + m.end())
                        mark += STEP
            count += n
    hit = (sig, count, offsets)
    with _lock:
        _index[path] = hit
    return hit


def count(path):
    return index(path)[1]


def _row(offset, raw):
    text = _text(raw)
    key, value = split(text)
    return {'at': offset, 'line': text.rstrip('\r\n'), 'key': key, 'value': value}


def _search(path, sig, needle, scope):
    cached = (path, sig, needle, scope)
    with _lock:
        if cached in _found:
            _found.move_to_end(cached)
            return _found[cached]
    # bytes.lower() folds ASCII only, on both sides, and is far faster than a pattern without case
    wanted, low = needle.encode('utf-8').lower(), needle.lower()
    offsets, complete = [], True
    with open(path, 'rb') as fh:
        for base, block in _lines(fh):
            folded = block.lower()
            at = folded.find(wanted)
            while at >= 0:
                start = block.rfind(b'\n', 0, at) + 1
                end = block.find(b'\n', at)
                end = len(block) if end < 0 else end + 1
                at = folded.find(wanted, end)
                if scope != 'both' and low not in split(_text(block[start:end]))[scope == 'value'].lower():
                    continue
                if len(offsets) == MAX_MATCHES:
                    complete = False
                    break
                offsets.append(base + start)
            if not complete:
                break
    with _lock:
        _found[cached] = (offsets, complete)
        while len(_found) > 8:
            _found.popitem(last=False)
    return offsets, complete


def page(path, offset=0, limit=100, needle='', scope='both'):
    """One page of the list, or of the entries that contain the text."""
    offset, limit = max(0, int(offset)), max(1, min(int(limit), MAX_PAGE))
    if scope not in SCOPES:
        raise ListError('Unknown search field')
    if len(needle) > 256:
        raise ListError('The search text is too long')
    sig, lines, marks = index(path)
    rows, complete, total = [], True, lines
    with open(path, 'rb') as fh:
        if needle:
            offsets, complete = _search(path, sig, needle, scope)
            total = len(offsets)
            for at in offsets[offset:offset + limit]:
                fh.seek(at)
                rows.append(_row(at, fh.readline()))
        elif offset < lines:
            mark = min(offset // STEP, len(marks) - 1)
            fh.seek(marks[mark])
            for _ in range(offset - mark * STEP):
                fh.readline()
            for _ in range(limit):
                at, raw = fh.tell(), fh.readline()
                if not raw:
                    break
                rows.append(_row(at, raw))
    return {'rows': rows, 'total': total, 'entries': lines, 'complete': complete, 'offset': offset,
            'limit': limit, 'signature': sig, 'size': os.path.getsize(path)}


def find_key(path, key):
    """The entry with exactly this key, or None."""
    wanted = key.encode('utf-8')
    with open(path, 'rb') as fh:
        for base, block in _lines(fh):
            at = block.find(wanted)
            while at >= 0:
                start = block.rfind(b'\n', 0, at) + 1
                end = block.find(b'\n', at)
                end = len(block) if end < 0 else end + 1
                if at - start < 2 and split(_text(block[start:end]))[0] == key:
                    return _row(base + start, block[start:end])
                at = block.find(wanted, at + 1)
    return None


def _replace(path, start, end, new):
    """The file with bytes [start, end) replaced, written beside it and moved into place.
    The .tmp ending keeps the copy out of the cluster synchronisation."""
    st = os.stat(path)
    tmp = os.path.join(os.path.dirname(path), '.%s.jt.tmp' % os.path.basename(path))
    try:
        with open(path, 'rb') as src, open(tmp, 'wb') as dst:
            os.chmod(tmp, 0o600)
            left = start
            while left:
                block = src.read(min(BLOCK, left))
                if not block:
                    raise ListChanged('The list changed meanwhile')
                dst.write(block)
                left -= len(block)
            if new and start:
                src.seek(start - 1)
                if src.read(1) != b'\n':
                    dst.write(b'\n')
            dst.write(new)
            src.seek(end)
            for block in iter(lambda: src.read(BLOCK), b''):
                dst.write(block)
            dst.flush()
            os.fsync(dst.fileno())
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError:
            pass
        os.chmod(tmp, st.st_mode & 0o7777)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _entry_at(path, at, line):
    with open(path, 'rb') as fh:
        if at < 0 or at > os.path.getsize(path):
            raise ListChanged('The list changed meanwhile')
        if at:
            fh.seek(at - 1)
            if fh.read(1) != b'\n':
                raise ListChanged('The list changed meanwhile')
        else:
            fh.seek(0)
        raw = fh.readline()
    if _text(raw).rstrip('\r\n') != line:
        raise ListChanged('The list changed meanwhile')
    return at + len(raw)


def change(path, sig, action, key='', value='', at=None, line=''):
    """Add, edit or delete one entry of the file the caller saw (its signature)."""
    with _write_lock:
        if signature(path) != sig:
            raise ListChanged('The list changed meanwhile')
        if action == 'delete':
            _replace(path, at, _entry_at(path, at, line), b'')
        elif action in ('add', 'edit'):
            quote_key = quote_value = False
            if action == 'edit':
                end = _entry_at(path, at, line)
                old_key, old_value = split(line)
                quote_key = line.startswith('"')
                quote_value = bool(old_value) and line.endswith('"')
            else:
                at = end = os.path.getsize(path)
                old_key = None
            new = join(key, value, quote_key, quote_value)
            if key != old_key:
                there = find_key(path, key)
                if there:
                    raise ListError('This key is already in the list, with the value "%s"' % there['value'])
            _replace(path, at, end, new.encode('utf-8') + b'\n')
        else:
            raise ListError('Unknown action')
        return signature(path)
