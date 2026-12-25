# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""The AI chat's preview pane: an HTML page, a Mermaid diagram, an SVG or a Markdown document the
model wrote, served as a page of its own (ported from the same author's Graylog archive tool).

What the model writes can be steered by text inside the logs it read, so the page runs in a sandbox:
the response carries a CSP with `sandbox allow-scripts` (an opaque origin: no cookies, no
jt-wazuh-mgr API, no parent page), no network at all (connect, img, font, frame and form are all
'none' except inline and data:), no navigation of the top page and no popups; the chat page frames it
with sandbox="allow-scripts" again. Chart.js and Mermaid are inlined from lib/ai_assets (MIT), never
loaded from a network.
"""
from __future__ import annotations

import html
import json
import os
import re

ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ai_assets')
PREVIEW_MAX_CHARS = 1_000_000
CSP = ("sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
       "img-src data: blob:; font-src data:; connect-src 'none'; media-src 'none'; frame-src 'none'; "
       "worker-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'")
KINDS = ('html', 'mermaid', 'svg', 'markdown')
_FENCE = re.compile(r'```[ \t]*(html|mermaid|svg|markdown|md)[ \t]*\n(.*?)\n```', re.S | re.I)
_OPEN_FENCE = re.compile(r'```[ \t]*(html|mermaid|svg|markdown|md)[ \t]*\n(.*)\Z', re.S | re.I)
_THEMES = ('light', 'dark')


def _kind(k: str) -> str:
    k = k.lower()
    return 'markdown' if k == 'md' else k


def blocks(text: str, partial: bool = False) -> list:
    """[(kind, source)] of an answer. `partial`: the answer is still being written, so a last block
    whose closing fence has not come yet counts too."""
    text = text or ''
    out, end = [], 0
    for m in _FENCE.finditer(text):
        out.append((_kind(m.group(1)), m.group(2)))
        end = m.end()
    if partial:
        m = _OPEN_FENCE.search(text, end)
        if m and '```' not in m.group(2):
            out.append((_kind(m.group(1)), m.group(2)))
    return out


_cache: dict = {}


def asset(name: str) -> str:
    if name not in _cache:
        try:
            with open(os.path.join(ASSETS, name), encoding='utf-8') as fh:
                _cache[name] = fh.read()
        except OSError:
            _cache[name] = ''
    return _cache[name]


def _script(js: str) -> str:
    return '<script>' + js.replace('</script', '<\\/script') + '</script>'


# a diagram with a syntax error says so in the reader's language, with the reason and its source
MERMAID_FAIL = {
    'en': {'t': 'The model wrote this diagram with a syntax error, so it cannot be drawn.',
           'h': "Ask the model to fix the diagram's syntax and it is drawn again.", 's': 'Its source:',
           'f': 'Drawn after repairing a syntax mistake the model made.'},
    'zh-TW': {'t': '模型寫的這張圖語法有誤，無法繪製。', 'h': '請模型修正這張圖的語法，就會重新畫出。', 's': '原始碼：',
              'f': '已自動修正模型的語法錯誤後繪製。'},
    'ja': {'t': 'モデルが書いたこの図は構文に誤りがあり、描画できません。', 'h': 'モデルに図の構文を直すよう頼むと、もう一度描画されます。',
           's': 'ソース：', 'f': 'モデルの構文の誤りを自動で直して描画しました。'},
}
_MERMAID_STYLE = ('<style>.mermaid-bad{border:1px solid #e5484d55;border-left:4px solid #e5484d;border-radius:8px;'
                  'padding:12px 14px;margin:8px 0;font:14px/1.5 sans-serif}.mermaid-bad .mh{margin:0 0 6px;font-weight:600}'
                  '.mermaid-bad pre.err{margin:0 0 8px;color:#c4282d;white-space:pre-wrap;font-size:12px}'
                  '.mermaid-bad .ms{margin:0 0 4px;opacity:.75;font-size:12px}'
                  '.mermaid-bad pre.src{margin:0;padding:8px;border-radius:6px;background:#8881;white-space:pre-wrap;'
                  'font-size:12px;max-height:320px;overflow:auto}'
                  '.mermaid-fixed{margin:4px 0 0;font:12px/1.4 sans-serif;opacity:.7}'
                  'foreignObject>div[style*="max-width"]{display:table!important;white-space:break-spaces!important;'
                  'overflow-wrap:anywhere}'
                  '.cluster-label foreignObject{overflow:visible}'
                  '.cluster-label foreignObject>div{display:block!important;width:max-content!important;'
                  'max-width:none!important;white-space:nowrap!important;position:relative;left:50%;'
                  'transform:translateX(-50%)}</style>')


def mermaid_script(theme: str, lang: str = 'en') -> str:
    words = json.dumps(MERMAID_FAIL.get(lang) or MERMAID_FAIL['en'], ensure_ascii=False)
    style = _MERMAID_STYLE.replace('color:#c4282d', 'color:#ff8a8a') if theme == 'dark' else _MERMAID_STYLE
    return (style + _script('window.JT_MERMAID=' + words + ';') + _script(asset('mermaid.min.js'))
            + _script("mermaid.initialize({startOnLoad:false,securityLevel:'strict',suppressErrorRendering:true,theme:'"
                      + ('dark' if theme == 'dark' else 'default') + "'});")
            + _script(asset('mermaid_run.js')))


# Dark page -> light page: invert, turn the hues back, and invert pictures again. A dashboard the model wrote
# for the dark theme is shown light when the reader's page is light.
LIGHTEN_JS = r"""() => {
  const rgb = (c) => { const m = /rgba?\(([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?/.exec(c || '');
    return m && (m[4] === undefined || +m[4] > 0.5) ? [+m[1], +m[2], +m[3]] : null; };
  const lum = (c) => (0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]) / 255;
  const root = document.documentElement, body = document.body;
  let bg = rgb(getComputedStyle(body).backgroundColor) || rgb(getComputedStyle(root).backgroundColor);
  if (!bg) {
    const big = [...body.children].find((e) => e.getBoundingClientRect().width >= innerWidth * 0.9);
    bg = big && rgb(getComputedStyle(big).backgroundColor);
  }
  if (!bg || lum(bg) >= 0.45) return false;
  root.style.background = '#000';
  if (rgb(getComputedStyle(body).backgroundColor)) body.style.backgroundColor = '#000';
  root.style.filter = 'invert(1) hue-rotate(180deg)';
  const st = document.createElement('style');
  st.textContent = 'img, video, picture, [style*="background-image"] { filter: invert(1) hue-rotate(180deg); }';
  document.head.appendChild(st);
  return true;
}"""


# ---- Markdown -> page (escape first, then a small set of formatting; no network) -------------------

_FENCE_OPEN = re.compile(r'^(```|~~~)\s*([A-Za-z0-9_+-]*)\s*$')
_HR = re.compile(r'^\s{0,3}([-*_])(\s*\1){2,}\s*$')
_HEAD = re.compile(r'^(#{1,6})\s+(.*?)\s*#*\s*$')
_LIST = re.compile(r'^\s*([-*+]|\d+[.)])\s+(.*)$')
_TABLE_SEP = re.compile(r'^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$')


def _inline(s: str) -> str:
    """`s` is already escaped."""
    codes = []

    def keep(m):
        codes.append('<code>%s</code>' % m.group(1))
        return '\x00%d\x00' % (len(codes) - 1)
    s = re.sub(r'`([^`]+)`', keep, s)
    s = re.sub(r'!\[([^\]]*)\]\(([^)\s]+)\)', lambda m: '<span class="img">[%s]</span>' % (m.group(1) or 'image'), s)
    s = re.sub(r'\[([^\]]+)\]\((https?://[^)\s]+)\)',
               lambda m: '<a href="%s" rel="noopener noreferrer">%s</a>' % (m.group(2), m.group(1)), s)
    s = re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', s)
    s = re.sub(r'__(.+?)__', r'<strong>\1</strong>', s)
    s = re.sub(r'(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])', r'<em>\1</em>', s)
    s = re.sub(r'~~(.+?)~~', r'<del>\1</del>', s)
    return re.sub(r'\x00(\d+)\x00', lambda m: codes[int(m.group(1))], s)


def split_row(row: str) -> list:
    """One table row -> its cells; a | inside a code span or written as \\| belongs to the cell."""
    row = row.strip()
    if row.startswith('|'):
        row = row[1:]
    if row.endswith('|') and not row.endswith('\\|'):
        row = row[:-1]
    guard = row.count('`') % 2 == 0
    out, cur, in_code, k = [], [], False, 0
    while k < len(row):
        ch = row[k]
        if ch == '\\' and row[k + 1:k + 2] == '|':
            cur.append('|')
            k += 2
            continue
        if ch == '`' and guard:
            in_code = not in_code
        if ch == '|' and not in_code:
            out.append(''.join(cur))
            cur = []
        else:
            cur.append(ch)
        k += 1
    out.append(''.join(cur))
    return [c.strip() for c in out]


def _cells(row: str, width: int = 0) -> list:
    c = split_row(row)
    if width and len(c) > width:
        c = c[:width - 1] + [' | '.join(c[width - 1:])]
    return c + [''] * (width - len(c))


def render_markdown(src: str) -> tuple:
    """(HTML body, has a mermaid diagram)."""
    lines = html.escape(src or '', quote=True).split('\n')
    out, mermaid, i = [], False, 0
    while i < len(lines):
        ln = lines[i]
        m = _FENCE_OPEN.match(ln)
        if m:
            fence, lang = m.group(1), m.group(2).lower()
            buf = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith(fence):
                buf.append(lines[i])
                i += 1
            i += 1
            if lang == 'mermaid':
                mermaid = True
                out.append('<pre class="mermaid">%s</pre>' % '\n'.join(buf))
            else:
                out.append('<pre><code>%s</code></pre>' % '\n'.join(buf))
            continue
        if not ln.strip():
            i += 1
            continue
        if _HR.match(ln):
            out.append('<hr>')
            i += 1
            continue
        h = _HEAD.match(ln)
        if h:
            n = len(h.group(1))
            out.append('<h%d>%s</h%d>' % (n, _inline(h.group(2)), n))
            i += 1
            continue
        if '|' in ln and i + 1 < len(lines) and _TABLE_SEP.match(lines[i + 1]):
            head = _cells(ln)
            i += 2
            rows = []
            while i < len(lines) and '|' in lines[i] and lines[i].strip():
                rows.append(_cells(lines[i], len(head)))
                i += 1
            out.append('<table><thead><tr>' + ''.join('<th>%s</th>' % _inline(c) for c in head) + '</tr></thead><tbody>'
                       + ''.join('<tr>' + ''.join('<td>%s</td>' % _inline(c) for c in r) + '</tr>' for r in rows)
                       + '</tbody></table>')
            continue
        if ln.lstrip().startswith('&gt;'):
            buf = []
            while i < len(lines) and lines[i].lstrip().startswith('&gt;'):
                buf.append(lines[i].lstrip()[4:].lstrip())
                i += 1
            out.append('<blockquote>' + '<br>'.join(_inline(b) for b in buf) + '</blockquote>')
            continue
        lm = _LIST.match(ln)
        if lm:
            tag = 'ol' if lm.group(1)[0].isdigit() else 'ul'
            items = []
            while i < len(lines) and _LIST.match(lines[i]):
                items.append(_inline(_LIST.match(lines[i]).group(2)))
                i += 1
            out.append('<%s>' % tag + ''.join('<li>%s</li>' % x for x in items) + '</%s>' % tag)
            continue
        para = []
        while i < len(lines) and lines[i].strip() and not (
                _FENCE_OPEN.match(lines[i]) or _HEAD.match(lines[i]) or _HR.match(lines[i])
                or _LIST.match(lines[i]) or lines[i].lstrip().startswith('&gt;')):
            para.append(_inline(lines[i]))
            i += 1
        if para:
            out.append('<p>' + '<br>'.join(para) + '</p>')
        else:
            out.append('<p>%s</p>' % _inline(ln))
            i += 1
    return '\n'.join(out), mermaid


MD_CSS = {
    'light': '--bg:#f7f9fb;--fg:#24292f;--muted:#57606a;--line:#d3d9e0;--code:#eef1f5;--head:#e9edf2;--link:#1f5bb0;',
    'dark': '--bg:#171c2d;--fg:#e6e9f0;--muted:#a8b0c3;--line:#364261;--code:#232b43;--head:#232b42;--link:#7dd3fc;',
}


def md_style(theme: str) -> str:
    v = MD_CSS.get(theme, MD_CSS['light'])
    return ('<style>:root{' + v + '}body{margin:0;padding:20px 24px;background:var(--bg);color:var(--fg);'
            "font-family:system-ui,-apple-system,'Segoe UI','PingFang TC','Noto Sans TC','Microsoft JhengHei',sans-serif;"
            'line-height:1.65;font-size:15px}h1,h2,h3,h4{line-height:1.3;margin:1.2em 0 .5em}'
            'h1{font-size:1.6em;border-bottom:1px solid var(--line);padding-bottom:.3em}h2{font-size:1.3em}'
            'code{background:var(--code);padding:1px 5px;border-radius:4px;font-size:.9em}'
            'pre{background:var(--code);padding:12px 14px;border-radius:6px;overflow:auto}pre code{background:none;padding:0}'
            'pre.mermaid{background:none;text-align:center}'
            'table{border-collapse:collapse;margin:12px 0}th,td{border:1px solid var(--line);padding:6px 10px;text-align:left}'
            'th{background:var(--head)}blockquote{margin:12px 0;padding:4px 14px;border-left:4px solid var(--line);color:var(--muted)}'
            'hr{border:0;border-top:1px solid var(--line);margin:20px 0}a{color:var(--link)}.img{color:var(--muted)}'
            'pre.err{color:#e5484d;white-space:pre-wrap}</style>')


def document(kind: str, src: str, theme: str = 'light', lang: str = 'en') -> str:
    """The page for one block. An HTML page keeps its own colours (turned light in the light theme);
    Markdown and Mermaid follow the reader's theme."""
    src = (src or '')[:PREVIEW_MAX_CHARS]
    theme = theme if theme in _THEMES else 'light'
    lang = lang if lang in MERMAID_FAIL else 'en'
    if kind == 'markdown':
        body, has_mermaid = render_markdown(src)
        return ('<!doctype html><html><head><meta charset="utf-8">' + md_style(theme) + '</head><body>' + body
                + (mermaid_script(theme, lang) if has_mermaid else '') + '</body></html>')
    if kind == 'html':
        doc = src if re.search(r'<html|<body|<!doctype', src, re.I) else (
            '<!doctype html><html><head><meta charset="utf-8"></head><body>' + src + '</body></html>')
        if 'Chart(' in doc or 'chart.js' in doc.lower():
            lib = _script(asset('chart.umd.min.js'))
            # Chart.js before the page's own scripts; a <script src=...> stays blocked by the CSP
            doc = re.sub(r'<head[^>]*>', lambda m: m.group(0) + lib, doc, count=1, flags=re.I) \
                if re.search(r'<head[^>]*>', doc, re.I) else lib + doc
        if theme == 'light':
            fix = ("<script>window.addEventListener('load', () => setTimeout(() => { try { (" + LIGHTEN_JS
                   + ")(); } catch (e) {} }, 60));</script>")
            doc = re.sub(r'</body>', lambda m: fix + m.group(0), doc, count=1, flags=re.I) \
                if re.search(r'</body>', doc, re.I) else doc + fix
        return doc
    if kind == 'svg':
        return ('<!doctype html><html><head><meta charset="utf-8"><style>body{margin:16px;background:#fff}'
                'svg{max-width:100%;height:auto}</style></head><body>' + src + '</body></html>')
    esc = src.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    bg, fg = ('#171c2d', '#e6e9f0') if theme == 'dark' else ('#f7f9fb', '#1c2333')     # fg: the notice of a failed diagram
    return ('<!doctype html><html><head><meta charset="utf-8"><style>body{margin:16px;background:' + bg + ';color:' + fg + ';'
            'font-family:sans-serif}pre.err{color:#e5484d;white-space:pre-wrap}</style></head><body>'
            '<pre class="mermaid">' + esc + '</pre>' + mermaid_script(theme, lang) + '</body></html>')


EXT = {'html': 'html', 'svg': 'svg', 'mermaid': 'mmd', 'markdown': 'md'}
