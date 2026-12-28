# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Secrets in log text are masked before the text goes to an LLM.

Alerts carry whatever the logged program wrote: a URL with `?token=`, a command line with
`--password`, a header with `Authorization: Bearer`, a JSON body with `"api_key": "..."`,
including names with a prefix (`zulip_api_key=`, `x_auth_token=`). The analysis evidence, the
chat's tool results and investigations all pass through `redact()` (in ai_analysis.data_block)
before they are sent. Only the value is replaced by ***; the name stays, so the model still
sees that a secret was there. Windows message codes (%%1936) and yes/no style values are kept:
they are settings, not secrets, and the analysis needs them.
"""
from __future__ import annotations

import re

_KEEP = r'(?!\\?["\']?(?:yes|no|true|false|on|off|none|null|[01]|%%\d+)(?=[\s;&|,}"\'\\]|$))'
_NAME = (r'[a-z0-9_.-]{0,60}(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|'
         r'private[_-]?key|auth[_-]?key|client[_-]?secret|credentials?)')


def _keep_quotes(m) -> str:
    v = m.group(2)
    for q in ('\\"', '"', "'"):
        if v.startswith(q) and v.endswith(q) and len(v) >= 2 * len(q):
            return m.group(1) + q + '***' + q
    return m.group(1) + '***'


PATTERNS = [
    (re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)', re.S),
     '[private key removed]'),
    # Authorization: Bearer xxx / Basic xxx (also inside JSON-escaped text)
    (re.compile(r'(?i)\b((?:proxy-)?authorization\\?"?\s*[:=]\s*\\?"?)(?:(?:bearer|basic|token|digest|negotiate)\s+)?'
                r'[^\s\'"\\,}]+'), r'\1***'),
    (re.compile(r'(?i)\b((?:x-[a-z0-9-]{0,40}(?:ticket|token|key|secret|auth|session|password|signature)[a-z0-9-]{0,40}|'
                r'cookie|set-cookie|api-key|private-token)\s*:\s*)[^\'"\n\\]+'), r'\1***'),
    # a token as the user name of curl, or in a variable of any name; what a command replaces by a mask
    (re.compile(r'(?i)((?:^|\s)(?:-u|--user)\s*\\?[\'"]?)(?=[a-z]{0,40}[0-9])[a-z0-9]{20,}(?=:)'), r'\1***'),
    (re.compile(r'(?i)((?:^|[\s;&|(])(?!\w{0,40}(?:sha|hash|commit|rev|digest|md5|sum|uuid|build|image|branch)\w*=)[a-z_]\w{0,60}='
                r'\\?[\'"]?)(?![/.~$])(?=[^\s\'";&|/\\]{0,60}?(?=[a-z]{0,40}[0-9])(?=[0-9]{0,40}[a-z])[a-z0-9]{20})[^\s\'";&|\\]+'), r'\1***'),
    (re.compile(r'(?i)(\bs)([/|#,@!])(?:\\.|(?!\2).){1,200}?\2((?:\*|\\\*){2,}|x{3,}|[\[<(]?(?:redacted|hidden|masked|removed|secret|password|token)[\])>]?)\2'),
     r'\1\2***\2\3\2'),
    # scheme://user:password@host
    (re.compile(r'(?i)(\b[a-z][a-z0-9+.-]{0,30}://[^/\s:@\'"]+:)[^@\s/\'"]+@'), r'\1***@'),
    # query string parameters
    (re.compile(r'(?i)([?&](?:pass(?:word)?|pwd|token|key|secret|sig|signature|auth|access_token|api_key|'
                r'apikey|code|session|sid|[a-z0-9_]{1,60}_(?:token|key|secret))=)[^&\s\'"#\\]+'), r'\1***'),
    # --password value / --api-key=value
    (re.compile(r'(?i)((?:^|\s)--?[a-z-]{0,40}(?:password|passwd|pass|pwd|passphrase|secret|token|api-?key|auth-?token|'
                r'client-secret|access-key|secret-key|private-key|storepass|keypass)(?:=|\s+))'
                r'("[^"]*"|\'[^\']*\'|[^\s"\\]+)'), r'\1***'),
    # name=value, name: value, "name": "value" (JSON, also escaped inside a JSON string)
    (re.compile(r'(?i)((?<![a-z0-9])\\?["\']?' + _NAME + r'\\?["\']?\s*[:=]\s*)' + _KEEP +
                r'(\\?"(?:[^"\\]|\\[^"])*\\?"|\'[^\']*\'|[^\s,;&}"\'\\]+)'), _keep_quotes),
    # well-known token shapes
    (re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|'
                r'sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|'
                r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})'), '***'),
]


def redact(text: str) -> str:
    if not text:
        return text
    for rx, repl in PATTERNS:
        text = rx.sub(repl, text)
    return text
