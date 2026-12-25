# SPDX-License-Identifier: AGPL-3.0-or-later
"""An answer that concluded "false positive" -> the known-benign rules to add.

The page lists the open cases one of whose entities the answer or its queries name, and the other
addresses it names; the user picks, gives the reason and the expiry, and the page adds known-benign
rules (ai_known, which validates them). Nothing here writes."""
from __future__ import annotations

import ipaddress
import logging
import re

log = logging.getLogger(__name__)

MAX_CASES = 30
MAX_ADDRESSES = 20
# an address on its own: not part of a longer number, version string or host name
# (a sentence may end right after it: "." is allowed unless a digit follows)
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?!\w)(?!\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:/\d{1,3})?(?![\w:])(?!\.\d)")
_EDGE = r"[\w.@\\$-]"            # characters that continue an account, host or address


def answer_text(message: dict) -> str:
    """What the answer and its queries say: the reply, then each call's query and arguments."""
    parts = [str(message.get("content") or "")]
    for c in message.get("calls") or []:
        if not isinstance(c, dict):
            continue
        for k in ("search_query", "query"):
            if c.get(k):
                parts.append(str(c[k]))
        args = c.get("args")
        if isinstance(args, dict):
            parts.extend(str(v) for v in args.values() if isinstance(v, (str, int, float)))
    return "\n".join(parts)


def addresses(text: str) -> list[str]:
    """Addresses (and networks) the text names, first seen first; not loopback, unspecified or
    link-local, which no detector reports."""
    out: list[str] = []
    for m in list(_IPV4.finditer(text)) + list(_IPV6.finditer(text)):
        raw = m.group(0)
        try:
            net = ipaddress.ip_network(raw, strict=False) if "/" in raw else None
            ip = net.network_address if net else ipaddress.ip_address(raw)
        except ValueError as e:          # looks like one (999.1.1.1, a MAC, a time) but is not
            log.debug("Not an address: %s (%s)", raw[:60], str(e)[:80])
            continue
        if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
            continue
        val = str(net) if net else str(ip)
        if val not in out:
            out.append(val)
    return out[:MAX_ADDRESSES * 3]


def names(text: str, entity: str) -> bool:
    """The text names this entity on its own (not inside a longer account, host or address)."""
    e = str(entity or "").strip()
    if not e or len(e) > 512:
        return False
    return re.search(rf"(?<!{_EDGE}){re.escape(e)}(?!{_EDGE})", text, re.I) is not None


def plain(entity) -> str:
    """The value of a case entity: a case stores it with its kind ("source:192.0.2.1", "account:x", "hash:...")."""
    return re.sub(r"^(?:source|account|hash):", "", str(entity or ""))


def candidates(message: dict, cases: list[dict]) -> dict:
    """{cases: the open cases one of whose entities the answer names (as given, with `matched` = those
    entities), addresses: the other addresses it names}."""
    text = answer_text(message)
    hit = []
    for c in cases:
        matched = [e for e in map(plain, c.get("entities") or []) if names(text, e)]
        if c.get("status") != "closed" and matched:
            hit.append(dict(c, matched=matched))
    hit = hit[:MAX_CASES]
    taken = {e.lower() for c in hit for e in c["matched"]}
    rest = [a for a in addresses(text) if a.lower() not in taken][:MAX_ADDRESSES]
    return {"cases": hit, "addresses": rest}
