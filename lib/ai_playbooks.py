# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Investigation playbooks of the rule packs.

A pack's manifest may carry `investigation.steps`: what to look at when one of its rules fires,
written by people who know the product (which fields, which related rules, what a compromise looks
like there). The analysis and the investigation give the steps of the packs whose rule ranges
cover the incident's rules to the model; nothing else is taken from the manifest.
"""
from __future__ import annotations

import json
import os
import time

PACKS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'packs')
MAX_STEPS = 12
_cache = {'ts': 0.0, 'books': []}


def _ranges(spec) -> list:
    out = []
    for part in (spec if isinstance(spec, list) else [spec]):
        try:
            lo, hi = str(part).split('-')
            out.append((int(lo), int(hi)))
        except ValueError:
            continue
    return out


def books() -> list:
    """[(pack id, pack name, [(lo, hi)], [steps])] of the shipped packs that have a playbook."""
    if time.time() - _cache['ts'] < 300:
        return _cache['books']
    out = []
    try:
        names = sorted(os.listdir(PACKS_DIR))
    except OSError:
        names = []
    for pid in names:
        try:
            with open(os.path.join(PACKS_DIR, pid, 'manifest.json'), encoding='utf-8') as fh:
                m = json.load(fh)
        except (OSError, ValueError):
            continue
        steps = [str(s)[:600] for s in ((m.get('investigation') or {}).get('steps') or []) if str(s).strip()]
        if steps:
            out.append((pid, m.get('name') or pid, _ranges(m.get('rule_id_range')), steps[:MAX_STEPS]))
    _cache.update(ts=time.time(), books=out)
    return out


def for_rules(rule_ids) -> list:
    """[{pack, name, steps}] for the packs whose rule ranges cover any of these rule IDs."""
    ids = []
    for r in rule_ids or []:
        try:
            ids.append(int(r))
        except (TypeError, ValueError):
            continue
    out = []
    for pid, name, ranges, steps in books():
        if any(lo <= i <= hi for i in ids for lo, hi in ranges):
            out.append({'pack': pid, 'name': name, 'steps': steps})
    return out
