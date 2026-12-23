# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Is the model's context window big enough for AI chat, and if not, WHERE to change it.

Two places decide the window that is used: the LLM server (what one request may really
hold) and the "Context window" field of the LLM server entry (0 = ask the server; a number overrides the
server). They disagree silently: Ollama drops the start of a request longer than its num_ctx
(system rules and tool list included) and the model then writes nonsense such as "{}"; llama.cpp
and vLLM refuse it. So the check compares everything known:

  * the server's figures (ai_llm.probe_facts: window per request, model's own maximum,
    llama.cpp slots, Ollama loaded or not),
  * the number set on the page,
  * what the system itself needs (system prompt + the tool list in use + room for results and the
    answer, measured from the code, not a fixed table),
  * what real questions sent (the largest request of an answer),

and gives findings, each naming the side to change: "server", "page" or "model".
"""
from __future__ import annotations

import json
from datetime import datetime

from . import ai_llm as MP

LEVELS = ("ok", "info", "warn", "critical")
ANSWER_MIN = 4096          # one short answer
RESULTS_MIN = 4096         # a few tool results
RECOMMENDED_FLOOR = 32768


def _pow2(n: int) -> int:
    p = 4096
    while p < n:
        p *= 2
    return p


def needs(settings: dict, major: int = 4) -> dict:
    """What one request of AI chat holds before any result: the longest system prompt and
    the tool list for this Wazuh version. min = that + a short answer + a few results;
    recommended = room for a multi-step question (twice the base + a long answer)."""
    from . import ai_chat, ai_tools
    defs = ai_tools.definitions(major=major)
    if (settings.get('websearch') or {}).get('enabled'):
        defs = defs + [ai_tools.web_definition()]
    tools_tok = MP.estimate_tokens(json.dumps(defs, ensure_ascii=False))
    system_tok = max(MP.estimate_tokens(ai_chat.system_prompt(lang, '', theme="light", major=major))
                     for lang in ("en", "zh-TW", "ja")) + 600      # + known activity and extra rules
    base = system_tok + tools_tok
    need = _pow2(base + ANSWER_MIN + RESULTS_MIN)
    rec = max(RECOMMENDED_FLOOR, _pow2(2 * base + 8192))
    return {"base": base, "system": system_tok, "tools": tools_tok, "tool_count": len(defs),
            "min": need, "recommended": rec}


def _worst(levels) -> str:
    return max(levels, key=LEVELS.index, default="ok")


def judge(*, set_value: int, facts: dict, need: dict, seen: dict | None) -> dict:
    """Pure: the findings from the figures (tests call this directly)."""
    out: list[dict] = []

    def add(code, side, level, **params):
        out.append({"code": code, "side": side, "level": level, "params": params})

    src = facts.get("source") or ""
    guessed = src == "Ollama default"
    server = facts.get("context") if facts.get("context") and not guessed else None
    model_max = facts.get("model_max")
    server_kind = facts.get("server") or ""
    slots = facts.get("slots") or 0

    if set_value:
        if server and set_value > server * 1.02:
            add("set_above_server", "page", "critical", set=set_value, server=server)
        elif server and set_value < server * 0.9:
            add("set_below_server", "page", "info", set=set_value, server=server)
        elif not server:
            add("set_unverified", "page", "warn", set=set_value)
    effective = min(set_value, server) if (set_value and server) else (server or set_value or None)

    target = need["recommended"] if not model_max else min(need["recommended"], model_max)
    if model_max and model_max < need["min"]:
        add("model_too_small", "model", "critical", max=model_max, need=need["min"])
    elif effective and effective < need["min"]:
        add("server_small", "server", "critical", n=effective, base=need["base"], need=need["min"],
            rec=target, total=target * max(1, slots))
    elif effective and effective < need["recommended"]:
        add("server_below_rec", "server", "warn", n=effective, rec=target, total=target * max(1, slots))
    if not set_value and not server:
        if guessed:
            add("ollama_not_loaded", "check", "warn", n=facts.get("context") or MP.OLLAMA_DEFAULT_CONTEXT,
                need=need["min"])
        else:
            add("unknown", "page", "warn", n=MP.UNKNOWN_CONTEXT)
    if seen:
        # a real question held more than the server's window: the side is the page when the page's
        # number caused it, else the server
        side = "page" if (set_value and seen["window"] and set_value > seen["window"] * 1.02) else "server"
        add("over_window_seen", side, "critical", sent=seen["sent"], window=seen["window"], at=seen["at"])
    if slots > 1 and any(f["side"] == "server" and f["level"] in ("warn", "critical") for f in out):
        add("llamacpp_slots", "server", "info", slots=slots, n=server or 0)
    how = ""
    if any(f["side"] == "server" and f["code"] != "llamacpp_slots" for f in out):
        how = server_kind or "other"
    return {"level": _worst(f["level"] for f in out), "findings": out, "effective": effective,
            "how": how, "target": target}


# (url, model) -> the last request that held more than the server's window
_seen: dict = {}
OVER_WINDOW = 1.15         # the token count is an estimate


def after_answer(server, sent: int) -> dict | None:
    """After an answer: did its largest request hold more than the server's real window?"""
    if sent <= 0:
        return None
    try:
        f = MP.probe_facts(server) or {}
    except Exception:          # the figure is only for the settings check
        return None
    window = f.get("context") if f.get("source") != "Ollama default" else None
    if not window or sent <= window * OVER_WINDOW:
        return None
    seen = {"sent": int(sent), "window": int(window), "at": datetime.now().astimezone().isoformat(timespec="seconds")}
    _seen[(server.url, server.model)] = seen
    return seen


def check(server, settings: dict, major: int = 4) -> dict:
    """The whole check for one LLM server entry: figures + findings."""
    f = MP.probe_facts(server) or {}
    need = needs(settings, major)
    set_value = int(getattr(server, "context_tokens", 0) or 0)
    res = judge(set_value=set_value, facts=f, need=need, seen=_seen.get((server.url, server.model)))
    res.update({"facts": f, "need": need, "set": set_value})
    return res
