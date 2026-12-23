# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""An AI answer's conclusion to colleagues, through the notification channels already set up.

Conversations belong to one user, so a link to the conversation would open nothing for a colleague. The
message carries the text itself, and a link to the investigation case when the conversation was saved
as one (cases are for every user)."""
from __future__ import annotations

import re
from datetime import datetime

from .ai_notify import CHANNELS

EXCERPT = 1500          # characters of the answer a message carries
MAX_NOTE = 500

_T = {
    "title": {"en": "AI chat result", "zh-TW": "AI 問答結論", "ja": "AI チャットの結論"},
    "from": {"en": "Sent by", "zh-TW": "傳送者", "ja": "送信者"},
    "question": {"en": "Question", "zh-TW": "問題", "ja": "質問"},
    "more": {"en": "(shortened; tables and charts are left out)", "zh-TW": "（內容已縮短，未含表格與圖表）",
             "ja": "（短縮しています。表とグラフは含みません）"},
    "case": {"en": "Investigation case", "zh-TW": "調查案件", "ja": "調査案件"},
}


def channels(notify: dict) -> list[str]:
    """The channels that are set up and on."""
    have = (notify or {}).get("channels") or {}
    return [c for c in CHANNELS if (have.get(c) or {}).get("enabled")]


_ISO_RANGE = re.compile(r"(?:UTC\s*)?(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2}))"
                        r"(?:\s*(?:~|–|—|-|/|to|至|到)\s*((?:\d{4}-\d{2}-\d{2}T)?\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})))?")


def localize_times(text: str, now: datetime | None = None) -> str:
    """ISO / UTC times copied from the conversation -> the reader's short local time. Done here, not
    left to the model's arithmetic: '2026-11-26T00:00:00Z–15:13Z' -> '11/26 08:00–23:13'."""
    now = now or datetime.now().astimezone()

    def short(dt: datetime, ref: datetime | None = None) -> str:
        d = dt.astimezone()
        if ref is not None and d.date() == ref.date():
            return d.strftime("%H:%M")
        day = f"{d.month}/{d.day}" if d.year == now.year else f"{d.year}/{d.month}/{d.day}"
        return f"{day} {d:%H:%M}"

    def iso(v: str) -> datetime | None:
        try:
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return None

    def sub(m):
        a = iso(m.group(1))
        if a is None:
            return m.group(0)
        out = short(a)
        if m.group(2):
            b = m.group(2)
            if not re.match(r"\d{4}-", b):      # "15:13Z": the same UTC day as the start
                b = m.group(1)[:10] + "T" + b
            bt = iso(b)
            if bt is not None:
                out += "–" + short(bt, a.astimezone())
        return out
    return _ISO_RANGE.sub(sub, text or "")


def excerpt(answer: str, limit: int = EXCERPT) -> tuple[str, bool]:
    """(the answer as plain text without tables, code and heading marks, whether it was cut)."""
    lines = []
    for ln in re.sub(r"```.*?(?:```|\Z)", "", answer or "", flags=re.S).split("\n"):
        ln = ln.strip()
        if ln.startswith("|"):
            continue
        lines.append(re.sub(r"^#{1,6}\s+", "", ln).replace("**", ""))
    text = localize_times(re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip())
    if len(text) <= limit:
        return text, False
    return text[:limit].rsplit("\n", 1)[0].rstrip(), True


def compose(*, lang: str, conv_title: str, user: str, note: str, question: str, answer: str, case_link: str = "") -> tuple[str, str]:
    """(title, body) of the message."""
    L = {k: v.get(lang, v["en"]) for k, v in _T.items()}
    colon = ": " if lang == "en" else "："
    text, cut = excerpt(answer)
    dropped = cut or "```" in (answer or "") or re.search(r"(?m)^\s*\|.*\|\s*$", answer or "") is not None
    lines = [f"{L['from']}{colon}{user}"]
    note = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", str(note or "")).strip()[:MAX_NOTE]
    if note:
        lines.append(note)
    if question:
        lines.append(L["question"] + colon + " ".join(question.split())[:400])
    lines.append(re.sub(r"`([^`\n]+)`", r"\1", text))          # sent as plain text: the marks would show
    if dropped:
        lines.append(L["more"])
    if case_link:
        lines.append(f"{L['case']}{colon}{case_link}")
    return f"💬 {L['title']}{colon}{' '.join(str(conv_title or '').split())[:150]}", "\n\n".join(x for x in lines if x)
