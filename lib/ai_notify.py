# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Notifications for the AI features: a proposed response is waiting for approval, an analysis
found something malicious. One message (a title and a few lines) goes to every enabled channel.

Channels: e-mail (SMTP), Telegram, Discord, Slack, Mattermost, Microsoft Teams (Workflows),
Nextcloud Talk, Zulip, LINE (Messaging API) and a signed webhook. Their secrets live in the AI
settings (/etc/jt-wazuh-mgr/ai.json, root 0600) and are masked on the page like LLM API keys.

The text carries values from logs (an address, an account, a file name, a model's summary), so
every channel gets it in a form that cannot start formatting, links or mentions: Telegram and
LINE plain text, Slack escaped, Mattermost and Talk without a working @ or <, Discord with
mentions turned off, Zulip with entities, e-mail escaped HTML. Sending never blocks a request:
it runs in a background thread and the result goes to the AI audit log.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import re
import smtplib
import socket
import ssl
import threading
import time
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid
from urllib.parse import urlparse

import requests

from . import __version__
from .ai_llm import MASK

TIMEOUT = 15
MAX_TEXT = 3500                 # every channel's limit is above this (Telegram 4096, LINE 5000, Discord 4096)
ZW = '​'

# channel -> (fields, secret fields)
CHANNELS = {
    'email': (('smtp_host', 'smtp_port', 'security', 'username', 'password', 'from_addr', 'to_addrs', 'subject_prefix'),
              ('password',)),
    'telegram': (('bot_token', 'chat_id'), ('bot_token',)),
    'discord': (('webhook_url',), ('webhook_url',)),
    'slack': (('webhook_url',), ('webhook_url',)),
    'mattermost': (('webhook_url',), ('webhook_url',)),
    'teams': (('webhook_url',), ('webhook_url',)),
    'nextcloud_talk': (('server_url', 'token', 'username', 'password'), ('password',)),
    'zulip': (('server_url', 'bot_email', 'api_key', 'stream', 'topic'), ('api_key',)),
    'line': (('access_token', 'to'), ('access_token',)),
    'webhook': (('url', 'secret', 'verify_tls'), ('secret',)),
}
URL_FIELDS = ('webhook_url', 'server_url', 'url')
SECURITY = ('starttls', 'ssl', 'none')
DEFAULT_NOTIFY = {'language': 'zh-TW', 'link_base': '', 'on_proposal': True, 'on_verdicts': ['malicious'],
                  'on_cases': True, 'case_min_level': 10, 'on_response_problem': True, 'on_overdue': False, 'digest_time': '08:30',
                  'channels': {}}

TEXT = {
    'en': {'auto_block': 'Blocked automatically', 'auto_block_line': '{ip} on agent {agent}, lifted after {minutes} minutes', 'proposal': 'Response waiting for approval', 'verdict': 'AI analysis: {verdict}',
           'block_ip': 'Block {ip} on agent {agent}', 'quarantine_file': 'Quarantine {file} ({rule}) on agent {agent}',
           'rule': 'Rule', 'agent': 'Agent', 'summary': 'Summary', 'open': 'Open', 'test': 'Test message',
           'test_body': 'If you can read this, the channel works.', 'malicious': 'malicious', 'suspicious': 'suspicious',
           'benign': 'benign', 'unclear': 'unclear', 'confidence': 'Confidence',
           'case_new': 'New case #{id}: {title}', 'case_reopened': 'Case #{id} opened again: {title}',
           'case_line': 'Level {level} · {n} incidents · {first} - {last}', 'entities': 'Shared',
           'resp_problem': 'Response #{id}: {state}', 'not_sent': 'not blocked, see AI response', 'not_seen': 'no report from the agent',
           'not_lifted': 'not lifted after its timeout', 'refused': 'refused on the agent',
           'digest': 'AI daily summary', 'd_analyses': 'Analyses in 24 h: {n} ({detail})',
           'd_cases': 'Open cases: {open} (new in 24 h: {new})', 'd_props': 'Responses waiting for approval: {n}',
           'd_resp': 'Responses sent in 24 h: {n} (problems: {bad})', 'd_inv': 'Investigations in 24 h: {n}',
           'd_top': 'Open cases with the highest level:',
           'auto_signin': 'Attackers are not blocked automatically: the service account cannot sign in', 'auto_signin_do': 'Blocks that were due wait for approval. Create the service account again under AI response, Settings.',
           'atk_wait': 'Attacker group #{id}: {n} blocks waiting for approval', 'atk_inside': 'Attacker group #{id}: something may have got through', 'atk_line': '{n} addresses, {requests} requests, {refused} refused, {answered} attack requests answered',
           'plan': 'Response plan: {name}', 'overdue': 'Cases past their deadline: {n}', 'late_take': 'nobody took it in time', 'late_close': 'not closed in time',
           'no_owner': 'no owner', 'ioc': 'Found in past or new records: {n} indicators of a list that is searched every day', 'ioc_line': '{value}: {count} records on {hosts}'},
    'zh-TW': {'auto_block': '已自動封鎖', 'auto_block_line': '在代理程式 {agent} 封鎖 {ip}，{minutes} 分鐘後自動解除', 'proposal': '有處置等待核准', 'verdict': 'AI 分析：{verdict}',
              'block_ip': '在代理程式 {agent} 封鎖 {ip}', 'quarantine_file': '在代理程式 {agent} 隔離 {file}（{rule}）',
              'rule': '規則', 'agent': '代理程式', 'summary': '摘要', 'open': '開啟', 'test': '測試訊息',
              'test_body': '看得到這則訊息，就表示這個管道可以用。', 'malicious': '惡意', 'suspicious': '可疑',
              'benign': '無害', 'unclear': '無法判斷', 'confidence': '信心程度',
              'case_new': '新案件 #{id}：{title}', 'case_reopened': '案件 #{id} 重新開啟：{title}',
              'case_line': '等級 {level} · {n} 個事件 · {first} - {last}', 'entities': '共有實體',
              'resp_problem': '處置 #{id}：{state}', 'not_sent': '沒有封鎖成功，原因見 AI 應變', 'not_seen': '代理程式沒有回報',
              'not_lifted': '到期後仍未解除', 'refused': '代理程式拒絕執行',
              'digest': 'AI 每日摘要', 'd_analyses': '24 小時內的分析：{n} 件（{detail}）',
              'd_cases': '未結案件：{open} 件（24 小時內新增 {new} 件）', 'd_props': '等待核准的處置：{n} 件',
              'd_resp': '24 小時內送出的處置：{n} 件（有問題：{bad} 件）', 'd_inv': '24 小時內的調查：{n} 件',
              'd_top': '等級最高的未結案件：',
              'auto_signin': '沒有自動封鎖攻擊者：服務帳號無法登入', 'auto_signin_do': '原本要封鎖的位址改為等待核准。請到「AI 應變 → 設定」重新建立服務帳號。',
              'atk_wait': '攻擊者群組 #{id}：{n} 個封鎖等待核准', 'atk_inside': '攻擊者群組 #{id}：可能有攻擊得逞', 'atk_line': '{n} 個位址，{requests} 個請求，{refused} 個被拒，{answered} 個攻擊請求得到回應',
              'plan': '應變計畫：{name}', 'overdue': '有 {n} 件案件逾期', 'late_take': '逾時無人接手', 'late_close': '逾時未結案', 'no_owner': '尚無負責人',
              'ioc': '每日搜尋的清單有 {n} 個指標新出現在記錄中', 'ioc_line': '{value}：{count} 筆記錄，主機 {hosts}'},
    'ja': {'auto_block': '自動でブロックしました', 'auto_block_line': 'エージェント {agent} で {ip} をブロック（{minutes} 分後に自動解除）', 'proposal': '承認待ちの対応があります', 'verdict': 'AI 分析：{verdict}',
           'block_ip': 'エージェント {agent} で {ip} をブロック', 'quarantine_file': 'エージェント {agent} で {file}（{rule}）を隔離',
           'rule': 'ルール', 'agent': 'エージェント', 'summary': '概要', 'open': '開く', 'test': 'テストメッセージ',
           'test_body': 'これが読めれば、このチャネルは使えます。', 'malicious': '悪意あり', 'suspicious': '不審',
           'benign': '無害', 'unclear': '判断できない', 'confidence': '確信度',
           'case_new': '新しいケース #{id}：{title}', 'case_reopened': 'ケース #{id} を再オープン：{title}',
           'case_line': 'レベル {level} · インシデント {n} 件 · {first} - {last}', 'entities': '共有している実体',
           'resp_problem': '対応 #{id}：{state}', 'not_sent': 'ブロックできませんでした（理由は AI 対応を参照）', 'not_seen': 'エージェントからの報告なし',
           'not_lifted': '期限後も解除されていません', 'refused': 'エージェントが拒否',
           'digest': 'AI デイリーサマリー', 'd_analyses': '24 時間の分析：{n} 件（{detail}）',
           'd_cases': '未完了のケース：{open} 件（24 時間の新規 {new} 件）', 'd_props': '承認待ちの対応：{n} 件',
           'd_resp': '24 時間に送信した対応：{n} 件（問題あり：{bad} 件）', 'd_inv': '24 時間の調査：{n} 件',
           'd_top': 'レベルが最も高い未完了のケース：',
           'auto_signin': '攻撃者を自動でブロックできません：サービスアカウントがサインインできません', 'auto_signin_do': 'ブロック予定のアドレスは承認待ちになっています。「AI 対応 → 設定」でサービスアカウントを作り直してください。',
           'atk_wait': '攻撃者グループ #{id}：承認待ちのブロック {n} 件', 'atk_inside': '攻撃者グループ #{id}：攻撃が通った可能性', 'atk_line': 'アドレス {n} 件、リクエスト {requests} 件、拒否 {refused} 件、応答された攻撃リクエスト {answered} 件',
           'plan': '対応計画：{name}', 'overdue': '期限を過ぎたケース：{n} 件', 'late_take': '期限内に担当者が決まっていません', 'late_close': '期限内に完了していません',
           'no_owner': '担当者なし', 'ioc': '毎日検索しているリストの指標 {n} 件が記録に見つかりました', 'ioc_line': '{value}：記録 {count} 件、ホスト {hosts}'},
}


def t(lang: str, key: str, **kw) -> str:
    s = TEXT.get(lang, TEXT['en']).get(key) or TEXT['en'].get(key, key)
    return s.format(**kw) if kw else s


# ---- settings ----------------------------------------------------------------------------

def _url_ok(u: str) -> bool:
    p = urlparse(u or '')
    return p.scheme in ('http', 'https') and bool(p.hostname) and not p.username and not p.password


def clean_notify(new, old) -> tuple:
    """(notify settings, error). Masked secrets keep the stored value of the same channel."""
    if not isinstance(new, dict):
        return None, 'Bad notification settings'
    old = old if isinstance(old, dict) else {}
    out = dict(DEFAULT_NOTIFY)
    out.update({k: old[k] for k in DEFAULT_NOTIFY if k in old})
    if 'language' in new:
        if new['language'] not in TEXT:
            return None, 'Notification language: en, zh-TW or ja'
        out['language'] = new['language']
    if 'link_base' in new:
        lb = str(new['link_base'] or '').strip().rstrip('/')
        if lb and not _url_ok(lb):
            return None, 'Link address must be http(s)://host[:port]'
        out['link_base'] = lb
    if 'on_proposal' in new:
        out['on_proposal'] = bool(new['on_proposal'])
    for k in ('on_cases', 'on_response_problem', 'on_overdue'):
        if k in new:
            out[k] = bool(new[k])
    if 'case_min_level' in new:
        try:
            out['case_min_level'] = max(0, min(16, int(new['case_min_level'])))
        except (TypeError, ValueError):
            return None, 'Case level must be a number'
    if 'digest_time' in new:
        dt = str(new['digest_time'] or '').strip()
        if dt and not re.match(r'^(?:[01]\d|2[0-3]):[0-5]\d$', dt):
            return None, 'Daily summary time must be HH:MM (24-hour), or empty for none'
        out['digest_time'] = dt
    if 'on_verdicts' in new:
        v = new['on_verdicts'] if isinstance(new['on_verdicts'], list) else []
        out['on_verdicts'] = [x for x in v if x in ('malicious', 'suspicious', 'benign', 'unclear')]
    if 'channels' in new:
        if not isinstance(new['channels'], dict):
            return None, 'Bad channel settings'
        chans = dict(old.get('channels') or {})
        for name, cfg in new['channels'].items():
            if name not in CHANNELS or not isinstance(cfg, dict):
                return None, 'Unknown channel %s' % str(name)[:40]
            fields, secrets = CHANNELS[name]
            prev = chans.get(name) or {}
            c = {'enabled': bool(cfg.get('enabled'))}
            for f in fields:
                v = cfg.get(f, prev.get(f, ''))
                if f in secrets and v == MASK:
                    v = prev.get(f, '')
                if f == 'to_addrs':
                    v = [x.strip() for x in (v if isinstance(v, list) else str(v or '').replace(';', ',').split(','))
                         if x.strip()][:20]
                elif f == 'smtp_port':
                    try:
                        v = int(v or 0)
                    except (TypeError, ValueError):
                        return None, 'SMTP port must be a number'
                    if v and not 0 < v < 65536:
                        return None, 'SMTP port must be 1-65535'
                elif f == 'verify_tls':
                    v = bool(v) if v != '' else True
                else:
                    v = str(v or '').strip()
                    if len(v) > 2000:
                        return None, '%s is too long' % f
                if f in URL_FIELDS and v and not _url_ok(v):
                    return None, '%s: %s must be http(s)://...' % (name, f)
                if f == 'security' and v and v not in SECURITY:
                    return None, 'SMTP security must be starttls, ssl or none'
                c[f] = v
            # an address that changed does not keep a secret saved for the old one
            for f in secrets:
                if f not in URL_FIELDS and cfg.get(f) == MASK:
                    for uf in URL_FIELDS + ('smtp_host',):
                        if uf in fields and prev.get(uf) and c.get(uf) != prev.get(uf):
                            c[f] = ''
            chans[name] = c
        out['channels'] = chans
    return out, None


def public_notify(n: dict) -> dict:
    n = dict(DEFAULT_NOTIFY, **(n or {}))
    chans = {}
    for name, c in (n.get('channels') or {}).items():
        if name not in CHANNELS:
            continue
        c = dict(c)
        for f in CHANNELS[name][1]:
            if c.get(f):
                c[f] = MASK
        chans[name] = c
    n['channels'] = chans
    return n


# ---- formatting per channel --------------------------------------------------------------

def _cap(s: str, n: int = MAX_TEXT) -> str:
    return s if len(s) <= n else s[:n - 1] + '…'


def _no_mentions(s: str) -> str:
    """@all, @channel, @here and <!channel> lose their meaning (Mattermost turns <!channel> into
    a real mention even in an incoming webhook, measured in 1.13.1 of the digest pack)."""
    return s.replace('@', '@' + ZW).replace('<', '‹').replace('>', '›')


def _zulip(s: str) -> str:
    """One line made inert in Zulip markdown without backslashes or HTML entities (Zulip shows
    neither: the jt-alert-digest pack found the same). Asterisks and backticks become look-alikes,
    and a zero-width space breaks a mention, a link's "](", "__", "$$", "~~", an :emoji:, and a
    heading, quote or list marker at the start of the line."""
    s = ' '.join(str(s).split())
    s = s.replace('*', '\u2217').replace('`', '\u02cb')
    s = s.replace('@', '@' + ZW)
    for pair in ('$$', '~~', '__'):
        s = s.replace(pair, pair[0] + ZW + pair[1])
    s = s.replace('](', ']' + ZW + '(')
    s = re.sub(r':(?=[A-Za-z][A-Za-z0-9_+-]*:)', ':' + ZW, s)
    return re.sub(r'^(>|[#+-](?=\s)|\d+[.)](?=\s))', ZW + r'\1', s)


def _slack(s: str) -> str:
    return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def plain(title: str, lines: list, ts: str) -> str:
    return _cap('[jt-wazuh-mgr] %s\n%s\n\n%s' % (title, '\n'.join(lines), ts))


def _check(resp, what: str):
    if resp.status_code >= 400:
        detail = ''
        try:
            j = resp.json()
            detail = str(j.get('msg') or j.get('description') or j.get('message') or '')[:200]
        except ValueError:
            detail = (resp.text or '')[:200]
        raise RuntimeError('%s answered HTTP %d%s' % (what, resp.status_code, (': ' + detail) if detail else ''))


def _post(url, verify=True, **kw):
    return requests.post(url, timeout=TIMEOUT, allow_redirects=False, verify=verify, **kw)


def send_one(name: str, c: dict, title: str, lines: list, ts: str) -> None:
    """Raises on failure."""
    body = '\n'.join(lines)
    if name == 'telegram':
        _check(_post('https://api.telegram.org/bot%s/sendMessage' % c['bot_token'],
                     json={'chat_id': c['chat_id'], 'text': plain(title, lines, ts),
                           'disable_web_page_preview': True}), 'Telegram')
    elif name == 'discord':
        _check(_post(c['webhook_url'], json={'embeds': [{'title': _cap('jt-wazuh-mgr: ' + title, 250),
                                                          'description': _cap(body, 3800), 'footer': {'text': ts},
                                                          'color': 0x3fa9f5}],
                                              'allowed_mentions': {'parse': []}}), 'Discord')
    elif name == 'slack':
        _check(_post(c['webhook_url'], json={'blocks': [
            {'type': 'header', 'text': {'type': 'plain_text', 'text': _cap('jt-wazuh-mgr: ' + title, 140)}},
            {'type': 'section', 'text': {'type': 'mrkdwn', 'text': _cap(_slack(body), 2900)}},
            {'type': 'context', 'elements': [{'type': 'mrkdwn', 'text': _slack(ts)}]}]}), 'Slack')
    elif name == 'mattermost':
        _check(_post(c['webhook_url'], json={'text': _no_mentions(plain(title, lines, ts))}), 'Mattermost')
    elif name == 'teams':
        _check(_post(c['webhook_url'], json={'type': 'message', 'attachments': [{
            'contentType': 'application/vnd.microsoft.card.adaptive',
            'content': {'$schema': 'http://adaptivecards.io/schemas/adaptive-card.json', 'type': 'AdaptiveCard',
                        'version': '1.4', 'body': [
                            {'type': 'TextBlock', 'text': _cap('jt-wazuh-mgr: ' + title, 200), 'weight': 'Bolder',
                             'size': 'Medium', 'wrap': True},
                            {'type': 'TextBlock', 'text': _cap(_no_mentions(body)), 'wrap': True},
                            {'type': 'TextBlock', 'text': ts, 'size': 'Small', 'isSubtle': True}]}}]}), 'Teams')
    elif name == 'nextcloud_talk':
        url = '%s/ocs/v2.php/apps/spreed/api/v1/chat/%s' % (c['server_url'].rstrip('/'), c['token'])
        _check(_post(url, json={'message': _no_mentions(plain(title, lines, ts))}, auth=(c['username'], c['password']),
                     headers={'OCS-APIRequest': 'true', 'Accept': 'application/json'}), 'Nextcloud Talk')
    elif name == 'zulip':
        content = '**[jt-wazuh-mgr] %s**\n%s\n\n%s' % (_zulip(title), '\n'.join(_zulip(x) for x in lines), _zulip(ts))
        _check(_post('%s/api/v1/messages' % c['server_url'].rstrip('/'), auth=(c['bot_email'], c['api_key']),
                     data={'type': 'stream', 'to': c['stream'], 'topic': (c.get('topic') or 'jt-wazuh-mgr')[:60],
                           'content': _cap(content, 9000)}), 'Zulip')
    elif name == 'line':
        _check(_post('https://api.line.me/v2/bot/message/push', headers={'Authorization': 'Bearer ' + c['access_token']},
                     json={'to': c['to'], 'messages': [{'type': 'text', 'text': plain(title, lines, ts)}]}), 'LINE')
    elif name == 'webhook':
        data = json.dumps({'source': 'jt-wazuh-mgr', 'host': socket.gethostname(), 'title': title, 'message': body,
                           'lines': lines, 'time': ts}, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        headers = {'Content-Type': 'application/json; charset=utf-8', 'User-Agent': 'jt-wazuh-mgr/' + __version__}
        if c.get('secret'):
            stamp = str(int(time.time()))
            headers['X-JT-Timestamp'] = stamp
            headers['X-JT-Signature'] = 'sha256=' + hmac.new(c['secret'].encode(), stamp.encode() + b'.' + data,
                                                             hashlib.sha256).hexdigest()
        _check(_post(c['url'], data=data, headers=headers, verify=c.get('verify_tls', True) is not False), 'Webhook')
    elif name == 'email':
        _send_email(c, title, lines, ts)
    else:
        raise RuntimeError('unknown channel')


def _send_email(c: dict, title: str, lines: list, ts: str) -> None:
    to = c.get('to_addrs') or []
    if not (c.get('smtp_host') and c.get('from_addr') and to):
        raise RuntimeError('SMTP server, sender and recipients are required')
    prefix = c.get('subject_prefix') or '[jt-wazuh-mgr]'
    msg = MIMEMultipart('alternative')
    msg['Subject'] = '%s %s' % (prefix, title.replace('\r', ' ').replace('\n', ' '))[:200]
    msg['From'] = c['from_addr']
    msg['To'] = ', '.join(to)
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid('jt-wazuh-mgr')
    msg.attach(MIMEText('%s\n\n%s\n\n%s' % (title, '\n'.join(lines), ts), 'plain', 'utf-8'))
    msg.attach(MIMEText('<div style="font-family:sans-serif;max-width:640px"><h3 style="color:#1d4ed8">%s</h3>'
                        '<div style="font-size:14px;line-height:1.6">%s</div><p style="color:#888;font-size:12px">%s</p></div>'
                        % (html.escape(title), '<br>'.join(html.escape(x) for x in lines), html.escape(ts)),
                        'html', 'utf-8'))
    sec = c.get('security') or 'starttls'
    port = int(c.get('smtp_port') or (465 if sec == 'ssl' else 25))
    ctx = ssl.create_default_context()
    if sec == 'ssl':
        server = smtplib.SMTP_SSL(c['smtp_host'], port, timeout=TIMEOUT, context=ctx)
    else:
        server = smtplib.SMTP(c['smtp_host'], port, timeout=TIMEOUT)
        server.ehlo()
        if sec == 'starttls':
            server.starttls(context=ctx)
            server.ehlo()
    try:
        if c.get('username') and c.get('password'):
            server.login(c['username'], c['password'])
        server.sendmail(c['from_addr'], to, msg.as_string())
    finally:
        try:
            server.quit()
        except Exception:
            pass


def deliver(notify: dict, title: str, lines: list, only: str | None = None) -> list:
    """Sends now to every enabled channel (or only one); one result per channel."""
    ts = datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')
    out = []
    for name, c in ((notify or {}).get('channels') or {}).items():
        if name not in CHANNELS or (only and name != only) or (not only and not c.get('enabled')):
            continue
        try:
            send_one(name, c, title, lines, ts)
            out.append({'channel': name, 'ok': True})
        except Exception as e:
            msg = str(e)
            for f in CHANNELS[name][1]:
                if c.get(f):
                    msg = msg.replace(str(c[f]), MASK)     # a token in a URL must not reach the log
            out.append({'channel': name, 'ok': False, 'error': msg[:300]})
    return out


def _background(notify: dict, title: str, lines: list, what: str) -> None:
    from . import ai_store

    def run():
        res = deliver(notify, title, lines)
        if res:
            try:
                ai_store.audit('system', 'notify', {'event': what, 'title': title[:200], 'results': res})
            except Exception:
                pass
    threading.Thread(target=run, daemon=True, name='jtwm-ai-notify').start()


def _has_channel(notify: dict) -> bool:
    return any(c.get('enabled') for c in ((notify or {}).get('channels') or {}).values())


def _link(notify, frag=''):
    base = (notify or {}).get('link_base') or ''
    if not base:
        return ''
    return base + '/' + (frag if frag.startswith('?') else '')      # ?c=<id> opens a conversation


def proposal_lines(notify: dict, p: dict, summary: str) -> tuple:
    lang = notify.get('language') or 'en'
    a = p.get('params') or {}
    what = t(lang, p['action'], ip=a.get('ip', ''), agent=p.get('agent_id', ''), file=a.get('file', ''),
             rule=a.get('rule', ''))
    lines = [what, '%s: %s · %s: %s' % (t(lang, 'rule'), p.get('rule_id', ''), t(lang, 'agent'), p.get('agent_id', ''))]
    if summary:
        lines.append('%s: %s' % (t(lang, 'summary'), _cap(summary, 600)))
    link = _link(notify, 'proposal-%s' % p.get('id', ''))
    if link:
        lines.append('%s: %s' % (t(lang, 'open'), link))
    return t(lang, 'proposal'), lines


def notify_analysis(settings: dict, analysis: dict, proposals: list) -> None:
    """After an analysis: its proposals, and the verdict when it is one the site asked for."""
    n = (settings or {}).get('notify') or {}
    if not _has_channel(n):
        return
    lang = n.get('language') or 'en'
    res = analysis.get('result') or {}
    summary = res.get('summary', '')
    if n.get('on_proposal', True):
        for p in proposals:
            title, lines = proposal_lines(n, p, summary)
            _background(n, title, lines, 'proposal')
    if analysis.get('verdict') in (n.get('on_verdicts') or []) and not (proposals and n.get('on_proposal', True)):
        inc = (analysis.get('evidence') or {}).get('incident') or {}
        lines = ['%s %s · %s %s' % (t(lang, 'rule'), analysis.get('rule_id', ''), t(lang, 'agent'),
                                    ((inc.get('agent') or {}).get('name') or analysis.get('agent_id', ''))),
                 '%s: %s' % (t(lang, 'confidence'), analysis.get('confidence') or ''),
                 '%s: %s' % (t(lang, 'summary'), _cap(summary, 800))]
        link = _link(n, 'analysis-%s' % analysis.get('id', ''))
        if link:
            lines.append('%s: %s' % (t(lang, 'open'), link))
        _background(n, t(lang, 'verdict', verdict=t(lang, analysis.get('verdict') or 'unclear')), lines, 'verdict')


def test(settings: dict, channel: str) -> list:
    n = (settings or {}).get('notify') or {}
    lang = n.get('language') or 'en'
    return deliver(n, t(lang, 'test'), [t(lang, 'test_body')], only=channel)


def notify_auto_block(settings: dict, p: dict, summary: str) -> None:
    n = (settings or {}).get('notify') or {}
    if not _has_channel(n):
        return
    lang = n.get('language') or 'en'
    a = p.get('params') or {}
    r = p.get('result') or {}
    lines = [t(lang, 'auto_block_line', ip=a.get('ip', ''), agent=r.get('agent') or p.get('agent_id', ''),
               minutes=int(r.get('timeout') or 2400) // 60),
             '%s: %s · %s: %s' % (t(lang, 'rule'), p.get('rule_id', ''), t(lang, 'agent'), p.get('agent_id', ''))]
    if summary:
        lines.append('%s: %s' % (t(lang, 'summary'), _cap(summary, 600)))
    link = _link(n)
    if link:
        lines.append('%s: %s' % (t(lang, 'open'), link))
    _background(n, t(lang, 'auto_block'), lines, 'auto_block')


# ---- cases, response problems and the daily summary (what SOCtalk sent before) --------------

def _settings_of(settings: dict) -> dict:
    """The notification settings with the defaults of keys added after they were saved."""
    return dict(DEFAULT_NOTIFY, **((settings or {}).get('notify') or {}))


def notify_case(settings: dict, case: dict, reopened: bool = False) -> None:
    """A new case, or a closed one that new alerts opened again, at or above case_min_level."""
    n = _settings_of(settings)
    if not _has_channel(n) or not n.get('on_cases', True):
        return
    if int(case.get('level') or 0) < int(n.get('case_min_level') or 0):
        return
    lang = n.get('language') or 'en'
    title = t(lang, 'case_reopened' if reopened else 'case_new', id=case.get('id'), title=_cap(case.get('title') or '', 200))
    lines = [t(lang, 'case_line', level=case.get('level'), n=len(case.get('members') or []),
               first=str(case.get('first') or '')[:16].replace('T', ' '), last=str(case.get('last') or '')[:16].replace('T', ' '))]
    lines.append('%s: %s' % (t(lang, 'entities'), _cap(', '.join(e.split(':', 1)[-1] for e in case.get('entities') or []), 300)))
    for m in (case.get('members') or [])[:6]:
        lines.append('- %s %s L%s · %s' % (t(lang, 'rule'), m.get('rule_id'), m.get('level'),
                                           _cap('%s (%s)' % (m.get('agent_name') or '', m.get('agent_id')), 80)))
    link = _link(n, '?case=%s' % case.get('id') if case.get('id') else '')
    if link:
        lines.append('%s: %s' % (t(lang, 'open'), link))
    _background(n, title, lines, 'case')


def notify_attackers(settings: dict, g: dict, op: dict, proposals: list) -> None:
    """A group of attackers the model read: when blocks wait for approval, or when something may have got through."""
    n = _settings_of(settings)
    if not _has_channel(n) or not n.get('on_proposal', True) or not (proposals or g['stage'] == 'inside' and op['verdict'] == 'attack'):
        return
    lang = n.get('language') or 'en'
    lines = [t(lang, 'atk_line', n=g['addresses'], requests=g['requests'], refused=g['refused'], answered=g['answered']), _cap(op.get('summary') or '', 800)]
    lines += [t(lang, 'block_ip', ip=p['params']['ip'], agent=p['params']['agent_id']) for p in proposals]
    link = _link(n, '')
    if link:
        lines.append('%s: %s' % (t(lang, 'open'), link))
    _background(n, t(lang, 'atk_wait' if proposals else 'atk_inside', id=g['id'], n=len(proposals)), lines, 'attackers')


def notify_plan(settings: dict, case: dict, plan: str, text: str) -> bool:
    """The message of a response plan (ai_flows). False when no channel is on."""
    n = _settings_of(settings)
    if not _has_channel(n):
        return False
    lang = n.get('language') or 'en'
    lines = ([_cap(text, 1500)] if text else []) + ['#%s %s' % (case.get('id'), _cap(case.get('title') or '', 200))]
    link = _link(n, '?case=%s' % case.get('id'))
    if link:
        lines.append('%s: %s' % (t(lang, 'open'), link))
    _background(n, t(lang, 'plan', name=plan), lines, 'plan')
    return True


def notify_overdue(settings: dict, cases: list) -> None:
    """Cases that passed a deadline since the last look, in one message."""
    n = _settings_of(settings)
    if not cases or not _has_channel(n) or not n.get('on_overdue'):
        return
    lang = n.get('language') or 'en'
    lines = ['- P%s #%s %s: %s (%s)' % (c['priority'], c['id'], _cap(c.get('title') or '', 120),
                                       ', '.join(t(lang, 'late_' + k) for k in c['late']), c.get('owner') or t(lang, 'no_owner'))
             for c in sorted(cases, key=lambda c: c['priority'])[:15]]
    if len(cases) > 15:
        lines.append('+%d' % (len(cases) - 15))
    link = _link(n, '')
    if link:
        lines.append('%s: %s' % (t(lang, 'open'), link))
    _background(n, t(lang, 'overdue', n=len(cases)), lines, 'overdue')


def notify_indicators(settings: dict, found: list) -> None:
    """[(name of the list, what is new)] of the lists that are searched every day. Whoever keeps a list wants to know.
    The indicators are written so that a mail or chat program makes no link of them."""
    n = _settings_of(settings)
    if not found or not _has_channel(n):
        return
    lang, lines = n.get('language') or 'en', []
    for name, hits in found[:10]:
        lines.append(_cap(name, 120))
        lines += ['- ' + t(lang, 'ioc_line', value=_cap(r['value'].replace('.', '[.]'), 120), count=r['count'], hosts=_cap(', '.join(h[0] for h in r['hosts'][:5]), 200) or '-') for r in hits[:10]]
        if len(hits) > 10:
            lines.append('+%d' % (len(hits) - 10))
    link = _link(n, '')
    if link:
        lines.append('%s: %s' % (t(lang, 'open'), link))
    _background(n, t(lang, 'ioc', n=sum(len(h) for _, h in found)), lines, 'indicators')


def notify_response_problem(settings: dict, p: dict, state: str) -> None:
    """A response that the agent did not report, refused, or did not lift at its timeout."""
    n = _settings_of(settings)
    if not _has_channel(n) or not n.get('on_response_problem', True):
        return
    lang = n.get('language') or 'en'
    a = p.get('params') or {}
    what = t(lang, p.get('action') or 'block_ip', ip=a.get('ip', ''), agent=p.get('agent_id', ''),
             file=a.get('file', ''), rule=a.get('rule', ''))
    lines = [what, '%s: %s · %s: %s' % (t(lang, 'rule'), p.get('rule_id', ''), t(lang, 'agent'), p.get('agent_id', ''))]
    _background(n, t(lang, 'resp_problem', id=p.get('id'), state=t(lang, state)), lines, 'response')


def notify_auto_signin(settings: dict) -> None:
    """Automatic blocking of attackers is on, but its account cannot sign in: nothing is blocked until somebody acts."""
    n = _settings_of(settings)
    if _has_channel(n) and n.get('on_response_problem', True):
        lang = n.get('language') or 'en'
        _background(n, t(lang, 'auto_signin'), [t(lang, 'auto_signin_do')] + [x for x in (_link(n, ''),) if x], 'response')


def digest_lines(lang: str, since: float) -> list:
    """The daily summary: what the AI did in the last 24 hours, from the store (program-counted)."""
    from . import ai_cases, ai_investigate, ai_store
    an = [a for a in ai_store.list_analyses(1000) if (a.get('ts') or 0) >= since]
    by = {}
    for a in an:
        k = a.get('verdict') or a.get('status') or 'unclear'
        by[k] = by.get(k, 0) + 1
    detail = ', '.join('%s %d' % (t(lang, k), v) for k, v in sorted(by.items(), key=lambda x: -x[1])) or '-'
    open_cases = ai_cases.list_cases('open', 500)
    new_cases = [c for c in open_cases + ai_cases.list_cases('closed', 500) if (c.get('ts') or 0) >= since]
    props = ai_store.list_proposals(500)
    waiting = [p for p in props if p.get('status') == 'proposed']
    sent = [p for p in props if p.get('status') == 'done' and (p.get('decided_ts') or 0) >= since]
    bad = [p for p in sent if ((p.get('verify') or {}).get('state') or '') in ('not_seen', 'not_seen_final', 'not_lifted', 'refused')]
    inv = ai_store._read('SELECT COUNT(*) FROM investigation WHERE ts>=?', (since,))[0][0]
    lines = [t(lang, 'd_analyses', n=len(an), detail=detail),
             t(lang, 'd_cases', open=len(open_cases), new=len(new_cases)),
             t(lang, 'd_props', n=len(waiting)),
             t(lang, 'd_resp', n=len(sent), bad=len(bad)),
             t(lang, 'd_inv', n=inv)]
    top = sorted(open_cases, key=lambda c: (-(c.get('level') or 0), -(c.get('updated') or 0)))[:5]
    if top:
        lines.append(t(lang, 'd_top'))
        lines += ['- #%s L%s %s' % (c['id'], c.get('level'), _cap(c.get('title') or '', 160)) for c in top]
    return lines


def maybe_digest(settings: dict, now=None) -> bool:
    """Sends the daily summary once a day, at or after digest_time (local time). True when sent."""
    import time as _time
    from . import ai_store
    n = _settings_of(settings)
    dt = n.get('digest_time') or ''
    if not dt or not _has_channel(n):
        return False
    now = now or _time.time()
    lt = _time.localtime(now)
    if _time.strftime('%H:%M', lt) < dt:
        return False
    day = _time.strftime('%Y-%m-%d', lt)
    if ai_store._read("SELECT 1 FROM audit WHERE action='notify_digest' AND detail=?", (json.dumps({'day': day}),)):
        return False                     # sent today already
    lang = n.get('language') or 'en'
    ai_store.audit('auto', 'notify_digest', {'day': day})
    lines = digest_lines(lang, now - 86400)
    link = _link(n, '')
    if link:
        lines.append('%s: %s' % (t(lang, 'open'), link))
    _background(n, t(lang, 'digest'), lines, 'digest')
    return True
