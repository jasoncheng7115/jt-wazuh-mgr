"""Syslog relay: devices send syslog to an agent's host, the relay writes one file per device, the agent
reads the files (jt-syslog-relay pack). This module checks the device list, generates the script that runs
on the relay, and reproduces what the relay does to a line so it can be tested before a device is set up.
No Flask and no network here; the routes are in web_ui.py.
"""
import ipaddress
import json
import os
import re
import shlex
import tempfile
import threading
import time
from datetime import datetime

from . import __version__, ai_store

PACK = 'jt-syslog-relay'
GROUP = 'syslog-relay'
LOG_DIR = '/var/log/jt-syslog-relay'
FORMATS = ('auto', 'syslog', 'json', 'raw')
MAX_DEVICES = 500
DEFAULTS = {'port': 514, 'udp': True, 'tcp': True, 'keep_days': 14, 'max_mb': 200, 'silent': 60, 'lang': 'en'}
NAME = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$')
_LOCK = threading.Lock()


class RelayError(ValueError):
    """The device list or an option is not usable; the text is shown to the person."""


def _is_ip(word):
    try:
        ipaddress.ip_address(word)
        return True
    except ValueError:
        return False


def parse_devices(text, silent=60):
    """The device list, one per line: address and name in either order, then optionally a format and
    minutes of silence.
    Raises RelayError naming every bad line."""
    out, errors, by_ip = [], [], {}
    for n, line in enumerate(str(text or '').splitlines(), 1):
        words = re.split(r'[\s,;]+', line.split('#', 1)[0].strip())
        if words == ['']:
            continue
        dev = {'format': 'auto', 'silent': silent}
        if len(words) > 1 and not _is_ip(words[0]) and _is_ip(words[1]):
            words[0], words[1] = words[1], words[0]
        try:
            dev['ip'] = str(ipaddress.ip_address(words[0]))
        except ValueError:
            errors.append('Line %d: %s is not an IP address' % (n, words[0][:60]))
            continue
        if ipaddress.ip_address(dev['ip']).is_loopback:
            errors.append('Line %d: %s is the relay itself' % (n, dev['ip']))
            continue
        if len(words) < 2:
            errors.append('Line %d: the device name is missing' % n)
            continue
        dev['name'] = words[1]
        if not NAME.match(words[1]) or '..' in words[1]:
            errors.append('Line %d: %s cannot be used as a name (letters, digits, dot, dash and underscore; up to 63)'
                          % (n, words[1][:70]))
            continue
        bad = None
        for w in words[2:]:
            if w.lower() in FORMATS:
                dev['format'] = w.lower()
            elif w.isdigit() and int(w) <= 10080:
                dev['silent'] = int(w)
            else:
                bad = w
        if bad is not None or len(words) > 4:
            errors.append('Line %d: %s is neither a format (auto, syslog, json, raw) nor minutes (0 to 10080)'
                          % (n, (bad or words[4])[:60]))
            continue
        if dev['ip'] in by_ip:
            errors.append('Line %d: %s is already on line %d' % (n, dev['ip'], by_ip[dev['ip']]))
            continue
        by_ip[dev['ip']] = n
        out.append(dev)
    seen = {}
    for d in out:       # a name may repeat (two addresses of one device), but not in another case, and as one device
        first = seen.setdefault(d['name'].lower(), d)
        if first['name'] != d['name']:
            errors.append('%s and %s differ only in upper and lower case' % (first['name'], d['name']))
        d['format'] = first['format']
    if len(out) > MAX_DEVICES:
        errors.append('More than %d devices; use a second relay' % MAX_DEVICES)
    if not out and not errors:
        errors.append('The device list is empty')
    if errors:
        raise RelayError('\n'.join(errors[:20]))
    return out


_LABELS = {'port': 'Port', 'keep_days': 'Days to keep', 'max_mb': 'Largest file (MB)', 'silent': 'Minutes of silence'}


def options(data):
    """The options from the page, checked. Raises RelayError."""
    def number(key, low, high):
        v = data.get(key, DEFAULTS[key])
        if isinstance(v, bool) or not re.match(r'^\d{1,6}$', str(v)) or not low <= int(v) <= high:
            raise RelayError('%s: enter a number from %d to %d' % (_LABELS[key], low, high))
        return int(v)
    o = {'port': number('port', 1, 65535), 'keep_days': number('keep_days', 1, 365),
         'max_mb': number('max_mb', 10, 10000), 'silent': number('silent', 0, 10080),
         'udp': data.get('udp', True) is True, 'tcp': data.get('tcp', True) is True,
         'major': 5 if data.get('major') == 5 else 4,
         'lang': data.get('lang') if data.get('lang') in ('en', 'zh-TW', 'ja') else 'en'}
    if not (o['udp'] or o['tcp']):
        raise RelayError('Choose UDP, TCP or both')
    return o


# --- What the relay does to a line. rsyslog_conf() writes these same decisions as rsyslog conditions; ---
# --- tests/test_relay.py runs both on the same lines when rsyslogd is available.                       ---
# The two Wazuh generations decode the same devices behind different headers (tested on 4.14.7 and 5.0.0):
# Cisco     4.x "TIME NAME %ASA-4-...", 5.x "TIME NAME : %ASA-4-..." (4.x takes that one for IOS)
# FortiGate, Sophos (key=value from the first character)    4.x with or without a header, 5.x only without
_TS = r'([A-Z][a-z][a-z] [ 0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9]|[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[^ ]+|1 [0-9][0-9][0-9][0-9]-[^ ]+)'
RE_HAS_TIME = '^' + _TS + ' '
RE_JSON_BARE = r'^[ ]*[{].*[}][[:space:]]*$'
RE_CISCO = r'^[0-9A-Za-z:.* ()_-]*([%][A-Z][A-Z0-9_]*-[0-7]-[A-Z0-9_]+: .*)$'
RE_KEY_VALUE = r'^(date=[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] time=|device(_name)?="[^"]*" )'
RE_JSON_ANY = r'([{].*[}])'


def _py(rx):
    return rx.replace('[[:space:]]', r'\s')


def rsyslog_conf(devices, opts):
    """The relay's own rsyslog configuration."""
    lines = [
        '# Generated by jt-wazuh-mgr. Change the device list there and install again.',
        'global(net.enableDNS="off" maxMessageSize="64k" parser.escapeControlCharacterTab="off")',
        '',
        '# header + the name from the device list, then what the device sent',
        'template(name="as-syslog" type="string"',
        '  string="%timereported:::date-rfc3164% %$.dev% %$.sd%%syslogtag%%msg:::sp-if-no-1st-sp%%msg:::drop-last-lf%\\n")',
        'template(name="as-5424" type="string"',
        '  string="%timereported:::date-rfc3164% %$.dev% %app-name%%$.pid%: %$.sd%%msg:::drop-last-lf%\\n")',
        'template(name="as-body" type="string" string="%timegenerated:::date-rfc3164% %$.dev% %$.body%\\n")',
        'template(name="as-is" type="string" string="%$.body%\\n")',
        'template(name="as-unlisted" type="string"',
        '  string="%timegenerated:::date-rfc3164% %fromhost-ip% %rawmsg:1:300:drop-last-lf%\\n")',
        'template(name="device-file" type="string" string="%s/%%$.dev%%.log")' % LOG_DIR,
        '$outchannel unlisted,%s/unlisted.txt,1048576' % LOG_DIR,
        '',
        'ruleset(name="write") {',
        '  set $.after = $rawmsg-after-pri;',
        '  set $.sd = "";',
        '  set $.body = "";',
        '  if $.fmt == "json" then set $.body = re_extract($.after, \'%s\', 0, 1, "");' % RE_JSON_ANY,
        '  if $.fmt == "raw" then set $.body = $.after;',
        '  # a JSON body right after the host name: rsyslog takes its first key as the program name',
        '  if ($.fmt == "syslog" or $.fmt == "auto") and ($syslogtag startswith "{" or $msg startswith "{") then',
        '    set $.body = re_extract($.after, \'%s\', 0, 1, "");' % RE_JSON_ANY,
        '  if $.fmt == "auto" and $.body == "" then {',
        '    if re_match($.after, \'%s\') then set $.body = $.after;' % RE_JSON_BARE,
        '    else if re_match($msg, \'%s\') then set $.body = re_extract($msg, \'%s\', 0, 1, "");'
        % (RE_JSON_BARE, RE_JSON_ANY),
        '    else set $.body = re_extract($.after, \'%s\', 0, 1, "");' % RE_CISCO,
    ]
    if opts.get('major', 4) >= 5:
        lines += [
            '    if $.body startswith "%" then set $.body = ": " & $.body;',
            '    if $.body == "" and re_match($.after, \'%s\') then {' % RE_KEY_VALUE,
            '      set $.body = $.after;',
            '      action(type="omfile" dynaFile="device-file" template="as-is" %s)' % _file(devices),
            '      stop',
            '    }',
        ]
    lines += [
        '    if $.body == "" and not re_match($.after, \'%s\') then set $.body = $.after;' % RE_HAS_TIME,
        '  }',
        '  if $.fmt == "json" and $.body == "" then set $.body = $.after;',
        '  if $.body != "" then',
        '    action(type="omfile" dynaFile="device-file" template="as-body" %s)' % _file(devices),
        '  else if $protocol-version == "1" then {',
        '    set $.pid = "";',
        '    if $procid != "-" then set $.pid = "[" & $procid & "]";',
        '    if $structured-data != "-" then set $.sd = $structured-data & " ";',
        '    action(type="omfile" dynaFile="device-file" template="as-5424" %s)' % _file(devices),
        '  } else',
        '    action(type="omfile" dynaFile="device-file" template="as-syslog" %s)' % _file(devices),
        '}',
        '',
        'ruleset(name="relay") {']
    for d in devices:
        lines.append('  if $fromhost-ip == "%s" then { set $.dev = "%s"; set $.fmt = "%s"; call write stop }'
                     % (d['ip'], d['name'], d['format']))
    lines += ['  # "jt-syslog-relay test": lines from this host that name a device of the list',
              '  if $fromhost-ip == "127.0.0.1" and $rawmsg contains "jt-relay-test: id=" then {']
    done = set()
    for d in devices:
        if d['name'] not in done:
            done.add(d['name'])
            lines.append('    if $rawmsg contains \'device="%s" \' then { set $.dev = "%s"; set $.fmt = "%s"; call write stop }'
                         % (d['name'], d['name'], d['format']))
    lines += ['    stop', '  }',
              '  :omfile:$unlisted;as-unlisted',
              '}', '']
    if opts['udp']:
        lines += ['module(load="imudp")', 'input(type="imudp" port="%d" ruleset="relay")' % opts['port']]
    if opts['tcp']:
        lines += ['module(load="imtcp" maxSessions="1000")', 'input(type="imtcp" port="%d" ruleset="relay")' % opts['port']]
    return '\n'.join(lines)


def _file(devices):
    return 'fileCreateMode="0640" createDirs="off" dynaFileCacheSize="%d"' % (len({d['name'] for d in devices}) + 5)


def strip_pri(line):
    return re.sub(r'^<\d{1,3}>', '', line.strip('\r\n'))


def render(line, fmt, name, now=None, major=4):
    """(the line as the relay writes it, how it was treated: json, cisco, syslog, raw or as-is)."""
    now = time.strftime('%b %e %H:%M:%S', now or time.localtime())
    after = strip_pri(line)
    parsed = _parse(after)
    if fmt == 'json':
        m = re.search(RE_JSON_ANY, after)
        return ('%s %s %s' % (now, name, m.group(1)), 'json') if m else ('%s %s %s' % (now, name, after), 'raw')
    if fmt == 'raw':
        return '%s %s %s' % (now, name, after), 'raw'
    if parsed['msg'][:1] == '{' and re.search(RE_JSON_ANY, after):
        return '%s %s %s' % (now, name, re.search(RE_JSON_ANY, after).group(1)), 'json'
    if fmt == 'auto':
        if re.search(_py(RE_JSON_BARE), after):
            return '%s %s %s' % (now, name, after), 'json'
        if re.search(_py(RE_JSON_BARE), parsed['msg']):
            return '%s %s %s' % (now, name, re.search(RE_JSON_ANY, parsed['msg']).group(1)), 'json'
        m = re.search(RE_CISCO, after)
        if m:
            return '%s %s %s%s' % (now, name, ': ' if major >= 5 else '', m.group(1)), 'cisco'
        if major >= 5 and re.search(RE_KEY_VALUE, after):
            return after, 'as-is'
        if not re.search(RE_HAS_TIME, after):
            return '%s %s %s' % (now, name, after), 'raw'
    return '%s %s %s' % (parsed['time'] or now, name, parsed['text']), 'syslog'


# Wazuh 5.0 ships its device integrations switched off. Which one a line belongs to (Wazuh's names).
_INTEGRATIONS = (
    ('cisco-asa', r'%(?:ASA|PIX)-'), ('cisco-ftd', r'%FTD-'), ('cisco-ise', r'\bCISE_'),
    ('cisco-ios', r'%[A-Z][A-Z0-9_]*-(?:[A-Z0-9_]+-)?[0-7]-[A-Z0-9_]+:'),
    ('fortinet', r'(?=.*\blog_?id=)(?=.*\bdevname=).*\btype='),
    ('sophos', r'device(?:_name)?="SFW"|(?=.*\blog_component=).*\blog_subtype='),
    ('sonicwall-firewall', r'(?=.*\bsn=)(?=.*\bfw=).*\bpri='),
    ('juniper-srx', r'\bRT_(?:FLOW|UTM|IDP|IDS|AAMW|SECINTEL)\b'), ('checkpoint', r'\bCheckPoint\b'),
    ('pfsense', r'\bfilterlog(?:\[\d+\])?:'), ('f5-bigip', r'\b(?:tmm\d*|apmd|mcpd|bigd)\['),
    ('haproxy', r'\bhaproxy(?:\[\d+\])?:'), ('squid', r'\b(?:squid|\(squid-1\))(?:\[\d+\])?:'),
    ('suricata', r'"event_type"\s*:\s*"(?:alert|flow|dns|http|tls|fileinfo|ssh|stats|anomaly)"'),
    ('cisco-meraki', r'\b(?:flows|urls|ids-alerts|security_event|airmarshal_events)\s.*\b(?:src|dst|request|signature)='),
    ('iptables', r'\bIN=\S* OUT=\S*.*\bSRC='),
)
INTEGRATIONS = tuple(n for n, _rx in _INTEGRATIONS)


def integration_for(line):
    """The Wazuh 5.x integration that reads this kind of line, or None."""
    return next((n for n, rx in _INTEGRATIONS if re.search(rx, line)), None)


def _parse(after):
    """The parts rsyslog takes from the header: time, tag and message (text = what follows the name)."""
    m = re.match(r'^1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]"]|"(?:[^"\\]|\\.)*")*\])+) ?(.*)$', after, re.S)
    if m:
        t, _host, app, pid, _mid, sd, msg = m.groups()
        msg = msg[1:] if msg.startswith('\ufeff') else msg
        text = '%s%s: %s%s' % (app, '' if pid == '-' else '[%s]' % pid, '' if sd == '-' else sd + ' ', msg)
        return {'time': _iso(t), 'msg': msg, 'text': text}
    t, rest = None, after
    m = re.match(r'^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)(?: |$)(.*)$', after, re.S)
    if m:
        t, rest = m.groups()
    else:
        m = re.match(r'^(\d{4}-\d\d-\d\dT\S+) (.*)$', after, re.S)
        if m and _iso(m.group(1)):
            t, rest = _iso(m.group(1)), m.group(2)
    m = re.match(r'^\[?[A-Za-z0-9._:/-]*[A-Za-z0-9._/-]\]? (.*)$', rest, re.S) if ':' not in rest.split(' ', 1)[0][-1:] else None
    if m:
        rest = m.group(1)
    tag, msg = ('', rest) if rest[:1] == '{' else re.match(r'^([^ :]*:?)(.*)$', rest, re.S).groups()
    return {'time': t, 'msg': msg, 'text': tag + ('' if msg[:1] == ' ' or not msg or not tag else ' ') + msg}


def _iso(t):
    m = re.match(r'^(\d{4})-(\d\d)-(\d\d)T(\d\d:\d\d:\d\d)', t)
    if not m or not 1 <= int(m.group(2)) <= 12:
        return None
    return '%s %2d %s' % ('Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()[int(m.group(2)) - 1],
                          int(m.group(3)), m.group(4))


# --- The script ---
_TEXT = {
    'root': ('Run this as root.', '請以 root 執行。', 'root で実行してください。'),
    'no_systemd': ('This host has no systemd; the relay needs it.', '這台主機沒有 systemd，中繼需要它。', 'このホストには systemd がありません。中継には systemd が必要です。'),
    'no_rsyslog': ('rsyslogd is not installed. Install it first: %s', '沒有安裝 rsyslogd，請先安裝：%s', 'rsyslogd がインストールされていません。先にインストールしてください：%s'),
    'no_agent': ('No Wazuh agent on this host. The relay collects, but nothing goes to the manager.', '這台主機沒有 Wazuh agent：中繼收得到記錄，但不會送到 Manager。', 'このホストに Wazuh エージェントがありません。ログは集まりますが、マネージャーには送られません。'),
    'port_taken': ('Another program already listens on port %s (above). Stop it from listening there, or choose another port in jt-wazuh-mgr.', '已有其他程式在埠 %s 接收（見上方）。請讓它不要用這個埠，或在 jt-wazuh-mgr 改用別的埠。', '別のプログラムがポート %s で待ち受けています（上記）。そのプログラムを止めるか、jt-wazuh-mgr で別のポートを選んでください。'),
    'conf_bad': ('rsyslogd does not accept the generated configuration. Nothing was changed.', 'rsyslogd 不接受產生的設定，沒有做任何變更。', 'rsyslogd が生成された設定を受け付けません。何も変更していません。'),
    'start_failed': ('The relay did not start.', '中繼沒有啟動成功。', '中継を起動できませんでした。'),
    'selinux': ('SELinux is enforcing. For a port other than 514: semanage port -a -t syslogd_port_t -p udp %s (and -p tcp)', 'SELinux 是 enforcing。用 514 以外的埠要執行：semanage port -a -t syslogd_port_t -p udp %s（tcp 也要）', 'SELinux が enforcing です。514 以外のポートでは次を実行してください：semanage port -a -t syslogd_port_t -p udp %s（tcp も）'),
    'installed': ('The relay is installed: %s devices, port %s', '中繼已安裝：%s 台設備，埠 %s', '中継をインストールしました：機器 %s 台、ポート %s'),
    'next_check': ('Later: %s check | test | status', '之後可用：%s check | test | status', '以後は：%s check | test | status'),
    'not_installed': ('The relay is not installed on this host.', '這台主機沒有安裝中繼。', 'このホストに中継はインストールされていません。'),
    'st_service': ('The relay is receiving', '中繼有在接收', '中継が待ち受けている'),
    'st_received': ('Devices are sending', '設備有送過來', '機器から届いている'),
    'st_reads': ('The Wazuh agent reads the files', 'Wazuh agent 有讀取檔案', 'Wazuh エージェントがファイルを読んでいる'),
    'st_connected': ('The agent is connected to the manager', 'agent 已連上 Manager', 'エージェントがマネージャーに接続している'),
    'not_running': ('The relay service is not running.', '中繼服務沒有在執行。', '中継サービスが動いていません。'),
    'not_listening': ('%s %s is not open.', '%s %s 沒有開啟。', '%s %s が開いていません。'),
    'firewall': ('%s is on and has no rule for port %s. Allow the devices:', '%s 有啟用，但沒有埠 %s 的規則。請允許設備連入：', '%s が有効で、ポート %s のルールがありません。機器を許可してください：'),
    'never': ('%s (%s): nothing received yet', '%s（%s）：還沒收到任何記錄', '%s（%s）：まだ何も届いていません'),
    'quiet': ('%s (%s): silent for %s minutes', '%s（%s）：已 %s 分鐘沒有記錄', '%s（%s）：%s 分間ログがありません'),
    'heard': ('%s (%s): last record %s minutes ago', '%s（%s）：最後一筆在 %s 分鐘前', '%s（%s）：最後のログは %s 分前'),
    'none_heard': ('Nothing has arrived from any device. Check the syslog server address on the device, and firewalls in between.', '沒有任何設備送到。請檢查設備上的 syslog 伺服器位址，以及中間的防火牆。', 'どの機器からも届いていません。機器側の syslog サーバーのアドレスと、途中のファイアウォールを確認してください。'),
    'tcpdump': ('To see whether packets reach this host: tcpdump -ni any port %s', '看封包有沒有到這台主機：tcpdump -ni any port %s', 'パケットが届いているかの確認：tcpdump -ni any port %s'),
    'unlisted': ('These addresses send here but are not in the device list (address, records):', '這些位址有送過來，但不在設備清單裡（位址、筆數）：', '次のアドレスから届いていますが、機器リストにありません（アドレス、件数）：'),
    'disk': ('Free space for the logs: %s%%', '記錄目錄的可用空間：%s%%', 'ログ領域の空き：%s%%'),
    'agent_stopped': ('The Wazuh agent is not running: systemctl start wazuh-agent', 'Wazuh agent 沒有在執行：systemctl start wazuh-agent', 'Wazuh エージェントが動いていません：systemctl start wazuh-agent'),
    'no_group': ('The agent has no setting to read the relay files. Install the jt-syslog-relay pack and add this agent to the group %s in jt-wazuh-mgr.', 'agent 沒有讀取中繼檔案的設定。請在 jt-wazuh-mgr 安裝 jt-syslog-relay 套件，並把這台 agent 加入群組 %s。', 'エージェントに中継ファイルを読む設定がありません。jt-wazuh-mgr で jt-syslog-relay パックを入れ、このエージェントをグループ %s に追加してください。'),
    'not_reading': ('The setting is there, but the agent has not opened the files. Restart the agent: systemctl restart wazuh-agent', '設定已經有了，但 agent 還沒開始讀檔。請重啟 agent：systemctl restart wazuh-agent', '設定はありますが、エージェントがまだファイルを開いていません。再起動してください：systemctl restart wazuh-agent'),
    'reading': ('%s files, %s records read since the agent started', '%s 個檔案，agent 啟動後已讀 %s 筆', '%s ファイル、エージェント起動後に %s 件読み込み'),
    'dropped': ('%s records were dropped by the agent (its queue was full).', 'agent 丟掉了 %s 筆（佇列滿了）。', 'エージェントが %s 件を破棄しました（キューが満杯）。'),
    'connected': ('Connected, last reply from the manager %s', '已連線，Manager 最後回應 %s', '接続済み、マネージャーの最終応答 %s'),
    'not_connected': ('The agent is not connected (%s).', 'agent 沒有連線（%s）。', 'エージェントが接続していません（%s）。'),
    'buffer_full': ('The agent buffer filled up recently; records may have been lost. Fewer records from the devices, or a larger client_buffer.', 'agent 的緩衝區最近滿過，可能有記錄遺失。請減少設備送出的記錄，或調高 client_buffer。', 'エージェントのバッファが最近満杯になりました。ログが失われた可能性があります。機器のログを減らすか、client_buffer を大きくしてください。'),
    'verdict_ok': ('Every stage works on this host. The manager side is on the Syslog relay page of jt-wazuh-mgr.', '這台主機上每個階段都正常。Manager 端請看 jt-wazuh-mgr 的「syslog 中繼」頁。', 'このホスト側はすべて正常です。マネージャー側は jt-wazuh-mgr の「syslog 中継」ページで確認してください。'),
    'verdict_bad': ('The first problem is at: %s', '第一個問題出在：%s', '最初の問題：%s'),
    'no_device': ('%s is not in the device list.', '%s 不在設備清單裡。', '%s は機器リストにありません。'),
    'test_send': ('%s: the test record for %s could not be sent.', '%s：%s 的測試記錄送不出去。', '%s：%s のテストログを送れませんでした。'),
    'test_lost': ('%s: the test record for %s was sent but did not reach its file.', '%s：%s 的測試記錄送出了，但沒有寫進檔案。', '%s：%s のテストログは送信しましたが、ファイルに書かれませんでした。'),
    'test_ok': ('%s: test record for %s written', '%s：%s 的測試記錄已寫入', '%s：%s のテストログを書き込みました'),
    'test_id': ('Test ID: %s  Enter it on the Syslog relay page of jt-wazuh-mgr to see whether it reached the manager.', '測試代碼：%s　在 jt-wazuh-mgr 的「syslog 中繼」頁輸入，就能看它有沒有到 Manager。', 'テスト ID：%s　jt-wazuh-mgr の「syslog 中継」ページで入力すると、マネージャーに届いたか確認できます。'),
    'logs_kept': ('The collected logs stay in %s (uninstall --purge deletes them).', '收到的記錄還留在 %s（用 uninstall --purge 會一起刪除）。', '集めたログは %s に残っています（uninstall --purge で削除）。'),
    'removed': ('The relay was removed.', '中繼已移除。', '中継を削除しました。'),
    'leave_group': ('You can take this agent out of the group %s in jt-wazuh-mgr.', '可以在 jt-wazuh-mgr 把這台 agent 移出群組 %s。', 'jt-wazuh-mgr でこのエージェントをグループ %s から外せます。'),
}


def script(relay):
    """The script for one relay: {'devices': [...], 'options': {...}}."""
    o, devices = relay['options'], relay['devices']
    lang = {'en': 0, 'zh-TW': 1, 'ja': 2}[o['lang']]
    with open(os.path.join(os.path.dirname(__file__), 'relay_script.sh'), encoding='utf-8') as fh:
        text = fh.read()
    # One line per device name: the watcher works on files. The shortest silence of its addresses counts.
    merged = {}
    for d in devices:
        m = merged.setdefault(d['name'], {'ips': [], 'format': d['format'], 'silent': d['silent']})
        m['ips'].append(d['ip'])
        m['silent'] = min(x for x in (m['silent'], d['silent']) if x) if (m['silent'] and d['silent']) else (m['silent'] or d['silent'])
    rows = '\n'.join('%s|%s|%s|%d' % (n, ','.join(m['ips']), m['format'], m['silent']) for n, m in merged.items())
    msgs = '\n'.join('M_%s=%s' % (k, shlex.quote(v[lang])) for k, v in _TEXT.items())
    values = {'VERSION': __version__, 'DATE': time.strftime('%Y-%m-%d %H:%M'), 'PORT': str(o['port']),
              'UDP': '1' if o['udp'] else '0', 'TCP': '1' if o['tcp'] else '0', 'KEEP_DAYS': str(o['keep_days']),
              'MAX_MB': str(o['max_mb']), 'GROUP': GROUP, 'DEVICES': rows,
              'RSYSLOG': rsyslog_conf(devices, o), 'MESSAGES': msgs}
    return re.sub(r'@([A-Z_]+)@', lambda m: values.get(m.group(1), m.group(0)), text)


# --- Saved definitions, one per agent ---
def _path():
    return os.path.join(ai_store.ai_dir(), 'relays.json')


def load_all():
    try:
        with open(_path(), encoding='utf-8') as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}


def _write(data):
    os.makedirs(ai_store.ai_dir(), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=ai_store.ai_dir(), prefix='.relays')
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, _path())


def save(agent_id, agent_name, text, data):
    o = options(data)
    relay = {'agent': agent_name, 'text': str(text), 'options': o, 'devices': parse_devices(text, o['silent']),
             'updated': int(time.time())}
    with _LOCK:
        everything = load_all()
        everything[agent_id] = relay
        _write(everything)
    return relay


def delete(agent_id):
    with _LOCK:
        everything = load_all()
        found = everything.pop(agent_id, None) is not None
        if found:
            _write(everything)
    return found


# --- What reached the manager. The routes run these queries; the answers are read here. ---
TEST_ID = re.compile(r'^[A-HJ-NP-Z2-9]{8}$')
OWN_FILE = LOG_DIR + '/_relay.log'
# where each value is: 4.x alerts, 5.x events
_FIELDS = {
    4: {'time': 'timestamp', 'agent': 'agent.id', 'location': 'location', 'action': 'data.relay.event',
        'device': 'data.relay.device', 'ip': 'data.relay.ip', 'test': 'data.relay.test_id', 'proto': 'data.relay.proto',
        'number': ('data.relay.minutes', 'data.relay.free', 'data.relay.devices')},
    5: {'time': '@timestamp', 'agent': 'wazuh.agent.id', 'location': 'wazuh.protocol.location', 'action': 'event.action',
        'device': 'service.target.name', 'ip': 'source.address', 'test': 'event.id', 'proto': 'network.transport',
        'number': ('event.reason',)},
}


def _generation(major):
    return 5 if major >= 5 else 4


def activity_query(agent_id, major, hours=24):
    """Records of the relay's files per file, and the relay's own newest events."""
    f = _FIELDS[_generation(major)]
    return {'size': 0, 'query': {'bool': {'filter': [
        {'term': {f['agent']: agent_id}}, {'prefix': {f['location']: LOG_DIR + '/'}},
        {'range': {f['time']: {'gte': 'now-%dh' % hours}}}]}},
        'aggs': {'files': {'terms': {'field': f['location'], 'size': MAX_DEVICES + 1},
                           'aggs': {'last': {'max': {'field': f['time']}}}},
                 'own': {'filter': {'term': {f['location']: OWN_FILE}},
                         'aggs': {'newest': {'top_hits': {'size': 20, 'sort': [{f['time']: 'desc'}]}}}}}}


def test_query(test_id, major):
    f = _FIELDS[_generation(major)]
    return {'size': 20, 'query': {'bool': {'filter': [
        {'term': {f['test']: test_id}}, {'prefix': {f['location']: LOG_DIR + '/'}},
        {'range': {f['time']: {'gte': 'now-7d'}}}]}}, 'sort': [{f['time']: 'asc'}]}


def _get(doc, path):
    if path in doc:
        return doc[path]
    for part in path.split('.'):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


def event(doc, major):
    """One event of the relay in the same shape for both generations."""
    f = _FIELDS[_generation(major)]
    out = {k: _get(doc, f[k]) for k in ('time', 'agent', 'device', 'ip', 'proto')}
    out['event'] = 'test' if _generation(major) == 4 and _get(doc, f['test']) else _get(doc, f['action'])
    out['number'] = next((v for v in (_get(doc, n) for n in f['number']) if v not in (None, '')), None)
    return {k: ('' if v is None else str(v[0] if isinstance(v, list) and v else v)) for k, v in out.items()}


def read_activity(answer, major):
    """{'files': {device: {'count', 'last'}}, 'events': [...]} from the answer to activity_query()."""
    aggs = answer.get('aggregations') or {}
    files = {}
    for b in (aggs.get('files') or {}).get('buckets') or []:
        name = device_of(b.get('key'))
        if name:
            files[name] = {'count': b.get('doc_count', 0), 'last': (b.get('last') or {}).get('value_as_string') or ''}
    hits = ((((aggs.get('own') or {}).get('newest') or {}).get('hits') or {}).get('hits')) or []
    return {'files': files, 'events': [event(h.get('_source') or {}, major) for h in hits]}


def device_of(path):
    """The device of a file the relay writes, or None (its own file, or a file elsewhere)."""
    m = re.match('^' + re.escape(LOG_DIR) + r'/([^/]+)\.log$', str(path or ''))
    return m.group(1) if m and m.group(1) != '_relay' else None


def _epoch(stamp):
    try:
        return datetime.strptime(str(stamp), '%Y-%m-%dT%H:%M:%S.%f%z').timestamp()
    except ValueError:
        return None


def local_activity(lines, agent_id, test_id=None, hours=24):
    """The same from lines of a 4.x alerts.json. With test_id: only the records of that test, of any agent."""
    files, events = {}, []
    since = time.time() - hours * 3600      # yesterday's file is read whole
    for line in lines:
        if LOG_DIR not in line or (test_id and test_id not in line):
            continue
        try:
            a = json.loads(line)
        except ValueError:
            continue
        where = str(a.get('location') or '')
        if not where.startswith(LOG_DIR + '/'):
            continue
        if test_id:
            if _get(a, 'data.relay.test_id') == test_id:
                events.append(event(a, 4))
            continue
        if _get(a, 'agent.id') != agent_id or (_epoch(a.get('timestamp')) or since) < since:
            continue
        name = device_of(where)
        if name:
            entry = files.setdefault(name, {'count': 0, 'last': ''})
            entry['count'] += 1
            entry['last'] = a.get('timestamp') or entry['last']
        elif where == OWN_FILE:
            events.append(event(a, 4))
    return {'files': files, 'events': events if test_id else events[-20:][::-1]}
