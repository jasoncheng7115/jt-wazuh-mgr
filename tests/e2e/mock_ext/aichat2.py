"""The second half of the AI chat tab (areas/aichat2.js): what aichat.py fakes, and on top of it more
conversations to act on."""
import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    spec = importlib.util.spec_from_file_location('mock_ext_%s_base' % name, os.path.join(HERE, name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def install(mock, web_ui):
    base = load('aichat')
    say = base.LLM.say

    def answers(self, text, **kw):
        if str(text).startswith('You asked: The Mermaid diagram'):
            text = 'Fixed:\n\n```mermaid\ngraph TD\n  A-->B\n```\n'
        return say(self, text, **kw)
    base.LLM.say = answers
    base.install(mock, web_ui)
    talks(base)


def talks(base):
    from lib import ai_store
    now = lambda back: base.time.time() - back
    # entities are written "kind:value"; without a kind the AI response tab cannot list the case
    ai_store._write("UPDATE ai_case SET entities='[\"source:198.51.100.7\"]'", ())

    def talk(title, question, answer, back, **kw):
        cid = ai_store.chat_new_conv(base.USER, title)
        ai_store.chat_add(cid, 'user', question)
        ai_store.chat_add(cid, 'assistant', answer, model='demo-model', llm='Local', tokens=1234, elapsed_ms=4200, **kw)
        ai_store._write('UPDATE chat_conv SET updated=?, ts=? WHERE id=?', (now(back), now(back), cid))
        return cid

    def table(head, rows):
        line = lambda r: '| ' + ' | '.join(str(c) for c in r) + ' |'
        return '\n'.join([line(head), '|' + '---|' * len(head)] + [line(r) for r in rows]) + '\n\n'

    talk('Timelines of every kind', 'Show the times', ''.join([
        table(['Seen', 'What'], [['2026-12-20 %02d:%02d:00' % (n // 60, n % 60), 'event %d' % n] for n in range(65)]),
        table(['Start', 'End', 'Session'], [['2026-12-20 08:00:00', '2026-12-20 08:00:05', 'short one ' + base.ODD],
                                            ['2026-12-20 12:00:00', '2026-12-20 12:01:10', 'short two'], ['2026-12-20 18:00:00', '2026-12-20 18:00:01', 'short three']]),
        table(['At', 'Event', 'Host'], [['01-01 10:00', 'new year', 'web-01'], ['01-02 20:00', 'day after', 'db-01']]),
        table(['From', 'To', 'Shift'], [['22:00', '06:00', 'night'], ['08:00', '17:00', 'day']]),
        table(['Hour', 'Change'], [['01:00', '1,200'], ['02:00', '0.5'], ['03:00', '-40']]),
        table(['Name', 'Value'], [['a', 1], ['b', 2]]),
        table(['Time', 'What'], [['2026-12-20 01:00', 'only one row']])]), 90)
