"""Every message the login page can show reads in the interface language (v1.59.1).

The messages are built on the server with numbers in them ("... 2 attempt(s) remaining."),
so each needs a pattern in I18N_PATTERNS, not a dictionary key; the wrong-password message
showed in English on a Chinese login page.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = open(os.path.join(ROOT, 'lib', 'i18n_engine.js'), encoding='utf-8').read()
WEB_UI = open(os.path.join(ROOT, 'lib', 'web_ui.py'), encoding='utf-8').read()

SAMPLES = [
    'Invalid username or password. 2 attempt(s) remaining.',
    'Authentication failed. 1 attempt(s) remaining.',
    'Too many failed attempts. IP locked for 15 minutes.',
    'IP locked due to too many failed attempts. Try again in 7 minute(s).',
    'Cannot connect to Wazuh API at 127.0.0.1:55000 - check if the service is running',
    'Connection timeout - Wazuh API at 127.0.0.1:55000 is not responding',
    'API returned status 500',
    'SSL certificate error - certificate verify failed',
    'Connection failed: boom',
    'Invalid port number.',
    'Access forbidden - check user permissions',
]


def section(lang):
    i = ENGINE.index('var I18N_PATTERNS')
    body = ENGINE[i:]
    start = body.index("    '%s': [" % lang)
    end = body.index('\n    ]', start)
    return body[start:end]


def patterns(lang):
    return [re.compile(m) for m in re.findall(r'^\s*\[/(\^.*?\$)/, function', section(lang), re.M)]


def dict_keys(lang):
    start = ENGINE.index("    '%s': {" % lang)
    end = ENGINE.index('\n    }', start)
    return set(re.findall(r"^      '((?:[^'\\]|\\.)*)':", ENGINE[start:end], re.M))


class TestLoginMessagesAreTranslated(unittest.TestCase):

    def test_samples_are_the_messages_the_server_builds(self):
        for fragment in ('attempt(s) remaining.', 'IP locked for {lockout_minutes} minutes.',
                         'Try again in {remaining_minutes} minute(s).', 'Invalid port number.',
                         'check if the service is running', 'is not responding', 'API returned status',
                         'SSL certificate error - ', 'Connection failed: ', 'Access forbidden - check user permissions'):
            self.assertIn(fragment, WEB_UI, 'the login message changed; update SAMPLES and the patterns')

    def test_every_login_message_has_a_translation(self):
        for lang in ('zh-TW', 'ja'):
            pats, keys = patterns(lang), dict_keys(lang)
            for msg in SAMPLES:
                with self.subTest(lang=lang, msg=msg):
                    self.assertTrue(msg in keys or any(p.match(msg) for p in pats), 'no %s translation' % lang)


if __name__ == '__main__':
    unittest.main()
