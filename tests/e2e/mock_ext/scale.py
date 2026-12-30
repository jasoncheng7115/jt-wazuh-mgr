"""A manager with 3,000 more agents in 40 groups of their own, for the tests of areas/scale.js."""


def install(mock, web_ui):
    for n in range(3000):
        mock.AGENTS.append(('%d' % (1000 + n), 'edge-%04d' % n, '10.9.%d.%d' % (n >> 8, n & 255), 'disconnected' if n % 25 == 0 else 'active',
                            ('Debian', 'Ubuntu', 'Microsoft Windows 11')[n % 3], '12', 'v4.14.8', ['default', 'site-%02d' % (n % 40)], 'node-0%d' % (1 + n % 2)))
    for g in range(40):
        mock.STATE['groups']['site-%02d' % g] = 75
    mock.STATE['groups']['default'] += 3000
