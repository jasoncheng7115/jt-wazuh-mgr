"""The decoders of a manager as a tree: which decoder is tried under which.

Used for both versions. On 4.x a decoder names one parent and several definitions share a
name; on 5.x a decoder may have several parents and then appears under each of them.
"""

MAX_NODES = 6000          # a tree larger than this is cut off and says so


def build(items, needle=''):
    """items: [{'name', 'parents': [names], 'file', 'custom', ...}] in the order they are loaded.

    Returns {'roots', 'matches', 'decoders', 'truncated'}. Definitions with the same name and
    parent are one node with a count. With a needle, only the trees that contain a match are
    returned: decoders of exactly that name, or else names and files that contain the text."""
    needle = (needle or '').strip().lower()
    names = {i['name'] for i in items}
    groups, by_parent, tops = {}, {}, []
    for item in items:
        parents = [p for p in item.get('parents') or [] if p]
        for parent in parents or ['']:
            key = (item['name'], parent)
            group = groups.get(key)
            if group is None:
                group = groups[key] = dict({k: v for k, v in item.items() if k not in ('parents', 'file')},
                                           parent=parent, count=0, files=[])
                if parent and parent in names:
                    by_parent.setdefault(parent, []).append(group)
                else:
                    group['orphan'] = bool(parent)      # its parent is not among the decoders
                    tops.append(group)
            group['count'] += 1
            group['custom'] = bool(group.get('custom') or item.get('custom'))
            if item.get('file') and item['file'] not in group['files']:
                group['files'].append(item['file'])

    exact = needle in {n.lower() for n in names}
    left = [MAX_NODES]
    matched = set()

    def hit(group):
        if not needle:
            return False
        if exact:
            return group['name'].lower() == needle
        return needle in group['name'].lower() or any(needle in f.lower() for f in group['files'])

    def node(group, path):
        """The node with everything below it, and whether anything in it matches."""
        left[0] -= 1
        found = hit(group)
        if found:
            matched.add((group['name'], group['parent']))
        out, below = dict(group, match=found), []
        # a decoder named like its parent (common on 4.x) must not become its own ancestor
        if group['name'] not in path:
            for child in by_parent.get(group['name'], ()):
                if left[0] <= 0:
                    break
                sub, child_found = node(child, path + (group['name'],))
                below.append(sub)
                found = found or child_found
        out['children'] = below
        return out, found

    roots = []
    for top in tops:
        if left[0] <= 0:
            break
        tree, found = node(top, ())
        if found or not needle:
            roots.append(tree)
    return {'roots': roots, 'matches': len(matched), 'decoders': len(items), 'truncated': left[0] <= 0}
