"""compare.py RUN_A RUN_B: what the fake provider received in both runs, for the same requests."""
import json, sys, collections
def load(p): return {l.split(' ',1)[0]: json.loads(l.split(' ',1)[1]) for l in open(p + '/received.jsonl')}
a, b = map(load, sys.argv[1:3]); same = a.keys() & b.keys(); diff = collections.Counter(); example = {}
for k in same:
    x, y = a[k], b[k]
    for f in ('Host', 'Path', 'SHA', 'Len', 'Attempts'):
        if x[f] != y[f]: diff[f] += 1; example[f] = (x[f], y[f])
    for h in x['Header'].keys() | y['Header'].keys():
        if x['Header'].get(h) != y['Header'].get(h): diff['header ' + h] += 1; example['header ' + h] = (x['Header'].get(h), y['Header'].get(h))
print(len(same), 'requests compared; differences:', dict(diff)); [print(' ', k, v) for k, v in example.items()]
