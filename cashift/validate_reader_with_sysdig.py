"""Check scap_reader.py against Sysdig itself and learn the name of every numeric event code.
Needs the `sysdig` program (Linux; reading a capture needs no kernel module).

    python3 validate_reader_with_sysdig.py sample_traces/*.scap

Events are matched on (timestamp, thread id), so events that Sysdig chooses not to print do not
break the comparison. Writes event_code_names.json and prints a summary per file."""
import subprocess, sys, collections, json, os
from scap_reader import events

SYSDIG = os.environ.get('SYSDIG', 'sysdig')
FMT = '%evt.rawtime %thread.tid %evt.type %evt.dir'

def sysdig_lines(path):
    out = subprocess.run([SYSDIG, '-r', path, '-p', FMT], capture_output=True, text=True)
    if out.returncode != 0 and not out.stdout:
        raise RuntimeError('sysdig failed: ' + out.stderr[:500])
    return out.stdout.splitlines()

def compare(reader_events, lines):
    """reader_events: (ts, cpu, tid, code). lines: 'rawtime tid type dir' strings."""
    shown = collections.defaultdict(collections.deque)
    n_lines = 0
    for l in lines:
        p = l.split()
        if len(p) != 4 or not p[0].isdigit():
            continue
        tid = int(p[1]) if p[1].lstrip('-').isdigit() else -1
        shown[(int(p[0]), tid)].append((p[2], p[3])); n_lines += 1
    per_code = collections.defaultdict(lambda: dict(reader=0, matched=0, names=collections.Counter()))
    for ts, cpu, tid, code in reader_events:
        c = per_code[code]; c['reader'] += 1
        t = tid if tid < 2**63 else -1
        q = shown.get((ts, t)) or shown.get((ts, -1))
        if q:
            c['matched'] += 1; c['names'][q.popleft()] += 1
    left = sum(len(q) for q in shown.values())
    return n_lines, left, per_code

def main(paths):
    table = {}
    for path in paths:
        ev = list(events(open(path, 'rb').read()))
        n_lines, left, per_code = compare(ev, sysdig_lines(path))
        matched = sum(c['matched'] for c in per_code.values())
        print('%s\n   reader events %d | sysdig lines %d | matched %d | sysdig lines with no reader event %d'
              % (path, len(ev), n_lines, matched, left))
        amb = 0
        for code, c in sorted(per_code.items()):
            top = c['names'].most_common(2)
            if len(top) > 1 and top[1][1] > 0.01 * c['matched']:
                amb += 1
            e = table.setdefault(str(code), dict(name=None, dir=None, reader=0, shown=0))
            e['reader'] += c['reader']; e['shown'] += c['matched']
            if top:
                e['name'], e['dir'] = top[0][0]
        hidden = sum(c['reader'] for c in per_code.values() if c['matched'] == 0)
        print('   event codes %d | codes mapping to more than one name %d | reader events Sysdig does not print %d'
              % (len(per_code), amb, hidden))
    json.dump(table, open('event_code_names.json', 'w'), indent=1)
    print('\ncode  name (direction)   reader-count  printed-by-sysdig')
    for code, e in sorted(table.items(), key=lambda kv: int(kv[0])):
        print('%4s  %-28s %10d %10d' % (code, '%s (%s)' % (e['name'], e['dir']) if e['name'] else 'NOT PRINTED BY SYSDIG', e['reader'], e['shown']))

if __name__ == '__main__':
    main(sys.argv[1:])
