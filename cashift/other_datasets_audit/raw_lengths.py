"""Raw DongTing sequence lengths. Each .log file is one sequence of system-call names joined by '|'.
Resumable: appends one line per file to raw_lengths.tsv and stops after a time budget.
usage: raw_lengths.py <Abnormal_data.zip> <Normal_data.zip> <seconds>"""
import zipfile, sys, os, time, shutil
AB, NO, BUDGET = sys.argv[1], sys.argv[2], float(sys.argv[3]); t0 = time.time(); OUT = 'raw_lengths.tsv'
done = set()
if os.path.exists(OUT):
    for l in open(OUT): p = l.rstrip('\n').split('\t'); done.add((p[1], p[2]))
out = open(OUT, 'a')
def count(f):
    n = 0; last = b''; first = b''; got = False; size = 0
    while True:
        b = f.read(1 << 22)
        if not b: break
        if not got: first = b[:400]; got = True
        n += b.count(b'|'); size += len(b); last = b[-1:]
    return (n + 1 if size and last != b'|' else n), size, first.decode('utf8', 'replace').replace('\n', ' ').replace('\t', ' ')
for cls, path in (('normal', NO), ('abnormal', AB)):
    zz = zipfile.ZipFile(path)
    for inner in zz.infolist():
        if not inner.filename.endswith('.zip'): continue
        name = os.path.basename(inner.filename)
        tmp = '/tmp/dt_inner.zip'
        with zz.open(inner) as src, open(tmp, 'wb') as dst: shutil.copyfileobj(src, dst, 1 << 24)
        iz = zipfile.ZipFile(tmp); todo = [e for e in iz.infolist() if not e.is_dir() and (name, e.filename) not in done]
        for e in todo:
            if time.time() - t0 > BUDGET: out.close(); print('PAUSED in', name, '| remaining in this archive', len(todo)); sys.exit(0)
            with iz.open(e) as f: n, size, first = count(f)
            out.write('%s\t%s\t%s\t%d\t%d\t%s\n' % (cls, name, e.filename, n, size, '|'.join(first.split('|')[:24]))); done.add((name, e.filename))
        out.flush(); print(name, 'done,', len(iz.infolist()), 'entries, %.0fs' % (time.time() - t0), flush=True)
out.close(); print('ALLDONE')
