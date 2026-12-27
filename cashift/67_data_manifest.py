"""Manifest of the dataset archives that were analysed.

For every archive: size, MD5, and per recording set the number of recordings and their total
size. A listing digest (SHA-256 over the sorted member names and uncompressed sizes, with the
CRC-32 where the archive directory provides it) identifies the exact set of recordings without
redistributing them.

Usage: python3 67_data_manifest.py <dataset_dir> <md5_dir>
  dataset_dir  folder with the downloaded archives
  md5_dir      folder with one "<archive>.md5" file per archive (output of md5sum)
Writes results/data_manifest.json and results/DATA_MANIFEST.md.
"""
import sys, os, json, zipfile, hashlib, collections

HERE = os.path.dirname(os.path.abspath(__file__))
DATA, MD5 = sys.argv[1], sys.argv[2]

LIDDS = ['Bruteforce_CWE-307', 'CVE-2012-2122', 'CVE-2014-0160', 'CVE-2017-12635_6',
         'CVE-2017-7529', 'CVE-2018-3760', 'CVE-2019-5418', 'CVE-2020-13942', 'CVE-2020-23839',
         'CVE-2020-9484', 'CWE-89-SQL-injection', 'EPS_CWE-434', 'Juice-Shop', 'PHP_CWE-434',
         'ZipSlip']
CASHIFT = [('Attacks.zip', 'idx_attacks.json'), ('Normal.zip', 'idx_normal.json'),
           ('wordpress-6-crio-runc.zip', 'idx_crio.json')]


def md5_of(name):
    p = os.path.join(MD5, name + '.md5')
    return open(p).read().split()[0] if os.path.exists(p) else None


def digest(lines):
    h = hashlib.sha256()
    for l in sorted(lines):
        h.update(l.encode() + b'\n')
    return h.hexdigest()


out = {'cashift': [], 'lidds': [], 'code': {}}

for arc, idx in CASHIFT:
    d = json.load(open(os.path.join(HERE, 'indexes', idx)))
    sets = collections.OrderedDict()
    for o, name, off, csize, usize, method in d['index']:
        s = sets.setdefault(name.split('/')[0], {'recordings': 0, 'compressed': 0,
                                                 'uncompressed': 0, 'lines': []})
        if not name.endswith('.scap'):
            continue
        s['recordings'] += 1
        s['compressed'] += csize
        s['uncompressed'] += usize
        s['lines'].append('%s,%d' % (name, usize))
    for s in sets.values():
        s['listing_sha256'] = digest(s.pop('lines'))
    p = os.path.join(DATA, arc)
    out['cashift'].append({'archive': arc, 'bytes': os.path.getsize(p), 'md5': md5_of(arc),
                           'sets': sets})

for sc in LIDDS:
    arc = sc + '.zip'
    p = os.path.join(DATA, arc)
    z = zipfile.ZipFile(p)
    parts = collections.OrderedDict()
    for i in z.infolist():
        n = i.filename
        if n.startswith('__MACOSX') or n.endswith('/') or os.path.basename(n).startswith('.'):
            continue
        q = n.split('/')
        if len(q) < 3:
            continue
        part = q[1] if q[1] != 'test' else 'test/' + q[2]
        rec = q[2] if q[1] != 'test' else (q[3] if len(q) > 3 else '')
        rec = rec.rsplit('.', 1)[0] if '.' in rec else rec
        s = parts.setdefault(part, {'recs': set(), 'files': 0, 'uncompressed': 0, 'lines': []})
        s['recs'].add(rec)
        s['files'] += 1
        s['uncompressed'] += i.file_size
        s['lines'].append('%s,%d,%08x' % (n, i.file_size, i.CRC))
    for s in parts.values():
        s['recordings'] = len(s.pop('recs'))
        s['listing_sha256'] = digest(s.pop('lines'))
    out['lidds'].append({'archive': arc, 'bytes': os.path.getsize(p), 'md5': md5_of(arc),
                         'parts': parts})

arc = 'CAShift-master.zip'
z = zipfile.ZipFile(os.path.join(DATA, arc))
out['code'] = {'archive': arc, 'bytes': os.path.getsize(os.path.join(DATA, arc)),
               'md5': md5_of(arc), 'commit': z.comment.decode() or None,
               'files': sum(1 for n in z.namelist() if not n.endswith('/'))}

os.makedirs(os.path.join(HERE, 'results'), exist_ok=True)
json.dump(out, open(os.path.join(HERE, 'results', 'data_manifest.json'), 'w'), indent=1)

gb = lambda b: '%.2f' % (b / 1e9)
L = ['# Data manifest', '',
     'Archives as downloaded. Sizes in GB (10^9 bytes). The listing digest is the SHA-256 of the',
     'sorted lines "member name,uncompressed size" (CAShift) or "member name,uncompressed',
     'size,CRC-32" (LID-DS) and identifies the exact set of recordings.', '',
     '## CAShift code', '',
     '| Archive | Bytes | MD5 | Commit | Files |', '|---|---|---|---|---|',
     '| %s | %d | %s | %s | %d |' % (arc, out['code']['bytes'], out['code']['md5'],
                                      out['code']['commit'], out['code']['files']), '',
     '## CAShift recordings', '']
for a in out['cashift']:
    L += ['### %s' % a['archive'], '', 'Bytes: %d. MD5: %s.' % (a['bytes'], a['md5']), '',
          '| Set | Recordings | Compressed GB | Uncompressed GB | Listing digest |',
          '|---|---|---|---|---|']
    for k, s in a['sets'].items():
        L.append('| %s | %d | %s | %s | %s |' % (k, s['recordings'], gb(s['compressed']),
                                                gb(s['uncompressed']), s['listing_sha256'][:16]))
    L.append('')
L += ['## LID-DS 2021', '',
      '| Archive | Bytes | MD5 | Training | Validation | Test normal | Test attack |',
      '|---|---|---|---|---|---|---|']
for a in out['lidds']:
    g = lambda k: a['parts'].get(k, {}).get('recordings', 0)
    L.append('| %s | %d | %s | %d | %d | %d | %d |' % (
        a['archive'], a['bytes'], a['md5'], g('training'), g('validation'), g('test/normal'),
        g('test/normal_and_attack')))
L += ['', 'Listing digests of the LID-DS parts are in data_manifest.json.', '']
open(os.path.join(HERE, 'results', 'DATA_MANIFEST.md'), 'w').write('\n'.join(L))
print('written', len(out['cashift']), len(out['lidds']))
