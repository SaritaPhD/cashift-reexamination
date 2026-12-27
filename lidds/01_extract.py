"""LID-DS-2021: per recording, count ENTER events by system-call name; for test recordings also the
time of the first enter event of every name that is absent from the scenario's training recordings.
Reads the scenario zip in place (recordings are zips inside the zip). Resumable; run until DONE.
  python3 01_extract.py CVE-2014-0160 [seconds]"""
import sys, os, io, re, json, zipfile, pickle, time, collections
sc=sys.argv[1]; BUDGET=float(sys.argv[2]) if len(sys.argv)>2 else 150
ZIP=os.path.expandvars('$HOME/mnt/paper_2_idea/%s.zip'%sc); ST=os.path.expandvars('$HOME/scratch/lidds/%s.pkl'%sc)
st=pickle.load(open(ST,'rb')) if os.path.exists(ST) else dict(rec={},done=False)
if st['done']: print('DONE already'); sys.exit()
LINE=re.compile(rb'^\d+ \d+ \d+ \S+ \d+ (\w+) > ',re.M); t0=time.time()
z=zipfile.ZipFile(ZIP); mem=[n for n in z.namelist() if n.endswith('.zip') and not n.startswith('__MACOSX')]
order={'training':0,'validation':1,'test':2}; mem.sort(key=lambda n:(order[n.split('/')[1]],n))
def vocab(): 
    v=set()
    for k,r in st['rec'].items():
        if r['split']=='training': v|=set(r['counts'])
    return v
V=None; nbytes=0
for n in mem:
    if n in st['rec']: continue
    if time.time()-t0>BUDGET: break
    split=n.split('/')[1]; sub=n.split('/')[2] if split=='test' else ''
    if split=='test' and V is None: V=vocab()
    iz=zipfile.ZipFile(io.BytesIO(z.read(n))); names=iz.namelist()
    J=json.loads(iz.read([x for x in names if x.endswith('.json')][0])); scn=[x for x in names if x.endswith('.sc')][0]
    cnt=collections.Counter(); first={}; rem=b''; t_first=None; t_last=None; lines=0
    with iz.open(scn) as fh:
        while True:
            blk=fh.read(1<<25)
            if not blk: blk=rem; rem=b''; last=True
            else:
                blk=rem+blk; i=blk.rfind(b'\n'); rem=blk[i+1:]; blk=blk[:i+1]; last=False
            if blk:
                nbytes+=len(blk); lines+=blk.count(b'\n')
                if t_first is None: t_first=int(blk[:blk.find(b' ')])
                j=blk.rfind(b'\n',0,len(blk)-1); tl=blk[j+1:blk.find(b' ',j+1)]
                if tl.isdigit(): t_last=int(tl)
                c=collections.Counter(LINE.findall(blk)); cnt.update(c)
                if split=='test':
                    for nm in c:
                        s=nm.decode()
                        if s not in V and s not in first:
                            m=re.search(rb'^(\d+) \d+ \d+ \S+ \d+ '+re.escape(nm)+rb' > ',blk,re.M); first[s]=int(m.group(1))
            if last: break
    st['rec'][n]=dict(split=split,sub=sub,exploit=bool(J.get('exploit')),exploit_times=[e['absolute'] for e in J['time'].get('exploit',[])],exploit_names=[e.get('name') for e in J['time'].get('exploit',[])],
                      warmup_end=J['time'].get('warmup_end',{}).get('absolute'),t_first=t_first,t_last=t_last,lines=lines,counts={k.decode():v for k,v in cnt.items()},first_novel=first)
else: st['done']=True
pickle.dump(st,open(ST,'wb'),protocol=4)
print('%s: %d of %d recordings, %.1f GB of text this call, %.0f s'%(sc,len(st['rec']),len(mem),nbytes/1e9,time.time()-t0))
if st['done']:
    json.dump(st['rec'],open('features/%s.json'%sc,'w')); print('DONE')
