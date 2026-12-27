"""STIDE on LID-DS-2021 as a sequence baseline, scored like the yardstick rule.

Thread-aware n-grams of system-call names (n = 7, enter events). Training: the set of n-grams in
the training recordings. Score: number of unseen n-grams among the last 1000 n-grams of a
recording, in time order. Threshold: the highest score in the validation recordings. A test
recording raises an alarm at the first event whose score exceeds the threshold.
Reads the scenario zip in place. Resumable; run until DONE.
  python3 05_stide.py CVE-2014-0160 [seconds]"""
import sys, os, io, re, json, zipfile, pickle, time, numpy as np
sc=sys.argv[1]; BUDGET=float(sys.argv[2]) if len(sys.argv)>2 else 150; N=7; W=1000
ZIP=os.path.expandvars('$HOME/mnt/paper_2_idea/%s.zip'%sc); ST=os.path.expandvars('$HOME/scratch/lidds/stide_%s.pkl'%sc)
st=pickle.load(open(ST,'rb')) if os.path.exists(ST) else dict(seen=set(),names={},parts=[],TR=None,val_max=0,thr=None,test={},lines=0,done=False)
if st['done']: print('DONE already'); sys.exit()
LINE=re.compile(rb'^(\d+) \d+ \d+ \S+ (\d+) (\w+) > ',re.M); t0=time.time(); NM=st['names']
def ngrams(tids,ids,carry):
    """codes of the thread-aware n-grams that end at each event, in time order, with the index of that event"""
    order=np.argsort(tids,kind='stable'); stid=tids[order]; cut=np.flatnonzero(np.diff(stid))+1; a=np.r_[0,cut]; b=np.r_[cut,len(stid)]
    pieces=[]; idx=[]; rel=[]
    for x,y in zip(a,b):
        t=int(stid[x]); c=carry.get(t); blk=ids[order[x:y]]
        if c is not None: pieces.append(c); idx.append(np.full(len(c),-1)); n0=len(c)
        else: n0=0
        pieces.append(blk); idx.append(order[x:y]); rel.append(np.arange(n0+y-x))
        full=blk if c is None else np.concatenate([c,blk]); carry[t]=full[-(N-1):]
    big=np.concatenate(pieces).astype(np.uint64); oi=np.concatenate(idx); rl=np.concatenate(rel)
    if len(big)<N: return np.zeros(0,np.uint64),np.zeros(0,np.int64)
    code=np.zeros(len(big),np.uint64)
    for i in range(N): code[N-1:]+=big[N-1-i:len(big)-i]<<np.uint64(9*i)
    ok=(rl>=N-1)&(oi>=0); o=np.argsort(oi[ok],kind='stable'); return code[ok][o],oi[ok][o]
def recording(iz,scn,mode):
    carry={}; tail=np.zeros(W-1,np.int64); uniq=[]; mx=0; first=None; rem=b''; nl=0
    with iz.open(scn) as fh:
        while True:
            blk=fh.read(1<<24)
            if not blk: blk=rem; rem=b''; last=True
            else:
                blk=rem+blk; i=blk.rfind(b'\n'); rem=blk[i+1:]; blk=blk[:i+1]; last=False
            m=LINE.findall(blk) if blk else []
            if m:
                nl+=len(m); ts,td,nm=zip(*m)
                ids=np.fromiter((NM.get(x) or NM.setdefault(x,len(NM)+1) for x in nm),np.int64,len(m)); tids=np.fromiter(map(int,td),np.int64,len(m))
                code,oi=ngrams(tids,ids,carry)
                if mode=='training': uniq.append(np.unique(code))
                elif len(code):
                    TR=st['TR']; j=np.searchsorted(TR,code); mis=(TR[np.minimum(j,len(TR)-1)]!=code).astype(np.int64)
                    x=np.concatenate([tail,mis]); cs=np.cumsum(x); win=cs[W-1:]-np.r_[0,cs[:-W]]; tail=x[-(W-1):]; mx=max(mx,int(win.max()))
                    if mode=='test' and first is None:
                        h=np.flatnonzero(win>st['thr'])
                        if len(h): first=int(ts[int(oi[h[0]])])
            if last: break
    return (np.unique(np.concatenate(uniq)) if uniq else np.zeros(0,np.uint64)),mx,first,nl
z=zipfile.ZipFile(ZIP); mem=[n for n in z.namelist() if n.endswith('.zip') and not n.startswith('__MACOSX')]
order={'training':0,'validation':1,'test':2}; mem.sort(key=lambda n:(order[n.split('/')[1]],n))
for n in mem:
    if n in st['seen']: continue
    if time.time()-t0>BUDGET: break
    split=n.split('/')[1]
    if split!='training' and st['TR'] is None: st['TR']=np.unique(np.concatenate(st['parts'])) if st['parts'] else np.zeros(1,np.uint64); st['parts']=[]
    if split=='test' and st['thr'] is None: st['thr']=st['val_max']
    iz=zipfile.ZipFile(io.BytesIO(z.read(n))); names=iz.namelist(); scn=[x for x in names if x.endswith('.sc')][0]
    u,mx,first,nl=recording(iz,scn,split); st['lines']+=nl
    if split=='training':
        st['parts'].append(u)
        if len(st['parts'])>=20: st['parts']=[np.unique(np.concatenate(st['parts']))]
    elif split=='validation': st['val_max']=max(st['val_max'],mx)
    else:
        J=json.loads(iz.read([x for x in names if x.endswith('.json')][0]))
        st['test'][n]=dict(sub=n.split('/')[2],exploit=bool(J.get('exploit')),exploit_times=[e['absolute'] for e in J['time'].get('exploit',[])],max_score=mx,first_alarm=first)
    st['seen'].add(n)
else: st['done']=True
pickle.dump(st,open(ST,'wb'),protocol=4)
print('%s: %d of %d recordings, %.0f M enter events so far, %.0f s%s'%(sc,len(st['seen']),len(mem),st['lines']/1e6,time.time()-t0,'' if st['TR'] is None else ' | n-grams in training %d, threshold %s'%(len(st['TR']),st['thr'])))
if st['done']:
    os.makedirs('stide',exist_ok=True); json.dump(dict(n=N,window=W,training_ngrams=int(len(st['TR'])),threshold=st['thr'],enter_events=st['lines'],test=st['test']),open('stide/%s.json'%sc,'w')); print('DONE')
