"""One pass over the raw attack recordings for two checks that need thread ids and event arguments.

1. Helper removal. In the attack sets whose exploit script runs `minikube service`, the command
   opens an SSH session on the recorded node. Its processes are identified from the programs they
   start (sshd, then sudo / pgrep / egrep / cat on the freezer cgroup) and from their thread ids:
   every thread first seen after the start marker whose id lies between the first sshd thread and
   the last of these program starts. The 0.1 s event counts are written again without the events
   of those threads (features_v2_attack_nohelper/<set>.npz, same layout as features_v2_attack).
2. Exploit traces in every recording: programs started between the markers by threads that are
   neither the marker command nor the helper, and strings in event arguments that occur between
   the markers (from 0.5 s after the start marker) and nowhere before the start marker; and the
   request lines of web-server access logs that first occur after the start marker, with the
   time at which they are written.

usage: 63_raw_pass.py <set> [<set> ...]     (one result file per set; sets already done are skipped)"""
import sys, os, struct, zlib, json, re, pickle, time, collections, bisect, numpy as np
from multiprocessing import Pool
ZIP=os.path.expandvars('$HOME/mnt/paper_2_idea/Attacks.zip'); J=json.load(open('indexes/idx_attacks.json'))
NAMES=[o['name'].split('/')[-1].replace('.zip','') for o in J['outer']]; VOC=json.load(open('event_vocabulary.json'))
EXE={int(k) for k,e in VOC.items() if e['name'] in ('execve','execveat') and e['dir']=='<' and e['kind']=='event'}
V=1536; NB=200; STR=re.compile(rb'[\x20-\x7e]{5,}'); NUM=re.compile(r'\d+'); HELP=(b'sshd',b'sudo',b'pgrep',b'egrep',b'cgroup/freezer')
REQ=re.compile(rb'"(?:GET|POST|PUT|HEAD|OPTIONS|DELETE) /[\x20-\x7e]{0,60}')
OUT=os.path.expandvars('$HOME/scratch/raw63'); os.makedirs(OUT,exist_ok=True); os.makedirs('features_v2_attack_nohelper',exist_ok=True)
norm=lambda s: NUM.sub('#',s.decode('ascii','replace'))[:70]
def one(t):
    with open(ZIP,'rb') as fh: fh.seek(t[2]); raw=fh.read(t[3])
    b=zlib.decompress(raw,-15) if t[5]==8 else raw; n=len(b); pos=0; un=struct.unpack_from; ts0=None
    p1=b.find(b'Attack Start'); p2=b.find(b'Attack Stop'); t1=t2=None; tt=0.0
    tids=[]; toks=[]; ks=[]; poss=[]; tts=[]; first={}; execs=[]
    while pos+12<=n:
        bt,bl=un('<II',b,pos)
        if bl<12 or pos+bl>n: break
        lsz=2 if bt==0x216 else 4 if bt==0x221 else None
        if lsz is not None:
            ts,tid,_l,et,npar=un('<QQIHI',b,pos+10)
            if et!=324:
                if et<2:
                    tok=512+2*un('<H',b,pos+36+npar*lsz)[0]+et
                    if tok>=V: tok=V-2+et
                else: tok=et if et<512 else 511
                if ts0 is None: ts0=ts
                tt=(ts-ts0)/1e9
                if t1 is None and p1>=0 and pos<=p1<pos+bl: t1=tt
                if t2 is None and p2>=0 and pos<=p2<pos+bl: t2=tt
                tids.append(tid); toks.append(tok); ks.append(int(tt*10)); poss.append(pos); tts.append(tt)
                if tid not in first: first[tid]=tt
                if et in EXE: execs.append((tid,tt,b[pos+36:pos+bl-4]))
        pos+=bl+(-bl%4)
    rid=int(t[1].split('/')[-1].split('.')[0]); res=dict(id=rid,start=t1,stop=t2,dur=tt,helper=None,tb=None)
    if t1 is None: return res
    end=t2 if t2 is not None else tt-0.5
    # helper threads
    hx=[(tid,x) for tid,x,pay in execs if t1<=x<=t1+3 and any(h in pay for h in HELP)]; ssh=[tid for tid,x,pay in execs if t1<=x<=t1+3 and b'sshd' in pay]
    hset=set()
    if ssh:
        lo=min(ssh); hi=max(tid for tid,_ in hx if tid>=lo); hset={tid for tid,f in first.items() if lo<=tid<=hi and f>=t1}
        ta=np.array(tids); m=np.isin(ta,list(hset)); ka=np.array(ks); ok=ka<NB
        tb=np.zeros((NB,V),np.int64); np.add.at(tb,(ka[ok&~m],np.array(toks)[ok&~m]),1)
        ht=np.array(tts)[m]
        res['helper']=dict(threads=len(hset),events=int(m.sum()),first=float(ht.min()-t1),last=float(ht.max()-t1),after_half_second=int((ht>=t1+0.5).sum()))
        res['tb']=np.minimum(tb,65535).astype(np.uint16)
    # programs started between the markers, by who starts them
    cat=lambda tid,pay: 'helper' if tid in hset else 'marker' if (b'runc' in pay or b'logger' in pay or b'Attack St' in pay) else 'other'
    prog=lambda pay: norm(b' '.join(STR.findall(pay))[:90])
    res['exec_pre']=sorted({prog(pay) for tid,x,pay in execs if x<t1-0.3})
    res['exec_attack']=collections.Counter((cat(tid,pay),prog(pay)) for tid,x,pay in execs if t1+0.3<=x<=end)
    # strings between the markers that do not occur before the start marker
    i0=bisect.bisect_left(tts,t1-0.3); i1=bisect.bisect_left(tts,t1+0.5); i2=bisect.bisect_right(tts,end-0.1)
    pre={norm(s) for s in STR.findall(b[:poss[i0]] if i0<len(poss) else b)}
    att={norm(s) for s in STR.findall(b[poss[i1]:poss[i2] if i2<len(poss) else n])} if i1<i2 else set()
    new=att-pre; res['n_new_strings']=len(new)
    # request lines of a web-server access log that first occur after the start marker, with their time after it
    cut=poss[bisect.bisect_left(tts,t1-0.05)]; j0=bisect.bisect_left(tts,t1+0.02); j1=bisect.bisect_right(tts,end)
    res['requests_pre']=sorted({norm(m) for m in REQ.findall(b[:cut])}); rq={}
    for m in REQ.finditer(b,poss[j0] if j0<len(poss) else n,poss[j1] if j1<len(poss) else n):
        s=norm(m.group())
        if s not in rq: rq[s]=tts[bisect.bisect_right(poss,m.start())-1]-t1
    res['requests']=rq
    res['new_requests']=sorted(s for s in new if re.search(r'"(GET|POST|PUT|HEAD|OPTIONS) /',s))[:40]
    res['new_strings']=sorted(new)[:400]
    return res
if __name__=='__main__':
    for name in sys.argv[1:]:
        f=os.path.join(OUT,name+'.pkl')
        if os.path.exists(f): print(name,'done already'); continue
        k=NAMES.index(name); ts=sorted([t for t in J['index'] if t[0]==k],key=lambda t:int(t[1].split('/')[-1].split('.')[0])); t0=time.time()
        with Pool(4) as p: R=p.map(one,ts,chunksize=2)
        hp=[r for r in R if r['tb'] is not None]
        if hp:
            full=np.load('features_v2_attack/%s.npz'%name); byid={int(i):j for j,i in enumerate(full['ids'])}; tb=full['tb'].copy()
            for r in hp: tb[byid[r['id']]]=r['tb']
            np.savez_compressed('features_v2_attack_nohelper/%s.npz'%name,ids=full['ids'],tb=tb,ne=full['ne'],dur=full['dur'],start=full['start'],stop=full['stop'])
        for r in R: r['tb']=None
        pickle.dump(R,open(f,'wb'))
        print('%s: %d recordings, helper found in %d, %.0f s'%(name,len(R),len(hp),time.time()-t0),flush=True)
