"""What is the burst of privilege / namespace events 0.2-0.5 s after 'Attack Start' in some
application-level attack sets? Prints the programs started (execve arguments) in three slices of
a few recordings: the marker itself, the burst, and the rest of the attack interval."""
import struct, zlib, json, re, collections, sys, os
ZIP=os.path.expandvars('$HOME/mnt/paper_2_idea/Attacks.zip'); J=json.load(open('indexes/idx_attacks.json'))
names=[o['name'].split('/')[-1].replace('.zip','') for o in J['outer']]
V=json.load(open('event_vocabulary.json')); EXE={int(k) for k,e in V.items() if e['name'] in ('execve','execveat') and int(k)<512}
STR=re.compile(rb'[\x20-\x7e]{2,}')
def rec(t):
    with open(ZIP,'rb') as fh: fh.seek(t[2]); raw=fh.read(t[3])
    b=zlib.decompress(raw,-15) if t[5]==8 else raw; n=len(b); pos=0; un=struct.unpack_from; ts0=None; ev=[]
    p1=b.find(b'Attack Start'); p2=b.find(b'Attack Stop'); t1=t2=None
    while pos+12<=n:
        bt,bl=un('<II',b,pos)
        if bl<12 or pos+bl>n: break
        if bt in (0x216,0x221):
            ts,tid,_l,et,npar=un('<QQIHI',b,pos+10)
            if et not in (324,234,354,358):
                if ts0 is None: ts0=ts
                tt=(ts-ts0)/1e9
                if p1>=0 and pos<=p1<pos+bl and t1 is None: t1=tt
                if p2>=0 and pos<=p2<pos+bl and t2 is None: t2=tt
                if et in EXE: ev.append((tt,et,b[pos+36:pos+bl-4]))
        pos+=bl+(-bl%4)
    return ev,t1,t2
OUT=json.load(open('results/harness_burst_check.json')) if os.path.exists('results/harness_burst_check.json') else {}
for a in sys.argv[1:]:
    k=names.index(a); ts=sorted([t for t in J['index'] if t[0]==k],key=lambda t:int(t[1].split('/')[-1].split('.')[0]))[20:24]
    C={'marker (-0.2..+0.15 s)':collections.Counter(),'burst (+0.15..+0.6 s)':collections.Counter(),'rest of interval':collections.Counter()}; n=0
    for t in ts:
        ev,t1,t2=rec(t)
        if t1 is None: continue
        n+=1; end=(t2-0.3) if t2 is not None else 1e9
        for tt,et,pay in ev:
            s=b' '.join(x for x in STR.findall(pay))[:90].decode('ascii','replace'); s=re.sub(r'\d{3,}','#',s)
            if len(s)<4: continue
            d=tt-t1
            if -0.2<=d<0.15: C['marker (-0.2..+0.15 s)'][s]+=1
            elif 0.15<=d<0.6: C['burst (+0.15..+0.6 s)'][s]+=1
            elif 0.6<=d and tt<end: C['rest of interval'][s]+=1
    print('\n=====',a,'| recordings',n); OUT[a]={}
    for name,c in C.items():
        top=[(s,v) for s,v in c.most_common(8)]; OUT[a][name]=top
        print('  %s: %d program starts'%(name,sum(c.values())))
        for s,v in top: print('      %3d x %s'%(v,s))
json.dump(OUT,open('results/harness_burst_check.json','w'),indent=1)
