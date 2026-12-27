"""Do the exploit's own actions show up in event ARGUMENTS between the markers?
For a few recordings per attack set: printable strings (>=5 chars) that occur in event payloads
between 'Attack Start'+0.3 s and 'Attack Stop'-0.3 s but in no event before 'Attack Start'-0.3 s."""
import struct, zlib, json, re, collections, sys, os
ZIP=os.path.expandvars('$HOME/mnt/paper_2_idea/Attacks.zip'); J=json.load(open('idx_attacks.json'))
names=[o['name'].split('/')[-1].replace('.zip','') for o in J['outer']]
STR=re.compile(rb'[\x20-\x7e]{5,}'); NUM=re.compile(r'\d+')
V=json.load(open('event_vocabulary.json'))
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
                t=(ts-ts0)/1e9
                if p1>=0 and pos<=p1<pos+bl and t1 is None: t1=t
                if p2>=0 and pos<=p2<pos+bl and t2 is None: t2=t
                ev.append((t,et,b[pos+36:pos+bl-4]))
        pos+=bl+(-bl%4)
    return ev,t1,t2
def norm(s): return NUM.sub('#',s.decode('ascii','replace'))[:60]
for a in sys.argv[1:]:
    k=names.index(a); ts=sorted([t for t in J['index'] if t[0]==k],key=lambda t:int(t[1].split('/')[-1].split('.')[0]))[10:16]
    new=collections.Counter(); nrec=0; ex=collections.Counter()
    for t in ts:
        ev,t1,t2=rec(t)
        if t1 is None: continue
        end=(t2 if t2 is not None else ev[-1][0]-0.5)
        pre=set(); att=set()
        for tt,et,pay in ev:
            if tt<t1-0.3:
                for s in STR.findall(pay): pre.add(norm(s))
            elif t1+0.3<=tt<=end-0.3:
                for s in STR.findall(pay): att.add((norm(s)))
                if et in (292,293,330,331): ex[norm(b' '.join(STR.findall(pay))[:60])]+=1
        nrec+=1; new.update(att-pre)
    print('\n=====',a,'| recordings',nrec,'| strings seen during the attack interval but never before it, in at least half the recordings:')
    top=[(s,c) for s,c in new.most_common(400) if c>=max(nrec//2,1)]
    key=[s for s,c in top if re.search(r'passwd|shadow|rced|whoami|/tmp/|/bin/sh|bash|hostname|nc |curl|wget|proc/self|runc|exploit|payload|\.php|select|union|eval|base64|cmd',s,re.I)]
    print('   total such strings:',len(top),'| suspicious-looking ones:',key[:25])
    print('   sample:',[s for s,c in top[:18]])
    print('   execve payloads during the attack interval:',ex.most_common(6))
