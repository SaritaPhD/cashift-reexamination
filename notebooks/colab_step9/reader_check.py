"""Compare the pure-Python capture reader with Sysdig on sample traces of every recording group.
For each trace: number of events, lines Sysdig prints, lines matched on (timestamp, thread), and for
matched events whether the name and direction Sysdig prints agree with the reader's token; also how
the call newfstatat is stored (dedicated event or generic event) and what Sysdig prints for it.
usage: reader_check.py event_vocabulary.json trace.scap [...]      (SYSDIG env var = path of sysdig)"""
import subprocess, sys, collections, json, os, struct
SYSDIG=os.environ.get('SYSDIG','sysdig'); VOC=json.load(open(sys.argv[1])); OUT={}
def events(b):
    n=len(b); pos=0; un=struct.unpack_from
    while pos+12<=n:
        bt,bl=un('<II',b,pos)
        if bl<12 or pos+bl>n: break
        lsz=2 if bt==0x216 else 4 if bt==0x221 else None
        if lsz is not None:
            ts,tid,_l,et,npar=un('<QQIHI',b,pos+10)
            if et!=324: yield ts,(tid if tid<2**63 else -1),(512+2*un('<H',b,pos+36+npar*lsz)[0]+et if et<2 else et),('generic' if et<2 else 'dedicated'),('>' if et%2==0 else '<')
        pos+=bl+(-bl%4)
print('sysdig version:',(subprocess.run([SYSDIG,'--version'],capture_output=True,text=True).stdout or '?').strip())
for path in sys.argv[2:]:
    out=subprocess.run([SYSDIG,'-r',path,'-p','%evt.rawtime %thread.tid %evt.type %evt.dir'],capture_output=True,text=True)
    shown=collections.defaultdict(collections.deque); nl=0
    for l in out.stdout.splitlines():
        p=l.split()
        if len(p)!=4 or not p[0].isdigit(): continue
        shown[(int(p[0]),int(p[1]) if p[1].lstrip('-').isdigit() else -1)].append((p[2],p[3])); nl+=1
    n=matched=agree=0; bad=collections.Counter(); nf=collections.Counter(); hidden=collections.Counter()
    for ts,tid,tok,kind,d in events(open(path,'rb').read()):
        n+=1; q=shown.get((ts,tid)) or shown.get((ts,-1)); nm=VOC.get(str(tok),{}).get('name')
        if q:
            matched+=1; pn,pd=q.popleft()
            if pn==nm and pd==d: agree+=1
            else: bad[(tok,nm,d,pn,pd)]+=1
            if nm=='newfstatat' or pn=='newfstatat': nf[(kind,pn)]+=1
        else: hidden[nm]+=1
    left=sum(len(q) for q in shown.values())
    OUT[os.path.basename(path)]=dict(reader_events=n,sysdig_lines=nl,matched=matched,name_and_direction_agree=agree,sysdig_lines_without_reader_event=left,
        disagreements=[dict(token=k[0],reader=k[1]+k[2] if k[1] else None,sysdig=k[3]+k[4],count=v) for k,v in bad.most_common(8)],
        newfstatat={'%s event, printed as %s'%k:v for k,v in nf.items()},not_printed_by_sysdig=dict(hidden.most_common(6)))
    o=OUT[os.path.basename(path)]; print('%-40s events %7d | sysdig lines %7d | matched %7d | name+direction agree %7d | unmatched lines %d | newfstatat %s | disagreements %s'%(os.path.basename(path),n,nl,matched,agree,left,o['newfstatat'],o['disagreements'][:3]))
json.dump(OUT,open('reader_check.json','w'),indent=1)
