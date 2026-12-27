"""Parse BGL / Thunderbird with the paper-1 Drain parser (same code, same defaults, same line
filter as paper 1's loaders) and keep, per parsed line: template id, alert flag, and for BGL the
severity-level field. Resumable: run repeatedly until it prints DONE.

  python3 01_parse_drain.py bgl /path/BGL.log
  python3 01_parse_drain.py tb  /path/Thunderbird_10M.log.gz
  MAXLINES=10000000 python3 01_parse_drain.py liberty /path/liberty2.gz   (first 10M lines only)
"""
import sys, os, gzip, pickle, time, json
import numpy as np
SRC=os.path.expandvars('$HOME/mnt/Log Anomaly Detection Paper/github_upload_2026-09-12/src'); sys.path.insert(0,SRC)
from logad.drain import Drain
name,path=sys.argv[1],sys.argv[2]; BUDGET=float(sys.argv[3]) if len(sys.argv)>3 else 150; MAXL=int(os.environ.get('MAXLINES','0')) or None
ST=os.path.expandvars('$HOME/scratch/logs/%s_state.pkl'%name); OUT='parsed'
LV={'INFO':0,'WARNING':1,'ERROR':2,'SEVERE':3,'FATAL':4,'FAILURE':5}
if os.path.exists(ST): st=pickle.load(open(ST,'rb'))
else: st=dict(drain=Drain(),lines=0,tid=[],alert=[],lvl=[],done=False,first={})
if st['done']: print('DONE already'); sys.exit()
dr=st['drain']; t0=time.time(); tid=[];al=[];lv=[]; skip=st['lines']; n=0
op=gzip.open if path.endswith('.gz') else open
with op(path,'rt',errors='ignore') as fh:
    for i,line in enumerate(fh):
        if MAXL and i>=MAXL: st['done']=True; break
        if i<skip: continue
        if (i&4095)==0 and time.time()-t0>BUDGET: break
        n=i+1
        parts=line.rstrip('\n').split(' ',9)
        if len(parts)<10: continue
        if name=='bgl':
            try: int(parts[1])
            except ValueError: continue
            lv.append(LV.get(parts[8],6))
        c=dr.parse_line(parts[9]); tid.append(c); al.append(parts[0]!='-')
        if c not in st['first']: st['first'][c]=parts[9][:300]          # first raw message of each template
    else: st['done']=True; n=i+1
st['lines']=n; st['tid'].append(np.array(tid,np.int32)); st['alert'].append(np.array(al,bool)); st['lvl'].append(np.array(lv,np.uint8))
pickle.dump(st,open(ST,'wb'),protocol=4)
print('%s: lines read so far %d, parsed lines %d, templates %d, %.0f s'%(name,n,sum(len(x) for x in st['tid']),len(dr.clusters),time.time()-t0))
if st['done']:
    np.save('%s/%s_tid.npy'%(OUT,name),np.concatenate(st['tid'])); np.save('%s/%s_alert.npy'%(OUT,name),np.concatenate(st['alert']))
    if name=='bgl': np.save('%s/%s_lvl.npy'%(OUT,name),np.concatenate(st['lvl']))
    json.dump({'templates':{str(c):dr.template_of(c) for c in dr.clusters},'first_message':{str(c):m for c,m in st['first'].items()},'size':{str(c):dr.clusters[c].size for c in dr.clusters},'levels':LV},open('%s/%s_templates.json'%(OUT,name),'w'))
    print('DONE')
