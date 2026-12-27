"""Item 5: what distinguishes the attack part of a recording from its own pre-attack part?
For each attack set: event names that occur in the MARKER window / in the ATTACK-only interval
but nowhere in the pre-attack part of the same recording; and the event-rate ratio."""
import numpy as np, glob, os, json, collections
FA='features_v2_attack' if os.path.isdir('features_v2_attack') else 'v2a'
V=json.load(open('event_vocabulary.json')); INTERNAL=[234,324,354,358]
nm=lambda t: '%s%s'%(V[str(t)]['name'],V[str(t)]['dir']) if str(t) in V else 'code%d'%t
out={}; mk_all=collections.Counter(); nrec=0
print('%-15s %5s | %-9s %-9s | %-11s | %s'%('attack set','gap s','new names','new names','rate ratio','event names seen during the attack but not before it (share of recordings)'))
print('%-15s %5s | %-9s %-9s | %-11s |'%('','','in marker','in attack','attack/pre'))
for f in sorted(glob.glob(FA+'/C*.npz')):
    d=np.load(f); o=np.argsort(d['ids']); name=os.path.basename(f)[:-4]; nM=[];nA=[];rr=[];cA=collections.Counter();n=0;gaps=[]
    for i in o:
        tb=d['tb'][i].astype(np.int64); tb[:,INTERNAL]=0; st=d['start'][i]; sp=d['stop'][i]; end=sp if sp==sp else d['dur'][i]-0.5
        ks=int(np.floor(st*10)); ke=int(np.floor(end*10)); pre=tb[3:ks-3]; mk=tb[ks-2:ks+2]; at=tb[ks+3:ke-3]; gaps.append(end-st)
        seen=pre.sum(0)>0; newM=np.where((mk.sum(0)>0)&~seen)[0]; nM.append(len(newM)); mk_all.update(newM.tolist()); nrec+=1
        if len(at)>=2 and len(pre)>=2:
            newA=np.where((at.sum(0)>0)&~seen)[0]; nA.append(len(newA)); cA.update(newA.tolist()); n+=1
            rr.append((at.sum()/len(at))/max(pre.sum()/len(pre),1))
    top=[(nm(t),c/n) for t,c in cA.most_common(8) if c/n>=0.5] if n else []
    out[name]=dict(gap=float(np.median(gaps)),new_in_marker=float(np.median(nM)),new_in_attack=float(np.median(nA)) if nA else None,rate_ratio=float(np.median(rr)) if rr else None,top_new=top,n=n)
    print('%-15s %5.2f | %9.0f %9s | %11s | %s'%(name,np.median(gaps),np.median(nM),'n/a' if not nA else '%.0f'%np.median(nA),'n/a' if not rr else '%.2f'%np.median(rr),', '.join('%s %.0f%%'%(a,b*100) for a,b in top[:6]) or ('(none in at least half the recordings)' if n else 'no attack-only interval')))
print('\nMARKER footprint: event names present in the 0.4 s around "Attack Start" but absent before it, share of the %d recordings:'%nrec)
print('  '+', '.join('%s %.0f%%'%(nm(t),c/nrec*100) for t,c in mk_all.most_common(30)))
out['_marker_top']=[(nm(t),c/nrec) for t,c in mk_all.most_common(60)]
json.dump(out,open('results_footprint.json','w'),indent=1)
