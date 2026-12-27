"""Draws the data figures of the paper from the feature and result files (matplotlib, PDF output)."""
import json, glob, os, numpy as np
import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
P=os.path.join(os.path.dirname(os.path.abspath(__file__)),'..'); CS=os.path.join(P,'cashift'); J=lambda p: json.load(open(os.path.join(P,p)))
plt.rcParams.update({'font.size':9,'axes.spines.top':False,'axes.spines.right':False,'figure.dpi':150,'pdf.fonttype':42})
BLUE,RED,GREY,GREEN='#2b6cb0','#c53030','#718096','#2f855a'
N={'Base':'wordpress-6-containerd-runc','App1':'jinja-2-containerd-runc','App2':'joomla-3-containerd-runc','Ver1':'wordpress-4-containerd-runc','Ver2':'wordpress-5-containerd-runc','Arch1':'wordpress-6-containerd-gvisor','Arch2':'wordpress-6-crio-runc'}
# ---- Fig. 2: recording length
nd=np.concatenate([np.load(os.path.join(CS,'features_v2_normal',v+'.npz'))['dur'] for v in N.values()])
A={os.path.basename(f)[:-4]:np.load(f) for f in sorted(glob.glob(os.path.join(CS,'features_v2_attack','C*.npz')))}; ad=np.concatenate([a['dur'] for a in A.values()])
fig,ax=plt.subplots(figsize=(5.6,2.3)); b=np.arange(0,21,0.5)
ax.hist(ad,bins=b,color=RED,alpha=.85,label='attack recordings (n=%s)'%format(len(ad),','))
ax.hist(nd,bins=b,color=BLUE,alpha=.85,label='normal recordings (n=%s)'%format(len(nd),','))
ax.set_yscale('log'); ax.set_xlabel('recording length (s)'); ax.set_ylabel('recordings'); ax.legend(frameon=False,loc='upper center'); fig.tight_layout(); fig.savefig('figures/length.pdf'); plt.close(fig)
# ---- Fig. 3: model score against log length (seed 0 of the GPU run)
I=J('cashift/results/gpu_step2/item2_results.json'); fig,axs=plt.subplots(1,2,figsize=(6.4,2.5))
for ax,m in zip(axs,('VAE','AE')):
    r=I[m]; ns=np.array(r['normal_scores']['Base']); nl=np.array(r['normal_log_chunks'])*80; as_=np.array(r['published (whole attack recording)']['attack_scores']); al=np.array(r['attack_log_chunks'])*80
    ax.scatter(nl,ns,s=9,color=BLUE,alpha=.7,label='normal test logs',linewidths=0); ax.scatter(al,as_,s=9,color=RED,alpha=.7,label='attack logs',linewidths=0)
    ax.set_xscale('log'); ax.set_xlabel('events in the log'); ax.set_title(m,fontsize=9)
    if m=='VAE': ax.set_yscale('log')
axs[0].set_ylabel('model score (loss)'); axs[1].legend(frameon=False,fontsize=8); fig.tight_layout(); fig.savefig('figures/score_length.pdf'); plt.close(fig)
# ---- Fig. 4: privilege / namespace events around the start marker
V=json.load(open(os.path.join(CS,'event_vocabulary.json'))); PR=['setuid','setgid','setresuid','setresgid','setreuid','setregid','setgroups','capset','keyctl','seccomp','setns','unshare','mount','umount','umount2','chroot','pivot_root']
T=np.array(sorted(int(k) for k,e in V.items() if e['dir']=='>' and e['name'] in PR))
HELP=['CVE-2016-4029','CVE-2017-8917','CVE-2019-17671','CVE-2019-8341','CVE-2023-23752']; NOH=['CVE-2015-8562','CVE-2016-10033','CVE-2016-5487','CVE-2021-23132','CWE-400']
def curve(sets):
    rows=[]
    for a in sets:
        d=A[a]; tb=d['tb'][:,:,T].sum(2).astype(float)
        for i in range(len(d['start'])):
            ks=int(np.floor(d['start'][i]*10)); r=np.full(18,np.nan)
            for j,k in enumerate(range(ks-5,ks+13)):
                if 0<=k<200: r[j]=tb[i,k]
            rows.append(r)
    return np.nanmedian(np.array(rows),0)
x=(np.arange(-5,13))*0.1; fig,ax=plt.subplots(figsize=(5.6,2.4)); w=0.04
ax.bar(x+0.05-w/2,curve(HELP),width=w,color=RED,label='exploit script calls the helper (5 sets)'); ax.bar(x+0.05+w/2,curve(NOH),width=w,color=BLUE,label='no helper call (5 sets)')
ax.axvspan(-0.3,0.5,color=GREY,alpha=.15,lw=0); ax.text(-0.28,ax.get_ylim()[1]*0.93,'excluded',ha='left',fontsize=8,color=GREY)
ax.set_xlabel('time relative to the "Attack Start" marker (s)'); ax.set_ylabel('privilege / namespace\nevents per 100 ms (median)'); ax.legend(frameon=False,fontsize=8,loc='upper right',bbox_to_anchor=(1,0.85)); fig.tight_layout(); fig.savefig('figures/marker_timeline.pdf'); plt.close(fig)
# ---- Fig. 5: normal windows flagged in each condition
gv=J('cashift/results/gated_vs_learned.json')['normal_fpr']; mg=J('cashift/results/model_rated_gates.json')['Qwen2.5-7B-Instruct majority']['normal_fpr']; sp=J('cashift/results/sempca_results.json')['C']['normal_fpr']
s5=J('cashift/results/gpu_step5/baselines_results.json')['results']; s6=J('cashift/results/gpu_step6/baselines_seeds_results.json')['results']; C=list(N)
def dl(m): return [np.mean([s5[m]['C_corrected_windows']['miss_rate']['normal_fpr'][c]]+[s6[k]['C_corrected_windows']['miss_rate']['normal_fpr'][c] for k in s6 if k.startswith(m+'_')]) for c in C]
series=[('PCA on event names',[gv[c]['PCA'] for c in C],'#2c5282'),('DeepLog',dl('deeplog'),'#3182ce'),('LogAnomaly',dl('loganomaly'),'#63b3ed'),('SemPCA-style',[sp[c] for c in C],'#a0aec0'),('novelty, no gate',[gv[c]['novelty'] for c in C],'#ed8936'),('gated novelty',[mg[c] for c in C],GREEN)]
fig,ax=plt.subplots(figsize=(6.6,2.6)); x=np.arange(len(C)); w=0.13
for i,(lab,v,col) in enumerate(series): ax.bar(x+(i-2.5)*w,100*np.array(v),width=w,label=lab,color=col)
ax.set_xticks(x); ax.set_xticklabels(C); ax.set_ylabel('normal 0.5 s windows flagged (%)'); ax.set_ylim(0,105); ax.legend(frameon=False,fontsize=7.5,ncol=3,loc='upper left',bbox_to_anchor=(0,1.22)); fig.tight_layout(); fig.savefig('figures/false_alarms.pdf'); plt.close(fig)
json.dump({'conditions':C,'series':{l:[float(z) for z in v] for l,v,_ in series}},open('figures/false_alarms_data.json','w'),indent=1)
print('figures written:',sorted(os.listdir('figures')))

# ---- control for the margin around the markers: median AUC by group and offset (data written by make_numbers.py)
md=json.load(open('figures/margin_data.json')); mc=md['marker_control']
START=[('start+0.3',0.4),('start+0.5',0.6),('start+0.7',0.8),('start+1.1',1.2),('start+2.0',2.1)]; STOP=[('stop+0.1',0.2),('stop+0.3',0.4)]
GROUPS=[('helper','application-level, helper call','#c0392b','o'),('no_helper','application-level, no helper call','#2c6fb3','s'),('cloud','cloud-level','#555555','^')]
fig,ax=plt.subplots(1,2,figsize=(7.2,2.7),sharey=True,gridspec_kw=dict(width_ratios=[2.2,1]))
for a,pts,lab in ((ax[0],START,'seconds after the start marker'),(ax[1],STOP,'seconds after the stop marker')):
    for key,name,col,mk in GROUPS:
        xs=[];ys=[]
        for off,x in pts:
            v=[mc[k][off] for k in md[key] if mc.get(k,{}).get(off) is not None]
            if len(v)>=1: xs.append(x); ys.append(float(np.median(v)))
        a.plot(xs,ys,marker=mk,ms=4,lw=1.2,color=col,label=name)
    a.axhline(0.5,color='#999999',lw=0.6,ls=':'); a.set_xlabel(lab,fontsize=8); a.tick_params(labelsize=8)
    for s in ('top','right'): a.spines[s].set_visible(False)
ax[0].set_ylabel('median AUC of one 0.2 s window',fontsize=8); ax[0].set_ylim(0.25,1.03); ax[0].legend(frameon=False,fontsize=7.5,loc='lower left')
fig.tight_layout(); fig.savefig('figures/margin_control.pdf'); plt.close(fig)
print('margin_control.pdf written')
