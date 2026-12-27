"""Index a (possibly truncated) OneDrive folder zip whose members are stored inner zips.
Walks local headers only, so it works without the central directory."""
import struct, os, sys, json, collections
PREFIX=sys.argv[2]; OUT=sys.argv[3]
path=sys.argv[1]; sz=os.path.getsize(path); f=open(path,'rb')
def hdr(pos):
    f.seek(pos); h=f.read(30)
    if len(h)<30 or h[:4]!=b'PK\x03\x04': return None
    ver,flag,meth,mt,md,crc,cs,us,nl,el=struct.unpack('<HHHHHIIIHH',h[4:])
    name=f.read(nl).decode('utf8','replace'); extra=f.read(el)
    if cs==0xFFFFFFFF or us==0xFFFFFFFF:      # zip64 extra
        i=0
        while i+4<=len(extra):
            tag,ln=struct.unpack_from('<HH',extra,i)
            if tag==1:
                vals=struct.unpack_from('<%dQ'%(ln//8),extra,i+4); k=0
                if us==0xFFFFFFFF: us=vals[k]; k+=1
                if cs==0xFFFFFFFF: cs=vals[k]; k+=1
            i+=4+ln
    return dict(name=name,flag=flag,meth=meth,cs=cs,us=us,data=pos+30+nl+el)
def find_next_outer(pos):
    CH=8*1024*1024
    while pos<sz:
        f.seek(pos); buf=f.read(CH+64)
        i=0
        while True:
            i=buf.find(b'PK\x03\x04',i)
            if i<0 or i>=CH: break
            h=hdr(pos+i)
            if h and h['name'].startswith(PREFIX): return pos+i
            i+=4
        pos+=CH
    return None
index=[]; outer=[]; pos=0
while pos is not None and pos<sz:
    h=hdr(pos)
    if not h: print('no header at',pos); break
    o=dict(name=h['name'],start=h['data'],n=0,complete=False); outer.append(o)
    p=h['data']
    if not h['name'].endswith('.zip'):
        pos=find_next_outer(p); continue
    while True:
        ih=hdr(p)
        if ih is None:
            f.seek(p); sig=f.read(4)
            o['complete']= sig==b'PK\x01\x02'     # reached inner central directory
            break
        if ih['data']+ih['cs']>sz: break           # truncated member
        if ih['name'].endswith('.scap'):
            index.append((len(outer)-1,ih['name'],ih['data'],ih['cs'],ih['us'],ih['meth'])); o['n']+=1
        p=ih['data']+ih['cs']
    o['end']=p
    pos=find_next_outer(p) if o['complete'] else None
json.dump(dict(outer=outer,index=index),open(OUT,'w'))
for o in outer: print('%-62s traces=%5d  %s  %.2f GB'%(o['name'],o['n'],'complete' if o['complete'] else 'TRUNCATED',(o.get('end',o['start'])-o['start'])/1e9))
print('total traces indexed',len(index))
