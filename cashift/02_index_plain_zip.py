"""Index an ordinary (complete) zip of .scap files in the format the extract scripts expect.
usage: 02_index_plain_zip.py <file.zip> <out.json>"""
import zipfile, struct, json, sys, os
p,out=sys.argv[1],sys.argv[2]; z=zipfile.ZipFile(p); f=open(p,'rb'); idx=[]
for i in z.infolist():
    if not i.filename.endswith('.scap'): continue
    f.seek(i.header_offset); h=f.read(30); nl,el=struct.unpack('<HH',h[26:30])
    idx.append((0,i.filename,i.header_offset+30+nl+el,i.compress_size,i.file_size,i.compress_type))
json.dump(dict(outer=[dict(name=os.path.basename(p),n=len(idx),complete=True)],index=idx),open(out,'w')); print('indexed',len(idx))
