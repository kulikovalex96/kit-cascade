"""Reproducible content builder for private 09-RC1 candidate. Requires verified Xray archive."""
import argparse, hashlib, io, zipfile
from pathlib import Path
import candidate_launcher as launcher

ROOT=Path(__file__).resolve().parent
XRAY_PIN='b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82'

def sha(raw):return hashlib.sha256(raw).hexdigest()

def build(xray):
    blob=Path(xray).read_bytes()
    if sha(blob)!=XRAY_PIN: raise ValueError('XRAY_ARCHIVE_PIN')
    data={n:(ROOT/n).read_bytes() for n in launcher.FILES if n not in ('__main__.py','payload/Xray-linux-64.zip')}
    data['__main__.py']=(ROOT/'candidate_launcher.py').read_bytes()
    data['payload/Xray-linux-64.zip']=blob
    assert set(data)==launcher.FILES
    data['SHA256SUMS']=''.join(sha(v)+'  '+n+'\n' for n,v in sorted(data.items())).encode()
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for n,v in sorted(data.items()):
            info=zipfile.ZipInfo(n,(2026,12,9,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100600<<16;z.writestr(info,v)
    pyz=b.getvalue()
    with zipfile.ZipFile(io.BytesIO(pyz)) as z: launcher.checked(z)
    header=(ROOT/'bootstrap.sh').read_text()
    if not header.endswith('\n') or header.count('__PAYLOAD_LINE__')!=1 or header.count('__PAYLOAD_SHA__')!=1: raise ValueError('HEADER_MARKERS')
    header=header.replace('__PAYLOAD_LINE__',str(header.count('\n')+1)).replace('__PAYLOAD_SHA__',sha(pyz)).encode()
    return header+pyz

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('xray',type=Path);p.add_argument('out',type=Path);a=p.parse_args()
    result=build(a.xray)
    with a.out.open('xb') as f:f.write(result)
    print('RELEASE_SHA256:',sha(result),'BYTES:',len(result))
