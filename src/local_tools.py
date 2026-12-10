"""Local-only wrappers; caller must verify trusted binaries and execution context.
No automatic discovery, no shell, no secret-bearing arguments or diagnostic output.
Not wired to a live installer in KIT-03.
"""
import subprocess
from pathlib import Path
from cascade_model import parse_x25519

def executable(path):
    p=Path(path)
    if not p.is_absolute(): raise ValueError('ABSOLUTE_TOOL_PATH_REQUIRED')
    return str(p)

def generate_keypair(xray):
    try:
        result=subprocess.run([executable(xray),'x25519'],capture_output=True,text=True,timeout=10,check=True)
        return parse_x25519(result.stdout)
    except (OSError,ValueError,subprocess.SubprocessError):
        raise RuntimeError('KEY_GENERATION_FAILED') from None

def render_qr(qrencode,link):
    if not isinstance(link,str) or not link.startswith('vless://') or len(link)>4096 or any(not c.isprintable() for c in link):
        raise ValueError('LINK_FORMAT')
    try:
        result=subprocess.run([executable(qrencode),'-t','UTF8','-o','-'],input=link,capture_output=True,text=True,timeout=10,check=True)
        if not result.stdout.strip(): raise ValueError('EMPTY_QR')
        return result.stdout
    except (OSError,ValueError,subprocess.SubprocessError):
        raise RuntimeError('QR_RENDER_FAILED') from None
