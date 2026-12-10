"""Local accounting only; no external requests."""
from pathlib import Path
from traffic_linux import TrafficStore, summary
ROOT=Path('/var/lib/our-cascade-kit/traffic')
def collect():
    return summary(TrafficStore(ROOT).update())
def amount(n):
    for unit in ('Б','КиБ','МиБ','ГиБ','ТиБ','ПиБ'):
        if n<1024 or unit=='ПиБ': return f'{n:.2f} {unit}' if unit!='Б' else f'{n} Б'
        n=n/1024

def display(write=print):
    try:
        v=collect()
        write('Принято / отправлено: '+amount(v['rx_bytes'])+' / '+amount(v['tx_bytes']))
        if v['gaps']:write('Учёт неполный: разрывов счётчиков '+str(v['gaps']))
    except Exception:
        write('Принято / отправлено: недоступно (учёт требует проверки)')
