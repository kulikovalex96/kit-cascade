"""Keep the existing profile model; transform its EDGE target at rendering time."""
from cascade_model import edge_config

def secured_edge_config(edge):
    if edge.local.server_name != edge.peer.server_name:
        raise ValueError('PEER_TARGET_SNI_MISMATCH')
    cfg=edge_config(edge)
    cfg['inbounds'][0]['streamSettings']['realitySettings']['target']=f'{edge.peer.address}:{edge.peer.port}'
    return cfg
