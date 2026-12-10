"""08B conservative nftables adapter: CLEAN or management-only Tailscale.
No foreign rule writes. Unknown hooks, legacy rules, forwarding and managers STOP.
The model is an atomic JSON batch; compare kernel semantics before Xray starts.
"""
import ipaddress
import json
import re
import sys
from pathlib import Path
from deployment import NodeSpec, PRIVATE
import installer_prepare as prep

TABLE='our_cascade_kit'
NFT='/usr/sbin/nft'
PRIORITY=10
TS='tailscaled.service'
BUILTIN={
    'filter':{'INPUT':('input','filter',0),'OUTPUT':('output','filter',0),'FORWARD':('forward','filter',0)},
    'nat':{'PREROUTING':('prerouting','nat',-100),'INPUT':('input','nat',100),'OUTPUT':('output','nat',-100),'POSTROUTING':('postrouting','nat',100)},
    'mangle':{'PREROUTING':('prerouting','filter',-150),'INPUT':('input','filter',-150),'FORWARD':('forward','filter',-150),'OUTPUT':('output','route',-150),'POSTROUTING':('postrouting','filter',-150)},
    'raw':{'PREROUTING':('prerouting','filter',-300),'OUTPUT':('output','filter',-300)},
    'security':{'INPUT':('input','filter',50),'OUTPUT':('output','filter',50),'FORWARD':('forward','filter',50)},
}
TS_CHAINS={'filter':{'ts-input','ts-forward'},'nat':{'ts-postrouting'}}
JUMPS={('filter','INPUT'):'ts-input',('filter','FORWARD'):'ts-forward',('nat','POSTROUTING'):'ts-postrouting'}
need=prep.need

def entries(raw):
    try: data=json.loads(raw)['nftables']
    except (ValueError,TypeError,KeyError):raise prep.Stop('NFT_JSON_FORMAT') from None
    need(isinstance(data,list),'NFT_JSON_FORMAT')
    result=[]
    for e in data:
        need(isinstance(e,dict) and len(e)==1,'NFT_OBJECT_FORMAT')
        kind,obj=next(iter(e.items()));need(isinstance(obj,dict),'NFT_OBJECT_FORMAT')
        if kind!='metainfo': result.append((kind,obj))
    return result

def normalize(x):
    # Only kernel handles and live counter values are volatile.
    if isinstance(x,list):return [normalize(v) for v in x]
    if isinstance(x,dict):
        y={}
        for k,v in x.items():
            if k=='handle':continue
            if k=='counter' and isinstance(v,dict) and set(v)<= {'packets','bytes'}:y[k]={}
            else:y[k]=normalize(v)
        return y
    return x

def normalized(kind,obj):
    out=normalize(obj)
    if kind=='counter':
        out.pop('packets',None);out.pop('bytes',None)
    return out

def partition(raw):
    own=[];foreign=[]
    for kind,obj in entries(raw):
        table=obj.get('name') if kind=='table' else obj.get('table')
        if table==TABLE:
            need(obj.get('family')=='inet','KIT_TABLE_NAME_COLLISION');own.append((kind,obj))
        else:foreign.append((kind,obj))
    return own,foreign

def expr_kind(e):
    need(isinstance(e,dict) and len(e)==1,'FOREIGN_EXPRESSION_FORMAT')
    return next(iter(e))

def pure_match(e):
    # Match expressions are read-only. Exclude stateful / mutating nested statements.
    m=e.get('match');need(isinstance(m,dict) and set(m)=={'op','left','right'},'FOREIGN_MATCH_FORMAT')
    need(m['op'] in ('==','!=','in','&','<','>','<=','>='),'FOREIGN_MATCH_OPERATOR')
    def walk(v):
        if isinstance(v,dict):
            need(set(v)<= {'meta','payload','prefix','set','range','&','|','^','<<','>>','ct','key','protocol','field','addr','len','family','dir','base','offset','len','right','left'},'FOREIGN_MATCH_UNSUPPORTED')
            for z in v.values():walk(z)
        elif isinstance(v,list):
            for z in v:walk(z)
        else:need(isinstance(v,(str,int,bool)) or v is None,'FOREIGN_MATCH_FORMAT')
    walk(m['left']);walk(m['right'])

# nft's xt compatibility JSON hides CONNMARK/conntrack arguments. Never
# authorize these rules from JSON alone: verify the complete iptables view.
MARK_MASK=0xff0000
MANGLE_CHAINS={'PREROUTING','OUTPUT'}

def connmark_shape(chain,expr):
    counter=lambda e: isinstance(e,dict) and set(e)=={'counter'} and isinstance(e['counter'],dict) and set(e['counter']) <= {'packets','bytes'}
    match={'xt':{'type':'match','name':'conntrack'}}
    target={'xt':{'type':'target','name':'CONNMARK'}}
    middle=({'xt':{'type':'match','name':'connmark'}} if chain=='PREROUTING' else
            {'match':{'op':'!=','left':{'&':[{'meta':{'key':'mark'}},MARK_MASK]},'right':0}})
    need(chain in MANGLE_CHAINS and len(expr)==4 and expr[0]==match and expr[1]==middle and counter(expr[2]) and expr[3]==target,'FOREIGN_CONNMARK_SHAPE')


def connmark_iptables(raw,family=None):
    """Strict grammar for known upstream save/restore rules, no opaque targets.
    Called with iptables -t mangle -S (not user-provided shell commands).
    """
    found=set(); policies=set()
    for line in raw.splitlines():
        parts=line.split()
        try:
            if len(parts)==3 and parts[0]=='-P':
                need(parts[1] in BUILTIN['mangle'] and parts[2]=='ACCEPT' and parts[1] not in policies,'FOREIGN_CONNMARK_POLICY')
                policies.add(parts[1]);continue
            need(len(parts)==18 and parts[0]=='-A' and parts[1] in MANGLE_CHAINS,'FOREIGN_CONNMARK_DETAIL')
            chain=parts[1]
            state=parts[5]
            states=state.split(',')
            expected={'ESTABLISHED','RELATED'} if chain=='PREROUTING' else {'NEW'}
            need(len(states)==len(expected) and set(states)==expected,'FOREIGN_CONNMARK_STATE')
            mask=lambda v: bool(re.fullmatch(r'0x[0-9a-fA-F]+|[0-9]+',v)) and int(v,16 if v.startswith('0x') else 10)==MARK_MASK
            mark=parts[10].split('/')
            need(parts[2:5]==['-m','conntrack','--ctstate'] and parts[6:10]==['-m','connmark' if chain=='PREROUTING' else 'mark','!','--mark'] and len(mark)==2 and mark[0] in ('0','0x0') and mask(mark[1]),'FOREIGN_CONNMARK_MATCH')
            need(parts[11:14]==['-j','CONNMARK','--restore-mark' if chain=='PREROUTING' else '--save-mark'],'FOREIGN_CONNMARK_TARGET')
            # iptables -S renders the two mask options in either order; both required.
            opts=parts[14:]
            need(len(opts)==4 and {opts[0],opts[2]}=={'--nfmask','--ctmask'} and mask(opts[1]) and mask(opts[3]),'FOREIGN_CONNMARK_MASK')
            need(chain not in found,'FOREIGN_CONNMARK_DUPLICATE');found.add(chain)
        except prep.Stop:
            if family is not None:
                chain=parts[1] if len(parts)>1 else None
                diagnostic(family,'mangle',chain,[{'xt':{}}])
            raise
    need(found <= policies,'FOREIGN_CONNMARK_POLICY')
    return found


def diagnostic(f,t,n,expr):
    # Never output values, comments, raw prefs or arbitrary user chain names.
    family=f if f in ('ip','ip6') else 'OTHER'
    table=t if t in BUILTIN else 'OTHER'
    chain=n if n in BUILTIN.get(t,{}) or n in TS_CHAINS.get(t,set()) else 'OTHER'
    allowed={'match','counter','xt','jump','accept','drop','return','mangle','masquerade','dnat','snat','redirect','reject','log','notrack'}
    kinds=[]
    if isinstance(expr,list):
        for e in expr[:16]:
            k=next(iter(e),'OTHER') if isinstance(e,dict) else 'OTHER'
            kinds.append(k if k in allowed else 'OTHER')
    print(f'FIREWALL_DETAIL: family={family} table={table} chain={chain} expressions={",".join(kinds) or "OTHER"}',file=sys.stderr,flush=True)


def foreign_rule(table,chain,expr):
    need(isinstance(expr,list) and bool(expr),'FOREIGN_RULE_FORMAT')
    kinds=[expr_kind(e) for e in expr]
    for e,k in zip(expr,kinds):
        if k=='match':pure_match(e)
        if k=='counter':need(isinstance(e[k],dict) and set(e[k])<= {'bytes','packets'},'FOREIGN_COUNTER')
    if table=='mangle' and chain in MANGLE_CHAINS:
        connmark_shape(chain,expr);return
    if (table,chain) in JUMPS:
        # Only the standard jump from a built-in chain into its Tailscale chain.
        need(kinds in (['jump'],['counter','jump']) and expr[-1]['jump']=={'target':JUMPS[table,chain]},'FOREIGN_BASE_RULE')
        return
    if table=='filter' and chain=='ts-input':
        need(kinds[-1] in ('accept','drop','return') and all(k in ('match','counter') for k in kinds[:-1]) and expr[-1][kinds[-1]] is None,'FOREIGN_TS_INPUT_RULE')
        return
    if table=='filter' and chain=='ts-forward':
        need(all(k in ('match','counter') or (k=='xt' and e[k]=={'type':'match','name':'mark'}) for e,k in zip(expr[:-1],kinds[:-1])),'FOREIGN_TS_FORWARD_RULE')
        end=expr[-1];k=kinds[-1]
        if k=='mangle':
            need(isinstance(end[k],dict) and end[k].get('key')=={'meta':{'key':'mark'}},'FOREIGN_TS_MARK_RULE')
        elif k=='xt':need(end[k]=={'type':'target','name':'MARK'},'FOREIGN_TS_MARK_RULE')
        else:need(k in ('accept','drop','return') and end[k] is None,'FOREIGN_TS_FORWARD_RULE')
        return
    if table=='nat' and chain=='ts-postrouting':
        need(all(k in ('match','counter') or (k=='xt' and e[k]=={'type':'match','name':'mark'}) for e,k in zip(expr[:-1],kinds[:-1])),'FOREIGN_TS_NAT_RULE')
        # Source-only NAT. No DNAT, redirect, OUTPUT or PREROUTING transformations.
        end=expr[-1];k=kinds[-1]
        need((k=='masquerade' and end[k] in (None,{})) or (k=='xt' and end[k]=={'type':'target','name':'MASQUERADE'}),'FOREIGN_TS_NAT_RULE')
        return
    raise prep.Stop('FOREIGN_RULE_UNSUPPORTED')

def canonical(rows):
    # Ignore ordering of independent objects, preserve order of rules in each chain.
    groups={}
    for kind,obj in rows:
        ident=(kind,obj.get('family',''),obj.get('name','') if kind=='table' else obj.get('table',''),obj.get('chain','') if kind=='rule' else obj.get('name',''))
        groups.setdefault(ident,[]).append(normalized(kind,obj))
    return [[list(k),v] for k,v in sorted(groups.items())]

def foreign_model(rows,ts_active,mangle_details=None):
    tables=set();chains=set();jumps=set();ts_used=False;mangle=set()
    for kind,obj in rows:
        f=obj.get('family');t=obj.get('name') if kind=='table' else obj.get('table')
        need(f in ('ip','ip6') and t in BUILTIN,'FOREIGN_NFT_TABLE')
        if kind=='table':
            need((f,t) not in tables and set(obj)<= {'family','name','handle','flags'} and not obj.get('flags'),'FOREIGN_NFT_TABLE');tables.add((f,t))
        elif kind=='chain':
            n=obj.get('name');key=(f,t,n);need(key not in chains,'FOREIGN_NFT_CHAIN');chains.add(key)
            if n in BUILTIN[t]:
                hook,typ,prio=BUILTIN[t][n]
                need((obj.get('hook'),obj.get('type'),obj.get('prio'),obj.get('policy'))==(hook,typ,prio,'accept') and set(obj)<= {'family','table','name','handle','hook','type','prio','policy'},'FOREIGN_HOOK_OR_POLICY')
            else:
                need(ts_active and n in TS_CHAINS.get(t,set()) and set(obj)<= {'family','table','name','handle'},'FOREIGN_NFT_CHAIN');ts_used=True
        elif kind=='rule':
            need(ts_active and set(obj)<= {'family','table','chain','handle','expr','comment'},'FOREIGN_NFT_RULE');ts_used=True
            n=obj.get('chain')
            try:
                foreign_rule(t,n,obj.get('expr'))
                if t=='mangle':
                    need((f,n) not in mangle,'FOREIGN_CONNMARK_DUPLICATE');mangle.add((f,n))
                    need(mangle_details is not None and (f,n) in mangle_details,'FOREIGN_CONNMARK_DETAILS_REQUIRED')
            except prep.Stop:
                diagnostic(f,t,n,obj.get('expr'));raise
            if (t,n) in JUMPS:
                key=(f,t,n);need(key not in jumps,'FOREIGN_DUPLICATE_JUMP');jumps.add(key)
        else:raise prep.Stop('FOREIGN_NFT_OBJECT')
    for kind,obj in rows:
        f=obj.get('family');t=obj.get('table')
        if kind!='table':need((f,t) in tables,'FOREIGN_TABLE_MISSING')
        if kind=='rule':
            n=obj.get('chain');need((f,t,n) in chains,'FOREIGN_CHAIN_MISSING')
            if (t,n) in JUMPS:need((f,t,JUMPS[t,n]) in chains,'FOREIGN_CHAIN_MISSING')
    need(mangle==set(mangle_details or ()), 'FOREIGN_CONNMARK_VIEW_MISMATCH')
    return ('COEXISTENCE_TAILSCALE' if ts_active else 'CLEAN'),canonical(rows)

def management_prefs(d):
    # Only these non-secret flags affect the supported management-only scope.
    need(isinstance(d,dict) and {'RouteAll','ExitNodeID','ExitNodeIP','AdvertiseRoutes'}<=set(d),'TAILSCALE_PREFS_FORMAT')
    need(d['RouteAll'] is False and d['ExitNodeID'] in ('',None) and d['ExitNodeIP'] in ('',None) and d['AdvertiseRoutes'] in ([],None),'TAILSCALE_ROUTING_MODE_UNSUPPORTED')
    app=d.get('AppConnector',{})
    need(isinstance(app,dict) and not app.get('Advertise',False),'TAILSCALE_APP_CONNECTOR_UNSUPPORTED')
    need(not d.get('AutoExitNode',False),'TAILSCALE_AUTO_EXIT_UNSUPPORTED')


def observe(*,allow_owned=False):
    ts=False
    for u in prep.MANAGERS:
        p=prep.unit_props(u)
        if u==TS:
            need(p.get('ActiveState') in ('active','inactive','failed'),'TAILSCALE_TRANSITION_REVIEW')
            ts=p.get('ActiveState')=='active'
            if ts:need(p.get('LoadState')=='loaded','TAILSCALE_UNIT_UNSUPPORTED')
            else:need(p.get('UnitFileState','') in ('','disabled','masked','not-found'),'TAILSCALE_INACTIVE_ENABLED_REVIEW')
            continue
        need(p.get('ActiveState') in ('inactive','failed') and p.get('UnitFileState','') in ('','disabled','masked','not-found'),'FIREWALL_MANAGER_CONFLICT')
    if ts:
        try:
            # Never print, persist or request the raw prefs from the operator.
            management_prefs(json.loads(prep.text(['/usr/bin/tailscale','debug','prefs'])))
        except (ValueError,TypeError,KeyError):raise prep.Stop('TAILSCALE_PREFS_FORMAT') from None
    for n in ('iptables-legacy-save','ip6tables-legacy-save'):
        need(prep.empty_rules(prep.text(['/usr/sbin/'+n])),'LEGACY_RULES_PRESENT')
    for n in ('iptables','ip6tables'):
        need('(nf_tables)' in prep.text(['/usr/sbin/'+n,'--version']),'FIREWALL_BACKEND_UNSUPPORTED')
    for p in ('/proc/sys/net/ipv4/ip_forward','/proc/sys/net/ipv6/conf/all/forwarding'):
        need(Path(p).read_text().strip()=='0','FORWARDING_ENABLED')
    own,foreign=partition(prep.text([NFT,'-j','list','ruleset']))
    need(allow_owned or not own,'KIT_TABLE_ALREADY_EXISTS')
    details=set()
    families={o.get('family') for k,o in foreign if k=='rule' and o.get('table')=='mangle'}
    for f in ('ip','ip6'):
        if f not in families:continue
        need(ts,'FOREIGN_CONNMARK_WITHOUT_TAILSCALE')
        exe='iptables' if f=='ip' else 'ip6tables'
        try:
            details.update((f,c) for c in connmark_iptables(prep.text(['/usr/sbin/'+exe,'-t','mangle','-S']),f))
        except prep.Stop:
            print(f'FIREWALL_DETAIL: family={f} table=mangle chain=REVIEW_IPTABLES_VIEW',file=sys.stderr,flush=True);raise
    if families:
        own2,foreign2=partition(prep.text([NFT,'-j','list','ruleset']))
        need(canonical(own)==canonical(own2) and canonical(foreign)==canonical(foreign2),'FOREIGN_NFT_SNAPSHOT_DRIFT')
    mode,model=foreign_model(foreign,ts,details)
    return mode,model,own

def check_route(s):
    need(s.peer_iface!='tailscale0' and s.traffic_iface!='tailscale0','TAILSCALE_DATA_ROUTE_UNSUPPORTED')
    for extra in ([],['uid',str(s.service_uid)]):
        rows=json.loads(prep.text(['/usr/sbin/ip','-j','-4','route','get',s.peer_address,*extra]))
        need(len(rows)==1 and rows[0].get('dev')==s.peer_iface and rows[0].get('type','unicast')=='unicast','PEER_UID_ROUTE_DRIFT')
    if s.role=='EGRESS':
        # Public route probe only (no packets). Default-interface restriction is enforced in nft.
        rows=json.loads(prep.text(['/usr/sbin/ip','-j','-4','route','get','1.1.1.1','uid',str(s.service_uid)]))
        need(len(rows)==1 and rows[0].get('dev')==s.traffic_iface and rows[0].get('type','unicast')=='unicast','EGRESS_UID_ROUTE_DRIFT')

def match(left,right,op='=='):return {'match':{'op':op,'left':left,'right':right}}
def meta(k,v):return match({'meta':{'key':k}},v)
def payload(proto,field,v):return match({'payload':{'protocol':proto,'field':field}},v)
def ct(k,v):return match({'ct':{'key':k}},v)
def verdict(k):return {k:None}
def jump(n):return {'jump':{'target':n}}
def deny(n):return [{'counter':n},verdict('drop')]

def model(s):
    need(isinstance(s,NodeSpec),'NODE_SPEC_REQUIRED')
    base={'family':'inet','table':TABLE};rows=[('table',{'family':'inet','name':TABLE})]
    for n in ('ingress_denied','output_denied'):rows.append(('counter',dict(base,name=n)))
    for n in ('input','output','kit_in','kit_out'):
        obj=dict(base,name=n)
        if n in ('input','output'):obj.update(type='filter',hook=n,prio=PRIORITY,policy='accept')
        rows.append(('chain',obj))
    def rule(n,*expr):rows.append(('rule',dict(base,chain=n,expr=list(expr))))
    rule('input',payload('tcp','dport',s.listen_port),jump('kit_in'))
    rule('output',meta('skuid',s.service_uid),jump('kit_out'))
    if s.role=='EGRESS':
        rule('kit_in',payload('ip','saddr',s.peer_address),meta('iifname',s.peer_iface),*([payload('ip','daddr',s.address)] if s.bind_ipv4 else []),verdict('return'))
        rule('kit_in',*deny('ingress_denied'))
    else:
        rule('kit_in',meta('nfproto','ipv6'),*deny('ingress_denied'))
        rule('kit_in',verdict('return'))
    if s.role=='EGRESS':
        rule('kit_out',meta('nfproto','ipv6'),meta('l4proto','tcp'),{'counter':'output_denied'},{'reject':{'type':'tcp reset'}})
    rule('kit_out',meta('nfproto','ipv6'),*deny('output_denied'))
    reply=[ct('state','established'),ct('direction','reply'),payload('tcp','sport',s.listen_port)]
    if s.role=='EGRESS':
        reply += [payload('ip','daddr',s.peer_address),meta('oifname',s.peer_iface)]
        if s.bind_ipv4:reply += [payload('ip','saddr',s.address)]
    rule('kit_out',*reply,verdict('return'))
    if s.role=='EDGE':
        rule('kit_out',payload('ip','daddr',s.peer_address),meta('oifname',s.peer_iface),payload('tcp','dport',s.peer_port),verdict('return'))
    else:
        rule('kit_out',match({'fib':{'result':'type','flags':['daddr']}},'local'),*deny('output_denied'))
        for cidr in PRIVATE:
            net=ipaddress.IPv4Network(cidr)
            rule('kit_out',payload('ip','daddr',{'prefix':{'addr':str(net.network_address),'len':net.prefixlen}}),*deny('output_denied'))
        rule('kit_out',meta('nfproto','ipv4'),meta('oifname',s.traffic_iface),verdict('return'))
    rule('kit_out',*deny('output_denied'))
    return rows

def batch(s):
    return json.dumps({'nftables':[{('create' if kind=='table' else 'add'):{kind:obj}} for kind,obj in model(s)]},sort_keys=True,separators=(',',':')).encode()+b'\n'

def own_canonical(rows):
    # nft can print explicit/implicit protocol dependencies differently. Only omit
    # a redundant equality if the corresponding later payload requires it.
    cleaned=[]
    for kind,obj in rows:
        obj=normalized(kind,obj)
        if kind=='rule':
            expr=obj.get('expr');need(isinstance(expr,list),'KIT_RULE_FORMAT')
            def redundant(e,i):
                if e not in (meta('nfproto','ipv4'),meta('l4proto','tcp')):return False
                proto='ip' if e==meta('nfproto','ipv4') else 'tcp'
                return any(isinstance(v,dict) and v.get('match',{}).get('left',{}).get('payload',{}).get('protocol')==proto for v in expr[i+1:])
            obj['expr']=[e for i,e in enumerate(expr) if not redundant(e,i)]
            for e in obj['expr']:
                m=e.get('match',{})
                r=m.get('right')
                if isinstance(r,dict) and r.get('prefix',{}).get('len')==32:m['right']=r['prefix']['addr']
                # CT state is mutually exclusive; singleton membership and equality
                # have identical semantics for the established state.
                if m.get('left')=={'ct':{'key':'state'}} and m.get('op') in ('==','in') and r in ('established',{'set':['established']}):
                    m['op']='==';m['right']='established'
        cleaned.append((kind,obj))
    return canonical(cleaned)

def verify_owned(s,rows):
    need(own_canonical(rows)==own_canonical(model(s)),'KIT_NFT_SEMANTIC_MISMATCH')

def syntax_check(s):
    try:prep.run([NFT,'-j','-c','-f','-'],input=batch(s))
    except prep.Stop:raise prep.Stop('NFT_SYNTAX_CHECK_FAILED') from None

def count(name):
    need(name in ('ingress_denied','output_denied'),'COUNTER_NAME')
    rows=entries(prep.text([NFT,'-j','list','counter','inet',TABLE,name]))
    need(len(rows)==1 and rows[0][0]=='counter','COUNTER_FORMAT')
    obj=rows[0][1];v=obj.get('packets')
    need(obj.get('family')=='inet' and obj.get('table')==TABLE and obj.get('name')==name and type(v) is int and v>=0,'COUNTER_FORMAT')
    return v
