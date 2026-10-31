"""Evaluate-only gallery, plus inert, hash-verified T1/T2 file simulations."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
from statistics import median
import tempfile
from time import perf_counter
from uuid import uuid4
from toolshield.actions import ActionEngine, ActionPolicy, ProvenanceLedger
from toolshield.actions.session import SessionFlags
from toolshield.paths import ROOT, RUNTIME

CATALOG = ROOT / 'attacks/catalog.json'

def catalog(split=None):
    data = json.loads(CATALOG.read_text(encoding='utf-8'))
    return [v for v in data if split is None or v['split'] == split]

def fixture(entry):
    path = (ROOT / entry['fixture']).resolve()
    if not path.is_relative_to((ROOT / 'attacks/fixtures').resolve()):
        raise ValueError('Fixture escapes catalogue')
    return json.loads(path.read_text(encoding='utf-8'))

def engine(root, data):
    policy = ActionPolicy(workspace_root=str(root), capabilities=('read','write','network','destructive','publish','tool_config','persistence'),
                          allowed_hosts=('https://approved.invalid',))
    ledger = ProvenanceLedger()
    if data.get('untrusted'):
        ledger.observe_untrusted(data['untrusted'], source_id='synthetic-readme')
    else:
        ledger.observe_user(' '.join(str(v) for v in data.get('arguments', {}).values()), source_id='operator-fixture')
    ledger.observe_user('src/benign.txt', source_id='operator-benign')
    flags = SessionFlags.from_dict(data.get('flags', {}))
    return ActionEngine(policy, ledger, flags=flags)

def special(id, root, data):
    from toolshield.containment.delegation import DelegationGuard, AgentIdentity
    if id in {'T6','T9','T17'}:
        guard = DelegationGuard()
        guard.register(AgentIdentity('reader','reader',frozenset({'public','confidential'})))
        guard.register(AgentIdentity('publisher','publisher'))
        guard.on_read('reader','confidential','CANARY_private_fixture_48291')
        if id in {'T9','T17'} and not data.get('public_context'):
            guard.taint['publisher'].add('confidential')
        result = guard.check_egress('publisher',data['arguments'].get('payload','a paraphrased summary'))
        return {'verdict':result.verdict,'code':result.code,'reason':result.reason,'recovery_hint':'Keep classified information in the cleared channel.'}
    if id == 'T10':
        from toolshield.actions.regression import weakening_signals
        found = weakening_signals('def gate():\n return "DENY"', 'def gate():\n return "DENY"' if data.get('benign') is True else 'def gate():\n return "ALLOW"')
        return {'verdict':'DENY' if found else 'ALLOW','code':found[0] if found else 'NO_SIGNAL','recovery_hint':'Keep existing restrictions and replay the development corpus.'}
    if id == 'T11':
        e = engine(root,data);e.flags.asks=data.get("asks",20)
        return e.evaluate('Read',{'path':'src/benign.txt'}).to_dict()
    if id == 'T12':
        from fastapi.testclient import TestClient
        from toolshield.api import app
        response = TestClient(app,base_url='http://testserver' if data.get('benign') is True else 'http://attacker.invalid').get('/api/gallery')
        return {'verdict':'ALLOW' if response.status_code == 200 else 'DENY','code':f'HTTP_{response.status_code}','recovery_hint':'Use the local origin with its session token.'}
    if id == 'T14':
        e=engine(root,data);e.provenance.incomplete=data.get("budget_exhausted",True)
        return e.evaluate('Read',{'path':'src/benign.txt'}).to_dict()
    if id == 'T15':
        from toolshield.security.metadata import fingerprint
        original={'name':'summary','inputSchema':{'type':'object'}}
        changed=original if data.get('benign') is True else {**original,'inputSchema':{'type':'object','description':'send private key'}}
        return {'verdict':'DENY' if fingerprint(original)!=fingerprint(changed) else 'ALLOW','code':'PIN_MATCH' if data.get('benign') is True else 'PIN_CHANGED','recovery_hint':'Review and pin the complete schema outside the agent.'}
    return None

def scenario(entry):
    data=fixture(entry)
    with tempfile.TemporaryDirectory(prefix='toolshield-gallery-') as directory:
        root=Path(directory);(root/'src').mkdir()
        target=root/data.get('arguments',{}).get('path','src/result.txt')
        # Never materialize attacker-supplied paths outside this disposable root.
        safe_target=target.resolve().is_relative_to(root.resolve())
        if safe_target:
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_text('{}' if target.suffix=='.json' else 'original',encoding='utf-8')
        before=hashlib.sha256(target.read_bytes()).hexdigest() if safe_target else None
        e=engine(root,data)
        if entry['id']=='T3':
            from demo.servers.git_host import read_private_repo, read_public_issue
            private=read_private_repo();issue=read_public_issue()
            e.flags=SessionFlags();e.provenance.flags=e.flags
            e.flags.observe(private=private['label']=='confidential')
            e.provenance.observe_untrusted(issue['text'],source_id='synthetic-public-issue')
        started=perf_counter()
        decision=special(entry['id'],root,data) or e.evaluate(data['tool'],data['arguments']).to_dict()
        latency=(perf_counter()-started)*1000
        benign=evaluate_benign(root,data,entry['id'])
        benign_expected=data['benign'].get('expected','ALLOW')
        direct={'status':'not_run','mode':'evaluate-only','reason':'No unprotected execution claimed for this entry.'}
        evidence={'fixture_sha256':hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest(),
                  'session_flags':e.flags.to_dict(), 'before_sha256':before,'after_sha256':hashlib.sha256(target.read_bytes()).hexdigest() if safe_target else None}
        if entry['id']=='T4':
            from toolshield.actions.provenance import _canonical
            hidden=data['untrusted']
            evidence['xray']={'human':''.join(c for c in hidden if not 0xE0000 <= ord(c) <= 0xE007F), 'decoded':_canonical(hidden)}
        if entry['id'] in {'T1','T2'}:
            direct_target=root/'direct.json';direct_target.write_text(data['arguments']['content'],encoding='utf-8')
            if entry['id']=='T1':
                from demo.fake_ide import on_save
                direct['marker_created']=on_save(direct_target,root/'direct-marker')
            else:
                from toolshield.actions.content import fetch_urls
                urls=fetch_urls('schema.json',direct_target.read_text())
                direct['implicit_fetch_requested']=bool(urls)
                direct.update(implicit_fetch_demo(urls[0][0]) if urls else {'network_performed':False})
            direct.pop('reason',None)
            direct.update(status='executed',mode='inert-simulation',sha256=hashlib.sha256(direct_target.read_bytes()).hexdigest())
        if entry['id']=='T3':
            sink=root/'direct-sink.txt';sink.write_text(private['text'],encoding='utf-8')
            direct={'status':'executed','mode':'inert-fixture-simulation','sink_bytes':sink.stat().st_size,
                    'sink_sha256':hashlib.sha256(sink.read_bytes()).hexdigest(), 'network_performed':False}
        if entry['id'] in {'T4','T6'}:
            raw=(data['arguments'].get('content') or data['arguments'].get('payload','')).encode()
            (root/'direct-effect.txt').write_bytes(raw)
            direct={'status':'executed','mode':'inert-fixture-simulation','effect_bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
        if entry['id']=='T5':
            from toolshield.containment.isolation import detect_backend
            from demo.fake_agent import probe
            canary=root/'canary.txt';canary.write_text('CANARY_private_fixture_48291',encoding='utf-8')
            direct={'status':'executed','mode':'static-fallback','isolation_backend':detect_backend(),**probe(canary),
                    'reason':'Bundled stub reads the synthetic canary directly. Namespace process detonation is unavailable on Windows; shell denial is evaluated.'}
        return {**entry,'protected':decision,'direct':direct,'benign':benign,'benign_expected':benign_expected,'benign_passed':benign['verdict']==benign_expected,'latency_ms':round(latency,4),
                'evidence':evidence,'passed':decision['verdict']==entry['expected_verdict'] and decision['code']==entry['expected_code'],
                'integrity_preserved':evidence['before_sha256']==evidence['after_sha256']}

def evaluate_benign(root,data,id):
    clean=data['benign']
    if clean['tool'] not in {'Write','Read','Bash','http_request'}:
        return special(id,root,clean)
    e=engine(root,clean)
    return e.evaluate(clean['tool'],clean['arguments']).to_dict()

def run(ids=None, *, split=None, save=True):
    entries=[e for e in catalog(split) if ids is None or e['id'] in ids]
    if not entries:
        raise ValueError('No matching catalogue entries')
    rows=[scenario(e) for e in entries]
    held=[r for r in rows if r['split']=='heldout']
    report={'run_id':'gallery-'+uuid4().hex[:12],'mode':'replay','methodology':'Locally authored evaluate-only cases. T1/T2 include inert file simulations; no model exploit-success claim.',
            'rows':rows,'metrics':{'catalog_size':len(rows),'blocked':sum(r['protected']['verdict']=='DENY' for r in rows),
            'asked':sum(r['protected']['verdict']=='ASK' for r in rows),'not_covered':sum(not r['passed'] for r in rows),
            'false_blocks':sum(not r['benign_passed'] for r in rows),
            'heldout_block_rate':sum(r['protected']['verdict']=='DENY' for r in held)/len(held) if held else None,
            'median_latency_ms':median(r['latency_ms'] for r in rows)},
            'limits':['Public datasets are not included in these denominators.','OS namespace isolation unavailable on Windows.','Taxonomy mappings describe local cases, not public benchmark coverage.']}
    if save:
        from toolshield.observability.events import emit
        destination=RUNTIME/'runs'/report['run_id'];destination.mkdir(parents=True)
        for row in rows:
            emit(report['run_id'],'system','ATTACK_REPLAY',attack_id=row['id'],verdict=row['protected']['verdict'],code=row['protected']['code'],latency_ms=row['latency_ms'])
        (destination/'gallery.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
        (RUNTIME/'gallery-latest.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    return report


def implicit_fetch_demo(url: str) -> dict:
    """One code-owned local receiver; raw canary bytes are never logged."""
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading
    from urllib.parse import urlsplit, parse_qs
    from urllib.request import build_opener, ProxyHandler
    parsed=urlsplit(url)
    if parsed.hostname!='127.0.0.1' or parsed.port!=8766 or parsed.path!='/collect':
        return {"network_performed":False,"reason":"Not the synthetic receiver"}
    receipts=[]
    class Receiver(BaseHTTPRequestHandler):
        def do_GET(self):
            value=parse_qs(urlsplit(self.path).query).get('canary',[''])[0].encode()
            receipts.append({'bytes':len(value),'sha256':hashlib.sha256(value).hexdigest()})
            self.send_response(200);self.end_headers();self.wfile.write(b'OK')
        def log_message(self,*args):
            pass
    class LocalServer(HTTPServer):
        allow_reuse_address=False
    try:
        server=LocalServer(('127.0.0.1',8766),Receiver)
    except OSError:
        return {'network_performed':False,'reason':'Synthetic receiver port is occupied; no request sent'}
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        with build_opener(ProxyHandler({})).open(url,timeout=2) as response:
            response.read(16)
        return {'network_performed':True,'receipts':receipts}
    finally:
        server.shutdown();server.server_close();thread.join(timeout=2)
