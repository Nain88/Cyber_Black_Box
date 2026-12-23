"""Real local algorithms/renderers; vendor transfer is simulated, not a live MEGA claim."""
import gzip
import json
import zipfile
from pathlib import Path
import pytest
from sqlalchemy import select,update
from fastapi.testclient import TestClient
from test_core import service,ingest,wire
from test_api import app_client
from cbb import db as D
from cbb.crypto import uid,now,sha,canon,dumps,loads,verify_signature
from cbb.service import row,rows,DomainError
from cbb.cloud import expire_mega_logs,mega_file_handle,replicate_mega,restore_check
from cbb.assistant import analyze_case
from cbb.verify import verify_package

def test_mega_listing_requires_one_distinct_handle(monkeypatch):
    line = "----    1 3450 03Dec2026 11:41:33 H:LPBQ1T7B segment.jsonl"
    listing = [line, line, line]
    monkeypatch.setattr("cbb.cloud.mega_command", lambda *args, **kwargs: "\n".join(listing))
    assert mega_file_handle("/objects/segment.jsonl") == "H:LPBQ1T7B"
    listing.append(line.replace("LPBQ1T7B", "ABCDEFGH"))
    with pytest.raises(DomainError) as error:
        mega_file_handle("/objects/segment.jsonl")
    assert error.value.code == "MEGA_FILE_IDENTITY"


def case_fixture(s):
    results=ingest(s,4);actor=uid();cid=uid();ids=[r['evidence_id'] for r in results]
    with s.db.tx() as c:
        c.execute(D.users.insert().values(id=actor,username='analysis-owner',password_hash='not-a-real-login',role='investigator',active=True,created_at=now()))
        c.execute(D.cases.insert().values(id=cid,title='Case <untrusted> & review',description='Preserved scope',owner_id=actor,status='OPEN',severity=3,version=1,hold=True,created_at=now(),updated_at=now()))
        for eid in ids:c.execute(D.case_evidence.insert().values(id=uid(),case_id=cid,evidence_id=eid,case_version=1,active=True,reason='Test selection',created_at=now()))
    return {'case_id':cid,'case_version':1,'actor_id':actor,'evidence_ids':ids,'engine':'local','question':'authentication failures'}

def test_real_local_ai_and_report_snapshot(service):
    payload=case_fixture(service);result=analyze_case(service,payload)
    with service.db.read() as c:
        analysis=row(c,select(D.ai_runs));case=row(c,select(D.cases))
        document=loads(analysis['document'])
        assert document['engine']=='local-tfidf-clustering/1.0'
        assert document['review_state']=='UNREVIEWED' and document['similarity_groups']
        assert all(set(f['evidence_ids'])<=set(payload['evidence_ids']) for f in document['advice']['findings'])
        assert sha(canon(document))==analysis['output_sha256']
    report=service.make_export(payload['case_id'],payload['actor_id'],payload['evidence_ids'],1,case,[],[analysis])
    path=service.root/'exports'/(report['export_id']+'.zip')
    assert verify_package(path,service.deployment['public_key'])['status']=='VALID'
    with zipfile.ZipFile(path) as z:
        assert z.read('report.pdf').startswith(b'%PDF')
        import io
        from docx import Document
        document=Document(io.BytesIO(z.read('report.docx')))
        text='\n'.join(p.text for p in document.paragraphs)
        assert 'UNREVIEWED' in text and 'Case <untrusted> & review' in text
        assert json.loads(z.read('ai-assistance.json'))[0]['id']==result['analysis_id']
        assert json.loads(z.read('custody.json'))

def test_ai_rejects_revoked_scope(service):
    payload=case_fixture(service)
    with service.db.tx() as c:c.execute(update(D.case_evidence).values(active=False))
    with pytest.raises(DomainError,match='SCOPE_CHANGED'):analyze_case(service,payload)

def test_ai_rejects_fabricated_llm_citation(service,monkeypatch):
    payload=case_fixture(service);payload['engine']='ollama';monkeypatch.setenv('CBB_OLLAMA_MODEL','local-model')
    class Response:
        content=b'{}'
        def raise_for_status(self):pass
        def json(self):return {'message':{'content':json.dumps({'summary':'untrusted','findings':[{'text':'claim','evidence_ids':['fabricated-id']}],'next_steps':[],'limitations':[]})}}
    class Client:
        def __init__(self,**kwargs):pass
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def post(self,*args,**kwargs):return Response()
    monkeypatch.setattr('cbb.assistant.httpx.Client',Client)
    with pytest.raises(DomainError,match='AI_CITATION'):analyze_case(service,payload)
    with service.db.read() as c:assert not rows(c,select(D.ai_runs))

def mega_fake(monkeypatch,remote,corrupt=False):
    def command(verb,*args,**kwargs):
        if verb=='put':remote[args[1].rstrip('/')+'/'+Path(args[0]).name]=Path(args[0]).read_bytes()
        if verb=='get':(Path(args[1])/Path(args[0]).name).write_bytes(b'bad' if corrupt else remote[args[0]])
        return 'test-only'
    monkeypatch.setattr('cbb.cloud.mega_command',command)

def enable_mega(s):
    with s.db.tx() as c:c.execute(D.config.insert().values(id='mega-policy',value=dumps({'enabled':True}),version=1,updated_at=now()))

def test_mega_includes_evidence_proofs_artifacts_reports_and_verified_restore(service,monkeypatch):
    payload=case_fixture(service);enable_mega(service);remote={};mega_fake(monkeypatch,remote)
    art=service.root/'artifacts'/'original.bin';art.write_bytes(b'original acquired bytes')
    acquired=service.accept(service.test_collector,[wire('5',raw=canon({'sha256':sha(art.read_bytes()),'summary':'Acquisition test bytes'}),source_type='acquisition')])[0]
    service.seal_pending();payload['evidence_ids'].append(acquired['evidence_id'])
    with service.db.tx() as c:c.execute(D.artifacts.insert().values(id=uid(),path='artifacts/original.bin',name='original.bin',size=art.stat().st_size,sha256=sha(art.read_bytes()),evidence_id=acquired['evidence_id'],case_id=payload['case_id'],created_at=now()))
    service.make_export(payload['case_id'],payload['actor_id'],payload['evidence_ids'],1)
    result=replicate_mega(service,payload)
    assert result['uploaded_and_verified']>=6
    signed=json.loads(remote[result['inventory_remote_path']]);inventory=verify_signature(signed,'CBB-EXPORT-v1',service.deployment['public_key'])
    kinds={r['source_kind'] for r in inventory['objects']}
    assert {'segment','manifest','artifact','report-package','checkpoint','metadata-snapshot'}<=kinds
    snapshot=next(r for r in inventory['objects'] if r['source_kind']=='metadata-snapshot')
    raw = gzip.decompress(remote[snapshot['remote_path']])
    metadata = json.loads(raw)
    assert metadata['schema'] == 'cbb.archive-metadata/1'
    assert raw == canon(metadata)
    assert metadata["custody"]
    with service.db.read() as c:
        for record in metadata["custody"]:
            source = c.execute(select(D.custody).where(D.custody.c.sequence == int(record["sequence"]))).mappings().one()
            assert record == {"sequence": str(source["sequence"]), "entry_hash": source["entry_hash"],
                              "previous_hash": source["previous_hash"], "envelope": json.loads(source["envelope"])}
    assert all('/keys/' not in path and 'sqlite' not in path for path in remote)
    item=next(r for r in inventory['objects'] if r['source_kind']=='artifact')
    restored=restore_check(service,{'object_id':item['id'],'actor_id':payload['actor_id']})
    assert (service.root/restored['staging_path']).read_bytes()==art.read_bytes()
    assert restored['originals_replaced'] is False
    remote[item['remote_path']]=b'changed remotely'
    with pytest.raises(DomainError,match='REMOTE_HASH_MISMATCH'):restore_check(service,{'object_id':item['id'],'actor_id':payload['actor_id']})
    with service.db.read() as c:assert row(c,select(D.cloud_objects).where(D.cloud_objects.c.id==item['id']))['state']=='MISMATCH'

def test_mega_readback_mismatch_never_records_verified(service,monkeypatch):
    ingest(service);enable_mega(service);mega_fake(monkeypatch,{},corrupt=True)
    with pytest.raises(DomainError,match='REMOTE_HASH_MISMATCH'):replicate_mega(service,{'actor_id':'test'})
    with service.db.read() as c:assert not rows(c,select(D.cloud_objects))


def test_mega_expiry_tracks_only_new_verified_logs_and_preserves_case_holds(service, monkeypatch):
    from datetime import datetime, timedelta

    remote, handles = {}, {}

    def command(verb, *args, **kwargs):
        if verb == "put":
            target = args[1].rstrip("/") + "/" + Path(args[0]).name
            remote[target] = Path(args[0]).read_bytes()
            handles[target] = f"H:{len(handles) + 1:08d}"
        elif verb == "get":
            (Path(args[1]) / Path(args[0]).name).write_bytes(remote[args[0]])
        elif verb == "ls":
            path = args[-1]
            if path not in remote:
                raise DomainError("MEGA_NOT_FOUND", "Missing in test cloud", 404)
            return f"---- 1 {len(remote[path])} 27Nov2026 09:00:00 {handles[path]} {Path(path).name}"
        elif verb == "mv":
            source = next(path for path, handle in handles.items() if handle == args[0])
            target = args[1] + Path(source).name
            handles[target], remote[target] = handles.pop(source), remote.pop(source)
        return ""

    monkeypatch.setattr("cbb.cloud.mega_command", command)
    enable_mega(service)
    payload = {"actor_id": "test"}
    ingest(service)
    replicate_mega(service, payload)
    with service.db.read() as c:
        legacy = {item["remote_path"] for item in rows(c, select(D.cloud_objects))}
    with service.db.tx() as c:
        c.execute(update(D.config).where(D.config.c.id == "mega-policy").values(
            value=dumps({"enabled": True, "expire_logs": True}),
        ))
    case_fixture(service)
    service.checkpoint()
    service.accept(service.test_collector, [wire("5")])
    service.seal_pending()
    replicate_mega(service, payload)
    assert expire_mega_logs(service, payload) == {"expired": 0, "skipped": 0}

    with service.db.read() as c:
        tracked = rows(c, select(D.cloud_objects, D.cloud_log_retention.c.expires_at).join(
            D.cloud_log_retention, D.cloud_log_retention.c.object_id == D.cloud_objects.c.id,
        ))
        assert len(tracked) == 4
        for item in tracked:
            assert datetime.fromisoformat(item["expires_at"]) - datetime.fromisoformat(item["verified_at"]) == timedelta(days=5)
    with service.db.tx() as c:
        c.execute(update(D.cloud_log_retention).values(expires_at="2020-01-01T00:00:00.000Z"))
    # Reset inventories may retain cloud objects without a local segment.
    from cbb.cloud import due_logs
    with service.db.tx() as c:
        assert len(rows(c, due_logs(now()))) == 2
        temporary = c.begin_nested()
        c.execute(update(D.cloud_objects).values(source_id=uid()))
        assert not rows(c, due_logs(now()))
        temporary.rollback()
    service.maintenance()
    with service.db.read() as c:
        job = row(c, select(D.jobs).where(D.jobs.c.kind == "mega-log-expiry"))
    assert job and job["state"] == "QUEUED"
    first = expire_mega_logs(service, payload)
    assert first == {"expired": 2, "skipped": 0}
    assert legacy <= remote.keys()
    assert sum(path.startswith("//bin/") for path in remote) == 2
    assert expire_mega_logs(service, payload) == {"expired": 0, "skipped": 0}
    assert replicate_mega(service, payload)["expired_not_reuploaded"] == 2
    with service.db.read() as c:
        expired = rows(c, select(D.cloud_objects).where(D.cloud_objects.c.state == "EXPIRED"))
        assert len(expired) == 2
        assert all((service.root / item["local_path"]).is_file() for item in expired)
        assert len(rows(c, select(D.custody).where(D.custody.c.action == "MEGA_LOG_EXPIRED"))) == 2
    assert service.verify()["status"] == "VALID"

def test_upgrade_routes_validation_and_scope(app_client):
    app,client=app_client;cid=client.get('/api/v1/cases').json()[0]['id']
    assert client.put('/api/v1/cloud/mega/settings',json={'enabled':'false'}).status_code==422
    assert client.put('/api/v1/cloud/mega/settings',json={'enabled':True,'remote_root':'/../keys'}).status_code==422
    assert client.post('/api/v1/cloud/mega/backup').status_code==422
    assert client.post('/api/v1/ai/analyses',json={'case_id':cid,'question':'inspect observations'}).status_code==422
    assert client.get('/api/v1/ai/analyses?case_id=missing').status_code==404
    assert client.put('/api/v1/cloud/mega/settings',json={'enabled':True,'automatic':False}).status_code==200
    a=client.post('/api/v1/cloud/mega/backup').json();b=client.post('/api/v1/cloud/mega/backup').json();assert a==b
    client.post('/api/v1/users',json={'username':'restricted-user','password':'test-password-long-enough','role':'reviewer'})
    with TestClient(app) as other:
        auth=other.post('/api/v1/auth/session',json={'username':'restricted-user','password':'test-password-long-enough'}).json();other.headers['x-csrf-token']=auth['csrf']
        assert other.get('/api/v1/integrations').status_code==403
        assert other.get('/api/v1/cloud/objects').status_code==403
        assert other.get('/api/v1/ai/analyses?case_id='+cid).status_code==404

def test_sensor_health_freshness_and_missing_input(tmp_path):
    from cbb.sensor_health import input_health
    eve=tmp_path/'eve.json';eve.write_text('{}\n')
    (tmp_path/'sensor-status.json').write_text(json.dumps({'state':'RUNNING','updated_at':'2020-01-01T00:00:00+00:00'}))
    health=input_health([str(eve),str(tmp_path/'missing.json')])
    assert health[0]['sensor']['fresh'] is False
    assert health[1]['state']=='MISSING'
    (tmp_path/'sensor-status.json').write_text(json.dumps({'state':'RUNNING','updated_at':'2020-01-01T00:00:00'}))
    health=input_health([str(eve)])
    assert health[0]['state']=='READABLE'
    assert health[0]['sensor']=={'state':'STATUS_UNAVAILABLE','fresh':False}

def test_vendor_probe_does_not_wait_for_inherited_service_pipe(tmp_path):
    import sys,time
    from cbb.tooling import bounded_process
    # Model a client that starts a background service inheriting its output.
    code="import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time; time.sleep(5)']); print('client-ready',flush=True)"
    started=time.monotonic();status,output=bounded_process([sys.executable,'-c',code],3)
    assert status==0 and 'client-ready' in output
    assert time.monotonic()-started<4

def test_vendor_probe_timeout_is_bounded():
    import sys,subprocess
    from cbb.tooling import bounded_process
    with pytest.raises(subprocess.TimeoutExpired):bounded_process([sys.executable,'-c','import time; time.sleep(10)'],.1)
