import {RefreshButton} from './ui';
import React, {useState} from 'react';
import {Cloud, Cpu, Network, RefreshCw, ShieldCheck, ArrowRight, FileSearch} from 'lucide-react';
import {caseLabel,type Row, bytes, asArray, routeQuery} from './lib';
import {useApp,useData,State,Panel,PageHead,Notice,Badge,Form,TextField,TextArea,SelectField,Table,Stamp,Id,StructuredView,roleWrite} from './ui';

export function Integrations(){
 const {session}=useApp();const state=useData(session.user.role==='admin'?'/integrations':null);const d=state.data;
 return <><PageHead eyebrow="Operations" title="Tools & sensors" description="Installed libraries, vendor connectivity and collector observations, checked against this deployment." actions={<RefreshButton states={[state]} run={state.reload} label="Check tools"/>}/>{session.user.role!=='admin'?<Notice>Tool configuration and machine details require an administrator. Assigned evidence remains available in your case workspace.</Notice>:<State state={state}>{d&&<>{d.network_scope&&<Notice>{d.network_scope}</Notice>}<div className="integration-grid">{[['Suricata',d.suricata,'Live EVE / offline PCAP'],['Zeek',d.zeek,'External JSON log ingestion'],['MEGAcmd',d.mega,'Readback-verified archival'],['Ollama',d.ollama,'Optional local language model']].map(([name,item,detail])=>{const tool=(item||{}) as Row;return <Panel key={String(name)} title={String(name)} subtitle={String(detail)}><div className="panel-content"><Badge tone={tool.state==='AVAILABLE'||tool.state==='INSTALLED'?'green':'amber'}>{tool.state||'NOT DETECTED'}</Badge><p className="tool-version">{tool.version||tool.detail||'Not detected on the application server'}</p>{tool.session&&<Badge>{tool.session}</Badge>}{tool.model&&<p>Configured model: {tool.model}</p>}</div></Panel>})}</div><Panel title="Built-in engines" subtitle="Installed packages are not a claim that every external sensor is running."><Table rows={Object.entries(d.packages||{}).map(([name,info])=>({name,...info as Row}))} columns={[{label:'Technology',key:'name'},{label:'State',render:r=><Badge>{r.state}</Badge>},{label:'Version',key:'version'}]}/></Panel><Panel title="Collector network inputs" subtitle="A recent heartbeat and fresh sensor status support liveness; they do not prove complete packet capture."><Table rows={asArray(d.collectors)} columns={[{label:'Collector',key:'name'},{label:'State',render:r=><Badge>{r.state}</Badge>},{label:'Last heartbeat',render:r=><Stamp value={r.last_heartbeat}/>},{label:'Inputs',render:r=><details><summary>{r.health?.network_inputs?.length||0} EVE / {r.health?.zeek_inputs?.length||0} Zeek</summary><StructuredView value={{eve:r.health?.network_inputs,zeek:r.health?.zeek_inputs,errors:r.health?.errors}} empty="No inputs reported."/></details>}]} empty="Enroll and run a collector to receive sensor health."/></Panel><Panel title="Connect genuine tools"><div className="panel-content setup-steps"><ol><li><b>Suricata on Windows:</b> for native Npcap capture, run scripts/start-suricata-windows.ps1 on the active adapter. For the optional Ubuntu route, run <code>scripts/setup-suricata-wsl.ps1</code> and <code>scripts/start-suricata-wsl.ps1</code>. Follow docs/INTEGRATIONS-GUIDE.md to enroll an EVE collector.</li><li><b>MEGA:</b> log in through the official MEGAcmd shell under the same Windows account as this server. Then enable backup on the Cloud archive page. Credentials never go into this dashboard.</li><li><b>Local AI:</b> statistical relevance and clustering work with installed scikit-learn. Optional Ollama requires a separately installed local model and CBB_OLLAMA_MODEL.</li><li><b>YARA / FIM / Windows events:</b> configure allowed paths and event channels on the Collectors page, then run the endpoint agent with those capabilities enabled.</li></ol><a href="#collectors">Open collectors <ArrowRight size={14}/></a></div></Panel></>}</State>}</>;
}

export function CloudArchive(){
 const {session,act,notify,go}=useApp();const admin=session.user.role==='admin';const policy=useData(admin?'/cloud/mega/settings':null);const objects=useData<Row[]>(admin?'/cloud/objects':null,15000);const [busy,setBusy]=useState(false);
 const backup=async()=>{setBusy(true);try{await act('/cloud/mega/backup','POST',{},'Backup queued. Follow progress in Background jobs.');go('jobs')}catch(e){notify((e as Error).message,'error')}finally{setBusy(false)}};
 return <>
  <PageHead eyebrow="Preservation" title="Cloud archive"
   description="Preserve closed evidence segments, artifacts, reports and custody metadata in your MEGA account."
   actions={admin&&<button className="primary" disabled={busy||!policy.data?.enabled} onClick={backup}><Cloud size={17}/> Back up now</button>}/>
  <Notice>Verified means the downloaded copy matched its SHA-256. MEGA copies can be changed by the account owner. Keep a separate database and signing-key backup for full recovery.</Notice>
  {!admin?<Notice>Cloud archive configuration requires an administrator.</Notice>:<>
   <State state={policy}>{policy.data&&<Panel title="Backup policy">
    <div className="panel-content">
     <Form submit="Save backup policy" onSubmit={async v=>{
      await act('/cloud/mega/settings','PUT',{
       enabled:v.enabled==='true',automatic:v.automatic==='true',interval_minutes:Number(v.interval_minutes),
       remote_root:v.remote_root,expire_logs:v.expire_logs==='true',
      },'Backup policy saved');
     }}>
      <div className="form-grid">
       <SelectField label="MEGA backup" name="enabled" defaultValue={String(policy.data.enabled)} options={[{value:'false',label:'Disabled'},{value:'true',label:'Enabled'}]}/>
       <SelectField label="Scheduling" name="automatic" defaultValue={String(policy.data.automatic)} options={[{value:'false',label:'Manual only'},{value:'true',label:'Automatic'}]}/>
       <TextField label="Interval (minutes)" name="interval_minutes" type="number" min={5} max={1440} defaultValue={policy.data.interval_minutes}/>
       <TextField label="MEGA remote folder" name="remote_root" required defaultValue={policy.data.remote_root}/>
       <SelectField label="Log copy retention" name="expire_logs" defaultValue={String(policy.data.expire_logs)} options={[{value:'false',label:'Keep cloud log copies'},{value:'true',label:'Move log copies to Rubbish Bin after 5 days'}]}/>
      </div>
      <Notice>Expiry runs in the background for new verified log segments and their manifests. The five days start at verification. Earlier backups, local originals, and logs linked to cases on hold are kept.</Notice>
     </Form>
    </div>
   </Panel>}</State>
   <Panel title="Cloud objects" subtitle="Latest 500 copies. Restore check verifies the remote bytes in a new local staging folder.">
    <State state={objects}>
     <Table rows={objects.data||[]} columns={[
      {label:'Object',render:r=><div className="table-title"><strong>{r.source_kind}</strong><small>{r.local_path}</small></div>},
      {label:'Size',render:r=>bytes(r.size)},
      {label:'SHA-256',render:r=><Id value={r.sha256}/>},
      {label:'State',render:r=><Badge tone={r.state==='EXPIRED'?'slate':r.state==='VERIFIED'?'green':'amber'}>{r.state}</Badge>},
      {label:'Last verified',render:r=><Stamp value={r.verified_at}/>},
      {label:'Eligible for expiry',render:r=>r.expired_at?<span title="Moved to MEGA Rubbish Bin"><Stamp value={r.expired_at}/></span>:<Stamp value={r.expires_at}/>},
      {label:'Recovery test',render:r=>r.state==='EXPIRED'?'—':<button className="secondary small" onClick={async()=>{
       try{await act('/cloud/objects/'+r.id+'/restore-check','POST',{},'Restore check queued');go('jobs')}
       catch(e){notify((e as Error).message,'error')}
      }}><ShieldCheck size={14}/> Restore check</button>},
     ]} empty="No remote objects verified yet. Sign in to MEGAcmd, enable backup, then run Back up now."/>
    </State>
   </Panel>
  </>}
 </>;
}

export function Assistant(){
 const {session,act,go,modal,close}=useApp();const cases=useData<Row[]>('/cases');const [selected,setSelected]=useState('');const id=selected;const analyses=useData<Row[]>(id?'/ai/analyses?case_id='+encodeURIComponent(id):null,10000);
 return <><PageHead eyebrow="Investigation" title="Evidence assistant" description="Find relevant observations, compare statistical groups and review cited findings inside an assigned case."/><Notice>Local statistical analysis is available without a model download. Optional Ollama produces language-model advice only when configured. Neither engine changes evidence, approves acquisitions or proves an attack. Review every finding.</Notice><State state={cases}><Panel title="Analyze a case"><div className="panel-content"><label className="field"><span>Assigned case</span><select value={id} onChange={e=>setSelected(e.target.value)}><option value="">Select a case</option>{cases.data?.map(c=><option key={c.id} value={c.id}>{caseLabel(c)}</option>)}</select></label>{id&&roleWrite(session.user)&&<Form submit="Queue case analysis" onSubmit={async(v,f)=>{await act('/ai/analyses','POST',{case_id:id,question:v.question,engine:v.engine},'Analysis queued. Results appear here after the background job completes.');f.reset()}}><TextArea label="Investigation question" name="question" required defaultValue="Which observations need investigation, and what evidence supports them?"/><SelectField label="Analysis engine" name="engine" defaultValue="local" options={[{value:'local',label:'Local statistical — TF-IDF + clustering'},{value:'ollama',label:'Optional local LLM — requires Ollama and a model'}]}/><small>Analyzes the newest 300 active case records, or all active records in smaller cases. Source files and acquisition contents are not sent to the model.</small></Form>}</div></Panel></State><State state={analyses}>{analyses.data?.map(r=><Panel key={r.id} title={r.question} subtitle={r.engine+' · '+(r.document?.evidence_count??0)+' observations'} actions={<Badge>{r.review?.decision||'UNREVIEWED'}</Badge>}><div className="panel-content"><p className="analysis-summary">{r.document?.advice?.summary||'No summary was produced for this analysis.'}</p><div className="analysis-findings">{asArray<Row>(r.document?.advice?.findings).map((f,i)=><article key={i}><FileSearch size={18}/><div><p>{f.text}</p><div className="actions">{asArray<string>(f.evidence_ids).map(eid=><button key={eid} className="text-button" onClick={()=>go(routeQuery('evidence',{id:eid}))}><Id value={eid}/> <ArrowRight size={12}/></button>)}</div></div></article>)}</div><h3>Suggested next steps</h3><ul>{asArray<string>(r.document?.advice?.next_steps).map((s,i)=><li key={i}>{s}</li>)}</ul><details><summary>Limitations, provenance and statistical groups</summary><StructuredView raw value={{limitations:r.document?.advice?.limitations,input_sha256:r.input_sha256,output_sha256:r.output_sha256,groups:r.document?.similarity_groups,review:r.review}}/></details>{roleWrite(session.user)&&<button className="secondary" onClick={()=>modal('Review derived analysis',<Form submit="Record review" onSubmit={async v=>{await act('/ai/analyses/'+r.id+'/review','POST',v,'Review recorded in custody trail');close()}}><SelectField label="Decision" name="decision" options={['ACCEPTED','REJECTED','NEEDS_REVIEW']}/><TextArea label="Reason and evidence checked" name="reason" required/><Notice>Acceptance records your judgment. It does not convert AI output into original evidence.</Notice></Form>)}>Record analyst review</button>}</div></Panel>)}</State>{id&&!analyses.data?.length&&!analyses.loading&&<Notice>Assign evidence to this case and queue an analysis. Results are retained with citations and included in subsequent report packages.</Notice>}</>;
}
