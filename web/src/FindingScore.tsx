import React from 'react';
import type {Row} from './lib';
import {Badge,DetailGrid,Severity,Stamp,StructuredView} from './ui';

export function FindingScore({finding:a}:{finding:Row}){
 const c=a.components??{};
 const login=!a.model_id && /-FAILED-LOGIN\/1\.0$/.test(a.rule_id) && typeof c.repeated==='boolean';
 const details=login?{
  'Origin':c.origin,
  'Source':c.source,
  'Repeat threshold':c.attempts+' failed logins in '+c.minutes+(c.minutes===1?' minute':' minutes'),
  'Threshold at detection':c.repeated?'Reached':'Below threshold',
  'Time used':c.time_basis==='occurrence'?'Event occurrence':'Server receipt',
  'Risk calculation':'Severity level '+a.severity+' × 20 = '+a.risk+' out of 100',
  'ML scoring':'This rule calculates risk without a machine learning model.'
 }:!a.model_id && c.model==='not_scored'?{...c,model:'Rule-based score. No ML model used.'}:c;
 return <>
  <DetailGrid items={[
   ['Rule',a.rule_id],['Risk score',Number(a.risk).toFixed(2)+' / 100'],['Severity',<Severity value={a.severity}/>],
   ['Detection method',a.model_id?'Machine learning':'Rule-based'],['Status',<Badge>{a.status}</Badge>],['Created',<Stamp value={a.created_at}/>]
  ]}/>
  <p>{a.explanation}</p>
  {a.model_id&&<p>Model ID <code>{a.model_id}</code></p>}
  <h3>{login?'How this login was assessed':'Score components'}</h3>
  <StructuredView value={details}/>
 </>
}
