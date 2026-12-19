import React from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {it,expect} from 'vitest';
import {FindingScore} from './FindingScore';

const a={rule_id:'LIVE-FAILED-LOGIN/1.0',risk:60,severity:3,status:'NEW',created_at:'2026-12-19T08:51:05Z',
 components:{model:'not_scored',repeated:false,attempts:5,minutes:5,time_basis:'occurrence',origin:'Live',source:'windows.event'}};
it('distinguishes the threshold from model scoring',()=>{
 const html=renderToStaticMarkup(<FindingScore finding={a}/>);
 for(const value of ['Rule-based','Below threshold','5 failed logins in 5 minutes','3 × 20 = 60','without a machine learning model'])expect(html).toContain(value);
 expect(html).not.toContain('not_scored');
});
it('shows threshold reached for repeated attempts',()=>{
 const html=renderToStaticMarkup(<FindingScore finding={{...a,rule_id:'SIMULATION-REPEATED-FAILED-LOGIN/1.0',components:{...a.components,repeated:true}}}/>);
 expect(html).toContain('Reached');
});
it('keeps model identifiers and scores for actual ML findings',()=>{
 const html=renderToStaticMarkup(<FindingScore finding={{...a,model_id:'test-model',components:{score:0.9}}}/>);
 for(const value of ['test-model','Machine learning','0.9'])expect(html).toContain(value);
});
