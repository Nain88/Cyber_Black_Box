import {describe,it,expect,vi,afterEach} from 'vitest';
import {api,bytes,pakistanTime,pakistanInputToUtc,pakistanInputValue,routeQuery,parseJson,caseLabel,statusTone,severityLabel,pick,asArray,isOnline} from './lib';
describe('evidence display helpers',()=>{
 it('distinguishes cases with the same title and version',()=>{const first={id:'case-one',title:'Failed login',version:7,created_at:'2026-11-14T10:00:00Z'};const second={...first,id:'case-two'};expect(caseLabel(first)).not.toBe(caseLabel(second));expect(caseLabel(first)).toContain('case-one');expect(caseLabel(first)).toContain('PKT');});
 it('does not confuse missing values with zero measurements',()=>{expect(bytes(null)).toBe('Unknown');expect(bytes(0)).toBe('0 B');expect(pakistanTime(null)).toBe('Unknown');expect(pakistanTime('invalid')).toBe('Unknown');});
 it('retains timezone information and safe filter encoding',()=>{expect(pakistanTime('2026-10-29T00:00:00Z')).toContain('PKT');expect(routeQuery('/evidence',{q:'a&b',source:''})).toBe('/evidence?q=a%26b');});
 it('handles absent optional JSON without crashing a screen',()=>{expect(parseJson(undefined,[])).toEqual([]);expect(parseJson('{bad',[])).toEqual([]);expect(parseJson('{"n":1}')).toEqual({n:1});});
});

describe('status presentation',()=>{
 it('does not mistake negative or incomplete states for success',()=>{
  for(const status of ['INACTIVE','INCOMPLETE','NOT_VALID','NOT_SEALED']) expect(statusTone(status)).not.toBe('green');
  expect(statusTone('INVALID')).toBe('red');
 });
 it('recognizes mixed-case pending and valid results',()=>{
  expect(statusTone('Unanchored')).toBe('amber');
  expect(statusTone('PARTIAL')).toBe('amber');
  expect(statusTone('Valid')).toBe('green');
 });
});

describe('severity and status coverage',()=>{
 it('orders severity labels from informational to critical',()=>{
  expect(severityLabel(1)).toBe('Informational');expect(severityLabel(2)).toBe('Low');expect(severityLabel(5)).toBe('Critical');expect(severityLabel(9)).toBe('Unknown');
 });
 it('gives open work items a visible tone',()=>{
  for(const s of ['NEW','PROPOSED','NEEDS_REVIEW','INVESTIGATING']) expect(statusTone(s)).toBe('amber');
  expect(statusTone('ACKNOWLEDGED')).toBe('blue');expect(statusTone('Needs review')).toBe('amber');
 });
 it('reads nested fields without throwing',()=>{
  expect(pick({a:{b:[1,2]}},'a','b',1)).toBe(2);expect(pick(null,'a')).toBeUndefined();expect(asArray(undefined)).toEqual([]);
 });
 it('prefers the server online flag',()=>{
  expect(isOnline({online:true,state:'ACTIVE'})).toBe(true);expect(isOnline({online:true,state:'REVOKED'})).toBe(false);expect(isOnline({state:'ACTIVE',last_heartbeat:null})).toBe(false);
 });
});

describe('cancelled workspace requests',()=>{
 afterEach(()=>vi.unstubAllGlobals());
 it('passes cancellation to fetch and preserves the abort error',async()=>{
  const controller=new AbortController();
  const fetchMock=vi.fn((_url:string,options:RequestInit)=>new Promise((_resolve,reject)=>{
   options.signal?.addEventListener('abort',()=>reject(new DOMException('Request cancelled','AbortError')),{once:true});
  }));
  vi.stubGlobal('fetch',fetchMock);
  const request=api('/cases/first','GET',undefined,controller.signal);
  const rejected=expect(request).rejects.toMatchObject({name:'AbortError'});
  controller.abort();
  await rejected;
  expect(fetchMock).toHaveBeenCalledWith('/api/v1/cases/first',expect.objectContaining({signal:controller.signal,credentials:'same-origin'}));
 });
});

it('maps Pakistan midnight and milliseconds to the correct UTC day',()=>{const instant='2026-12-10T19:01:54.017Z';expect(pakistanTime(instant)).toBe('2026-12-11 00:01:54.017 PKT');expect(pakistanInputValue(instant)).toBe('2026-12-11T00:01');expect(pakistanInputToUtc('2026-12-11T00:01')).toBe('2026-12-10T19:01:00.000Z');});

describe('response integrity',()=>{
 afterEach(()=>{vi.unstubAllGlobals();vi.useRealTimers()});
 it('rejects unreadable success bodies',async()=>{
  vi.stubGlobal('fetch',async()=>new Response('<html>',{status:200}));
  await expect(api('/jobs')).rejects.toMatchObject({code:'INVALID_RESPONSE'});
 });
 it('retains request IDs when an upstream failure contains no JSON',async()=>{
  vi.stubGlobal('fetch',async()=>new Response('',{status:502,headers:{'X-Request-ID':'trace-42'}}));
  await expect(api('/jobs')).rejects.toMatchObject({status:502,requestId:'trace-42'});
 });
 it('reports cancellation during body reading',async()=>{
  vi.stubGlobal('fetch',async()=>({ok:true,status:200,headers:new Headers(),json:async()=>{throw new DOMException('gone','AbortError')}}));
  await expect(api('/jobs')).rejects.toMatchObject({name:'AbortError'});
 });
 it('rejects future and expired heartbeats',()=>{
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-01-01T12:00:00Z'));
  const active=(offset:number)=>isOnline({state:'ACTIVE',last_heartbeat:new Date(Date.now()-offset).toISOString()});
  expect(active(-1)).toBe(false);
  expect(active(89999)).toBe(true);
  expect(active(90000)).toBe(false);
 });
});
