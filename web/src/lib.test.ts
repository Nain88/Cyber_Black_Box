import {describe,it,expect,vi,afterEach} from 'vitest';
import {pakistanInput,toUtcIso,api,short,bytes,utc,routeQuery,parseJson,caseLabel,statusTone,severityLabel,pick,asArray,isOnline,isImport,isLiveEndpoint} from './lib';
describe('evidence display helpers',()=>{
 it('round trips a Pakistan midnight boundary without changing the instant',()=>{
   expect(pakistanInput('2026-12-14T19:05:00Z')).toBe('2026-12-15T00:05');
   expect(toUtcIso('2026-12-15T00:05')).toBe('2026-12-14T19:05:00.000Z');
   expect(utc('2026-12-15T00:05:00+05:00')).toBe('2026-12-15 00:05:00 UTC+05:00');
 });
 it('distinguishes cases with the same title and version',()=>{const first={id:'case-one',title:'Failed login',version:7,created_at:'2026-11-14T10:00:00Z'};const second={...first,id:'case-two'};expect(caseLabel(first)).not.toBe(caseLabel(second));expect(caseLabel(first)).toContain('case-one');expect(caseLabel(first)).toContain('UTC');});
 it('does not confuse missing values with zero measurements',()=>{expect(bytes(null)).toBe('Unknown');expect(bytes(0)).toBe('0 B');expect(utc(null)).toBe('Unknown');expect(utc('invalid')).toBe('Unknown');});
 it('retains timezone information and safe filter encoding',()=>{expect(utc('2026-10-29T00:00:00Z')).toContain('UTC');expect(routeQuery('/evidence',{q:'a&b',source:''})).toBe('/evidence?q=a%26b');});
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

it('uses explicit import metadata rather than an endpoint name',()=>{
  const active={state:'ACTIVE'};
  expect(isLiveEndpoint({...active,name:'Offline import: workstation'})).toBe(true);
  expect(isImport({health:{kind:'offline-import'}})).toBe(true);
  expect(isLiveEndpoint({...active,offline_import:true})).toBe(false);
  expect(isLiveEndpoint({state:'REVOKED'})).toBe(false);
});

it('distinguishes a zero sequence from a missing ID',()=>{
 expect(short(0)).toBe('0');
 expect(short('')).toBe('—');
 expect(short(null)).toBe('—');
});

it('rejects blank, negative and non-scalar storage sizes',()=>{
 for(const size of [' ', -1, false, []]) expect(bytes(size)).toBe('Unknown');
 expect(bytes('1024')).toBe('1.0 KiB');
});

it('shows an empty input for an unparseable source time',()=>{
 expect(pakistanInput('missing')).toBe('');
 expect(pakistanInput('')).toBe('');
});

it('handles an instant outside the displayable range after adding the PKT offset',()=>{
 expect(utc(8640000000000)).toBe('Unknown');
});

it('rejects future heartbeats and expires the fallback at exactly 90 seconds',()=>{
 const clock=vi.spyOn(Date,'now').mockReturnValue(100000);
 try {
  const online=(t:number)=>isOnline({state:'ACTIVE',last_heartbeat:new Date(t).toISOString()});
  expect(online(100001)).toBe(false);
  expect(online(10001)).toBe(true);
  expect(online(10000)).toBe(false);
 } finally {clock.mockRestore()}
});

it('does not turn booleans or arrays into severity levels',()=>{
 expect(severityLabel(true)).toBe('Unknown');
 expect(severityLabel([5])).toBe('Unknown');
 expect(severityLabel('5')).toBe('Critical');
});

it('ignores inherited keys in structured evidence',()=>{
 expect(pick({},'constructor')).toBeUndefined();
 expect(pick({constructor:'recorded'},'constructor')).toBe('recorded');
});

it('propagates an aborted response body rather than showing empty results',async()=>{
 const abort=new DOMException('cancelled','AbortError');
 vi.stubGlobal('fetch',vi.fn().mockResolvedValue({ok:true,json:async()=>{throw abort}}));
 try {await expect(api('/overview')).rejects.toBe(abort)}
 finally {vi.unstubAllGlobals()}
});

it('retains HTTP metadata when a failed request returns JSON null',async()=>{
 vi.stubGlobal('fetch',vi.fn().mockResolvedValue(new Response('null',{status:503,headers:{'X-Request-ID':'demo'}})));
 try {await expect(api('/overview')).rejects.toMatchObject({status:503,requestId:'demo'})}
 finally {vi.unstubAllGlobals()}
});
