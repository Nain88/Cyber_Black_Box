import React from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {describe,it,expect} from 'vitest';
import {CopyButton,Ctx,Tabs,type Context} from './ui';

describe('shared keyboard and form controls',()=>{
 it('copying a value does not submit the surrounding form',()=>{
  const context={notify:()=>{}} as unknown as Context;
  const html=renderToStaticMarkup(<Ctx.Provider value={context}><form><CopyButton value="example"/></form></Ctx.Provider>);
  expect(html).toContain('type="button"');
  expect(html).not.toContain('type="submit"');
 });
 it('provides one keyboard tab stop for the selected tab',()=>{
  const html=renderToStaticMarkup(<Tabs items={['Evidence','Notes','Reports']} value="Notes" onChange={()=>{}}/>);
  expect(html.match(/tabindex="0"/g)).toHaveLength(1);
  expect(html.match(/tabindex="-1"/g)).toHaveLength(2);
  expect(html).toMatch(/aria-selected="true" tabindex="0"[^>]*>Notes/);
 });
});

import {State,RefreshButton} from './ui';
import {LogVolume} from './live';

it('does not show empty records for a failed query',()=>{
 const state={data:undefined,error:'Offline',loading:false,stamp:'',reload:()=>{}};
 const html=renderToStaticMarkup(<State state={state} empty>zero</State>);
 expect(html).toContain('Offline');
 expect(html).not.toContain('Nothing here yet');
 expect(html).not.toContain('zero');
});
it('keeps the refresh button independent of form submission',()=>{
 const html=renderToStaticMarkup(<RefreshButton states={[]} run={()=>{}}/>);
 expect(html).toContain('type="button"');
});
it('renders one available minute without missing labels or invalid coordinates',()=>{
 const html=renderToStaticMarkup(<LogVolume buckets={[{minute:'2026-01-01T12:00:00Z',windows:1,linux:2,other:0}]}/>);
 expect(html).toContain('17:00');
 expect(html).not.toContain('NaN');
});
