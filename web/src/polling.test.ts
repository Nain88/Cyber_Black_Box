import {it, expect, afterEach, vi} from 'vitest';
import {pollWhileVisible} from './polling';

afterEach(()=>vi.useRealTimers());

it('suspends timer work in hidden tabs and reads on resume',async()=>{
 vi.useFakeTimers();
 const page=Object.assign(new EventTarget(),{hidden:true});
 const read=vi.fn(async()=>{});
 const stop=pollWhileVisible(read,1000,page);
 await vi.advanceTimersByTimeAsync(4000);
 expect(read).not.toHaveBeenCalled();
 page.hidden=false;
 page.dispatchEvent(new Event('visibilitychange'));
 await vi.advanceTimersByTimeAsync(1000);
 expect(read).toHaveBeenCalledTimes(2);
 page.hidden=true;
 page.dispatchEvent(new Event('visibilitychange'));
 expect(vi.getTimerCount()).toBe(0);
 stop();
 page.hidden=false;
 page.dispatchEvent(new Event('visibilitychange'));
 expect(read).toHaveBeenCalledTimes(2);
});

it('never overlaps slow requests, recovers on timeout and cancels on cleanup',async()=>{
 vi.useFakeTimers();
 const page=Object.assign(new EventTarget(),{hidden:false});
 const read=vi.fn((signal:AbortSignal)=>new Promise<void>(resolve=>{
  signal.addEventListener('abort',()=>resolve(),{once:true});
 }));
 const stop=pollWhileVisible(read,1000,page);
 await vi.advanceTimersByTimeAsync(44000);
 page.dispatchEvent(new Event('visibilitychange'));
 expect(read).toHaveBeenCalledTimes(1);
 await vi.advanceTimersByTimeAsync(2000);
 expect(read).toHaveBeenCalledTimes(2);
 expect(read.mock.calls[0][0].aborted).toBe(true);
 stop();
 expect(read.mock.calls[1][0].aborted).toBe(true);
 await vi.advanceTimersByTimeAsync(3000);
 expect(vi.getTimerCount()).toBe(0);
});
