/** Schedule a single outstanding read. Timers are dormant in background tabs. */
export function pollWhileVisible(
  read: (signal: AbortSignal) => Promise<void>,
  interval: number,
  page: Pick<Document, 'hidden' | 'addEventListener' | 'removeEventListener'> = document,
) {
  let stopped = false;
  let request: AbortController | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  async function start() {
    if (stopped || request || (interval && page.hidden)) return;
    request = new AbortController();
    const deadline = setTimeout(() => request?.abort(), 45000);
    try {
      await read(request.signal);
    } finally {
      clearTimeout(deadline);
      request = undefined;
      if (!stopped && interval && !page.hidden) timer = setTimeout(start, interval);
    }
  }
  function visibilityChanged() {
    clearTimeout(timer);
    if (!page.hidden) void start();
  }
  if (interval) page.addEventListener('visibilitychange', visibilityChanged);
  void start();
  return () => {
    stopped = true;
    clearTimeout(timer);
    request?.abort();
    if (interval) page.removeEventListener('visibilitychange', visibilityChanged);
  };
}
