/** Serialize refreshes for one query identity. At most one follow-up is queued. */
export function refreshQueue(run: () => Promise<void>) {
  let running = false;
  let dirty = false;
  let stopped = false;
  const refresh = async (): Promise<void> => {
    if (stopped) return;
    if (running) { dirty = true; return; }
    running = true;
    try {
      do {
        dirty = false;
        await run();
      } while (dirty && !stopped);
    } finally {
      running = false;
    }
  };
  return { refresh, stop: () => { stopped = true; dirty = false; } };
}
