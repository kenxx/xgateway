import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiError, aborted } from '../api/client';
import type { GatewayEvent, Page, Query } from '../api/types';
import { useGateway } from './useGateway';

interface QueryOptions {
  enabled?: boolean;
  eventFamilies?: string[];
}
function queryKey(query?: Query): string {
  return JSON.stringify(
    Object.entries(query ?? {})
      .filter(([, value]) => value !== undefined && value !== null && value !== '')
      .sort(([a], [b]) => a.localeCompare(b)),
  );
}
function inferredFamily(path: string): string {
  if (path.startsWith('/groups')) return 'selection';
  if (path.startsWith('/rule-providers')) return 'provider';
  if (path.startsWith('/nodes')) return 'node';
  if (path.startsWith('/rules')) return 'config';
  if (path.startsWith('/system/host')) return 'host';
  if (path.startsWith('/flows')) return 'flow';
  if (path.startsWith('/operations')) return 'operation';
  return path.split('/')[1] ?? '';
}
function relevant(type: string, path: string, families?: string[]): boolean {
  if (['snapshot_required', 'stream.ready', 'operation.completed'].includes(type)) return true;
  // Event names do not always begin with their subscription family.
  const actualFamily =
    type === 'group.switched'
      ? 'selection'
      : type.startsWith('rule_provider.')
        ? 'provider'
        : type.split('.')[0];
  return (families ?? [inferredFamily(path), 'config']).some(
    (family) => type === family || type.startsWith(`${family}.`) || actualFamily === family,
  );
}

function useEventRefresh(
  latest: GatewayEvent | undefined,
  path: string,
  families: string[] | undefined,
  refresh: () => void,
): void {
  const pending = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (!latest || !relevant(latest.type, path, families) || pending.current !== null) return;
    // Coalesce a burst without cancelling an already relevant invalidation
    // when unrelated events arrive or a busy stream never becomes quiet.
    pending.current = setTimeout(() => {
      pending.current = null;
      refresh();
    }, 500);
  }, [latest, path, families, refresh]);
  useEffect(
    () => () => {
      if (pending.current !== null) clearTimeout(pending.current);
      pending.current = null;
    },
    [path, families, refresh],
  );
}

export function useQuery<T>(path: string, query?: Query, options: QueryOptions = {}) {
  const { client, events } = useGateway();
  const [data, setData] = useState<T>();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [revision, setRevision] = useState(0);
  const source = useRef<{ client: object; path: string; key: string } | null>(null);
  const key = queryKey(query);
  const stableQuery = useMemo(() => Object.fromEntries(JSON.parse(key)) as Query, [key]);
  const enabled = options.enabled !== false;
  const refresh = useCallback(() => setRevision((value) => value + 1), []);
  const familyKey = JSON.stringify(options.eventFamilies ?? null);
  const families = useMemo(() => JSON.parse(familyKey) as string[] | undefined, [familyKey]);
  const latest = events.at(-1);
  useEventRefresh(latest, path, families, refresh);
  useEffect(() => {
    setData(undefined);
    setError(null);
  }, [client, path, key]);
  useEffect(() => {
    if (!client || !enabled) {
      setLoading(false);
      return;
    }
    source.current = { client, path, key };
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    void client
      .get<T>(path, stableQuery, { signal: controller.signal })
      .then((value) => {
        if (!controller.signal.aborted) setData(value);
      })
      .catch((failure) => {
        if (!controller.signal.aborted && !aborted(failure)) setError(failure);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [client, enabled, path, key, stableQuery, revision]);
  const current =
    source.current !== null &&
    source.current.client === client &&
    source.current.path === path &&
    source.current.key === key;
  return {
    data: enabled && current ? data : undefined,
    loading: !!client && enabled && (!current || loading),
    error: enabled && current ? error : null,
    refresh,
  };
}

export function useCollection<T>(path: string, query?: Query, options: QueryOptions = {}) {
  const { client, events } = useGateway();
  const [data, setData] = useState<Page<T>>();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [pages, setPages] = useState<Array<Page<T>>>([]);
  const [pageIndex, setPageIndex] = useState(0);
  const [revision, setRevision] = useState(0);
  const [stale, setStale] = useState(false);
  const [snapshotExpired, setSnapshotExpired] = useState(false);
  const source = useRef<{ client: object; path: string; key: string } | null>(null);
  const key = queryKey(query);
  const stableQuery = useMemo(() => Object.fromEntries(JSON.parse(key)) as Query, [key]);
  const enabled = options.enabled !== false;
  const request = useRef<AbortController | null>(null);
  const generation = useRef(0);
  const pagesRef = useRef(pages);
  pagesRef.current = pages;
  const pageIndexRef = useRef(pageIndex);
  pageIndexRef.current = pageIndex;
  const refresh = useCallback(() => {
    setPages([]);
    setPageIndex(0);
    setRevision((value) => value + 1);
  }, []);
  const familyKey = JSON.stringify(options.eventFamilies ?? null);
  const families = useMemo(() => JSON.parse(familyKey) as string[] | undefined, [familyKey]);
  const latest = events.at(-1);

  const load = useCallback(
    async (cursor?: string, index = 0) => {
      if (!client || !enabled) {
        setLoading(false);
        return;
      }
      source.current = { client, path, key };
      request.current?.abort();
      const controller = new AbortController();
      request.current = controller;
      const ticket = ++generation.current;
      setLoading(true);
      setError(null);
      try {
        const value = await client.get<Page<T>>(
          path,
          { limit: 50, ...stableQuery, ...(cursor ? { cursor } : {}) },
          { signal: controller.signal },
        );
        if (ticket !== generation.current || controller.signal.aborted) return;
        const original = pagesRef.current[0];
        if (cursor && original && value.snapshot.id !== original.snapshot.id)
          throw new ApiError(
            { code: 'snapshot_mismatch', message: '分页快照发生变化，请重新读取第一页。' },
            410,
          );
        setData(value);
        setPageIndex(index);
        setSnapshotExpired(false);
        setStale(false);
        setPages((previous) => (cursor ? [...previous.slice(0, index), value] : [value]));
      } catch (failure) {
        if (ticket !== generation.current || controller.signal.aborted || aborted(failure)) return;
        setError(failure);
        if (failure instanceof ApiError && failure.status === 410) {
          setSnapshotExpired(true);
          setPages([]);
        }
      } finally {
        if (ticket === generation.current && !controller.signal.aborted) setLoading(false);
      }
    },
    [client, enabled, path, key, stableQuery],
  );

  useEffect(() => {
    setData(undefined);
    setPages([]);
    setPageIndex(0);
    setError(null);
    setStale(false);
    setSnapshotExpired(false);
    void load();
    return () => {
      request.current?.abort();
      generation.current++;
    };
  }, [load, revision]);
  useEffect(() => {
    if (!latest || !relevant(latest.type, path, families)) return;
    // Preserve cursor pages and avoid exhausting the server's four-snapshot quota.
    if (latest.type === 'snapshot_required') refresh();
    else setStale(true);
  }, [latest, path, families, refresh]);
  useEffect(() => {
    if (!data) return;
    const remaining = Date.parse(data.snapshot.expires_at) - Date.now();
    const timer = setTimeout(() => setSnapshotExpired(true), Math.max(0, remaining));
    return () => clearTimeout(timer);
  }, [data]);

  const next = useCallback(() => {
    if (
      !source.current ||
      source.current.client !== client ||
      source.current.path !== path ||
      source.current.key !== key ||
      !enabled
    )
      return;
    const page = pagesRef.current[pageIndexRef.current];
    if (page?.next_cursor && !loading && !snapshotExpired)
      void load(page.next_cursor, pageIndexRef.current + 1);
  }, [client, enabled, key, path, load, loading, snapshotExpired]);
  const previous = useCallback(() => {
    if (
      !source.current ||
      source.current.client !== client ||
      source.current.path !== path ||
      source.current.key !== key ||
      !enabled
    )
      return;
    const index = pageIndexRef.current - 1;
    const value = pagesRef.current[index];
    if (value && !loading) {
      setPageIndex(index);
      setData(value);
    }
  }, [client, enabled, key, path, loading]);
  const current =
    source.current !== null &&
    source.current.client === client &&
    source.current.path === path &&
    source.current.key === key;
  return {
    data: enabled && current ? data : undefined,
    loading: !!client && enabled && (!current || loading),
    error: enabled && current ? error : null,
    refresh,
    next,
    previous,
    pageIndex: current ? pageIndex : 0,
    canPrevious: !!current && pageIndex > 0 && pages.length > 1,
    snapshotExpired: !!current && snapshotExpired,
    stale: !!current && stale,
  };
}
