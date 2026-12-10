import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiError, aborted } from '../api/client';
import type { Page, Query } from '../api/types';
import { useGateway } from './useGateway';
import { invalidationRevision } from '../api/invalidations';
import { refreshQueue } from './refreshQueue';
import { pageValue, trafficValue } from '../api/contract';

interface ReadOptions {
  enabled?: boolean;
  eventFamilies?: string[];
}
interface QueryOptions extends ReadOptions {
  refreshIntervalMs?: number;
  /** Keep the last read failure visible until a refresh succeeds. */
  retainRefreshError?: boolean;
  /** Keep this callback stable; changing it starts a new query identity. */
  prepareQuery?: (query: Query) => Query;
}
function queryKey(query?: Query): string {
  return JSON.stringify(
    Object.entries(query ?? {})
      .filter(([, value]) => value !== undefined && value !== null && value !== '')
      .sort(([a], [b]) => a.localeCompare(b)),
  );
}
function useEventRefresh(
  revision: string,
  refresh: () => void,
): void {
  const pending = useRef<ReturnType<typeof setTimeout> | null>(null);
  const previous = useRef(revision);
  useEffect(() => {
    if (previous.current === revision) return;
    previous.current = revision;
    if (pending.current !== null) return;
    // Coalesce a burst without cancelling an already relevant invalidation
    // when unrelated events arrive or a busy stream never becomes quiet.
    pending.current = setTimeout(() => {
      pending.current = null;
      refresh();
    }, 500);
  }, [revision, refresh]);
  useEffect(
    () => () => {
      if (pending.current !== null) clearTimeout(pending.current);
      pending.current = null;
    },
    [refresh],
  );
}

export function useQuery<T>(path: string, query?: Query, options: QueryOptions = {}) {
  const { client, invalidations } = useGateway();
  const [snapshot, setSnapshot] = useState<{ value: T; receivedAt: number }>();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const refreshRequest = useRef<() => void>(() => undefined);
  const source = useRef<{
    client: object; path: string; key: string; prepareQuery: QueryOptions['prepareQuery'];
  } | null>(null);
  const key = queryKey(query);
  const stableQuery = useMemo(() => Object.fromEntries(JSON.parse(key)) as Query, [key]);
  const enabled = options.enabled !== false;
  const { prepareQuery, refreshIntervalMs, retainRefreshError = false } = options;
  const refresh = useCallback(() => refreshRequest.current(), []);
  const familyKey = JSON.stringify(options.eventFamilies ?? null);
  const families = useMemo(() => JSON.parse(familyKey) as string[] | undefined, [familyKey]);
  const eventRevision = invalidationRevision(invalidations, path, families);
  useEventRefresh(eventRevision, refresh);
  useEffect(() => {
    setSnapshot(undefined);
    setError(null);
  }, [client, path, key, prepareQuery]);
  useEffect(() => {
    if (!client || !enabled) {
      setLoading(false);
      return;
    }
    source.current = { client, path, key, prepareQuery };
    const controller = new AbortController();
    const queue = refreshQueue(async () => {
      setLoading(true);
      if (!retainRefreshError) setError(null);
      try {
        // Rolling time bounds are captured when a queued request starts. Timer
        // ticks keep the same identity and cannot cancel a slow request.
        const parameters = prepareQuery ? prepareQuery(stableQuery) : stableQuery;
        const value = await client.get<T>(path, parameters, { signal: controller.signal });
        if (path === '/traffic') trafficValue(value);
        if (!controller.signal.aborted) {
          setSnapshot({ value, receivedAt: Date.now() });
          setError(null);
        }
      } catch (failure) {
        if (!controller.signal.aborted && !aborted(failure)) setError(failure);
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    });
    refreshRequest.current = () => { void queue.refresh(); };
    void queue.refresh();
    const timer = refreshIntervalMs && refreshIntervalMs > 0 ? setInterval(() => {
      if (typeof document === 'undefined' || document.visibilityState === 'visible')
        void queue.refresh();
    }, refreshIntervalMs) : undefined;
    return () => {
      if (timer !== undefined) clearInterval(timer);
      queue.stop();
      controller.abort();
      refreshRequest.current = () => undefined;
    };
  }, [client, enabled, path, key, stableQuery, prepareQuery, refreshIntervalMs, retainRefreshError]);
  const current =
    source.current !== null &&
    source.current.client === client &&
    source.current.path === path &&
    source.current.key === key &&
    source.current.prepareQuery === prepareQuery;
  return {
    data: enabled && current ? snapshot?.value : undefined,
    receivedAt: enabled && current ? snapshot?.receivedAt : undefined,
    loading: !!client && enabled && (!current || loading),
    error: enabled && current ? error : null,
    refresh,
  };
}

export function useCollection<T>(path: string, query?: Query, options: ReadOptions = {}) {
  const { client, invalidations } = useGateway();
  const [data, setData] = useState<Page<T>>();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [pages, setPages] = useState<Array<Page<T>>>([]);
  const [pageIndex, setPageIndex] = useState(0);
  const dirty = useRef(false);
  const loadRef = useRef<() => void>(() => undefined);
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
    if (request.current) { dirty.current = true; return; }
    // Keep the displayed page and its navigation until page one succeeds.
    loadRef.current();
  }, []);
  const familyKey = JSON.stringify(options.eventFamilies ?? null);
  const families = useMemo(() => JSON.parse(familyKey) as string[] | undefined, [familyKey]);
  const eventRevision = invalidationRevision(invalidations, path, families);
  const eventRevisionRef = useRef(eventRevision);
  eventRevisionRef.current = eventRevision;
  const consumed = useRef({ revision: eventRevision, resync: invalidations.resync });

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
      const startedRevision = eventRevisionRef.current;
      setLoading(true);
      setError(null);
      try {
        const value = pageValue<T>(await client.get<unknown>(
          path,
          { limit: 50, ...stableQuery, ...(cursor ? { cursor } : {}) },
          { signal: controller.signal },
        ), path);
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
        setStale((previous) => (cursor ? previous : false) || startedRevision !== eventRevisionRef.current);
        setPages((previous) => (cursor ? [...previous.slice(0, index), value] : [value]));
      } catch (failure) {
        if (ticket !== generation.current || controller.signal.aborted || aborted(failure)) return;
        setError(failure);
        if (failure instanceof ApiError && failure.status === 410) {
          setSnapshotExpired(true);
          setPages([]);
        }
      } finally {
        if (ticket === generation.current && !controller.signal.aborted) {
          request.current = null;
          setLoading(false);
          if (dirty.current) {
            dirty.current = false;
            refresh();
          }
        }
      }
    },
    [client, enabled, path, key, stableQuery, refresh],
  );

  loadRef.current = () => { void load(); };
  useEffect(() => {
    dirty.current = false;
    setData(undefined);
    setPages([]);
    setPageIndex(0);
    setError(null);
    setStale(false);
    setSnapshotExpired(false);
    void load();
    return () => {
      request.current?.abort();
      request.current = null;
      dirty.current = false;
      generation.current++;
    };
  }, [load]);
  useEffect(() => {
    const previous = consumed.current;
    consumed.current = { revision: eventRevision, resync: invalidations.resync };
    if (previous.revision === eventRevision) return;
    // A resync cannot be hidden by later unrelated events in the same chunk.
    if (previous.resync !== invalidations.resync) refresh();
    else setStale(true);
  }, [eventRevision, invalidations.resync, refresh]);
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
