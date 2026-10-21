import { useEffect, useRef, useState } from 'react';
import { CloudDownload, FileText, Link2, RefreshCw } from 'lucide-react';
import type { Query } from '../api/types';
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  Field,
  PageHeader,
  Select,
} from '../components';
import { useGateway } from '../hooks/useGateway';
import { useCollection } from '../hooks/useQuery';
import {
  CollectionView,
  MutationStatus,
  ReadOnlyHint,
  counter,
  dateLabel,
  durationLabel,
  usableGeneration,
  useServiceMutation,
} from './ServiceUi';
import type { RuleProvider } from './serviceTypes';

const statusLabels = { ok: '有效', stale: '使用旧版本', failed: '加载失败' };

export default function ProvidersPage() {
  const { connection, client } = useGateway();
  const [filters, setFilters] = useState<Query>({ limit: 100 });
  const list = useCollection<RuleProvider>('/rule-providers', filters, {
    eventFamilies: ['provider', 'config'],
  });
  const mutation = useServiceMutation();
  const [updating, setUpdating] = useState<string>();
  const generation = usableGeneration(list.data?.meta);
  const writable = connection.role === 'admin' && generation !== undefined && !list.loading;
  const clientRef = useRef(client);
  clientRef.current = client;
  useEffect(() => {
    setUpdating(undefined);
  }, [client]);

  async function updateProvider(name?: string) {
    if (!writable || mutation.busy || generation === undefined) return;
    const origin = client;
    setUpdating(name ?? '*');
    await mutation.run(
      {
        method: 'POST',
        path: name
          ? `/rule-providers/${encodeURIComponent(name)}/update`
          : '/rule-providers/update',
        body: { expected_generation: generation },
      },
      list.refresh,
    );
    if (clientRef.current === origin) setUpdating(undefined);
  }

  return (
    <div className="space-y-3">
      <PageHeader
        eyebrow="路由策略"
        title="规则订阅"
        description="查看规则来源、加载版本和更新结果。"
        actions={
          <>
            <ReadOnlyHint />
            <Button variant="secondary" disabled={list.loading} onClick={list.refresh}>
              <RefreshCw className="size-4" />
              刷新
            </Button>
            {connection.role === 'admin' && (
              <Button disabled={!writable || mutation.busy} onClick={() => updateProvider()}>
                <CloudDownload className="size-4" />
                {updating === '*' ? '正在更新全部' : '更新全部远程订阅'}
              </Button>
            )}
          </>
        }
      />
      <MutationStatus mutation={mutation} />
      <Card
        title="订阅来源"
        description={`本次快照共 ${counter(list.data?.total)} 项；配置代次 ${generation ?? '—'}`}
        action={
          <Field label="每页条数">
            <Select
              value={String(filters.limit)}
              onChange={(e) => setFilters({ limit: Number(e.target.value) })}
            >
              <option value="100">100 项</option>
              <option value="250">250 项</option>
              <option value="500">500 项</option>
            </Select>
          </Field>
        }
      >
        <CollectionView state={list}>
          <DataTable<RuleProvider>
            rows={list.data?.items ?? []}
            rowKey={(row) => row.name}
            empty={
              <EmptyState
                title="没有规则订阅"
                description="在网关配置文件中定义本地或远程 rule-provider。"
              />
            }
            columns={[
              {
                key: 'name',
                label: '名称 / 格式',
                render: (row) => (
                  <div>
                    <p className="font-semibold text-slate-900">{row.name}</p>
                    <p className="mt-1 text-xs text-slate-500">
                      {row.type}
                      {row.behavior ? ` · ${row.behavior}` : ''}
                    </p>
                  </div>
                ),
              },
              {
                key: 'source',
                label: '来源',
                render: (row) => (
                  <div className="max-w-xs">
                    <div className="flex items-center gap-1.5 text-xs text-slate-500">
                      {row.source.kind === 'url' ? (
                        <Link2 className="size-3.5" />
                      ) : (
                        <FileText className="size-3.5" />
                      )}
                      {row.source.kind === 'url' ? '远程订阅' : '本地文件'}
                    </div>
                    <p className="mt-2 break-all font-mono text-xs text-slate-700">
                      {row.source.url ?? row.source.path ?? '—'}
                    </p>
                    {row.source.kind === 'url' && (
                      <p className="mt-1 text-xs text-slate-400">
                        经由 {row.via ?? '—'} · 间隔 {durationLabel(row.interval_ms)}
                      </p>
                    )}
                  </div>
                ),
              },
              {
                key: 'status',
                label: '加载状态',
                render: (row) => (
                  <div>
                    <Badge
                      tone={
                        row.status === 'ok'
                          ? 'success'
                          : row.status === 'stale'
                            ? 'warning'
                            : 'danger'
                      }
                    >
                      {statusLabels[row.status as keyof typeof statusLabels] ?? row.status}
                    </Badge>
                    {row.last_error != null && (
                      <p className="mt-2 max-w-xs break-words text-xs leading-5 text-red-600">
                        {typeof row.last_error === 'string'
                          ? row.last_error
                          : JSON.stringify(row.last_error)}
                      </p>
                    )}
                  </div>
                ),
              },
              {
                key: 'entries',
                label: '内容',
                render: (row) => (
                  <div>
                    <p className="font-mono text-sm">{counter(row.entries)} 条</p>
                    <p className="mt-1 font-mono text-xs text-slate-500">
                      {counter(row.size_bytes)} 字节
                    </p>
                    {row.loaded_sha256 && (
                      <p
                        className="mt-1 font-mono text-[10px] text-slate-400"
                        title={row.loaded_sha256}
                      >
                        SHA256 {row.loaded_sha256.slice(0, 12)}…
                      </p>
                    )}
                  </div>
                ),
              },
              {
                key: 'time',
                label: '加载 / 尝试时间',
                render: (row) => (
                  <div className="text-xs">
                    <p>{dateLabel(row.loaded_at)}</p>
                    <p className="mt-1 text-slate-500">尝试 {dateLabel(row.last_attempt_at)}</p>
                    <p className="mt-1 text-slate-400">下次 {dateLabel(row.next_update_at)}</p>
                  </div>
                ),
              },
              {
                key: 'action',
                label: '操作',
                render: (row) =>
                  row.source.kind === 'url' && connection.role === 'admin' ? (
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={!writable || mutation.busy}
                      onClick={() => updateProvider(row.name)}
                    >
                      <CloudDownload className="size-3.5" />
                      {updating === row.name ? '更新中' : '更新'}
                    </Button>
                  ) : (
                    <span className="text-xs text-slate-400">
                      {row.source.kind === 'url' ? '只读' : '修改文件后校验配置'}
                    </span>
                  ),
              },
            ]}
          />
        </CollectionView>
      </Card>
      <div className="rounded-none border border-slate-200 bg-white px-3 py-2 text-sm leading-6 text-slate-500">
        更新以当前已加载配置为基准。更新全部远程订阅时，任一下载或解析失败都会保留所有原有有效版本；内容不变则保持配置代次。
      </div>
    </div>
  );
}
