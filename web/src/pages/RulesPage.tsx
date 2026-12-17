import { useState, type FormEvent } from 'react';
import { ListFilter, RefreshCw } from 'lucide-react';
import type { Query } from '../api/types';
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  Field,
  Input,
  PageHeader,
  Select,
} from '../components';
import { useCollection } from '../hooks/useQuery';
import { CollectionView, counter, targetLabel } from './ServiceUi';
import type { GatewayRule } from './serviceTypes';
import RuleMatchPreview from './RuleMatchPreview';

const counterNames = [
  ['dataplane_packets_total', '数据面 IP 包'],
  ['dataplane_l3_bytes_total', '数据面 L3 字节'],
  ['flow_observations_created_total', '新建 FLOW 观察'],
  ['dns_decisions_total', 'DNS A 记录决策'],
  ['proxy_sessions_created_total', '已创建代理会话'],
  ['proxy_sessions_closed_total', '已关闭代理会话'],
  ['proxy_sessions_open', '当前代理会话'],
  ['proxy_payload_from_client_total', '客户端发出 payload 字节'],
  ['proxy_payload_to_client_total', '交付客户端 payload 字节'],
] as const;

export default function RulesPage() {
  const [filters, setFilters] = useState<Query>({ limit: 100 });
  const [draft, setDraft] = useState({ generation: '', target: '', limit: '100' });
  const list = useCollection<GatewayRule>('/rules', filters, {
    eventFamilies: ['config', 'provider'],
  });

  function applyFilters(event: FormEvent) {
    event.preventDefault();
    setFilters({
      limit: Number(draft.limit),
      target: draft.target.trim() || undefined,
      generation: draft.generation ? Number(draft.generation) : undefined,
    });
  }

  return (
    <div className="space-y-3">
      <PageHeader
        eyebrow="路由策略"
        title="规则"
        description="按配置顺序检查路由规则，预览域名和 IP 的实际匹配过程。"
        actions={
          <Button variant="secondary" disabled={list.loading} onClick={list.refresh}>
            <RefreshCw className="size-4" />
            刷新
          </Button>
        }
      />
      <RuleMatchPreview />
      <Card
        title="有序规则"
        description={`本次快照共 ${counter(list.data?.total)} 条；规则下标从 0 开始`}
      >
        <form
          onSubmit={applyFilters}
          className="mb-3 grid items-end gap-2 sm:grid-cols-2 xl:grid-cols-4"
        >
          <Field label="配置代次">
            <Input
              type="number"
              min="0"
              max="4294967295"
              step="1"
              value={draft.generation}
              placeholder="当前配置"
              aria-describedby="rule-generation-hint"
              onChange={(e) => setDraft({ ...draft, generation: e.target.value })}
            />
          </Field>
          <Field label="目标名称">
            <Input
              value={draft.target}
              placeholder="如 proxy、DIRECT、REJECT"
              onChange={(e) => setDraft({ ...draft, target: e.target.value })}
            />
          </Field>
          <Field label="每页条数">
            <Select
              value={draft.limit}
              onChange={(e) => setDraft({ ...draft, limit: e.target.value })}
            >
              <option value="100">100 条</option>
              <option value="250">250 条</option>
              <option value="500">500 条</option>
            </Select>
          </Field>
          <Button type="submit" variant="secondary" disabled={list.loading}>
            <ListFilter className="size-4" />
            应用筛选
          </Button>
          <p id="rule-generation-hint" className="control-hint col-span-full mt-0">留空查看当前；历史代次须仍在保留期内。</p>
        </form>
        <CollectionView state={list}>
          <DataTable<GatewayRule>
            rows={list.data?.items ?? []}
            rowKey={(row) => `${row.config_generation}:${row.index}`}
            empty={<EmptyState title="没有匹配的规则" description="可调整目标或配置代次筛选。" />}
            columns={[
              {
                key: 'index',
                label: '顺序',
                render: (row) => (
                  <span className="font-mono text-xs text-slate-500">
                    {String(row.index).padStart(2, '0')}
                  </span>
                ),
              },
              {
                key: 'text',
                label: '规则',
                render: (row) => (
                  <div className="max-w-lg">
                    <p className="break-all font-mono text-xs leading-5 text-slate-800">
                      {row.text}
                    </p>
                    <p className="mt-1 text-xs text-slate-400">
                      配置代次 {row.config_generation} · {row.kind}
                    </p>
                  </div>
                ),
              },
              {
                key: 'target',
                label: '目标',
                render: (row) => <Badge tone="info">{targetLabel(row.target)}</Badge>,
              },
              {
                key: 'packets',
                label: '数据面包',
                render: (row) => (
                  <span className="font-mono text-sm">
                    {counter(row.counters.dataplane_packets_total)}
                  </span>
                ),
              },
              {
                key: 'dns',
                label: 'DNS 决策',
                render: (row) => (
                  <span className="font-mono text-sm">
                    {counter(row.counters.dns_decisions_total)}
                  </span>
                ),
              },
              {
                key: 'stats',
                label: '统计详情',
                render: (row) => (
                  <details className="min-w-40">
                    <summary className="cursor-pointer text-xs text-[#126577]">
                      查看全部指标
                    </summary>
                    <dl className="mt-3 space-y-2">
                      {counterNames.map(([key, label]) => (
                        <div key={key} className="flex justify-between gap-3 text-xs">
                          <dt className="text-slate-500">{label}</dt>
                          <dd className="font-mono">{counter(row.counters[key])}</dd>
                        </div>
                      ))}
                    </dl>
                  </details>
                ),
              },
            ]}
          />
        </CollectionView>
      </Card>
      <p className="text-xs leading-5 text-slate-400">
        “—”表示指标未知或无法归属。数据面 L3 字节和代理 payload 的口径不同；计数按配置代次归属，并在
        daemon 重启后重置。
      </p>
    </div>
  );
}
