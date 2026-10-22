import schemas from './contract.json';
import { ApiError } from './client';
import type { Page } from './contractTypes';

type Schema = {
  $ref?: string;
  type?: string;
  enum?: unknown[];
  anyOf?: Schema[];
  pattern?: string;
  format?: string;
  minimum?: number;
  maximum?: number;
  required?: string[];
  properties?: Record<string, Schema>;
  items?: Schema;
  additionalProperties?: boolean;
};

/** The small JSON Schema subset shared with OpenAPI and the generated wire types. */
export function conforms(value: unknown, schema: Schema): boolean {
  if (schema.$ref) return conforms(value, (schemas as Record<string, Schema>)[schema.$ref.split('/').at(-1)!]);
  if (schema.anyOf) return schema.anyOf.some((variant) => conforms(value, variant));
  if (schema.enum && !schema.enum.includes(value)) return false;
  switch (schema.type) {
    case 'null': return value === null;
    case 'boolean': return typeof value === 'boolean';
    case 'string': return typeof value === 'string'
      && (!schema.pattern || new RegExp(schema.pattern).test(value))
      && (schema.format !== 'date-time' || Number.isFinite(Date.parse(value)));
    case 'integer':
    case 'number': return typeof value === 'number' && Number.isFinite(value)
      && (schema.type !== 'integer' || Number.isInteger(value))
      && (schema.minimum === undefined || value >= schema.minimum)
      && (schema.maximum === undefined || value <= schema.maximum);
    case 'array': return Array.isArray(value) && value.every((item) => conforms(item, schema.items ?? {}));
    case 'object': {
      if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
      const object = value as Record<string, unknown>;
      return (schema.required ?? []).every((key) => Object.hasOwn(object, key))
        && (schema.additionalProperties !== false || Object.keys(object).every((key) => Object.hasOwn(schema.properties ?? {}, key)))
        && Object.entries(schema.properties ?? {}).every(([key, child]) => !Object.hasOwn(object, key) || conforms(object[key], child));
    }
    default: return true;
  }
}

export function pageValue<T>(value: unknown, path: string): Page<T> {
  let valid = conforms(value, schemas.PageEnvelope);
  if (valid) {
    const items = (value as Page<unknown>).items;
    if (path === '/dns/cache') valid = items.every((item) => conforms(item, schemas.DnsCache));
    if (path === '/rules') valid = items.every((item) => !!item && typeof item === 'object'
      && 'counters' in item && conforms(item.counters, schemas.RuleCounters));
  }
  if (!valid) throw new ApiError({
    code: 'invalid_response',
    message: 'API 返回的列表快照不符合契约，请确认 daemon 与管理面板版本。',
  }, 200);
  return value as Page<T>;
}

export function trafficValue(value: unknown): void {
  if (!conforms(value, schemas.Traffic)) throw new ApiError({
    code: 'invalid_response',
    message: 'API 返回的流量统计不符合契约，请确认 daemon 与管理面板版本。',
  }, 200);
}
