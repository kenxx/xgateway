import { ApiError, OperationFailure } from './client';

export function operationHref(id?: string | null) {
  return id ? '#/operations?' + new URLSearchParams({ id }).toString() : '#/operations';
}

export function errorOperationId(error: unknown) {
  if (error instanceof OperationFailure) return error.operation.id;
  if (!(error instanceof ApiError) || !error.details || typeof error.details !== 'object' ||
    !('operation_id' in error.details)) return undefined;
  return typeof error.details.operation_id === 'string' ? error.details.operation_id : undefined;
}
