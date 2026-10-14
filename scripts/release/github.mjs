import { invariant, sha } from './metadata.mjs';

export function apiContext() {
  const repository = process.env.GITHUB_REPOSITORY;
  invariant(/^[\w.-]+\/[\w.-]+$/.test(repository ?? ''), 'GITHUB_REPOSITORY is required');
  const token = process.env.GITHUB_TOKEN;
  invariant(token, 'GITHUB_TOKEN is required');
  const api = process.env.GITHUB_API_URL || 'https://api.github.com';
  return { repository, token, api };
}

export async function request(resource, { method = 'GET', body, optional = false } = {}) {
  const { repository, token, api } = apiContext();
  const response = await fetch(`${api}/repos/${repository}/${resource}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(60_000),
  });
  if (optional && response.status === 404) return null;
  invariant(response.ok, `GitHub ${method} ${resource} failed (${response.status})`);
  return response.status === 204 ? null : response.json();
}

export async function tagCommit(tag) {
  const ref = await request(`git/ref/tags/${encodeURIComponent(tag)}`, { optional: true });
  if (!ref) return null;
  let object = ref.object;
  for (let depth = 0; object.type === 'tag' && depth < 5; depth++) {
    object = (await request(`git/tags/${object.sha}`)).object;
  }
  invariant(object.type === 'commit' && sha.test(object.sha), 'Release tag must resolve to an immutable commit');
  return object.sha;
}
