import { appendFile, readFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { invariant, metadata, sha } from './metadata.mjs';
import { request, tagCommit } from './github.mjs';

async function outputs(values) {
  if (process.env.GITHUB_OUTPUT) {
    await appendFile(process.env.GITHUB_OUTPUT, Object.entries(values).map(([key, value]) => `${key}=${value}\n`).join(''));
  }
  console.log(JSON.stringify(values));
}

export async function plan() {
  const { pkg, oldVersion } = await metadata();
  invariant(pkg.version === oldVersion, 'Run the release version script to synchronize Cargo');
  const changelog = await readFile('CHANGELOG.md', 'utf8').catch(error => {
    if (error.code === 'ENOENT') return '';
    throw error;
  });
  const heading = `## ${pkg.version}`;
  if (!changelog.split('\n').some(line => line.trim() === heading)) {
    await outputs({ release: 'false', reason: 'No Changesets version entry yet' });
    return;
  }
  const tag = `v${pkg.version}`;
  const release = await request(`releases/tags/${encodeURIComponent(tag)}`, { optional: true });
  if (release && !release.draft) {
    await outputs({ release: 'false', reason: `${tag} already published` });
    return;
  }
  let source = await tagCommit(tag);
  if (!source && release) {
    invariant(sha.test(release.target_commitish), 'Cannot prove the source of the existing draft release');
    source = release.target_commitish;
  }
  source ||= process.env.GITHUB_SHA || execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  invariant(sha.test(source), 'Invalid release source SHA');
  await outputs({ release: 'true', version: pkg.version, tag, source_sha: source });
}
