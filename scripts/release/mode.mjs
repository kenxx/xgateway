import { appendFile, readFile } from 'node:fs/promises';
import { invariant, semver } from './validation.mjs';

export function releaseMode(status, currentVersion) {
  invariant(Array.isArray(status.changesets) && Array.isArray(status.releases), 'Invalid Changesets release status');
  const hasChangesets = status.changesets.length > 0;
  const versions = status.releases.filter(entry => entry.name === 'xgateway');
  const version = versions[0]?.newVersion ?? currentVersion;
  invariant(versions.length === status.releases.length && versions.length <= 1 && semver.test(version), 'Invalid Changesets target version');
  return { has_changesets: hasChangesets, version };
}

export async function mode(path) {
  const status = JSON.parse(await readFile(path, 'utf8'));
  const pkg = JSON.parse(await readFile('package.json', 'utf8'));
  const values = releaseMode(status, pkg.version);
  if (process.env.GITHUB_OUTPUT) {
    await appendFile(process.env.GITHUB_OUTPUT, Object.entries(values).map(([key, value]) => `${key}=${value}\n`).join(''));
  }
  console.log(JSON.stringify(values));
}
