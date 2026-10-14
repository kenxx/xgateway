import { createHash } from 'node:crypto';
import { appendFile, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import TOML from '@iarna/toml';

const crates = ['xgateway', 'xgateway-common', 'xgateway-ebpf'];
const targets = ['x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu'];
const semver = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$/;
const sha = /^[a-f0-9]{40}$/;

function invariant(value, message) {
  if (!value) throw new Error(message);
}

async function metadata() {
  const pkg = JSON.parse(await readFile('package.json', 'utf8'));
  invariant(pkg.name === 'xgateway' && pkg.private === true && semver.test(pkg.version), 'Invalid private release package');
  const cargoText = await readFile('Cargo.toml', 'utf8');
  const lockText = await readFile('Cargo.lock', 'utf8');
  const cargo = TOML.parse(cargoText);
  const lock = TOML.parse(lockText);
  const oldVersion = cargo.workspace.package.version;
  invariant(semver.test(oldVersion), 'Invalid Cargo workspace version');
  for (const name of crates) {
    const entries = lock.package.filter(entry => entry.name === name && !entry.source);
    invariant(entries.length === 1 && entries[0].version === oldVersion, `Cargo.lock is out of sync for ${name}`);
  }
  return { pkg, cargoText, lockText, oldVersion };
}

async function sync() {
  const { pkg, cargoText, lockText, oldVersion } = await metadata();
  const workspace = cargoText.match(/^\[workspace\.package\][\s\S]*?(?=^\[|$(?![\s\S]))/m);
  invariant(workspace && /^version\s*=\s*"[^"\n]+"\s*$/m.test(workspace[0]), 'Missing workspace package version');
  const section = workspace[0].replace(/^version\s*=\s*"[^"\n]+"\s*$/m, `version = "${pkg.version}"`);
  const nextCargo = cargoText.replace(workspace[0], section);
  let replaced = 0;
  const nextLock = lockText.replace(/(\[\[package\]\]\nname = "(xgateway|xgateway-common|xgateway-ebpf)"\nversion = ")[^"]+("\n)/g,
    (_, before, name, after) => { replaced++; return `${before}${pkg.version}${after}`; });
  invariant(replaced === crates.length, 'Unexpected Cargo.lock layout; refusing a partial version update');
  const npmLock = JSON.parse(await readFile('package-lock.json', 'utf8'));
  invariant(npmLock.name === pkg.name && npmLock.packages?.['']?.name === pkg.name, 'Unexpected npm lockfile');
  npmLock.version = pkg.version;
  npmLock.packages[''].version = pkg.version;
  // Parse the new TOML before touching the workspace.
  TOML.parse(nextCargo);
  TOML.parse(nextLock);
  await writeFile('Cargo.toml', nextCargo);
  await writeFile('Cargo.lock', nextLock);
  await writeFile('package-lock.json', `${JSON.stringify(npmLock, null, 2)}\n`);
  console.log(`Synchronized Rust workspace ${oldVersion} -> ${pkg.version}`);
}

function apiContext() {
  const repository = process.env.GITHUB_REPOSITORY;
  invariant(/^[\w.-]+\/[\w.-]+$/.test(repository ?? ''), 'GITHUB_REPOSITORY is required');
  const token = process.env.GITHUB_TOKEN;
  invariant(token, 'GITHUB_TOKEN is required');
  const api = process.env.GITHUB_API_URL || 'https://api.github.com';
  return { repository, token, api };
}

async function request(resource, { method = 'GET', body, optional = false } = {}) {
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

async function tagCommit(tag) {
  const ref = await request(`git/ref/tags/${encodeURIComponent(tag)}`, { optional: true });
  if (!ref) return null;
  let object = ref.object;
  for (let depth = 0; object.type === 'tag' && depth < 5; depth++) {
    object = (await request(`git/tags/${object.sha}`)).object;
  }
  invariant(object.type === 'commit' && sha.test(object.sha), 'Release tag must resolve to an immutable commit');
  return object.sha;
}

async function outputs(values) {
  if (process.env.GITHUB_OUTPUT) {
    await appendFile(process.env.GITHUB_OUTPUT, Object.entries(values).map(([key, value]) => `${key}=${value}\n`).join(''));
  }
  console.log(JSON.stringify(values));
}

async function plan() {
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

function digest(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

async function verifyAsset(asset, expected) {
  invariant(asset.state === 'uploaded' && asset.size === expected.bytes.length, `Incomplete release asset ${asset.name}`);
  if (asset.digest) {
    invariant(asset.digest === `sha256:${expected.hash}`, `Release asset checksum mismatch: ${asset.name}`);
    return;
  }
  // Older API responses may omit digest. Verify the uploaded bytes instead.
  const { repository, api, token } = apiContext();
  const response = await fetch(`${api}/repos/${repository}/releases/assets/${asset.id}`, {
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/octet-stream', 'X-GitHub-Api-Version': '2022-11-28' },
    signal: AbortSignal.timeout(120_000),
  });
  invariant(response.ok && digest(Buffer.from(await response.arrayBuffer())) === expected.hash, `Cannot verify uploaded asset ${asset.name}`);
}

async function waitForCore(source) {
  // The human merge of the version PR triggers the existing push CI. Wait for
  // that exact commit; creating a tag with GITHUB_TOKEN does not start more CI.
  const { baseBranch } = JSON.parse(await readFile('.changeset/config.json', 'utf8'));
  invariant(typeof baseBranch === 'string' && baseBranch.length > 0, 'Missing Changesets release branch');
  const deadline = Date.now() + 30 * 60_000;
  while (Date.now() < deadline) {
    const result = await request(`actions/runs?head_sha=${source}&event=push&branch=${encodeURIComponent(baseBranch)}&per_page=100`);
    const run = result.workflow_runs.find(item => item.path === '.github/workflows/ci.yml'
      && item.head_sha === source && item.head_branch === baseBranch && item.event === 'push');
    if (run?.status === 'completed') {
      invariant(run.conclusion === 'success', `Core CI did not pass: ${run.html_url}`);
      console.log(`Core CI passed: ${run.html_url}`);
      return;
    }
    console.log('Waiting for core CI on the release commit');
    await new Promise(resolve => setTimeout(resolve, 15_000));
  }
  throw new Error('Core CI is missing or did not finish within 30 minutes; no release was published');
}

async function publish() {
  const version = process.env.RELEASE_VERSION;
  const tag = process.env.RELEASE_TAG;
  const source = process.env.RELEASE_SOURCE_SHA;
  invariant(semver.test(version ?? '') && tag === `v${version}` && sha.test(source ?? ''), 'Invalid release plan');
  const { pkg, oldVersion } = await metadata();
  invariant(pkg.version === oldVersion, 'Publisher Cargo version is out of sync');
  invariant(pkg.version === version, 'Publisher source version does not match the release plan');
  await waitForCore(source);
  const changelog = await readFile('CHANGELOG.md', 'utf8');
  const section = changelog.split(`## ${version}\n`)[1]?.split('\n## ')[0]?.trim();
  invariant(section, 'The release has no Changesets changelog entry');
  const files = new Map();
  const sums = [];
  for (const target of targets) {
    const filename = `xgateway-${tag}-${target}.tar.gz`;
    const bytes = await readFile(path.join('dist', filename));
    const hash = digest(bytes);
    const checksum = await readFile(path.join('dist', `${filename}.sha256`));
    invariant(checksum.toString().trim() === `${hash}  ${filename}`, `Build artifact checksum mismatch: ${filename}`);
    files.set(filename, { bytes, hash });
    files.set(`${filename}.sha256`, { bytes: checksum, hash: digest(checksum) });
    sums.push(`${hash}  ${filename}\n`);
  }
  const sumsBytes = Buffer.from(sums.sort().join(''));
  files.set('SHA256SUMS', { bytes: sumsBytes, hash: digest(sumsBytes) });
  await writeFile('dist/SHA256SUMS', sumsBytes);
  let release = await request(`releases/tags/${encodeURIComponent(tag)}`, { optional: true });
  if (release && !release.draft) {
    console.log(`${tag} is already public; leaving its assets unchanged`);
    return;
  }
  const existing = await tagCommit(tag);
  invariant(!existing || existing === source, 'Refusing to move an existing release tag');
  if (release && !existing) invariant(release.target_commitish === source, 'Cannot prove the draft release source');
  if (!existing) await request('git/refs', { method: 'POST', body: { ref: `refs/tags/${tag}`, sha: source } });
  if (!release) release = await request('releases', { method: 'POST', body: {
    tag_name: tag, target_commitish: source, name: tag, body: section,
    draft: true, prerelease: version.includes('-'),
  } });
  const { token } = apiContext();
  const upload = new URL(release.upload_url.replace(/\{.*\}$/, ''));
  invariant(upload.protocol === 'https:' && upload.hostname === 'uploads.github.com', 'Unexpected GitHub asset upload host');
  for (const [name, file] of files) {
    const previous = release.assets.find(asset => asset.name === name);
    if (previous && previous.size === file.bytes.length && previous.digest === `sha256:${file.hash}`) continue;
    if (previous) await request(`releases/assets/${previous.id}`, { method: 'DELETE' });
    const url = new URL(upload);
    url.searchParams.set('name', name);
    const response = await fetch(url, {
      method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': name.endsWith('.gz') ? 'application/gzip' : 'text/plain', 'Content-Length': String(file.bytes.length) },
      body: file.bytes, signal: AbortSignal.timeout(300_000),
    });
    invariant(response.ok, `Uploading ${name} failed (${response.status}); release remains a draft`);
    await verifyAsset(await response.json(), file);
  }
  // Do not expose a release until both architectures and all checksums are verified.
  const assets = await request(`releases/${release.id}/assets?per_page=100`);
  for (const [name, file] of files) {
    const asset = assets.find(item => item.name === name);
    invariant(asset, `Missing release asset ${name}`);
    await verifyAsset(asset, file);
  }
  release = await request(`releases/${release.id}`, { method: 'PATCH', body: { draft: false } });
  console.log(`Published ${release.html_url}`);
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, `### Release published\n\n[${tag}](${release.html_url}) — Linux amd64 and arm64 binaries, eBPF, and SHA256 checksums.\n`);
}

try {
  const command = process.argv[2];
  if (command === 'sync') await sync();
  else if (command === 'plan') await plan();
  else if (command === 'publish') await publish();
  else throw new Error('Usage: node scripts/release.mjs sync|plan|publish');
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
