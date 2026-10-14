import { appendFile, readFile } from 'node:fs/promises';
import { invariant, metadata, semver, sha } from './metadata.mjs';
import { apiContext, request, tagCommit } from './github.mjs';
import { contentType, readArtifacts, verifyAsset } from './artifacts.mjs';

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

export async function publish() {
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
  const files = await readArtifacts(version, tag);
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
      method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': contentType(name), 'Content-Length': String(file.bytes.length) },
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
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, `### Release published\n\n[${tag}](${release.html_url}) — Linux amd64 and arm64 tarballs, Debian packages, eBPF, and SHA256 checksums.\n`);
}
