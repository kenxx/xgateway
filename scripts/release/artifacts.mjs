import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { invariant } from './metadata.mjs';
import { apiContext } from './github.mjs';

const targets = [
  { target: 'x86_64-unknown-linux-gnu', debArchitecture: 'amd64' },
  { target: 'aarch64-unknown-linux-gnu', debArchitecture: 'arm64' },
];

function digest(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export async function verifyAsset(asset, expected) {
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

// Debian uses ~ for prereleases so they sort before the stable version.
export function debianVersion(version) {
  return version.replace('-', '~');
}

export async function readArtifacts(version, tag) {
  const files = new Map();
  const sums = [];
  for (const { target, debArchitecture } of targets) {
    const names = [
      `xgateway-${tag}-${target}.tar.gz`,
      `xgateway_${debianVersion(version)}_${debArchitecture}.deb`,
    ];
    for (const filename of names) {
      const bytes = await readFile(path.join('dist', filename));
      const hash = digest(bytes);
      const checksum = await readFile(path.join('dist', `${filename}.sha256`));
      invariant(checksum.toString().trim() === `${hash}  ${filename}`, `Build artifact checksum mismatch: ${filename}`);
      files.set(filename, { bytes, hash });
      files.set(`${filename}.sha256`, { bytes: checksum, hash: digest(checksum) });
      sums.push(`${hash}  ${filename}\n`);
    }
  }
  const sumsBytes = Buffer.from(sums.sort().join(''));
  files.set('SHA256SUMS', { bytes: sumsBytes, hash: digest(sumsBytes) });
  await writeFile('dist/SHA256SUMS', sumsBytes);
  return files;
}

export function contentType(name) {
  if (name.endsWith('.gz')) return 'application/gzip';
  if (name.endsWith('.deb')) return 'application/vnd.debian.binary-package';
  return 'text/plain';
}
