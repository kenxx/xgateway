import { readFile, writeFile } from 'node:fs/promises';
import TOML from '@iarna/toml';

const crates = ['xgateway', 'xgateway-common', 'xgateway-ebpf'];
export const semver = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$/;
export const sha = /^[a-f0-9]{40}$/;

export function invariant(value, message) {
  if (!value) throw new Error(message);
}

export async function metadata() {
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

export async function sync() {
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
