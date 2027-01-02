import { execFileSync } from 'node:child_process';
import { invariant, sha } from './validation.mjs';

// The workflow_run context points at the default branch, not necessarily the
// validated commit. On a retry after main advances, locate the first-parent
// commit that actually introduced this version instead of releasing later code.
export function versionCommit(version, git = args => execFileSync('git', args, { encoding: 'utf8' }).trim()) {
  for (const commit of git(['log', '--first-parent', '--format=%H', '--', 'package.json']).split('\n')) {
    invariant(sha.test(commit), 'Invalid version history commit');
    const current = JSON.parse(git(['show', `${commit}:package.json`]));
    if (current.version !== version) continue;
    let previous;
    try {
      previous = JSON.parse(git(['show', `${commit}^1:package.json`]));
    } catch {
      // An initial version may have introduced package.json itself. Do not
      // guess a release source from an incomplete or shallow history.
      throw new Error('Cannot verify the version commit parent');
    }
    if (previous.version !== version) return commit;
  }
  throw new Error(`Cannot locate the commit introducing ${version}`);
}

