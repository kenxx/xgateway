export const semver = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$/;
export const sha = /^[a-f0-9]{40}$/;

export function invariant(value, message) {
  if (!value) throw new Error(message);
}

