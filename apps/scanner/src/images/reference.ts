// An image reference as the inventory records it (package `[registry/]name`, version
// `[tag][@digest]`), normalised the way Docker resolves a name.

export interface ImageRef {
  /** The registry host: `docker.io` for Docker Hub. */
  registry: string;
  /** The repository on that registry, such as `library/node` or `grafana/k6`. */
  repository: string;
  tag: string | null;
  digest: string | null;
  /** `registry/repository[:tag][@digest]`, the reference written out whole. */
  canonical: string;
}

const DIGEST = /^sha256:[0-9a-f]{64}$/;
const COMPONENT = /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$/;
const TAG = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;
const HOST = /^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$/;

export function imageRefOf(name: string, version: string): ImageRef | undefined {
  if (name.length === 0 || name.length > 255 || name.includes('$')) return undefined;
  const at = version.indexOf('@');
  const tag = (at >= 0 ? version.slice(0, at) : version) || null;
  const digest = at >= 0 ? version.slice(at + 1) : null;
  if (tag !== null && !TAG.test(tag)) return undefined;
  if (digest !== null && !DIGEST.test(digest)) return undefined;
  if (tag === null && digest === null) return undefined;
  const parts = name.split('/');
  const first = parts[0] ?? '';
  const hasHost =
    parts.length > 1 && (first.includes('.') || first.includes(':') || first === 'localhost');
  let registry = hasHost ? first.toLowerCase() : 'docker.io';
  if (registry === 'index.docker.io' || registry === 'registry-1.docker.io') registry = 'docker.io';
  if (!HOST.test(registry)) return undefined;
  const path = hasHost ? parts.slice(1) : parts;
  if (path.length === 0 || !path.every((part) => COMPONENT.test(part))) return undefined;
  const repository =
    registry === 'docker.io' && path.length === 1 ? `library/${path[0] ?? ''}` : path.join('/');
  const canonical = `${registry}/${repository}${tag === null ? '' : `:${tag}`}${digest === null ? '' : `@${digest}`}`;
  return { registry, repository, tag, digest, canonical };
}
