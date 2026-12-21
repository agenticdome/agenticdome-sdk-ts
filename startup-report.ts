import packageMetadata from './package.json';
import { randomUUID, sign } from 'node:crypto';
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs';
import { join } from 'node:path';

type Surface = 'input' | 'model_call' | 'tool_call' | 'tool_result' | 'handoff' | 'retrieval' | 'output';
export type Hook = {
  framework: string; entry_point: string; package?: string; version?: string; reason?: string; surface?: Surface
};
type StartupReport = { launch_id: string; started_at: number; observed_at: number;
  hooked: Hook[]; skipped: Hook[]; not_found: Hook[]; disabled: Hook[]; not_available: Hook[];
  observe_queue?: { sent: number; dropped: number; failed: number } };
type Claim = string | number | Claim[] | { [key: string]: Claim };
type FetchResponse = Awaited<ReturnType<typeof fetch>> & {
  body?: { cancel: () => Promise<void> | void } | null;
};

const maxBytes = 16_384;

function privateFile(file: string, checkPermissions = true): string {
  const flags = constants.O_RDONLY | constants.O_NONBLOCK | (checkPermissions ? constants.O_NOFOLLOW : 0);
  const fd = openSync(file, flags);
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.size > maxBytes ||
      (checkPermissions && process.getuid && (info.uid !== process.getuid() || info.mode & 0o077))) {
      throw new Error('Expected a private attestation file');
    }
    const buffer = Buffer.alloc(info.size);
    const length = readSync(fd, buffer);
    return buffer.toString('utf8', 0, length);
  } finally {
    closeSync(fd);
  }
}

function connection() {
  let { AGENTICDOME_CONTROL_PLANE_URL: portal, AGENTICDOME_TENANT_ID: tenant, AGENTICDOME_WORKLOAD_UUID: workload } = process.env;
  const keyPath = process.env.AGENTICDOME_ATTESTATION_KEY_PATH;
  const directory = join(process.cwd(), '.agenticdome');
  if (!(portal && tenant && workload && keyPath)) {
    const state = JSON.parse(privateFile(join(directory, 'connect-session.json')));
    if (state.schema !== 'agenticdome.connect-state.v1' || (portal && portal.replace(/\/$/, '') !== state.portal) ||
      (tenant && tenant !== state.tenant_id) || (workload && workload !== state.workload_uuid)) return;
    ({ portal, tenant_id: tenant, workload_uuid: workload } = state);
  }
  if (!portal || typeof tenant !== 'string' || !tenant || typeof workload !== 'string' ||
    !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(workload)) return;
  const url = new URL(portal);
  const loopback = ['127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.username || url.password || url.search || url.hash || (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback))) return;
  const key = privateFile(keyPath || join(directory, 'attestation-private.pem'), !keyPath);
  return { portal: url.href.replace(/\/+$/, ''), tenant, workload: workload.toLowerCase(), key };
}

function ordered(value: Claim): Claim {
  if (Array.isArray(value)) return value.map(ordered);
  if (typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, ordered(value[key])]));
  }
  return value;
}

function metadata(hook: Hook): { [key: string]: Claim } {
  const row = { framework: hook.framework, entry_point: hook.entry_point } as { [key: string]: Claim };
  if (hook.package && /^[A-Za-z0-9@._/-]{1,128}$/.test(hook.package)) row.package = hook.package;
  if (hook.reason) row.reason = /^[a-z_]{1,64}$/.test(hook.reason) ? hook.reason : 'surface_unavailable';
  if (hook.version && /^[0-9][0-9A-Za-z.!+_-]{0,63}$/.test(hook.version)) row.version = hook.version;
  if (hook.surface) row.surface = hook.surface;
  return row;
}

export async function sendStartupReport(report: StartupReport): Promise<void> {
  const env = process.env;
  if ((env.AGENTICDOME_MODE || 'live').trim().toLowerCase() !== 'live' ||
    ['false', '0', 'off', 'no'].includes((env.AGENTICDOME_EVIDENCE_ENABLED || '').trim().toLowerCase())) return;
  try {
    const target = connection();
    if (!target) return;
    const claims = {
      schema: 'agenticdome.startup-hook-report.v1', sdk: 'typescript', sdk_version: packageMetadata.version, tenant_id: target.tenant,
      workload_uuid: target.workload, launch_id: report.launch_id, worker_id: randomUUID().replace(/-/g, ''),
      started_at_ms: Math.floor(report.started_at * 1000), observed_at_ms: Math.floor(report.observed_at * 1000),
      hooked: report.hooked.map(metadata), skipped: report.skipped.map(metadata), not_found: report.not_found.map(metadata),
      disabled: report.disabled.map(metadata), not_available: report.not_available.map(metadata),
      observe_queue: {
        sent: Number(report.observe_queue?.sent || 0),
        dropped: Number(report.observe_queue?.dropped || 0),
        failed: Number(report.observe_queue?.failed || 0),
      },
    };
    const signature = sign('sha256', Buffer.from(JSON.stringify(ordered(claims))), target.key).toString('base64');
    const payload = JSON.stringify({ ...claims, signature });
    if (Buffer.byteLength(payload) > maxBytes) return;
    const response = await fetch(`${target.portal}/api/agentguard/runtime/startup-hook-report`, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(2000),
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: payload,
    }) as unknown as FetchResponse;
    await response.body?.cancel();
  } catch {
    // The local hook report remains available after a delivery failure.
  }
}
