import { createHash, randomUUID } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, realpathSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join } from 'node:path';

const maxReports = 128;
const maxBytes = 16 * 1024;
const fileNames = /^(?:[0-9]+|ts-[0-9]+-[0-9]+)\.json$/;

export function hookLaunchDetails(env = process.env) {
  const id = env.AGENTICDOME_HOOK_LAUNCH || '';
  const start = Number(env.AGENTICDOME_HOOK_STARTED_AT || '');
  if (/^[a-f0-9]{32}$/.test(id) && start > 0 && start <= Date.now() / 1000) {
    return { launch_id: id, started_at: start };
  }
  return { launch_id: randomUUID().replaceAll('-', ''), started_at: Date.now() / 1000 };
}

function workloadDirectory(create = false) {
  const key = process.env.AGENTICDOME_HOOK_WORKLOAD || '';
  const workload = /^[a-f0-9]{64}$/.test(key) ? key : createHash('sha256').update(realpathSync(process.cwd())).digest('hex');
  const configured = process.env.XDG_CACHE_HOME || '';
  const cache = isAbsolute(configured) ? configured : join(homedir(), '.cache');
  const directory = join(cache, 'agenticdome', 'hooks', workload);
  if (create) mkdirSync(directory, { recursive: true, mode: 0o700 });
  const info = lstatSync(directory);
  if (!info.isDirectory() || (process.getuid && (info.uid !== process.getuid() || info.mode & 0o077))) {
    throw new Error('Hook report cache is not private');
  }
  return directory;
}

function files(directory) {
  return readdirSync(directory).filter(name => fileNames.test(name)).flatMap(name => {
    const path = join(directory, name);
    try {
      const info = lstatSync(path);
      return info.isFile() ? [{ name, path, mtime: info.mtimeMs }] : [];
    } catch {
      return [];
    }
  }).sort((a, b) => b.mtime - a.mtime);
}

export function saveHookReport(report) {
  let temporary;
  try {
    const directory = workloadDirectory(true);
    temporary = join(directory, `.${randomUUID()}.tmp`);
    writeFileSync(temporary, JSON.stringify(report), { flag: 'wx', mode: 0o600 });
    renameSync(temporary, join(directory, `ts-${report.pid}-${report.thread_id}.json`));
    temporary = undefined;
    for (const row of files(directory).slice(maxReports)) unlinkSync(row.path);
  } catch {
    if (temporary) {
      try { unlinkSync(temporary); } catch { /* The bounded cache is optional. */ }
    }
  }
}

export function readHookReports() {
  const workers = [];
  try {
    for (const file of files(workloadDirectory()).slice(0, maxReports)) {
      let fd;
      try {
        fd = openSync(file.path, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
        const info = fstatSync(fd);
        if (!info.isFile() || info.size > maxBytes) continue;
        const report = JSON.parse(readFileSync(fd, 'utf8'));
        const expected = report.schema === 'agenticdome.python-hooks.v1' ? `${report.pid}.json`
          : report.schema === 'agenticdome.typescript-hooks.v1' ? `ts-${report.pid}-${report.thread_id}.json` : '';
        if (file.name === expected && Number.isFinite(report.observed_at)) workers.push(report);
      } catch { /* An incomplete report is never used as evidence. */ }
      finally { if (fd !== undefined) closeSync(fd); }
    }
  } catch { /* A project that has never started has no hook reports. */ }
  return { schema: 'agenticdome.hook-status.v1', state: workers.length ? 'seen' : 'empty', workers,
    new_since_last_start: newHooks(workers) };
}

function newHooks(reports) {
  const launches = new Map();
  for (const report of reports) {
    if (typeof report.launch_id !== 'string' || !Number.isFinite(report.started_at)
      || report.started_at <= 0 || report.started_at > Date.now() / 1000) continue;
    if (!launches.has(report.launch_id)) launches.set(report.launch_id, { start: report.started_at, hooks: new Map() });
    const { hooks } = launches.get(report.launch_id);
    for (const entry of Array.isArray(report.hooked) ? report.hooked : []) {
      if (typeof entry?.framework === 'string' && typeof entry.entry_point === 'string') {
        hooks.set(JSON.stringify([entry.framework, entry.entry_point]), entry);
      }
    }
  }
  const [latest, previous] = [...launches.values()].sort((a, b) => b.start - a.start);
  if (!previous) return [];
  return [...latest.hooks.keys()].sort().filter(key => !previous.hooks.has(key)).map(key => latest.hooks.get(key));
}
