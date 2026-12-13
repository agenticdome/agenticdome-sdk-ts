#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { constants } from 'node:os';
import { fileURLToPath } from 'node:url';
import { hookLaunchDetails, readHookReports } from './hook-status.mjs';

const [subcommand, ...provided] = process.argv.slice(2);
if (subcommand === 'status' && !provided.length) {
  process.stdout.write(`${JSON.stringify(readHookReports())}\n`);
  process.exitCode = 0;
} else {
  const command = provided[0] === '--' ? provided.slice(1) : provided;
  if (subcommand !== 'run' || !command.length) {
    process.stderr.write('Pass your workload command after agenticdome run --.\n');
    process.exit(2);
  }

  const preload = new URL('./dist/preload/auto.mjs', import.meta.url);
  const env = { ...process.env };
  const launch = hookLaunchDetails(env);
  env.AGENTICDOME_HOOK_LAUNCH = launch.launch_id;
  env.AGENTICDOME_HOOK_STARTED_AT = String(launch.started_at);
  if (process.allowedNodeEnvironmentFlags.has('--import') && existsSync(fileURLToPath(preload))) {
    const option = `--import=${preload.href}`;
    if (!env.NODE_OPTIONS?.includes(option)) env.NODE_OPTIONS = [env.NODE_OPTIONS, option].filter(Boolean).join(' ');
  } else {
    process.stderr.write(JSON.stringify({ schema: 'agenticdome.typescript-hooks.v1', pid: process.pid,
      hooked: [], not_found: [], skipped: [{ framework: 'mcp-ts', reason: 'preload_unavailable' }] }) + '\n');
  }

  const child = spawn(command[0], command.slice(1), { stdio: 'inherit', env });
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, () => child.kill(signal));
  child.once('error', error => {
    process.stderr.write('AgenticDome could not start the workload command.\n');
    process.exitCode = error.code === 'ENOENT' ? 127 : 126;
  });
  child.once('exit', (code, signal) => { process.exitCode = code ?? 128 + (constants.signals[signal] || 0); });
}
