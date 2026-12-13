import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { threadId } from 'node:worker_threads';
import { AgenticDomeClient, AgenticDomeError, AgenticDomeHTTPError, AgenticDomeTransportError } from './index';
import { bounded } from './mcp-schema';
import { hookLaunchDetails, saveHookReport } from './hook-status.mjs';
import { consumeNativeMcpAdmission, enableNativeMcpAdmission } from './native-mcp-scope';
import { type Hook, sendStartupReport } from './startup-report';
import { enabledSurfaces, type Surface } from './surface-config';

const packageName = '@modelcontextprotocol/sdk';
const supportedVersion = '1.32.1';
const entryPoint = `${packageName}/client/index.js`;
const patch = Symbol.for('agenticdome.native-mcp-client.v1');
const outageCodes = new Set(['ECONNREFUSED', 'ETIMEDOUT', 'ECONNABORTED', 'EHOSTUNREACH', 'ENETUNREACH', 'ENOTFOUND', 'EAI_AGAIN']);
type Args = Record<string, unknown>;
type Parameters = { name: string; arguments?: Args };
type NativeCall = (this: object, params: Parameters, ...extra: unknown[]) => Promise<unknown>;
type ObserveCounters = { sent: number; dropped: number; failed: number };
type HookReport = { schema: string; pid: number; thread_id: number; observed_at: number; launch_id: string; started_at: number;
  hooked: Hook[]; skipped: Hook[]; not_found: Hook[]; disabled: Hook[]; not_available: Hook[]; observe_queue: ObserveCounters };
type ToolResultObservation = { session: string; server: string; toolName: string; text: string };
const unsupportedNativeSurfaces: Array<{ surface: Surface; reason: string }> = [
  {
    surface: 'input',
    reason: 'The raw MCP TypeScript client sends a selected tool call; it does not own the user prompt entering an agent.',
  },
  {
    surface: 'model_call',
    reason: 'The raw MCP TypeScript client does not call an LLM or assemble model context.',
  },
  {
    surface: 'handoff',
    reason: 'The raw MCP TypeScript client has no native agent delegation or graph-transition event.',
  },
  {
    surface: 'retrieval',
    reason: 'The raw MCP TypeScript client receives tool responses but has no separate retrieval lifecycle event for RAG documents.',
  },
  {
    surface: 'output',
    reason: 'The raw MCP TypeScript client returns tool results to the application; it does not own the agent final response.',
  },
];

function annotateDisabledMcpRows(report: HookReport, version: string): void {
  for (const row of report.disabled) {
    if (row.framework === 'mcp-ts' && row.package === packageName && !row.version) row.version = version;
  }
}

function isRecord(value: unknown): value is Args {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function resultText(value: unknown): string | undefined {
  try {
    const text = JSON.stringify(value);
    if (typeof text !== 'string' || Buffer.byteLength(text) > 100000) return undefined;
    return text;
  } catch {
    return undefined;
  }
}

class ObserveQueue {
  private readonly pending: ToolResultObservation[] = [];
  private readonly counters: ObserveCounters;
  private draining = false;

  constructor(private readonly runtime: AgenticDomeClient, private readonly report: HookReport, private readonly capacity = 256) {
    this.counters = report.observe_queue;
  }

  submit(item: ToolResultObservation): void {
    if (this.pending.length >= this.capacity) {
      this.pending.shift();
      this.counters.dropped++;
      this.publish();
    }
    this.pending.push(item);
    if (!this.draining) {
      this.draining = true;
      setImmediate(() => { void this.drain(); });
    }
  }

  private async drain(): Promise<void> {
    for (;;) {
      const item = this.pending.shift();
      if (!item) {
        this.draining = false;
        if (this.pending.length && !this.draining) {
          this.draining = true;
          continue;
        }
        return;
      }
      try {
        await this.runtime.meshValidate({
          text: item.text,
          agentId: process.env.AGENTICDOME_AGENT_ID || 'mcp-client',
          sessionId: item.session,
          direction: 'output',
          platform: 'mcp',
          redactPii: true,
          redactSecrets: true,
          blockOnSensitiveOutput: true,
          policyContext: {
            platform: 'mcp',
            tool_platform: item.server,
            tool_name: item.toolName,
            request_purpose: 'mcp_client_tool_result_observe',
            sdk_surface: 'tool_result',
            sdk_surface_mode: 'observe',
            surface: 'tool_result',
          },
        });
        this.counters.sent++;
      } catch {
        this.counters.failed++;
      }
      this.publish();
    }
  }

  private publish(): void {
    this.report.observed_at = Date.now() / 1000;
    saveHookReport(this.report);
  }
}

function hasRuntimeConnection(): boolean {
  if (!process.env.AGENTICDOME_API_BASE || !process.env.AGENTICDOME_TENANT_ID) return false;
  if (process.env.AGENTICDOME_API_KEY || process.env.AGENTICDOME_AGENT_TOKEN) return true;
  if (process.env.AGENTICDOME_IDENTITY_DEPLOYMENT && (process.env.AGENTICDOME_AGENT_CREDENTIAL || process.env.AGENTICDOME_AGENT_CREDENTIAL_FILE)) return true;
  return Boolean(process.env.AGENTICDOME_IDENTITY_DEPLOYMENT && (process.env.AGENTICDOME_WORKLOAD_TOKEN || process.env.AGENTICDOME_WORKLOAD_TOKEN_FILE));
}

function observeToolResult(queue: ObserveQueue, session: string, server: string, toolName: string, value: unknown): void {
  const text = resultText(value);
  if (text === undefined) return;
  queue.submit({ session, server, toolName, text });
}

function patchClient(native: unknown, runtime: AgenticDomeClient, surfaces: Set<Surface>, report: HookReport): boolean {
  if (!isRecord(native) || typeof native.Client !== 'function') return false;
  const prototype = native.Client.prototype;
  const original = prototype.callTool as NativeCall | undefined;
  if (typeof original !== 'function') return false;
  if (prototype[patch] === original) return true;
  if (original.name !== 'callTool' || original.length !== 1) return false;

  const sessions = new WeakMap<object, string>();
  const failClosed = /^(1|true|yes|on)$/i.test(process.env.AGENTICDOME_FAIL_CLOSED?.trim() || '');
  const server = process.env.AGENTICDOME_MCP_SERVER_ID || 'mcp';
  const connection = runtime.nativeMcpAdmissionScope;
  const toolCallOn = surfaces.has('tool_call');
  const toolResultOn = surfaces.has('tool_result');
  const observeQueue = new ObserveQueue(runtime, report);
  function denial(): AgenticDomeError {
    return new AgenticDomeError('AgenticDome denied the MCP tool call.');
  }

  const guarded: NativeCall = async function (params, ...extra) {
    if (!params || typeof params.name !== 'string' || !params.name.trim()) throw denial();
    const args = params.arguments ?? {};
    if (!isRecord(args)) throw denial();
    bounded(args);
    const json = JSON.stringify(args);
    if (Buffer.byteLength(json) > 131072) throw denial();
    const snapshot = JSON.parse(json) as Args;
    // Capture both the arguments and the tool name before awaiting the policy decision.
    const candidate = { ...params, name: params.name, arguments: snapshot };
    let session = sessions.get(this);
    if (!session) {
      session = randomUUID();
      sessions.set(this, session);
    }
    if (consumeNativeMcpAdmission(connection, server, candidate.name, snapshot)) {
      // The explicit Gateway wrapper owns this call and its result-review setting.
      return original.call(this, candidate, ...extra);
    }
    if (!toolCallOn) {
      const value = await original.call(this, candidate, ...extra);
      if (toolResultOn) observeToolResult(observeQueue, session, server, candidate.name, value);
      return value;
    }
    let decision;
    try {
      decision = await runtime.mcpGuardrailValidate({
        text: 'MCP client tool call',
        agentId: process.env.AGENTICDOME_AGENT_ID || 'mcp-client',
        platform: 'mcp',
        toolPlatform: server,
        toolName: candidate.name,
        toolArgs: snapshot,
        requestPurpose: 'mcp_tools_call',
        requestId: randomUUID(),
        policyContext: { session_id: session },
      });
    } catch (error) {
      const unreachable = (error instanceof AgenticDomeHTTPError && [502, 503, 504].includes(error.statusCode))
        || (error instanceof AgenticDomeTransportError && outageCodes.has(error.code));
      if (!unreachable || failClosed) throw denial();
      return original.call(this, candidate, ...extra);
    }
    if (!isRecord(decision)) throw denial();
    const result = isRecord(decision.result) ? decision.result : decision;
    const verdict = String(result.verdict ?? result.decision ?? '').toUpperCase();
    const reviewed = result.sanitized_tool_args ?? result.sanitized_args;
    if (verdict !== 'ALLOWED' && !(verdict === 'REDACTED' && isRecord(reviewed))) throw denial();
    if (reviewed !== undefined) {
      if (!isRecord(reviewed)) throw denial();
      bounded(reviewed);
      if (Buffer.byteLength(JSON.stringify(reviewed)) > 131072) throw denial();
      candidate.arguments = reviewed;
    }
    const value = await original.call(this, candidate, ...extra);
    if (toolResultOn) observeToolResult(observeQueue, session, server, candidate.name, value);
    return value;
  };
  prototype.callTool = guarded;
  Object.defineProperty(prototype, patch, { value: guarded });
  enableNativeMcpAdmission();
  return true;
}

async function attach(): Promise<HookReport> {
  const report: HookReport = {
    schema: 'agenticdome.typescript-hooks.v1', pid: process.pid, thread_id: threadId, observed_at: Date.now() / 1000,
    ...hookLaunchDetails(),
    hooked: [], skipped: [], not_found: [], disabled: [], not_available: [], observe_queue: { sent: 0, dropped: 0, failed: 0 },
  };
  const hook: Hook = {
    framework: 'mcp-ts', entry_point: `${entryPoint}.Client.callTool`, package: packageName, surface: 'tool_call',
  };
  const surfaces = enabledSurfaces();
  const toolCallOn = surfaces.has('tool_call');
  const toolResultOn = surfaces.has('tool_result');
  const resultHook: Hook = { ...hook, surface: 'tool_result' };
  if (!toolCallOn) {
    report.disabled.push(hook);
    process.stderr.write('AgenticDome: automatic tool checks are disabled for this workload.\n');
  }
  if (!toolResultOn) report.disabled.push(resultHook);
  const requireFromApp = createRequire(join(process.cwd(), 'package.json'));
  let location: string;
  try {
    location = requireFromApp.resolve(entryPoint);
  } catch {
    if (toolCallOn) report.not_found.push(hook);
    if (toolResultOn) report.not_found.push(resultHook);
    return report;
  }
  // Only load the two entry points checked against the MCP SDK release fixture.
  const packageRoot = dirname(dirname(dirname(dirname(location))));
  const cjs = join(packageRoot, 'dist', 'cjs', 'client', 'index.js');
  try {
    const metadata = JSON.parse(readFileSync(join(packageRoot, 'package.json'), 'utf8'));
    if (metadata.name !== packageName || metadata.version !== supportedVersion || location !== cjs) {
      if (toolCallOn) report.skipped.push({ ...hook, reason: 'outside_verified_range', version: String(metadata.version || '') });
      if (toolResultOn) report.skipped.push({ ...resultHook, reason: 'outside_verified_range', version: String(metadata.version || '') });
      return report;
    }
    annotateDisabledMcpRows(report, supportedVersion);
    for (const row of unsupportedNativeSurfaces) {
      const entry = { framework: hook.framework, entry_point: `${entryPoint}.Client`, package: packageName,
        surface: row.surface, version: supportedVersion, reason: row.reason };
      if (surfaces.has(row.surface)) report.not_available.push(entry);
      else report.disabled.push(entry);
    }
    if ((process.env.AGENTICDOME_AUTO_SKIP || '').split(',').some(name => ['mcp', 'mcp-ts'].includes(name.trim()))) {
      if (toolCallOn) report.skipped.push({ ...hook, reason: 'manual_integration_selected', version: supportedVersion });
      if (toolResultOn) report.skipped.push({ ...resultHook, reason: 'manual_integration_selected', version: supportedVersion });
      return report;
    }
    if (!hasRuntimeConnection()) {
      if (toolCallOn) report.skipped.push({ ...hook, reason: 'runtime_connection_missing', version: supportedVersion });
      if (toolResultOn) report.skipped.push({ ...resultHook, reason: 'runtime_connection_missing', version: supportedVersion });
      return report;
    }
    if (!toolCallOn && !toolResultOn) return report;
    const runtime = new AgenticDomeClient(undefined, { maxRetries: 0 });
    for (const [format, load] of [
      ['commonjs', async () => requireFromApp(location)],
      ['esm', async () => import(pathToFileURL(join(packageRoot, 'dist', 'esm', 'client', 'index.js')).href)],
    ] as const) {
      const entry = { ...hook, entry_point: `${hook.entry_point} (${format})`, version: supportedVersion };
      try {
        if (patchClient(await load(), runtime, surfaces, report)) {
          if (toolCallOn) report.hooked.push(entry);
          if (toolResultOn) report.hooked.push({ ...entry, surface: 'tool_result' });
        } else {
          if (toolCallOn) report.skipped.push({ ...entry, reason: 'entry_point_unavailable' });
          if (toolResultOn) report.skipped.push({ ...entry, surface: 'tool_result', reason: 'entry_point_unavailable' });
        }
      } catch {
        if (toolCallOn) report.skipped.push({ ...entry, reason: 'attachment_failed' });
        if (toolResultOn) report.skipped.push({ ...entry, surface: 'tool_result', reason: 'attachment_failed' });
      }
    }
  } catch {
    if (toolCallOn) report.skipped.push({ ...hook, reason: 'attachment_failed' });
    if (toolResultOn) report.skipped.push({ ...resultHook, reason: 'attachment_failed' });
  }
  return report;
}

// Top-level await makes both client formats ready before application imports.
export const hookReport = await attach();
hookReport.observed_at = Date.now() / 1000;
saveHookReport(hookReport);
process.stderr.write(`${JSON.stringify(hookReport)}\n`);
void sendStartupReport(hookReport);
