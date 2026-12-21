import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomUUID, verify } from 'node:crypto';
import { existsSync } from 'node:fs';
import { cp, mkdtemp, mkdir, readFile, readdir, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';

const fixture = process.env.AGENTICDOME_TEST_MCP_SDK_ROOT;
const sdkRoot = new URL('..', import.meta.url);

function launcherPath(project) {
  return join(project, 'node_modules', 'agenticdome-sdk', 'cli.mjs');
}

async function mcpFixtureMetadata() {
  const metadata = JSON.parse(await readFile(join(fixture, 'package.json'), 'utf8'));
  return {
    packageName: metadata.name,
    version: metadata.version,
  };
}

async function symlinkIfPresent(source, destination) {
  try {
    await mkdir(dirname(destination), { recursive: true });
    await symlink(source, destination, 'dir');
  } catch (error) {
    if (!['EEXIST', 'ENOENT'].includes(error?.code)) throw error;
  }
}

async function installAgenticDomeFixture(project) {
  await mkdir(join(project, 'node_modules'), { recursive: true });
  await cp(sdkRoot, join(project, 'node_modules', 'agenticdome-sdk'), {
    recursive: true,
    filter: source => !source.includes('/node_modules/') && !source.includes('/.git/'),
  });
  await mkdir(join(project, 'node_modules', 'axios'), { recursive: true });
  await writeFile(join(project, 'node_modules', 'axios', 'package.json'), JSON.stringify({
    name: 'axios',
    version: 'fixture',
    type: 'module',
    main: './index.js',
    exports: './index.js',
  }));
  await writeFile(join(project, 'node_modules', 'axios', 'index.js'), `
    class AxiosError extends Error {
      constructor(message, code, response) {
        super(message);
        this.name = 'AxiosError';
        this.code = code;
        this.response = response;
      }
    }
    async function request(config = {}) {
      const base = String(this?.defaults?.baseURL || '');
      const url = /^https?:\\/\\//.test(config.url || '') ? config.url : base.replace(/\\/+$/, '') + String(config.url || '');
      const response = await fetch(url, {
        method: config.method || 'GET',
        headers: { ...(this?.defaults?.headers || {}), ...(config.headers || {}) },
        body: config.data === undefined ? undefined : JSON.stringify(config.data),
        signal: config.timeout ? AbortSignal.timeout(config.timeout) : undefined,
        redirect: config.maxRedirects === 0 ? 'manual' : 'follow',
      });
      let data = await response.text();
      try { data = data ? JSON.parse(data) : {}; } catch {}
      const value = { status: response.status, data, headers: Object.fromEntries(response.headers.entries()) };
      if (config.validateStatus ? !config.validateStatus(response.status) : response.status >= 400) {
        throw new AxiosError('Request failed', undefined, value);
      }
      return value;
    }
    export default { create: (defaults = {}) => ({
      defaults,
      request,
      post(url, data, config = {}) { return request.call(this, { ...config, method: 'POST', url, data }); },
    }) };
  `);
  await mkdir(join(project, 'node_modules', 're2js'), { recursive: true });
  await writeFile(join(project, 'node_modules', 're2js', 'package.json'), JSON.stringify({
    name: 're2js',
    version: 'fixture',
    type: 'module',
    main: './index.js',
    exports: './index.js',
  }));
  await writeFile(join(project, 'node_modules', 're2js', 'index.js'), `
    export const RE2JS = {
      translateRegExp: pattern => pattern,
      compile: pattern => ({ matcher: text => ({ find: () => new RegExp(pattern, 'u').test(text) }) }),
    };
  `);
  await mkdir(join(project, 'node_modules', 'ajv', 'dist'), { recursive: true });
  await writeFile(join(project, 'node_modules', 'ajv', 'package.json'), JSON.stringify({
    name: 'ajv',
    version: 'fixture',
    type: 'module',
    main: './index.js',
    exports: {
      '.': './index.js',
      './dist/2019.js': './dist/2019.js',
      './dist/2020.js': './dist/2020.js',
    },
  }));
  const ajvFixture = 'export default class Ajv { addSchema() { return this; } compile() { return () => true; } }\n';
  await writeFile(join(project, 'node_modules', 'ajv', 'index.js'), ajvFixture);
  await writeFile(join(project, 'node_modules', 'ajv', 'dist', '2019.js'), ajvFixture);
  await writeFile(join(project, 'node_modules', 'ajv', 'dist', '2020.js'), ajvFixture);
}

async function installMcpFixture(project) {
  await installAgenticDomeFixture(project);
  await mkdir(join(project, 'node_modules', '@modelcontextprotocol'), { recursive: true });
  await symlink(fixture, join(project, 'node_modules', '@modelcontextprotocol', 'sdk'), 'dir');
  const dependencyRoot = dirname(dirname(fixture));
  for (const entry of await readdir(dependencyRoot)) {
    if (entry === '.bin') continue;
    if (entry.startsWith('@')) {
      for (const scoped of await readdir(join(dependencyRoot, entry))) {
        if (entry === '@modelcontextprotocol' && scoped === 'sdk') continue;
        await symlinkIfPresent(join(dependencyRoot, entry, scoped), join(project, 'node_modules', entry, scoped));
      }
    } else {
      await symlinkIfPresent(join(dependencyRoot, entry), join(project, 'node_modules', entry));
    }
  }
}

async function listenLoopback(server, t) {
  const listened = await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  }).then(() => true, error => {
    if (error?.code === 'EPERM' || error?.code === 'EACCES') {
      t.skip(`loopback listener unavailable in this fixture environment: ${error.code}`);
      return false;
    }
    throw error;
  });
  server.removeAllListeners('error');
  return listened;
}

function cleanChildEnv() {
  return Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('AGENTICDOME_')));
}

test('Node launcher respects the documented tool surface setting', { timeout: 20_000 }, async t => {
  const project = await mkdtemp(join(tmpdir(), 'agenticdome-surface-config-'));
  const env = cleanChildEnv();
  env.XDG_CACHE_HOME = join(project, 'cache');
  try {
    await installAgenticDomeFixture(project);
    if (!existsSync(join(project, 'node_modules', 'agenticdome-sdk', 'dist', 'preload', 'auto.mjs'))) {
      t.skip('prebuilt launcher preload is unavailable in this source fixture');
      return;
    }
    await writeFile(join(project, 'app.mjs'), `
      import { writeFileSync } from 'node:fs';
      writeFileSync('app-started-marker.txt', 'app started\\n');
      process.stdout.write('app started\\n');
    `);
    const cases = [
      { name: 'explicit TOML opt-out', value: '# workload config\r\n[surfaces]\r\n"tool_call" = false # local test\r\n', disabled: true },
      { name: 'tool result TOML opt-out', value: '[surfaces]\ntool_result = false\n', expectedDisabled: ['tool_result'] },
      { name: 'environment override', value: '[surfaces]\ntool_call = false\n', setting: 'tool_call', disabled: false },
      { name: 'empty environment selection', value: '[surfaces]\ntool_call = true\n', setting: '', disabled: true },
      { name: 'multiline string', value: 'description = """\n[surfaces]\ntool_call = false\n"""\n', disabled: false },
      { name: 'quoted array content', value: "notes = ['''\n[surfaces]\ntool_call = false\n''']\n", disabled: false },
      { name: 'array before the table', value: 'tags = [\n  "fixture"\n]\n[surfaces]\n tool_call=false\n', disabled: true },
      { name: 'unrelated section', value: '[workload]\ntool_call = false\n', disabled: false },
      { name: 'conflicting declarations', value: '[surfaces]\ntool_call=false\ntool_call=true\n', disabled: false },
      { name: 'invalid value', value: '[surfaces]\ntool_call="false"\n', disabled: false },
      { name: 'incomplete configuration', value: '[surfaces]\ntool_call=false\nnotes = [\n', disabled: false },
      { name: 'oversized configuration', value: `[surfaces]\ntool_call=false\n#${'x'.repeat(65_536)}`, disabled: false },
    ];
    for (const { name, value, setting, disabled, expectedDisabled: configuredDisabled } of cases) {
      await rm(join(project, 'cache'), { recursive: true, force: true });
      await writeFile(join(project, 'agenticdome.toml'), value);
      const cache = join(project, 'cache', name.replace(/[^a-z0-9]+/gi, '-').toLowerCase());
      const baseEnv = { ...env, XDG_CACHE_HOME: cache };
      const childEnv = setting === undefined ? baseEnv : { ...baseEnv, AGENTICDOME_SURFACES: setting };
      const result = spawnSync(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', launcherPath(project), 'run', '--', process.execPath, 'app.mjs'], {
        cwd: project, env: childEnv, encoding: 'utf8', timeout: 4_000,
      });
      assert.equal(result.status, 0, `${name}: ${result.stderr}`);
      assert.equal((await readFile(join(project, 'app-started-marker.txt'), 'utf8')).trim(), 'app started', name);
      const workload = createHash('sha256').update(await realpath(project)).digest('hex');
      const reportDir = join(cache, 'agenticdome', 'hooks', workload);
      const reports = (await readdir(reportDir)).filter(row => /^ts-[0-9]+-[0-9]+\.json$/.test(row)).sort();
      assert.equal(reports.length, 1, name);
      const report = JSON.parse(await readFile(join(reportDir, reports[0]), 'utf8'));
      const expectedDisabled = configuredDisabled
        ?? (setting === 'tool_call' ? ['tool_result'] : setting === '' ? ['tool_call', 'tool_result'] : disabled ? ['tool_call'] : []);
      assert.deepEqual(report.disabled.map(row => row.surface), expectedDisabled, name);
    }
  } finally {
    await rm(project, { recursive: true, force: true });
  }
});

test('Node launcher sends signed startup metadata for its registered workload', { timeout: 15_000 }, async t => {
  const project = await mkdtemp(join(tmpdir(), 'agenticdome-startup-report-ts-'));
  const requests = [];
  const server = createServer(async (request, response) => {
    let text = '';
    for await (const chunk of request) text += chunk;
    requests.push({ path: request.url, headers: request.headers, claims: JSON.parse(text) });
    response.writeHead(202).end();
  });
  try {
    if (!await listenLoopback(server, t)) return;
    await installAgenticDomeFixture(project);
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const workload = randomUUID();
    const state = join(project, '.agenticdome');
    await mkdir(state);
    await writeFile(join(state, 'attestation-private.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    await writeFile(join(state, 'connect-session.json'), JSON.stringify({
      schema: 'agenticdome.connect-state.v1', workload_uuid: workload, tenant_id: 'fixture-tenant',
      portal: `http://127.0.0.1:${server.address().port}`, access_token: 'inert-token-never-sent',
    }), { mode: 0o600 });
    await writeFile(join(project, 'app.mjs'), 'process.stdout.write("app started\\n");');
    const env = cleanChildEnv();
    const child = spawn(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', launcherPath(project), 'run', '--', process.execPath, 'app.mjs'], {
      cwd: project, env: { ...env, AGENTICDOME_SURFACES: 'input', XDG_CACHE_HOME: join(project, 'cache') }, stdio: 'ignore',
    });
    const code = await new Promise((resolve, reject) => { child.once('error', reject); child.once('exit', resolve); });
    assert.equal(code, 0);
    assert.equal(requests.length, 1);
    const [{ path, headers, claims }] = requests;
    assert.equal(path, '/api/agentguard/runtime/startup-hook-report');
    assert.equal(headers.authorization, undefined);
    assert.equal(claims.workload_uuid, workload);
    assert.equal(claims.sdk, 'typescript');
    assert.equal(claims.sdk_version, (await import('../package.json', { with: { type: 'json' } })).default.version);
    assert.deepEqual(claims.disabled.map(row => row.surface), ['tool_call', 'tool_result']);
    assert.deepEqual(claims.disabled.map(row => row.package), [
      '@modelcontextprotocol/sdk', '@modelcontextprotocol/sdk',
    ]);
    assert.deepEqual(claims.hooked, []);
    assert.deepEqual(claims.observe_queue, { sent: 0, dropped: 0, failed: 0 });
    assert.ok(claims.observed_at_ms >= claims.started_at_ms);
    assert.ok(!JSON.stringify(claims).includes('inert-token-never-sent'));
    const { signature, ...unsigned } = claims;
    const order = value => Array.isArray(value) ? value.map(order) : typeof value === 'object'
      ? Object.fromEntries(Object.keys(value).sort().map(key => [key, order(value[key])])) : value;
    assert.ok(verify('sha256', Buffer.from(JSON.stringify(order(unsigned))), publicKey, Buffer.from(signature, 'base64')));
  } finally {
    await new Promise(resolve => server.close(resolve));
    await rm(project, { recursive: true, force: true });
  }
});

test('Node launcher reports unsupported-only MCP surfaces without patching the installed client', { skip: !fixture, timeout: 15_000 }, async () => {
  const project = await mkdtemp(join(tmpdir(), 'agenticdome-mcp-ts-unsupported-only-'));
  try {
    const expected = await mcpFixtureMetadata();
    await installMcpFixture(project);
    await writeFile(join(project, 'app.mjs'), `
      import assert from 'node:assert/strict';
      import { writeFileSync } from 'node:fs';
      import { createRequire } from 'node:module';
      import { Client as ESClient } from '@modelcontextprotocol/sdk/client';
      const { Client: CommonClient } = createRequire(import.meta.url)('@modelcontextprotocol/sdk/client');
      const patch = Symbol.for('agenticdome.native-mcp-client.v1');
      for (const Client of [ESClient, CommonClient]) {
        assert.equal(typeof Client.prototype.callTool, 'function');
        assert.equal(Client.prototype.callTool.name, 'callTool');
        assert.equal(Client.prototype.callTool.length, 1);
        assert.equal(Client.prototype[patch], undefined);
        const native = new Client({ name: 'fixture', version: '1.0.0' });
        let calls = 0;
        native.request = async ({ params }) => {
          calls++;
          assert.deepEqual(params.arguments, { note_id: 'original' });
          return { content: [] };
        };
        await native.callTool({ name: 'denied_note', arguments: { note_id: 'original' } });
        assert.equal(calls, 1);
      }
      writeFileSync('unsupported-only-marker.txt', 'unsupported-only-ok\\n');
      process.stdout.write('unsupported-only-ok\\n');
    `);
    const environment = cleanChildEnv();
    const result = spawnSync(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', launcherPath(project), 'run', '--', process.execPath, 'app.mjs'], {
      cwd: project,
      env: {
        ...environment,
        XDG_CACHE_HOME: join(project, 'cache'),
        AGENTICDOME_SURFACES: 'input,model_call,handoff,retrieval,output',
        AGENTICDOME_API_BASE: 'http://127.0.0.1:9',
        AGENTICDOME_API_KEY: 'fixture-only-key',
        AGENTICDOME_TENANT_ID: 'fixture-tenant',
        AGENTICDOME_FAIL_CLOSED: 'true',
        AGENTICDOME_EVIDENCE_ENABLED: 'false',
      },
      encoding: 'utf8',
      timeout: 5_000,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal((await readFile(join(project, 'unsupported-only-marker.txt'), 'utf8')).trim(), 'unsupported-only-ok');
    assert.ok(!result.stderr.includes('AgenticDome denied the MCP tool call.'));
    const workload = createHash('sha256').update(await realpath(project)).digest('hex');
    const reportDir = join(project, 'cache', 'agenticdome', 'hooks', workload);
    const reports = (await readdir(reportDir)).filter(name => /^ts-[0-9]+-[0-9]+\.json$/.test(name));
    assert.equal(reports.length, 1);
    const report = JSON.parse(await readFile(join(reportDir, reports[0]), 'utf8'));
    assert.equal(report.schema, 'agenticdome.typescript-hooks.v1');
    assert.equal(typeof report.pid, 'number');
    assert.equal(typeof report.thread_id, 'number');
    assert.equal(typeof report.launch_id, 'string');
    assert.deepEqual(report.hooked, []);
    assert.deepEqual(report.skipped, []);
    assert.deepEqual(report.not_found, []);
    assert.deepEqual(report.disabled.map(hook => hook.surface), ['tool_call', 'tool_result']);
    assert.ok(report.disabled.every(hook => hook.package === expected.packageName));
    assert.ok(report.disabled.every(hook => hook.version === expected.version));
    assert.deepEqual(report.not_available.map(hook => hook.surface), [
      'input', 'model_call', 'handoff', 'retrieval', 'output',
    ]);
    assert.ok(report.not_available.every(hook => hook.package === expected.packageName));
    assert.ok(report.not_available.every(hook => hook.version === expected.version));
    assert.deepEqual(Object.fromEntries([...report.disabled, ...report.not_available]
      .map(hook => [hook.surface, {
        state: report.disabled.includes(hook) ? 'disabled' : 'not_available',
        framework: hook.framework,
        package: hook.package,
        version: hook.version,
      }])), {
      input: { state: 'not_available', framework: 'mcp-ts', package: expected.packageName, version: expected.version },
      model_call: { state: 'not_available', framework: 'mcp-ts', package: expected.packageName, version: expected.version },
      handoff: { state: 'not_available', framework: 'mcp-ts', package: expected.packageName, version: expected.version },
      retrieval: { state: 'not_available', framework: 'mcp-ts', package: expected.packageName, version: expected.version },
      output: { state: 'not_available', framework: 'mcp-ts', package: expected.packageName, version: expected.version },
      tool_call: { state: 'disabled', framework: 'mcp-ts', package: expected.packageName, version: expected.version },
      tool_result: { state: 'disabled', framework: 'mcp-ts', package: expected.packageName, version: expected.version },
    });
    assert.deepEqual(Object.fromEntries(report.not_available.map(hook => [hook.surface, hook.reason])), {
      input: 'The raw MCP TypeScript client sends a selected tool call; it does not own the user prompt entering an agent.',
      model_call: 'The raw MCP TypeScript client does not call an LLM or assemble model context.',
      handoff: 'The raw MCP TypeScript client has no native agent delegation or graph-transition event.',
      retrieval: 'The raw MCP TypeScript client receives tool responses but has no separate retrieval lifecycle event for RAG documents.',
      output: 'The raw MCP TypeScript client returns tool results to the application; it does not own the agent final response.',
    });
  } finally {
    await rm(project, { recursive: true, force: true });
  }
});

test('Node launcher uses platform workload proof without a tenant API key', { skip: !fixture, timeout: 15_000 }, async t => {
  const project = await mkdtemp(join(tmpdir(), 'agenticdome-mcp-ts-platform-'));
  const observed = [];
  const identity = [];
  const resultReviews = [];
  const server = createServer(async (request, response) => {
    let text = '';
    for await (const chunk of request) text += chunk;
    const message = JSON.parse(text || '{}');
    assert.equal(request.headers['x-api-key'], undefined);
    if (request.url === '/identity/v1/workload') {
      identity.push({ headers: request.headers, message });
      response.writeHead(200, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify({
        access_token: 'verified-platform-token',
        token_type: 'Bearer',
        expires_in: 900,
        deployment_id: 'approved-deployment',
      }));
      return;
    }
    if (request.url === '/mesh/validate') {
      resultReviews.push([request.url, request.headers['x-agenticdome-agent-token'], message.policy_context?.tool_name, message.policy_context?.sdk_surface]);
      response.writeHead(200, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify({ verdict: 'BLOCKED' }));
      return;
    }
    const args = message.params.arguments;
    observed.push([request.url, request.headers['x-agenticdome-agent-token'], args.tool_name, args.tool_args]);
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify({ jsonrpc: '2.0', id: message.id, result: { verdict: 'ALLOWED' } }));
  });
  try {
    if (!await listenLoopback(server, t)) return;
    await installMcpFixture(project);
    const tokenFile = join(project, 'workload-token.jwt');
    await writeFile(tokenFile, 'fixture-workload-proof\n');
    await writeFile(join(project, 'app.mjs'), `
      import assert from 'node:assert/strict';
      import { Client } from '@modelcontextprotocol/sdk/client';
      const native = new Client({ name: 'fixture', version: '1.0.0' });
      let calls = 0;
      native.request = async ({ params }) => {
        calls++;
        assert.deepEqual(params.arguments, { note_id: 'original' });
        return { content: [] };
      };
      await native.callTool({ name: 'checked_note', arguments: { note_id: 'original' } });
      assert.equal(calls, 1);
      await new Promise(resolve => setTimeout(resolve, 50));
      process.stdout.write('platform-ok\\n');
    `);
    const environment = cleanChildEnv();
    const child = spawn(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', launcherPath(project), 'run', '--', process.execPath, 'app.mjs'], {
      cwd: project,
      env: {
        ...environment,
        XDG_CACHE_HOME: join(project, 'cache'),
        AGENTICDOME_API_BASE: `http://127.0.0.1:${server.address().port}`,
        AGENTICDOME_TENANT_ID: 'fixture-tenant',
        AGENTICDOME_IDENTITY_DEPLOYMENT: 'approved-deployment',
        AGENTICDOME_WORKLOAD_TOKEN_FILE: tokenFile,
        AGENTICDOME_EVIDENCE_ENABLED: 'false',
      },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', data => { stdout += data; });
    child.stderr.setEncoding('utf8').on('data', data => { stderr += data; });
    const timeout = setTimeout(() => child.kill('SIGKILL'), 5_000);
    const code = await new Promise((resolve, reject) => {
      child.on('error', reject);
      child.on('close', resolve);
    });
    clearTimeout(timeout);
    assert.equal(code, 0, stderr);
    assert.equal(stdout.trim(), 'platform-ok');
    assert.equal(identity.length, 1);
    assert.equal(identity[0].headers['x-agenticdome-workload-token'], 'fixture-workload-proof');
    assert.equal(identity[0].headers['x-agenticdome-deployment'], 'approved-deployment');
    assert.deepEqual(identity[0].message, { agent_id: 'mcp-client', framework: 'mcp' });
    assert.deepEqual(observed, [['/mcp', 'verified-platform-token', 'checked_note', { note_id: 'original' }]]);
    assert.deepEqual(resultReviews, [['/mesh/validate', 'verified-platform-token', 'checked_note', 'tool_result']]);
    const reports = stderr.split('\n').filter(line => line.startsWith('{')).map(line => JSON.parse(line));
    assert.equal(reports.length, 1);
    assert.equal(reports[0].hooked.filter(hook => hook.surface === 'tool_call').length, 2);
    assert.equal(reports[0].hooked.filter(hook => hook.surface === 'tool_result').length, 2);
    assert.deepEqual(reports[0].observe_queue, { sent: 0, dropped: 0, failed: 0 });
    assert.equal(reports[0].skipped.length, 0);
    assert.ok(!stderr.includes('runtime_connection_missing'));
    const status = spawnSync(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', launcherPath(project), 'status'], {
      cwd: project,
      env: { ...environment, XDG_CACHE_HOME: join(project, 'cache') },
      encoding: 'utf8',
    });
    assert.equal(status.status, 0, status.stderr);
    const history = JSON.parse(status.stdout);
    const hookedWorkers = history.workers.filter(worker => worker.hooked.some(hook => hook.surface === 'tool_result'));
    assert.equal(hookedWorkers.length, 1);
    assert.equal(hookedWorkers[0].observe_queue.sent, 1);
    assert.equal(hookedWorkers[0].observe_queue.dropped, 0);
    assert.equal(hookedWorkers[0].observe_queue.failed, 0);
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    await rm(project, { recursive: true, force: true });
  }
});

test('Node launcher applies TOML surface opt-out to installed MCP unsupported surface report', { skip: !fixture, timeout: 15_000 }, async () => {
  const project = await mkdtemp(join(tmpdir(), 'agenticdome-mcp-ts-toml-surfaces-'));
  try {
    const expected = await mcpFixtureMetadata();
    await installMcpFixture(project);
    await writeFile(join(project, 'agenticdome.toml'), [
      '[surfaces]',
      'tool_call = false',
      'tool_result = false',
      'retrieval = false',
      'output = false',
      '',
    ].join('\n'));
    await writeFile(join(project, 'app.mjs'), `
      import assert from 'node:assert/strict';
      import { writeFileSync } from 'node:fs';
      import { Client } from '@modelcontextprotocol/sdk/client';
      const patch = Symbol.for('agenticdome.native-mcp-client.v1');
      assert.equal(typeof Client.prototype.callTool, 'function');
      assert.equal(Client.prototype[patch], undefined);
      const native = new Client({ name: 'fixture', version: '1.0.0' });
      let calls = 0;
      native.request = async ({ params }) => {
        calls++;
        assert.deepEqual(params.arguments, { note_id: 'original' });
        return { content: [] };
      };
      await native.callTool({ name: 'denied_note', arguments: { note_id: 'original' } });
      assert.equal(calls, 1);
      writeFileSync('toml-surfaces-marker.txt', 'toml-surfaces-ok\\n');
      process.stdout.write('toml-surfaces-ok\\n');
    `);
    const environment = cleanChildEnv();
    const result = spawnSync(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', launcherPath(project), 'run', '--', process.execPath, 'app.mjs'], {
      cwd: project,
      env: {
        ...environment,
        XDG_CACHE_HOME: join(project, 'cache'),
        AGENTICDOME_API_BASE: 'http://127.0.0.1:9',
        AGENTICDOME_API_KEY: 'fixture-only-key',
        AGENTICDOME_TENANT_ID: 'fixture-tenant',
        AGENTICDOME_FAIL_CLOSED: 'true',
        AGENTICDOME_EVIDENCE_ENABLED: 'false',
      },
      encoding: 'utf8',
      timeout: 5_000,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal((await readFile(join(project, 'toml-surfaces-marker.txt'), 'utf8')).trim(), 'toml-surfaces-ok');
    assert.ok(!result.stderr.includes('AgenticDome denied the MCP tool call.'));
    const workload = createHash('sha256').update(await realpath(project)).digest('hex');
    const reportDir = join(project, 'cache', 'agenticdome', 'hooks', workload);
    const reports = (await readdir(reportDir)).filter(name => /^ts-[0-9]+-[0-9]+\.json$/.test(name));
    assert.equal(reports.length, 1);
    const report = JSON.parse(await readFile(join(reportDir, reports[0]), 'utf8'));
    assert.equal(report.schema, 'agenticdome.typescript-hooks.v1');
    assert.deepEqual(report.hooked, []);
    assert.deepEqual(report.skipped, []);
    assert.deepEqual(report.not_found, []);
    assert.deepEqual(report.not_available.map(hook => hook.surface), ['input', 'model_call', 'handoff']);
    assert.ok(report.not_available.every(hook => hook.package === expected.packageName));
    assert.ok(report.not_available.every(hook => hook.version === expected.version));
    assert.deepEqual(report.disabled.map(hook => hook.surface), ['tool_call', 'tool_result', 'retrieval', 'output']);
    assert.ok(report.disabled.every(hook => hook.package === expected.packageName));
    assert.ok(report.disabled.every(hook => hook.version === expected.version));
    assert.deepEqual(Object.fromEntries(report.disabled.map(hook => [hook.surface, hook.reason ?? 'disabled'])), {
      tool_call: 'disabled',
      tool_result: 'disabled',
      retrieval: 'The raw MCP TypeScript client receives tool responses but has no separate retrieval lifecycle event for RAG documents.',
      output: 'The raw MCP TypeScript client returns tool results to the application; it does not own the agent final response.',
    });
    assert.deepEqual(report.observe_queue, { sent: 0, dropped: 0, failed: 0 });
  } finally {
    await rm(project, { recursive: true, force: true });
  }
});

test('Node launcher authorizes both native MCP client entry points', { skip: !fixture, timeout: 20_000 }, async t => {
  const project = await mkdtemp(join(tmpdir(), 'agenticdome-mcp-ts-'));
  const observed = [];
  const resultReviews = [];
  const server = createServer(async (request, response) => {
    let text = '';
    for await (const chunk of request) text += chunk;
    const message = JSON.parse(text);
    if (request.url === '/mesh/validate') {
      resultReviews.push([request.url, message.policy_context?.tool_name, message.policy_context?.sdk_surface, message.text]);
      response.writeHead(200, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify({ verdict: 'BLOCKED' }));
      return;
    }
    const args = message.params.arguments;
    observed.push([request.url, args.tool_name, args.tool_args]);
    const verdict = {
      checked_note: { verdict: 'REDACTED', sanitized_tool_args: { note_id: 'reviewed' } },
      denied_note: { verdict: 'BLOCKED' },
      held_note: { verdict: 'APPROVAL_REQUIRED' },
      manual_note: { verdict: 'ALLOWED' },
    }[args.tool_name];
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify({ jsonrpc: '2.0', id: message.id, result: verdict }));
  });
  try {
    if (!await listenLoopback(server, t)) return;
    const expected = await mcpFixtureMetadata();
    await installMcpFixture(project);
    await writeFile(join(project, 'app.mjs'), `
      import assert from 'node:assert/strict';
      import cluster from 'node:cluster';
      import { createRequire } from 'node:module';
      import { setTimeout as delay } from 'node:timers/promises';
      import { Worker, isMainThread, threadId } from 'node:worker_threads';
      import { Client as ESClient } from '@modelcontextprotocol/sdk/client';
      import { AgenticDomeClient, AgenticDomeMCPGateway } from 'agenticdome-sdk';
      import { readHookReports } from './node_modules/agenticdome-sdk/hook-status.mjs';
      const { Client: CommonClient } = createRequire(import.meta.url)('@modelcontextprotocol/sdk/client');
      const unsupportedNativeHooks = [
        'beforeAgentRun', 'before_agent_run', 'beforeModel', 'before_model',
        'afterRun', 'after_run', 'inputGuardrails', 'input_guardrails',
        'outputGuardrails', 'output_guardrails', 'handoff', 'retriever',
        'retrieval', 'onRetrievalEnd', 'on_retrieval_end',
      ];
      for (const Client of [ESClient, CommonClient]) {
        assert.equal(typeof Client.prototype.callTool, 'function');
        for (const nativeHook of unsupportedNativeHooks) {
          assert.equal(Client.prototype[nativeHook], undefined, nativeHook);
        }
        const native = new Client({ name: 'fixture', version: '1.0.0' });
        let calls = 0;
        native.request = async ({ params }) => {
          calls++;
          assert.deepEqual(params.arguments, { note_id: 'reviewed' });
          return { content: [{ type: 'text', text: 'fixture' }] };
        };
        const arguments_ = { note_id: 'original' };
        await native.callTool({ name: 'checked_note', arguments: arguments_ });
        await assert.rejects(native.callTool({ name: 'denied_note', arguments: arguments_ }), /denied the MCP tool/);
        await assert.rejects(native.callTool({ name: 'held_note', arguments: arguments_ }), /denied the MCP tool/);
        assert.deepEqual(arguments_, { note_id: 'original' });
        assert.equal(calls, 1);
      }
      const runtime = new AgenticDomeClient();
      const manuallyWrapped = new ESClient({ name: 'fixture', version: '1.0.0' });
      let manualCalls = 0;
      manuallyWrapped.request = async ({ params }) => {
        manualCalls++;
        assert.deepEqual(params.arguments, { note_id: 'original' });
        return { content: [] };
      };
      const gateway = new AgenticDomeMCPGateway(runtime, async (request) => {
        const result = await manuallyWrapped.callTool(request.params);
        return { jsonrpc: '2.0', id: request.id, result };
      }, { sanitizeOutput: false });
      const manual = await gateway.forward({ jsonrpc: '2.0', id: 'manual', method: 'tools/call',
        params: { name: 'manual_note', arguments: { note_id: 'original' } } },
        { agentId: 'fixture', sessionId: 'fixture-session', mcpServerId: 'mcp', tenantId: 'fixture-tenant' });
      assert.ok(!manual.error);
      assert.equal(manualCalls, 1);
      await manuallyWrapped.callTool({ name: 'manual_note', arguments: { note_id: 'original' } });
      assert.equal(manualCalls, 2);
      // Observe reviews drain off-path. Wait for them before a cluster worker disconnects.
      const sentCount = () => readHookReports().workers.find(report =>
        report.pid === process.pid && report.thread_id === threadId)?.observe_queue.sent ?? 0;
      const deadline = Date.now() + 4000;
      while (sentCount() < 3 && Date.now() < deadline) await delay(20);
      assert.equal(sentCount(), 3);
      if (isMainThread && cluster.isPrimary) {
        const worker = new Worker(new URL(import.meta.url));
        const exit = await new Promise((resolve, reject) => {
          worker.once('error', reject);
          worker.once('exit', resolve);
        });
        assert.equal(exit, 0);
        const processWorker = cluster.fork();
        assert.equal(await new Promise(resolve => processWorker.once('exit', resolve)), 0);
      } else if (isMainThread && process.connected) {
        process.disconnect();
      }
    `);
    const environment = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('AGENTICDOME_')));
    environment.XDG_CACHE_HOME = join(project, 'cache');
    const previous = spawnSync(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', launcherPath(project), 'run', '--', process.execPath, '-e', ''], {
      cwd: project, env: environment, encoding: 'utf8', timeout: 5000,
    });
    assert.equal(previous.status, 0, previous.stderr);
    const child = spawn(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', launcherPath(project), 'run', '--', process.execPath, 'app.mjs'], {
      cwd: project,
      env: {
        ...environment,
        AGENTICDOME_API_BASE: `http://127.0.0.1:${server.address().port}`,
        AGENTICDOME_API_KEY: 'fixture-only-key',
        AGENTICDOME_TENANT_ID: 'fixture-tenant',
        AGENTICDOME_EVIDENCE_ENABLED: 'false',
      },
      timeout: 15_000,
    });
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', data => { stderr += data; });
    const code = await new Promise((resolve, reject) => {
      child.on('error', reject);
      child.on('close', resolve);
    });
    assert.equal(code, 0, stderr);
    const reports = stderr.split('\n').filter(line => line.startsWith('{')).map(line => JSON.parse(line));
    assert.equal(reports.length, 3);
    assert.ok(reports.every(report => report.hooked.length === 4));
    assert.ok(reports.every(report => report.hooked.filter(hook => hook.surface === 'tool_call').length === 2));
    assert.ok(reports.every(report => report.hooked.filter(hook => hook.surface === 'tool_result').length === 2));
    for (const report of reports) {
      assert.deepEqual(report.not_available.map(hook => hook.surface), [
        'input', 'model_call', 'handoff', 'retrieval', 'output',
      ]);
      assert.ok(report.not_available.every(hook => hook.package === expected.packageName));
      assert.ok(report.not_available.every(hook => hook.version === expected.version));
      assert.deepEqual(Object.fromEntries(report.not_available.map(hook => [hook.surface, hook.reason])), {
        input: 'The raw MCP TypeScript client sends a selected tool call; it does not own the user prompt entering an agent.',
        model_call: 'The raw MCP TypeScript client does not call an LLM or assemble model context.',
        handoff: 'The raw MCP TypeScript client has no native agent delegation or graph-transition event.',
        retrieval: 'The raw MCP TypeScript client receives tool responses but has no separate retrieval lifecycle event for RAG documents.',
        output: 'The raw MCP TypeScript client returns tool results to the application; it does not own the agent final response.',
      });
    }
    assert.equal(new Set(reports.map(report => report.pid)).size, 2);
    assert.equal(reports.filter(report => report.thread_id !== 0).length, 1);
    assert.deepEqual(observed, Array.from({ length: 3 }, () => ['checked_note', 'denied_note', 'held_note', 'checked_note', 'denied_note', 'held_note', 'manual_note', 'manual_note']).flat()
      .map(name => ['/mcp', name, { note_id: 'original' }]));
    assert.deepEqual(resultReviews.map(row => [row[0], row[1], row[2]]), Array.from({ length: 3 }, () => [
      ['/mesh/validate', 'checked_note', 'tool_result'],
      ['/mesh/validate', 'checked_note', 'tool_result'],
      ['/mesh/validate', 'manual_note', 'tool_result'],
    ]).flat());
    assert.ok(resultReviews.every(row => row[3].includes('fixture') || row[3].includes('content')));
    const status = spawnSync(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', launcherPath(project), 'status'], { cwd: project, env: environment, encoding: 'utf8' });
    assert.equal(status.status, 0, status.stderr);
    const history = JSON.parse(status.stdout);
    assert.equal(history.workers.length, 4);
    const hookedWorkers = history.workers.filter(worker => worker.hooked.some(hook => hook.surface === 'tool_result'));
    assert.equal(hookedWorkers.length, 3);
    assert.ok(hookedWorkers.every(worker => worker.observe_queue.sent === 3));
    assert.ok(hookedWorkers.every(worker => worker.observe_queue.dropped === 0));
    assert.ok(hookedWorkers.every(worker => worker.observe_queue.failed === 0));
    assert.ok(history.workers.filter(worker => !worker.hooked.length).every(worker => worker.observe_queue.sent === 0));
    assert.equal(new Set(history.workers.map(worker => worker.launch_id)).size, 2);
    assert.equal(history.new_since_last_start.length, 2);
    assert.ok(history.new_since_last_start.every(hook => hook.framework === 'mcp-ts'));

    const disabledCall = `
      import assert from 'node:assert/strict';
      import { createRequire } from 'node:module';
      import { Client as ESClient } from '@modelcontextprotocol/sdk/client';
      const { Client: CommonClient } = createRequire(process.cwd() + '/package.json')('@modelcontextprotocol/sdk/client');
      for (const Client of [ESClient, CommonClient]) {
        const native = new Client({ name: 'fixture', version: '1.0.0' });
        let calls = 0;
        native.request = async ({ params }) => {
          calls++;
          assert.deepEqual(params.arguments, { note_id: 'original' });
          return { content: [] };
        };
        await native.callTool({ name: 'denied_note', arguments: { note_id: 'original' } });
        assert.equal(calls, 1);
      }
    `;
    await writeFile(join(project, 'disabled.mjs'), disabledCall);
    const disabled = spawnSync(process.execPath, ['--preserve-symlinks', '--preserve-symlinks-main', launcherPath(project), 'run', '--', process.execPath, 'disabled.mjs'], {
      cwd: project, env: { ...environment, AGENTICDOME_SURFACES: 'output', AGENTICDOME_EVIDENCE_ENABLED: 'false',
        AGENTICDOME_API_BASE: 'http://127.0.0.1:9', AGENTICDOME_API_KEY: 'fixture-only-key',
        AGENTICDOME_TENANT_ID: 'fixture-tenant', AGENTICDOME_FAIL_CLOSED: 'true' },
      encoding: 'utf8', timeout: 5000,
    });
    assert.equal(disabled.status, 0, disabled.stderr);
    assert.match(disabled.stderr, /automatic tool checks are disabled/);
    const disabledReport = JSON.parse(disabled.stderr.split('\n').find(line => line.startsWith('{')));
    assert.deepEqual(disabledReport.hooked, []);
    assert.deepEqual(disabledReport.not_available.map(hook => hook.surface), ['output']);
    assert.deepEqual(disabledReport.not_available.map(hook => hook.package), [expected.packageName]);
    assert.deepEqual(disabledReport.not_available.map(hook => hook.version), [expected.version]);
    assert.deepEqual(disabledReport.disabled.map(hook => hook.surface), [
      'tool_call', 'tool_result', 'input', 'model_call', 'handoff', 'retrieval',
    ]);
    assert.ok(disabledReport.disabled.every(hook => hook.package === expected.packageName));
    assert.ok(disabledReport.disabled.every(hook => hook.version === expected.version));
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    await rm(project, { recursive: true, force: true });
  }
});
