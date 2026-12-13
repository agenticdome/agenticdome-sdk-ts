import { guardedToolExecutor } from '../index';

const originalSurfaces = process.env.AGENTICDOME_SURFACES;

const call = {
  agentId: 'fixture-agent',
  sessionId: 'fixture-session',
  toolName: 'read_note',
  toolArgs: { note_id: 'original' },
};

afterEach(() => {
  if (originalSurfaces === undefined) delete process.env.AGENTICDOME_SURFACES;
  else process.env.AGENTICDOME_SURFACES = originalSurfaces;
});

test('the executor receives the reviewed snapshot after one authorization', async () => {
  const authorize = jest.fn().mockResolvedValue({ verdict: 'REDACTED', sanitized_tool_args: {} });
  const execute = jest.fn().mockResolvedValue('ok');
  const protectedTool = guardedToolExecutor({ guardrailValidate: authorize }, execute);

  await expect(protectedTool(call)).resolves.toBe('ok');
  expect(authorize).toHaveBeenCalledTimes(1);
  expect(authorize.mock.calls[0][0]).toMatchObject(call);
  expect(execute).toHaveBeenCalledTimes(1);
  expect(execute).toHaveBeenCalledWith({ ...call, toolArgs: {} });
  expect(call.toolArgs).toEqual({ note_id: 'original' });
});

test.each([{ verdict: 'BLOCKED' }, { verdict: 'APPROVAL_REQUIRED' }, {}, { verdict: 'REDACTED' }])(
  'the executor never runs after an unauthorized action (%j)', async decision => {
    const execute = jest.fn();
    const protectedTool = guardedToolExecutor({ guardrailValidate: jest.fn().mockResolvedValue(decision) }, execute);
    await expect(protectedTool(call)).rejects.toThrow('denied the application tool call');
    expect(execute).not.toHaveBeenCalled();
  },
);

test('the executor observes tool results after returning the unchanged application value', async () => {
  const authorize = jest.fn().mockResolvedValue({ verdict: 'ALLOWED' });
  let releaseMesh!: () => void;
  const meshValidate = jest.fn().mockImplementation(() => new Promise<void>(resolve => {
    releaseMesh = resolve;
  }));
  const result = { content: 'customer alice@example.com' };
  const execute = jest.fn().mockResolvedValue(result);
  const protectedTool = guardedToolExecutor({ guardrailValidate: authorize, meshValidate }, execute);

  await expect(protectedTool(call)).resolves.toBe(result);
  expect(meshValidate).not.toHaveBeenCalled();

  await new Promise(resolve => setImmediate(resolve));
  expect(meshValidate).toHaveBeenCalledTimes(1);
  expect(meshValidate.mock.calls[0][0]).toMatchObject({
    text: JSON.stringify(result),
    agentId: 'fixture-agent',
    sessionId: 'fixture-session',
    direction: 'output',
    platform: 'typescript',
    policyContext: {
      tool_name: 'read_note',
      sdk_surface: 'tool_result',
      sdk_surface_mode: 'observe',
    },
  });
  releaseMesh();
});

test('tool result observation respects surface opt out', async () => {
  process.env.AGENTICDOME_SURFACES = 'tool_call';
  const meshValidate = jest.fn();
  const protectedTool = guardedToolExecutor(
    { guardrailValidate: jest.fn().mockResolvedValue({ verdict: 'ALLOWED' }), meshValidate },
    jest.fn().mockResolvedValue('private fixture result'),
  );

  await expect(protectedTool(call)).resolves.toBe('private fixture result');
  await new Promise(resolve => setImmediate(resolve));
  expect(meshValidate).not.toHaveBeenCalled();
});
