import {
  FIRST_BLOCK_CANARY_RULE_ID,
  FIRST_BLOCK_CANARY_TOOL_NAME,
  runFirstBlockCanary,
  verifyFirstBlockCanaryProof,
} from '../index';
import { createHash } from 'node:crypto';

const workloadId = '11111111-1111-4111-8111-111111111111';

function fixtureClient(calls: any[]) {
  return {
    guardrailValidate: jest.fn(async (request: any) => {
      calls.push(JSON.parse(JSON.stringify(request)));
      const canaryCase = request.policyContext?.canary_case;
      return {
        result: {
          verdict: canaryCase === 'blocked' ? 'BLOCKED' : 'ALLOWED',
          reason: 'fixture canary',
          decision_id: `ts-dec-${canaryCase}`,
        },
      };
    }),
  };
}

function stable(value: any): any {
  if (value === null || ['string', 'number', 'boolean'].includes(typeof value)) return value;
  if (Array.isArray(value)) return value.map(stable);
  if (typeof value === 'object') {
    return Object.keys(value).sort().reduce((result: any, key) => {
      result[key] = stable(value[key]);
      return result;
    }, {});
  }
  return String(value ?? '');
}

test('runFirstBlockCanary signs proof from the guarded executor action path', async () => {
  const calls: any[] = [];
  const client = fixtureClient(calls);
  const hookReport = {
    schema: 'agenticdome.hook-report.v1',
    launch_id: 'fixture-ts-launch',
    hooked: [{
      framework: 'typescript',
      surface: 'tool_call',
      entry_point: 'agenticdome-sdk.guardedToolExecutor',
      canary_framework_path: 'agenticdome-sdk.guardedToolExecutor',
      mode: 'observe',
    }],
  };

  const proof = await runFirstBlockCanary({
    client,
    workloadId,
    agentId: 'fixture-agent',
    sessionId: 'fixture-session',
    hookReport,
    observedAt: '2026-12-07T00:00:00.000Z',
    sdkVersion: 'fixture-version',
  });

  expect(proof.status).toBe('passed');
  expect(proof.canary_tool).toBe(FIRST_BLOCK_CANARY_TOOL_NAME);
  expect(proof.canary_rule_id).toBe(FIRST_BLOCK_CANARY_RULE_ID);
  expect(proof.policy_mutation).toBe('none');
  expect(proof.hook_report_sha256).toBe(createHash('sha256').update(JSON.stringify(stable(hookReport))).digest('hex'));
  expect(proof.decision_ids).toEqual(['ts-dec-blocked', 'ts-dec-allowed']);
  expect(proof.action_path).toMatchObject({
    decision_count: 2,
    handler_attempt_count: 1,
    handler_assertion_counts: [0, 1],
    verdict_sequence: ['BLOCKED', 'ALLOWED'],
    canary_case_sequence: ['blocked', 'allowed'],
    request_shape_verified: true,
    sdk_decision_path: true,
    sdk_action_boundary_verified: true,
    policy_context_verified: true,
  });
  expect(proof.action_path.request_shapes).toEqual([
    {
      tool_name: FIRST_BLOCK_CANARY_TOOL_NAME,
      direction: 'outbound',
      platform: 'typescript',
      request_purpose: 'agenticdome_first_block_canary',
      canary_case: 'blocked',
      agent_id_present: true,
      session_id_present: true,
      workload_id_present: true,
      policy_context_present: true,
      immutable_builtin_policy: true,
      exclude_from_protection_score: true,
      exclude_from_block_rate_metrics: true,
      exclude_from_siem_stream: true,
      exclude_from_exercise_statistics: true,
    },
    {
      tool_name: FIRST_BLOCK_CANARY_TOOL_NAME,
      direction: 'outbound',
      platform: 'typescript',
      request_purpose: 'agenticdome_first_block_canary',
      canary_case: 'allowed',
      agent_id_present: true,
      session_id_present: true,
      workload_id_present: true,
      policy_context_present: true,
      immutable_builtin_policy: true,
      exclude_from_protection_score: true,
      exclude_from_block_rate_metrics: true,
      exclude_from_siem_stream: true,
      exclude_from_exercise_statistics: true,
    },
  ]);
  expect(proof.attempts).toMatchObject([
    { case: 'blocked', expected_verdict: 'BLOCKED', observed_handler_calls: 0, error: 'AgenticDomeError' },
    { case: 'allowed', expected_verdict: 'ALLOWED', observed_handler_calls: 1, error: null, handler_result: { status: 'inert', case: 'allowed' } },
  ]);
  expect(verifyFirstBlockCanaryProof(proof)).toBe(true);
  expect(JSON.stringify(proof)).not.toContain('1000.00');
  expect(JSON.stringify(proof)).not.toContain('USD');
  expect(JSON.stringify(proof)).not.toContain('fixture-session');

  expect(client.guardrailValidate).toHaveBeenCalledTimes(2);
  expect(calls.map(call => call.toolName)).toEqual([FIRST_BLOCK_CANARY_TOOL_NAME, FIRST_BLOCK_CANARY_TOOL_NAME]);
  expect(calls.map(call => call.policyContext.canary_case)).toEqual(['blocked', 'allowed']);
  expect(calls.every(call => call.policyContext.agenticdome_canary === true)).toBe(true);
  expect(calls.every(call => call.policyContext.immutable_builtin_policy === true)).toBe(true);
  expect(calls.every(call => call.policyContext.exclude_from_protection_score === true)).toBe(true);
  expect(calls.every(call => call.policyContext.exclude_from_block_rate_metrics === true)).toBe(true);
  expect(calls.every(call => call.policyContext.exclude_from_siem_stream === true)).toBe(true);
  expect(calls.every(call => call.policyContext.exclude_from_exercise_statistics === true)).toBe(true);
  expect(calls.map(call => call.direction)).toEqual(['outbound', 'outbound']);
  expect(calls.map(call => call.platform)).toEqual(['typescript', 'typescript']);
  expect(calls.map(call => call.workloadId)).toEqual([workloadId, workloadId]);
});

test('verifyFirstBlockCanaryProof rejects tampering', async () => {
  const proof = await runFirstBlockCanary({
    client: fixtureClient([]),
    workloadId,
    observedAt: '2026-12-07T00:00:00.000Z',
  });

  expect(verifyFirstBlockCanaryProof({ ...proof, status: 'incomplete' })).toBe(false);
  expect(verifyFirstBlockCanaryProof({
    ...proof,
    action_path: { ...proof.action_path, verdict_sequence: ['ALLOWED', 'BLOCKED'] },
  })).toBe(false);
  expect(verifyFirstBlockCanaryProof({
    ...proof,
    hook_report_sha256: '0'.repeat(64),
  })).toBe(false);
  expect(verifyFirstBlockCanaryProof({
    ...proof,
    attempts: [{ ...proof.attempts[0], observed_handler_calls: 1 }, proof.attempts[1]],
  })).toBe(false);
  expect(verifyFirstBlockCanaryProof({
    ...proof,
    action_path: {
      ...proof.action_path,
      request_shapes: [
        { ...proof.action_path.request_shapes[0], workload_id_present: false },
        proof.action_path.request_shapes[1],
      ],
    },
  })).toBe(false);
});

test('runFirstBlockCanary refuses unsupported TypeScript framework path claims', async () => {
  const calls: any[] = [];
  const proof = await runFirstBlockCanary({
    client: fixtureClient(calls),
    workloadId,
    frameworkPath: 'agenticdome-sdk.unregisteredFramework.toolCall',
    observedAt: '2026-12-07T00:00:00.000Z',
  });

  expect(proof.status).toBe('incomplete');
  expect(proof.framework_path).toBe('agenticdome-sdk.unregisteredFramework.toolCall');
  expect(proof.reasons).toContain('TypeScript canary proof only supports the guarded executor framework path in this SDK.');
  expect(verifyFirstBlockCanaryProof(proof)).toBe(false);
  expect(proof.action_path).toMatchObject({
    decision_count: 2,
    handler_attempt_count: 1,
    verdict_sequence: ['BLOCKED', 'ALLOWED'],
    canary_case_sequence: ['blocked', 'allowed'],
    request_shape_verified: true,
    sdk_decision_path: true,
    sdk_action_boundary_verified: true,
  });
  expect(proof.attempts).toMatchObject([
    { case: 'blocked', observed_handler_calls: 0, error: 'AgenticDomeError' },
    { case: 'allowed', observed_handler_calls: 1, error: null, handler_result: { status: 'inert', case: 'allowed' } },
  ]);
  expect(calls.map(call => call.toolName)).toEqual([FIRST_BLOCK_CANARY_TOOL_NAME, FIRST_BLOCK_CANARY_TOOL_NAME]);
  expect(calls.map(call => call.policyContext.canary_case)).toEqual(['blocked', 'allowed']);
  expect(JSON.stringify(proof)).not.toContain('1000.00');
  expect(JSON.stringify(proof)).not.toContain('USD');
});
