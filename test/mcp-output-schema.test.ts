import { McpSchemaCache } from '../mcp-schema';

test('tool results are checked against the caller-specific contract captured at dispatch', () => {
  const cache = new McpSchemaCache();
  const tool = { name: 'lookup', inputSchema: { type: 'object' } };
  cache.install('a', [{ ...tool, outputSchema: { type: 'object', required: ['count'], properties: { count: { type: 'integer' } } } }]);
  const check = cache.outputCheck('a', 'lookup')!;
  expect(cache.outputCheck('b', 'lookup')).toBeUndefined();
  expect(cache.install('a', [tool])).toEqual(['lookup']);
  expect(cache.outputCheck('a', 'lookup')).toBeUndefined();
  check({ result: { structuredContent: { count: 2 } } });
  check({ result: { isError: true } });
  expect(() => check({ result: {} })).toThrow();
  expect(() => check({ result: { structuredContent: { count: 'two' } } })).toThrow();
});
