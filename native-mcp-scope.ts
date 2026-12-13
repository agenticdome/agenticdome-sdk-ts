import { AsyncLocalStorage } from 'node:async_hooks';
import { isDeepStrictEqual } from 'node:util';

type Admission = {
  connection: string;
  server: string;
  name: string;
  args: Record<string, unknown>;
  used: boolean;
};

const marker = Symbol.for('agenticdome.native-mcp-admission.v1');
const processScope = globalThis as typeof globalThis & { [marker]?: AsyncLocalStorage<Admission> };

export function enableNativeMcpAdmission(): void {
  processScope[marker] ??= new AsyncLocalStorage<Admission>();
}

export function forwardAdmittedMcp<T>(admission: () => Omit<Admission, 'used'>, forward: () => Promise<T> | T): Promise<T> | T {
  const scope = processScope[marker];
  if (!scope) return forward();
  // The forwarder can mutate its input while routing. Bind the one-use admission to a snapshot.
  const approved = admission();
  const entry = { ...approved, args: structuredClone(approved.args), used: false };
  return scope.run(entry, async () => {
    try { return await forward(); }
    finally { entry.used = true; }
  });
}

export function consumeNativeMcpAdmission(connection: string, server: string, name: string, args: Record<string, unknown>): boolean {
  const approved = processScope[marker]?.getStore();
  if (!approved || approved.used || approved.connection !== connection || approved.server !== server
    || approved.name !== name || !isDeepStrictEqual(approved.args, args)) return false;
  approved.used = true;
  return true;
}
