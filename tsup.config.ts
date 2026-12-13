import { defineConfig } from 'tsup';

const shared = {
  dts: true,
  sourcemap: true,
  platform: 'node' as const,
  splitting: false,
  treeshake: true,
};

export default defineConfig([{
  ...shared,
  entry: ['index.ts'],
  format: ['esm', 'cjs'],
  clean: true,
  target: 'es2020',
  outDir: 'dist',
  outExtension({ format }) {
    return {
      js: format === 'esm' ? '.mjs' : '.cjs'
    };
  }
}, {
  ...shared,
  entry: ['auto.ts'],
  format: ['esm'],
  target: 'node18',
  outDir: 'dist/preload',
  outExtension: () => ({ js: '.mjs' }),
}]);
