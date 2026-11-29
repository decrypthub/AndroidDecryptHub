import { createRequire } from 'node:module';
const require = createRequire(new URL('../../daemon/package.json', import.meta.url));
const ts = require('typescript');

// Only the command dispatcher defines raw Agent operations. Authorization classifiers
// also compare op strings, but are neither additional dispatches nor extra capabilities.
export function agentDispatchOps(source) {
  const start = source.indexOf('static int dispatch_unlocked(');
  if (start < 0) throw new Error('Agent dispatch_unlocked definition missing');
  return [...source.slice(start).matchAll(/if\s*\(\s*strcmp\(op,\s*"([a-z0-9_]+)"\)\s*==\s*0\)/g)].map(match => match[1]);
}

// Compiler preprocessing covers both quote styles, side-effect imports and literal
// dynamic imports; a formatter change must not silently drop a production module.
export function relativeImports(source) {
  return ts.preProcessFile(source, true, true).importedFiles.map(file => file.fileName).filter(name => name.startsWith('.'));
}
