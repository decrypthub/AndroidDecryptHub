import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = (rel: string) => readFileSync(new URL(`../../${rel}`, import.meta.url), 'utf8');

test('slot/site hooks use non-faulting reads and report unreadable live state', () => {
  const internal = read('agent/src/bootstrap/agent_internal.h');
  assert.match(internal, /ssize_t adh_mem_read_safe\(void \*dst, size_t n, unsigned long long addr\);/);

  const memRead = read('agent/src/bootstrap/mem_read.c');
  const helper = memRead.slice(memRead.indexOf('ssize_t adh_mem_read_safe('), memRead.indexOf('// Drop the cached fd.'));
  assert.match(helper, /process_vm_readv\(adh_raw_getpid\(\)/);
  assert.match(helper, /pread\(fd, dst, n/);
  assert.doesNotMatch(helper, /adh_mem_copy_guarded/);
  // The guarded direct fallback used by command reads stays unchanged.
  assert.match(memRead, /return adh_mem_read_direct\(dst, n, addr\);/);
  assert.match(memRead, /return adh_mem_copy_guarded\(dst, \(const void \*\)\(uintptr_t\)addr, n, 0\);/);

  const slot = read('agent/src/hook/slot_hooks.c');
  assert.doesNotMatch(slot, /adh_mem_read_direct/);
  assert.doesNotMatch(slot, /\*ctx->entries\[i\]\.at/);
  assert.match(slot, /adh_mem_read_safe\(&now, sizeof\(now\),/);
  assert.match(slot, /\\"now\\":%s,\\"unreadable\\":%s/);
  assert.match(slot, /json_escape\(ctx->entries\[i\]\.mod/);

  const site = read('agent/src/hook/site_hooks.c');
  assert.doesNotMatch(site, /adh_mem_read_direct/);
  assert.match(site, /static int range_readable_len\(/);
  assert.match(site, /adh_mem_read_safe\(insn, sizeof\(insn\), stub_addr\)/);
  assert.match(site, /adh_mem_read_safe\(chunk_buf, want, start \+ off\)/);
  assert.match(site, /adh_mem_read_safe\(&live,\s*sizeof\(live\),/);
  assert.match(site, /adh_mem_read_safe\(&now,\s*sizeof\(now\),/);
  assert.match(site, /\\"now\\":%s,\\"unreadable\\":%s/);
  assert.match(site, /json_escape\(ctx->sites\[i\]\.mod/);
});
