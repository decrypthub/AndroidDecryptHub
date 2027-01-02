import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { CAPTURES } from '../src/host_environment.ts';
import { dumps } from '../src/artifact_store.ts';
import { sessions } from '../src/session_store.ts';
import { DEX_INDEX_FILE, ensureDexIndex, deleteDexDocument, searchDexIndex, searchDexIndexMulti } from '../src/dex_index.ts';
import { verifyDexLayout, parseDex, listDexClassDefs } from '../src/dex.ts';
import { findDexdump } from '../src/dalvik.ts';
import { MAX_MULTI_DEX_FANOUT, runDexIndexSearch, runDexMethodCode, runDexMethodCodeHttp } from '../src/dex_multi.ts';
import { MCP_MAP, MCP_TOOLS } from '../src/mcp.ts';
import { TOOL_POLICIES, describeTool } from '../src/operation_registry.ts';
import type { AgentSession, DumpMeta } from '../src/host_types.ts';

// ---- Minimal spec-compliant DEX 035 builder for deterministic multi-DEX fixtures ----
function uleb128(v: number): Buffer {
  const b: number[] = [];
  do { let x = v & 0x7f; v >>>= 7; if (v) x |= 0x80; b.push(x); } while (v);
  return Buffer.from(b);
}
function adler32(buf: Buffer): number {
  let a = 1, b = 0;
  for (let i = 0; i < buf.length; i++) { a = (a + buf[i]) % 65521; b = (b + a) % 65521; }
  return ((b << 16) | a) >>> 0;
}
function align4(n: number): number { return (n + 3) & ~3; }

interface SpecMethod {
  name: string;
  retType?: string; // default 'V' or 'Ljava/lang/String;'
  constString?: string;
  invokeStatic?: { cls: string; name: string; retType?: string };
}
interface SpecClass {
  descriptor: string;
  methods: SpecMethod[];
}

function buildSyntheticDex(classesSpec: SpecClass[], extraStrings: string[] = []): Buffer {
  const stringSet = new Set<string>(['Ljava/lang/Object;', 'V', ...extraStrings]);
  const typeSet = new Set<string>(['Ljava/lang/Object;', 'V']);
  const protoKeys = new Set<string>();
  const methodKeys = new Set<string>();

  const addProto = (ret: string) => {
    const shorty = ret === 'V' ? 'V' : 'L';
    stringSet.add(shorty);
    stringSet.add(ret);
    typeSet.add(ret);
    protoKeys.add(`${shorty}|${ret}`);
  };
  const addMethod = (cls: string, name: string, ret: string) => {
    stringSet.add(cls);
    typeSet.add(cls);
    stringSet.add(name);
    addProto(ret);
    methodKeys.add(`${cls}|${name}|${ret}`);
  };

  for (const c of classesSpec) {
    stringSet.add(c.descriptor);
    typeSet.add(c.descriptor);
    for (const m of c.methods) {
      const ret = m.retType ?? 'V';
      addMethod(c.descriptor, m.name, ret);
      if (m.constString !== undefined) stringSet.add(m.constString);
      if (m.invokeStatic) addMethod(m.invokeStatic.cls, m.invokeStatic.name, m.invokeStatic.retType ?? 'V');
    }
  }

  const strings = [...stringSet].sort((a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));
  const strIdx = new Map(strings.map((s, i) => [s, i]));
  const types = [...typeSet].sort((a, b) => strIdx.get(a)! - strIdx.get(b)!);
  const typeIdx = new Map(types.map((t, i) => [t, i]));
  const protos = [...protoKeys]
    .map((k) => { const [shorty, ret] = k.split('|'); return { shorty, ret, shortyIdx: strIdx.get(shorty)!, retIdx: typeIdx.get(ret)! }; })
    .sort((a, b) => a.retIdx - b.retIdx);
  const protoIdx = new Map(protos.map((p, i) => [p.ret, i]));
  const methods = [...methodKeys]
    .map((k) => {
      const [cls, name, ret] = k.split('|');
      return { cls, name, ret, cIdx: typeIdx.get(cls)!, nIdx: strIdx.get(name)!, pIdx: protoIdx.get(ret)! };
    })
    .sort((a, b) => a.cIdx - b.cIdx || a.nIdx - b.nIdx || a.pIdx - b.pIdx);
  const methodIdx = new Map(methods.map((m, i) => [`${m.cls}|${m.name}|${m.ret}`, i]));

  const headerSize = 0x70;
  const stringIdsOff = headerSize;
  const typeIdsOff = stringIdsOff + strings.length * 4;
  const protoIdsOff = typeIdsOff + types.length * 4;
  const methodIdsOff = protoIdsOff + protos.length * 12;
  const classDefsOff = methodIdsOff + methods.length * 8;
  const dataOff = align4(classDefsOff + classesSpec.length * 32);

  let cursor = dataOff;
  // 1. string_data items
  const stringDataOff = cursor;
  const stringDataOffsets: number[] = [];
  const stringDataBufs: Buffer[] = [];
  for (const s of strings) {
    stringDataOffsets.push(cursor);
    const bytes = Buffer.from(s, 'utf8');
    const item = Buffer.concat([uleb128(s.length), bytes, Buffer.from([0])]);
    stringDataBufs.push(item);
    cursor += item.length;
  }

  // 2. code_items (4-byte aligned)
  cursor = align4(cursor);
  const codeItemsStart = cursor;
  const codeItemOffsets = new Map<string, number>();
  const codeItemParts: { off: number; buf: Buffer }[] = [];
  for (const c of classesSpec) {
    for (const m of c.methods) {
      const ret = m.retType ?? 'V';
      const key = `${c.descriptor}|${m.name}|${ret}`;
      const words: number[] = [];
      if (m.constString !== undefined) {
        words.push(0x001a, strIdx.get(m.constString)!);
      }
      if (m.invokeStatic) {
        const targetKey = `${m.invokeStatic.cls}|${m.invokeStatic.name}|${m.invokeStatic.retType ?? 'V'}`;
        words.push(0x0071, methodIdx.get(targetKey)!, 0x0000);
      }
      if (ret === 'V') words.push(0x000e); // return-void
      else words.push(0x0011);             // return-object v0

      const ci = Buffer.alloc(16 + words.length * 2);
      ci.writeUInt16LE(2, 0);              // registers_size
      ci.writeUInt16LE(0, 2);              // ins_size
      ci.writeUInt16LE(0, 4);              // outs_size
      ci.writeUInt16LE(0, 6);              // tries_size
      ci.writeUInt32LE(0, 8);              // debug_info_off
      ci.writeUInt32LE(words.length, 12);  // insns_size
      words.forEach((w, i) => ci.writeUInt16LE(w, 16 + i * 2));

      cursor = align4(cursor);
      codeItemOffsets.set(key, cursor);
      codeItemParts.push({ off: cursor, buf: ci });
      cursor += ci.length;
    }
  }

  // 3. class_data items
  const classDataStart = cursor;
  const classDataOffsets: number[] = [];
  const classDataParts: { off: number; buf: Buffer }[] = [];
  for (const c of classesSpec) {
    const direct = c.methods
      .map((m) => {
        const ret = m.retType ?? 'V';
        const key = `${c.descriptor}|${m.name}|${ret}`;
        return { midx: methodIdx.get(key)!, codeOff: codeItemOffsets.get(key)! };
      })
      .sort((a, b) => a.midx - b.midx);
    const parts: Buffer[] = [uleb128(0), uleb128(0), uleb128(direct.length), uleb128(0)];
    let prev = 0;
    for (const d of direct) {
      parts.push(uleb128(d.midx - prev), uleb128(0x0009), uleb128(d.codeOff));
      prev = d.midx;
    }
    const cd = Buffer.concat(parts);
    classDataOffsets.push(cursor);
    classDataParts.push({ off: cursor, buf: cd });
    cursor += cd.length;
  }

  // 4. map_list (4-byte aligned at end)
  cursor = align4(cursor);
  const mapOff = cursor;
  const mapItems: Array<[number, number, number]> = [
    [0x0000, 1, 0],
    [0x0001, strings.length, stringIdsOff],
    [0x0002, types.length, typeIdsOff],
    [0x0003, protos.length, protoIdsOff],
    [0x0005, methods.length, methodIdsOff],
    [0x0006, classesSpec.length, classDefsOff],
    [0x2002, strings.length, stringDataOff],
    ...(codeItemParts.length > 0 ? [[0x2001, codeItemParts.length, codeItemsStart] as [number, number, number]] : []),
    ...(classDataParts.length > 0 ? [[0x2000, classDataParts.length, classDataStart] as [number, number, number]] : []),
    [0x1000, 1, mapOff],
  ];
  const fileSize = mapOff + 4 + mapItems.length * 12;
  const out = Buffer.alloc(fileSize);

  // Header
  Buffer.from('dex\n035\0', 'latin1').copy(out, 0);
  out.writeUInt32LE(fileSize, 32);
  out.writeUInt32LE(headerSize, 36);
  out.writeUInt32LE(0x12345678, 40);
  out.writeUInt32LE(mapOff, 52);
  out.writeUInt32LE(strings.length, 56); out.writeUInt32LE(stringIdsOff, 60);
  out.writeUInt32LE(types.length, 64); out.writeUInt32LE(typeIdsOff, 68);
  out.writeUInt32LE(protos.length, 72); out.writeUInt32LE(protoIdsOff, 76);
  out.writeUInt32LE(0, 80); out.writeUInt32LE(0, 84);
  out.writeUInt32LE(methods.length, 88); out.writeUInt32LE(methodIdsOff, 92);
  out.writeUInt32LE(classesSpec.length, 96); out.writeUInt32LE(classDefsOff, 100);
  out.writeUInt32LE(fileSize - dataOff, 104); out.writeUInt32LE(dataOff, 108);

  strings.forEach((_, i) => out.writeUInt32LE(stringDataOffsets[i], stringIdsOff + i * 4));
  types.forEach((t, i) => out.writeUInt32LE(strIdx.get(t)!, typeIdsOff + i * 4));
  protos.forEach((p, i) => {
    const o = protoIdsOff + i * 12;
    out.writeUInt32LE(p.shortyIdx, o);
    out.writeUInt32LE(p.retIdx, o + 4);
    out.writeUInt32LE(0, o + 8);
  });
  methods.forEach((m, i) => {
    const o = methodIdsOff + i * 8;
    out.writeUInt16LE(m.cIdx, o);
    out.writeUInt16LE(m.pIdx, o + 2);
    out.writeUInt32LE(m.nIdx, o + 4);
  });
  const objIdx = typeIdx.get('Ljava/lang/Object;')!;
  classesSpec.forEach((c, i) => {
    const o = classDefsOff + i * 32;
    out.writeUInt32LE(typeIdx.get(c.descriptor)!, o);
    out.writeUInt32LE(0x0001, o + 4);
    out.writeUInt32LE(objIdx, o + 8);
    out.writeUInt32LE(0, o + 12);
    out.writeUInt32LE(0xffffffff, o + 16);
    out.writeUInt32LE(0, o + 20);
    out.writeUInt32LE(classDataOffsets[i], o + 24);
    out.writeUInt32LE(0, o + 28);
  });

  stringDataBufs.forEach((b, i) => b.copy(out, stringDataOffsets[i]));
  codeItemParts.forEach(({ off, buf }) => buf.copy(out, off));
  classDataParts.forEach(({ off, buf }) => buf.copy(out, off));

  out.writeUInt32LE(mapItems.length, mapOff);
  mapItems.forEach(([type, size, off], i) => {
    const e = mapOff + 4 + i * 12;
    out.writeUInt16LE(type, e);
    out.writeUInt16LE(0, e + 2);
    out.writeUInt32LE(size, e + 4);
    out.writeUInt32LE(off, e + 8);
  });

  const sig = createHash('sha1').update(out.subarray(32)).digest();
  sig.copy(out, 12);
  out.writeUInt32LE(adler32(out.subarray(12)), 8);
  return out;
}

interface FixtureHandle {
  sha: string;
  path: string;
  buf: Buffer;
}

function stageDexArtifact(
  buf: Buffer,
  meta: { sessionId: string; package: string; tag?: string; capturedAt?: number; index?: boolean },
  cleanupShas: string[],
  cleanupFiles: string[],
): FixtureHandle {
  const sha = createHash('sha256').update(buf).digest('hex');
  mkdirSync(CAPTURES, { recursive: true });
  const filePath = join(CAPTURES, `${sha.slice(0, 16)}.dex.bin`);
  writeFileSync(filePath, buf);
  cleanupFiles.push(filePath);
  const entry: DumpMeta = {
    sha256: sha,
    size: buf.length,
    requestedSize: buf.length,
    complete: true,
    source: 'region',
    addr: '7000000000',
    tag: meta.tag ?? 'dex-all',
    sessionId: meta.sessionId,
    package: meta.package,
    capturedAt: meta.capturedAt ?? Date.now(),
    path: filePath,
    kind: 'dex',
  };
  dumps.set(sha, entry);
  cleanupShas.push(sha);
  if (meta.index !== false) ensureDexIndex(buf);
  return { sha, path: filePath, buf };
}

function fakeSession(sessionId: string, pkg: string, deviceId?: string): AgentSession {
  return {
    sessionId,
    pid: 12345,
    uid: 10200,
    package: pkg,
    process: pkg,
    abi: 'arm64-v8a',
    android: '15',
    sdk: 35,
    entry: 'zygisk',
    agentVer: '3.9.0',
    connectedAt: Date.now(),
    lastSeen: Date.now(),
    online: true,
    mapsCount: 0,
    regionsSample: [],
    ...(deviceId ? {
      route: {
        kind: 'device-runtime' as const,
        connectionId: 'conn-1',
        daemonInstanceId: 'daemon-1',
        target: {
          deviceId,
          bootId: 'boot-1',
          package: pkg,
          process: pkg,
          pid: 12345,
          uid: 10200,
          starttimeTicks: '100',
          agentInstanceId: '0123456789abcdef0123456789abcdef',
        },
      },
    } : {}),
  };
}

test('TOOL_POLICIES remains 100 tools and dex_index_search/dex_method_code accept deviceId', () => {
  assert.equal(Object.keys(TOOL_POLICIES).length, 100);
  assert.equal(MCP_TOOLS.length, 100);
  const s1 = describeTool('dex_index_search', { query: 'hs.a', deviceId: '11111111-2222-3333-4444-555555555555' });
  assert.equal(s1.mode, 'analysis');
  const s2 = describeTool('dex_method_code', { class: 'hs.a', deviceId: '11111111-2222-3333-4444-555555555555' });
  assert.equal(s2.mode, 'analysis');
  // Security boundary preserved: transport:'lan' still rejected
  assert.throws(
    () => describeTool('dex_index_search', { query: 'hs.a', transport: 'lan' }),
    (e: any) => e?.code === 'UNSUPPORTED_DEVICE_ROUTING',
  );
  // JSON schema: sha is no longer required on dex_index_search
  const searchTool = MCP_MAP.get('dex_index_search')!;
  assert.deepEqual(searchTool.inputSchema.required, ['query']);
});

test('synthetic DEX fixtures pass structural layout check and lightweight class_defs reader', () => {
  const buf = buildSyntheticDex([
    {
      descriptor: 'Lhs/a;',
      methods: [{ name: 'b', retType: 'Ljava/lang/String;', constString: 'jd_sig_v5' }],
    },
  ]);
  const layout = verifyDexLayout(buf);
  assert.equal(layout.ok, true, layout.errors.join('; '));
  assert.deepEqual(listDexClassDefs(buf), ['Lhs/a;']);
  assert.equal(parseDex(buf).classes[0].name, 'Lhs/a;');
});

test('Wave-5 JD hs.a scenario: multi-DEX dex_index_search, sibling definedInOtherDex hint, and sha="all" dex_method_code', async (t) => {
  const cleanupShas: string[] = [];
  const cleanupFiles: string[] = [];
  const cleanupSessions: string[] = [];
  t.after(() => {
    for (const s of cleanupShas) { dumps.delete(s); deleteDexDocument(s); }
    for (const f of cleanupFiles) { try { unlinkSync(f); } catch {} }
    for (const sid of cleanupSessions) sessions.delete(sid);
  });

  const JD_PKG = 'com.jingdong.app.mall';
  const OTHER_PKG = 'com.other.unrelated';
  const DEV_JD = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
  const DEV_OTHER = '11111111-2222-4333-8444-555555555555';

  sessions.set('sess-jd-old', fakeSession('sess-jd-old', JD_PKG, DEV_JD));
  sessions.set('sess-jd-new', fakeSession('sess-jd-new', JD_PKG, DEV_JD));
  sessions.set('sess-other', fakeSession('sess-other', OTHER_PKG, DEV_OTHER));
  cleanupSessions.push('sess-jd-old', 'sess-jd-new', 'sess-other');

  // DEX 1 (JD): references Lhs/a;->b()Ljava/lang/String; and has decoy Lcom/jd/auths/api; (contains substring "hs/a"!)
  const dexCaller = stageDexArtifact(
    buildSyntheticDex([
      {
        descriptor: 'Lcom/jd/SignEntry;',
        methods: [{
          name: 'invoke',
          retType: 'Ljava/lang/String;',
          constString: 'hs.a',
          invokeStatic: { cls: 'Lhs/a;', name: 'b', retType: 'Ljava/lang/String;' },
        }],
      },
      {
        descriptor: 'Lcom/jd/auths/api;',
        methods: [{ name: 'b', retType: 'Ljava/lang/String;', constString: 'decoy_auths_api' }],
      },
    ]),
    { sessionId: 'sess-jd-old', package: JD_PKG, capturedAt: 1000 },
    cleanupShas, cleanupFiles,
  );

  // DEX 2 (JD): actually DEFINES Lhs/a;->b() and Lhs/a;->c()
  const dexTarget = stageDexArtifact(
    buildSyntheticDex([
      {
        descriptor: 'Lhs/a;',
        methods: [
          { name: 'b', retType: 'Ljava/lang/String;', constString: 'real_jd_sign_body' },
          { name: 'c', retType: 'V' },
        ],
      },
    ]),
    { sessionId: 'sess-jd-old', package: JD_PKG, capturedAt: 2000 },
    cleanupShas, cleanupFiles,
  );

  // DEX 3 (JD, unindexed on disk): defines Lcom/jd/LateLoaded;
  const dexUnindexed = stageDexArtifact(
    buildSyntheticDex([
      {
        descriptor: 'Lcom/jd/LateLoaded;',
        methods: [{ name: 'sign', retType: 'Ljava/lang/String;', constString: 'unindexed_secret' }],
      },
    ]),
    { sessionId: 'sess-jd-new', package: JD_PKG, capturedAt: 3000, index: false },
    cleanupShas, cleanupFiles,
  );

  // DEX 4 (different package + different device): ALSO defines Lhs/a; — must stay isolated!
  const dexOtherPkg = stageDexArtifact(
    buildSyntheticDex([
      {
        descriptor: 'Lhs/a;',
        methods: [{ name: 'b', retType: 'Ljava/lang/String;', constString: 'wrong_app_body' }],
      },
    ]),
    { sessionId: 'sess-other', package: OTHER_PKG, capturedAt: 4000 },
    cleanupShas, cleanupFiles,
  );

  // 1. Single-SHA dex_index_search remains 100% backward-compatible
  const singleSearch: any = runDexIndexSearch({ sha: dexCaller.sha, query: 'hs.a' });
  assert.equal(singleSearch.sha, dexCaller.sha);
  assert.equal(singleSearch.mode, undefined);
  assert.equal(singleSearch.classes.length, 0, 'DEX 1 does not define Lhs/a; and must not falsely match Lcom/jd/auths/api;');
  assert.ok(singleSearch.methods.some((m: any) => m.cls === 'Lhs/a;' && m.name === 'b'));
  assert.ok(singleSearch.callers.some((c: any) => c.calleeClass === 'Lhs/a;' && c.callerClass === 'Lcom/jd/SignEntry;'));

  // 2. Multi-DEX dex_index_search with sha:"all" + package isolates JD, finds Lhs/a; in DEX 2, reports unindexed DEX 3
  const multiSearch: any = runDexIndexSearch({ sha: 'all', package: JD_PKG, query: 'hs.a' });
  assert.equal(multiSearch.mode, 'multi');
  assert.equal(multiSearch.searchedDexCount, 2);
  assert.equal(multiSearch.matchedDexCount, 2);
  assert.equal(multiSearch.unindexedDexCount, 1);
  assert.deepEqual(multiSearch.unindexedDexShas, [dexUnindexed.sha]);
  assert.match(multiSearch.hint ?? '', /dex_index/);
  assert.equal(multiSearch.dexesSearched.length, 2);
  // Only JD's DEX 2 defines Lhs/a; (other package DEX 4 excluded; decoy Lcom/jd/auths/api; excluded)
  assert.equal(multiSearch.classes.length, 1);
  assert.equal(multiSearch.classes[0].sha, dexTarget.sha);
  assert.equal(multiSearch.classes[0].name, 'Lhs/a;');
  assert.ok(multiSearch.classes[0].dexName.endsWith('.dex.bin'));
  assert.ok(!multiSearch.classes.some((c: any) => c.sha === dexOtherPkg.sha));
  // Caller hit from DEX 1 carries DEX 1's sha annotation
  assert.ok(multiSearch.callers.some((c: any) => c.sha === dexCaller.sha && c.callerClass === 'Lcom/jd/SignEntry;'));

  // 3. Omitting sha with a newer session of the same package still finds deduped earlier-session DEXes
  const byNewSession: any = runDexIndexSearch({ session: 'sess-jd-new', query: 'real_jd_sign_body' });
  assert.equal(byNewSession.searchedDexCount, 2);
  assert.equal(byNewSession.matchedDexCount, 1);
  assert.equal(byNewSession.strings[0].sha, dexTarget.sha);

  // 4. deviceId scoping isolates DEV_JD from DEV_OTHER
  const byDevice: any = runDexIndexSearch({ sha: '*', deviceId: DEV_JD, query: 'hs.a' });
  assert.equal(byDevice.searchedDexCount, 2);
  assert.equal(byDevice.classes.length, 1);
  assert.equal(byDevice.classes[0].sha, dexTarget.sha);

  // 5. Explicit single-SHA dex_method_code on DEX 1 (the exact JD hs.a bug!) -> definedInOtherDex + actionable hint
  const missNoDisasm: any = await runDexMethodCode({ sha: dexCaller.sha, class: 'hs.a', method: 'b' });
  assert.equal(missNoDisasm.methodMatches, 0);
  assert.deepEqual(missNoDisasm.code, []);
  assert.equal(missNoDisasm.definedInOtherDex.length, 1);
  assert.equal(missNoDisasm.definedInOtherDex[0].sha, dexTarget.sha);
  assert.equal(missNoDisasm.definedInOtherDex[0].className, 'Lhs/a;');
  assert.equal(missNoDisasm.definedInOtherDex[0].methodCount, 2);
  assert.match(missNoDisasm.hint, new RegExp(dexTarget.sha));
  assert.match(missNoDisasm.hint, /sha='all'/);

  // 5b. Same sibling hint works when disasm:true AND via HTTP adapter
  const missWithDisasm: any = await runDexMethodCode({ sha: dexCaller.sha, class: 'hs.a', method: 'b', disasm: true });
  assert.equal(missWithDisasm.code.length, 0);
  assert.equal(missWithDisasm.definedInOtherDex[0].sha, dexTarget.sha);
  assert.match(missWithDisasm.hint, new RegExp(dexTarget.sha));

  const missHttp: any = await runDexMethodCodeHttp({ sha: dexCaller.sha, class: 'hs.a', method: 'b' });
  assert.equal(missHttp.count, 0);
  assert.equal(missHttp.definedInOtherDex[0].sha, dexTarget.sha);

  // 6. Explicit single-SHA dex_method_code on DEX 2 stays 100% backward-compatible (returns MethodCode[] directly)
  const hitSingle: any = await runDexMethodCode({ sha: dexTarget.sha, class: 'hs.a', method: 'b' });
  assert.ok(Array.isArray(hitSingle), 'single-SHA hit without disasm must remain a MethodCode[] array');
  assert.equal(hitSingle.length, 1);
  assert.equal(hitSingle[0].method, 'Lhs/a;->b');
  assert.ok(hitSingle[0].codeItemHex.length > 0);

  // 7. Multi-DEX dex_method_code with sha:"all" + package auto-locates DEX 2 and extracts bytecode (+ disasm if SDK present)
  const multiCode: any = await runDexMethodCode({
    sha: 'all',
    package: JD_PKG,
    class: 'hs.a',
    method: 'b',
    disasm: Boolean(findDexdump()),
  });
  assert.equal(multiCode.resolvedSha, dexTarget.sha);
  assert.equal(multiCode.searchedDexCount, 2);
  assert.equal(multiCode.code.length, 1);
  assert.equal(multiCode.code[0].method, 'Lhs/a;->b');
  if (findDexdump()) {
    assert.equal(multiCode.disasm.available, true, multiCode.disasm.error);
    assert.equal(multiCode.disasm.methodMatches, 1);
    assert.ok(multiCode.disasm.methods[0].insns.some((i: any) => i.text.includes('real_jd_sign_body')));
  }

  // 8. Omitted sha with session auto-resolves too
  const omittedShaCode: any = await runDexMethodCode({ session: 'sess-jd-new', class: 'Lhs/a;', method: 'c' });
  assert.equal(omittedShaCode.resolvedSha, dexTarget.sha);
  assert.equal(omittedShaCode.code.length, 1);
  assert.equal(omittedShaCode.code[0].method, 'Lhs/a;->c');

  // 9. Multi-DEX dex_method_code falls back to lightweight class_defs scan for UNINDEXED dumped DEX 3!
  const unindexedCode: any = await runDexMethodCode({ sha: 'all', package: JD_PKG, class: 'com.jd.LateLoaded', method: 'sign' });
  assert.equal(unindexedCode.resolvedSha, dexUnindexed.sha);
  assert.equal(unindexedCode.unindexedDexesScanned, 1);
  assert.equal(unindexedCode.searchedDexCount, 3);
  assert.equal(unindexedCode.code.length, 1);
  assert.equal(unindexedCode.code[0].method, 'Lcom/jd/LateLoaded;->sign');

  // 10. Class exists in DEX 2, but requested method does not exist -> classDefinedIn + actionable hint
  const wrongMethod: any = await runDexMethodCode({ sha: 'all', package: JD_PKG, class: 'hs.a', method: 'missingMethod' });
  assert.equal(wrongMethod.resolvedSha, null);
  assert.equal(wrongMethod.methodMatches, 0);
  assert.equal(wrongMethod.classDefinedIn[0].sha, dexTarget.sha);
  assert.match(wrongMethod.hint, /Omit 'method'/);

  // 11. b64 single-DEX path remains 100% backward-compatible
  const b64Hit: any = await runDexMethodCode({ b64: dexTarget.buf.toString('base64'), class: 'hs.a', method: 'b' });
  assert.ok(Array.isArray(b64Hit));
  assert.equal(b64Hit.length, 1);
  assert.equal(b64Hit[0].method, 'Lhs/a;->b');

  // 12. batch_ops executes multi-DEX dex_index_search + dex_method_code offline with shared session propagation
  const batchHandler = MCP_MAP.get('batch_ops')!.handler;
  const batchReply: any = await batchHandler({
    session: 'sess-jd-new',
    steps: [
      { tool: 'dex_index_search', arguments: { sha: 'all', query: 'hs.a' } },
      { tool: 'dex_method_code', arguments: { class: 'hs.a', method: 'b' } },
    ],
  });
  assert.equal(batchReply.ok, true);
  assert.equal(batchReply.succeeded, 2);
  assert.equal(batchReply.results[0].result.classes[0].sha, dexTarget.sha);
  assert.equal(batchReply.results[1].result.resolvedSha, dexTarget.sha);
});

test('multi-DEX dex_index_search enforces MAX_MULTI_DEX_FANOUT (64) and honors total limit', (t) => {
  const cleanupShas: string[] = [];
  const cleanupFiles: string[] = [];
  t.after(() => {
    for (const s of cleanupShas) { dumps.delete(s); deleteDexDocument(s); }
    for (const f of cleanupFiles) { try { unlinkSync(f); } catch {} }
  });

  const PKG = 'com.test.fanout';
  // Stage 68 distinct indexed DEXes in the same package
  for (let i = 0; i < MAX_MULTI_DEX_FANOUT + 4; i++) {
    const buf = buildSyntheticDex([
      {
        descriptor: `Lcom/fanout/C${i};`,
        methods: [{ name: 'run', retType: 'Ljava/lang/String;', constString: `shared_fanout_token_${i}` }],
      },
    ]);
    stageDexArtifact(buf, { sessionId: 'sess-fanout', package: PKG, capturedAt: 10_000 + i }, cleanupShas, cleanupFiles);
  }

  const res: any = runDexIndexSearch({ sha: 'all', package: PKG, query: 'shared_fanout_token', limit: 15 });
  assert.equal(res.searchedDexCount, MAX_MULTI_DEX_FANOUT);
  assert.equal(res.totalIndexedDexCount, MAX_MULTI_DEX_FANOUT + 4);
  assert.equal(res.dexListTruncated, true);
  assert.equal(res.maxDexes, MAX_MULTI_DEX_FANOUT);
  assert.equal(res.strings.length, 15);
  assert.equal(res.truncated, true);
  assert.ok(res.truncatedCategories.includes('strings'));
});

test('multi-DEX dex_index_search returns helpful hint when all dumped DEXes are unindexed', (t) => {
  const cleanupShas: string[] = [];
  const cleanupFiles: string[] = [];
  t.after(() => {
    for (const s of cleanupShas) { dumps.delete(s); deleteDexDocument(s); }
    for (const f of cleanupFiles) { try { unlinkSync(f); } catch {} }
  });

  const PKG = 'com.test.unindexed.only';
  const staged = stageDexArtifact(
    buildSyntheticDex([{ descriptor: 'Lcom/unidx/Foo;', methods: [{ name: 'bar', retType: 'V' }] }]),
    { sessionId: 'sess-unidx', package: PKG, index: false },
    cleanupShas, cleanupFiles,
  );

  const res: any = runDexIndexSearch({ package: PKG, query: 'Foo' });
  assert.equal(res.mode, 'multi');
  assert.equal(res.searchedDexCount, 0);
  assert.equal(res.matchedDexCount, 0);
  assert.equal(res.unindexedDexCount, 1);
  assert.deepEqual(res.unindexedDexShas, [staged.sha]);
  assert.match(res.hint ?? '', /dex_index/);
});

test('shipped bridge DEX works through multi-DEX dex_method_code with real dexdump when available', async (t) => {
  const cleanupShas: string[] = [];
  const cleanupFiles: string[] = [];
  t.after(() => {
    for (const s of cleanupShas) { dumps.delete(s); deleteDexDocument(s); }
    for (const f of cleanupFiles) { try { unlinkSync(f); } catch {} }
  });

  const bridgeBuf = readFileSync(new URL('../../agent/src/hook/adh_java_hook_bridge.dex', import.meta.url));
  const staged = stageDexArtifact(
    bridgeBuf,
    { sessionId: 'sess-bridge', package: 'com.adh.bridge.test' },
    cleanupShas, cleanupFiles,
  );

  const res: any = await runDexMethodCode({
    sha: 'all',
    package: 'com.adh.bridge.test',
    class: 'AdhJavaHookBridge',
    disasm: Boolean(findDexdump()),
    maxInsns: 30,
  });
  assert.equal(res.resolvedSha, staged.sha);
  assert.ok(res.code.length > 0);
  if (findDexdump()) {
    assert.equal(res.disasm.available, true, res.disasm.error);
    assert.ok(res.disasm.methods.length > 0);
  }
});

test('unscoped multi-DEX search includes b64-indexed DEXes, and single-SHA truly-missing class keeps [] backward compatibility', async (t) => {
  const cleanupShas: string[] = [];
  const cleanupFiles: string[] = [];
  t.after(() => {
    for (const s of cleanupShas) { dumps.delete(s); deleteDexDocument(s); }
    for (const f of cleanupFiles) { try { unlinkSync(f); } catch {} }
  });

  // Indexed directly via b64 (not in dumps Map)
  const b64OnlyBuf = buildSyntheticDex([
    { descriptor: 'Lcom/b64only/Secret;', methods: [{ name: 'token', retType: 'Ljava/lang/String;', constString: 'b64_only_marker_xyz' }] },
  ]);
  const b64OnlyDoc = ensureDexIndex(b64OnlyBuf);
  cleanupShas.push(b64OnlyDoc.sha);

  // Unscoped dex_index_search (sha, session, package, deviceId all omitted) finds it!
  const unscoped: any = runDexIndexSearch({ query: 'b64_only_marker_xyz' });
  assert.equal(unscoped.mode, 'multi');
  assert.ok(unscoped.searchedDexCount >= 1);
  assert.ok(unscoped.strings.some((s: any) => s.sha === b64OnlyDoc.sha && s.value === 'b64_only_marker_xyz'));

  // Multi-DEX dex_method_code on a b64-only indexed class reports an honest hint instead of pretending class doesn't exist
  const noDiskBytes: any = await runDexMethodCode({ sha: 'all', class: 'com.b64only.Secret' });
  assert.equal(noDiskBytes.resolvedSha, null);
  assert.match(noDiskBytes.hint ?? '', /not stored as a dump artifact/);

  // Explicit single-SHA dex_method_code with truly nonexistent class (not in any sibling DEX) preserves [] return shape
  const staged = stageDexArtifact(
    buildSyntheticDex([{ descriptor: 'Lcom/single/Only;', methods: [{ name: 'x', retType: 'V' }] }]),
    { sessionId: 'sess-single', package: 'com.single.app' },
    cleanupShas, cleanupFiles,
  );
  const emptySingle: any = await runDexMethodCode({ sha: staged.sha, class: 'com.nonexistent.NeverDefined' });
  assert.ok(Array.isArray(emptySingle));
  assert.equal(emptySingle.length, 0);
});

test('SQLite callers & stringCallers: fast path (!truncated), fallback path (truncated), and EXPLAIN QUERY PLAN index usage', (t) => {
  const cleanupShas: string[] = [];
  const cleanupFiles: string[] = [];
  t.after(() => {
    for (const s of cleanupShas) { dumps.delete(s); deleteDexDocument(s); }
    for (const f of cleanupFiles) { try { unlinkSync(f); } catch {} }
  });

  // Two DEXes with multiple matching methods ("genSignA", "genSignB", "genSignC") and matching strings
  // ("genSign_str_1", "genSign_str_2", "genSign_str_3") + callers invoking them and referencing strings.
  const dexA = stageDexArtifact(
    buildSyntheticDex([
      {
        descriptor: 'Lcom/jd/SignTarget;',
        methods: [
          { name: 'genSignA', retType: 'Ljava/lang/String;', constString: 'genSign_str_1' },
          { name: 'genSignB', retType: 'Ljava/lang/String;', constString: 'genSign_str_2' },
        ],
      },
      {
        descriptor: 'Lcom/jd/SignCallerA;',
        methods: [
          { name: 'callA', retType: 'V', constString: 'genSign_str_1', invokeStatic: { cls: 'Lcom/jd/SignTarget;', name: 'genSignA', retType: 'Ljava/lang/String;' } },
          { name: 'callB', retType: 'V', constString: 'genSign_str_2', invokeStatic: { cls: 'Lcom/jd/SignTarget;', name: 'genSignB', retType: 'Ljava/lang/String;' } },
        ],
      },
    ]),
    { sessionId: 'sess-sql-plan', package: 'com.jd.sqlplan' },
    cleanupShas, cleanupFiles,
  );
  const dexB = stageDexArtifact(
    buildSyntheticDex([
      {
        descriptor: 'Lcom/jd/SignTarget2;',
        methods: [
          { name: 'genSignC', retType: 'Ljava/lang/String;', constString: 'genSign_str_3' },
        ],
      },
      {
        descriptor: 'Lcom/jd/SignCallerB;',
        methods: [
          { name: 'callC', retType: 'V', constString: 'genSign_str_3', invokeStatic: { cls: 'Lcom/jd/SignTarget2;', name: 'genSignC', retType: 'Ljava/lang/String;' } },
        ],
      },
    ]),
    { sessionId: 'sess-sql-plan', package: 'com.jd.sqlplan' },
    cleanupShas, cleanupFiles,
  );

  // 1. Multi-DEX fast path (!truncated): limit=50 (> 3 methods, > 3 strings)
  const fastMulti = searchDexIndexMulti([dexA.sha, dexB.sha], 'genSign', { limit: 50 });
  assert.equal(fastMulti.truncated, false);
  assert.equal(fastMulti.methods.length, 3);
  assert.equal(fastMulti.strings.length, 6); // 3 const-strings + 3 method-name strings in DEX string pool
  assert.equal(fastMulti.callers.length, 3);
  assert.ok(fastMulti.callers.some((c: any) => c.sha === dexA.sha && c.calleeName === 'genSignA' && c.callerName === 'callA'));
  assert.ok(fastMulti.callers.some((c: any) => c.sha === dexA.sha && c.calleeName === 'genSignB' && c.callerName === 'callB'));
  assert.ok(fastMulti.callers.some((c: any) => c.sha === dexB.sha && c.calleeName === 'genSignC' && c.callerName === 'callC'));
  assert.ok(fastMulti.stringCallers.length >= 3);
  assert.ok(fastMulti.stringCallers.some((s: any) => s.sha === dexB.sha && s.value === 'genSign_str_3' && s.name === 'callC'));

  // 2. Multi-DEX truncated fallback path (limit=1 forces methodsWasTruncated=true AND stringsWasTruncated=true)
  const truncMulti = searchDexIndexMulti([dexA.sha, dexB.sha], 'genSign', { limit: 1 });
  assert.equal(truncMulti.truncated, true);
  assert.equal(truncMulti.methods.length, 1);
  assert.equal(truncMulti.strings.length, 1);
  assert.equal(truncMulti.callers.length, 1);
  assert.equal(truncMulti.stringCallers.length, 1);
  assert.ok(
    fastMulti.callers.some((c: any) => c.sha === truncMulti.callers[0].sha && c.calleeName === truncMulti.callers[0].calleeName && c.callerName === truncMulti.callers[0].callerName),
    'truncated multi callers result must be an exact member of full callers',
  );
  assert.ok(
    fastMulti.stringCallers.some((s: any) => s.sha === truncMulti.stringCallers[0].sha && s.value === truncMulti.stringCallers[0].value && s.name === truncMulti.stringCallers[0].name),
    'truncated multi stringCallers result must be an exact member of full stringCallers',
  );

  // 3. Single-SHA fast path (!truncated) & truncated fallback path (limit=1)
  const fastSingle = searchDexIndex(dexA.sha, 'genSign', 50);
  assert.equal(fastSingle.callers.length, 2);
  assert.ok(fastSingle.stringCallers.length >= 2);
  const truncSingle = searchDexIndex(dexA.sha, 'genSign', 1);
  assert.equal(truncSingle.callers.length, 1);
  assert.equal(truncSingle.stringCallers.length, 1);
  assert.ok(
    fastSingle.callers.some((c: any) => c.calleeName === truncSingle.callers[0].calleeName && c.callerName === truncSingle.callers[0].callerName),
  );

  // 4. Zero-match shortcut skips callers/stringCallers cleanly
  const emptyMulti = searchDexIndexMulti([dexA.sha, dexB.sha], 'totally_absent_token_99999', { limit: 50 });
  assert.equal(emptyMulti.callers.length, 0);
  assert.equal(emptyMulti.stringCallers.length, 0);

  // 5. Verify SQLite EXPLAIN QUERY PLAN directly against DEX_INDEX_FILE:
  //    - Fast per-key probe uses dex_callers_by_callee (sha=? AND callee_idx=?) and dex_string_uses PK (sha=? AND string_idx=?)
  //    - Fallback CROSS JOIN queries drive dex_methods callee / dex_strings s first, NEVER scanning dex_calls/dex_string_uses by sha alone!
  const ro = new DatabaseSync(DEX_INDEX_FILE, { readOnly: true });
  try {
    const planText = (sql: string, params: any[]) =>
      (ro.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...params) as Array<{ detail: string }>).map((r) => r.detail).join(' | ');

    const fastCallPlan = planText(
      `SELECT caller.method_idx FROM dex_calls c INDEXED BY dex_callers_by_callee CROSS JOIN dex_methods caller ON caller.sha=c.sha AND caller.method_idx=c.caller_idx WHERE c.sha=? AND c.callee_idx=? LIMIT ?`,
      [dexA.sha, 0, 10],
    );
    assert.match(fastCallPlan, /dex_callers_by_callee \(sha=\? AND callee_idx=\?\)/i, `unexpected fast call plan: ${fastCallPlan}`);

    const fastStrPlan = planText(
      `SELECT m.method_idx FROM dex_string_uses u CROSS JOIN dex_methods m ON m.sha=u.sha AND m.method_idx=u.caller_idx WHERE u.sha=? AND u.string_idx=? LIMIT ?`,
      [dexA.sha, 0, 10],
    );
    assert.match(fastStrPlan, /dex_string_uses.*\(sha=\? AND string_idx=\?\)/i, `unexpected fast string plan: ${fastStrPlan}`);

    const fallbackCallPlan = planText(
      `SELECT callee.sha, caller.method_idx FROM dex_methods callee CROSS JOIN dex_calls c INDEXED BY dex_callers_by_callee ON c.sha=callee.sha AND c.callee_idx=callee.method_idx CROSS JOIN dex_methods caller ON caller.sha=c.sha AND caller.method_idx=c.caller_idx WHERE callee.sha IN (?,?) AND callee.name LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT ?`,
      [dexA.sha, dexB.sha, '%genSign%', 5],
    );
    assert.match(fallbackCallPlan, /SEARCH c USING.*dex_callers_by_callee \(sha=\? AND callee_idx=\?\)/i, `fallback callers must probe dex_callers_by_callee: ${fallbackCallPlan}`);

    const fallbackStrPlan = planText(
      `SELECT s.sha, m.method_idx FROM dex_strings s CROSS JOIN dex_string_uses u ON u.sha=s.sha AND u.string_idx=s.string_idx CROSS JOIN dex_methods m ON m.sha=u.sha AND m.method_idx=u.caller_idx WHERE s.sha IN (?,?) AND s.value LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT ?`,
      [dexA.sha, dexB.sha, '%genSign%', 5],
    );
    assert.match(fallbackStrPlan, /SEARCH u USING.*\(sha=\? AND string_idx=\?\)/i, `fallback stringCallers must probe dex_string_uses by (sha, string_idx): ${fallbackStrPlan}`);
  } finally {
    ro.close();
  }
});
