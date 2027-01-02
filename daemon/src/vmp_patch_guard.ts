// Host-side ARM64 VMP / obfuscation / short-function inline-patch & QBDI hazard guard.
//
// Keeps libadh_agent.so minimal (the agent only reads 48 bytes; all instruction decoding lives
// on the Host) while preventing Dobby's 16-byte absolute branch trampoline or QBDI's virtualized
// LR from crashing VMP dispatchers, PLT veneers, inline literal/UDF tables, or <16B functions.
// Gracefully tolerates Android 10-15 Execute-Only Memory (--x XOM) mappings where code reads fail.
import { sendCmd } from './runtime_commands.ts';

export type VmpPatchKind = 'inline_hook' | 'qbdi_trace' | 'trace_session';

export interface VmpHazardVerdict {
  ok: boolean;
  code?: string;
  error?: string;
  hint?: string;
  hazardKind?: string;
  offsetBytes?: number;
  inspected: boolean;
  skippedReason?: string;
  bypassed?: boolean;
  warning?: string;
}

function maskEq(w: number, mask: number, expected: number): boolean {
  return ((w & mask) >>> 0) === (expected >>> 0);
}

function readU32Words(buf: Buffer): number[] {
  const count = Math.floor(buf.length / 4);
  const out: number[] = [];
  for (let i = 0; i < count; i++) out.push(buf.readUInt32LE(i * 4) >>> 0);
  return out;
}

function isUnconditionalExit(w: number): boolean {
  const u = w >>> 0;
  return (
    maskEq(u, 0xfffffc1f, 0xd65f0000) || // RET Xn
    u === 0xd65f0bff ||                  // RETAA
    u === 0xd65f0fff ||                  // RETAB
    maskEq(u, 0xfc000000, 0x14000000) || // B imm26
    maskEq(u, 0xfffffc1f, 0xd61f0000)    // BR Xn
  );
}

function isAdjacentFunctionPrologue(w: number): boolean {
  const u = w >>> 0;
  return (
    u === 0xd503233f ||                  // PACIASP
    u === 0xd503237f ||                  // PACIBSP
    u === 0xd503245f ||                  // BTI c
    u === 0xd50324df ||                  // BTI jc
    maskEq(u, 0xffc07fff, 0xa9807bfd) || // STP x29, x30, [sp, #-imm]! (imm7 is bits 21:15)
    maskEq(u, 0xffc07fff, 0xa9007bfd) || // STP x29, x30, [sp, #imm]
    maskEq(u, 0xff8003ff, 0xd10003ff)    // SUB sp, sp, #imm
  );
}

function localBranchTargetsWindow(words: readonly number[], endExclusive: number, targetMin: number, targetMax: number): boolean {
  for (let i = 0; i < endExclusive; i++) {
    const w = words[i] >>> 0;
    // B.cond (imm19) or CBZ/CBNZ (imm19)
    if (maskEq(w, 0xff000010, 0x54000000) || maskEq(w, 0x7e000000, 0x34000000)) {
      const raw = (w >>> 5) & 0x7ffff;
      const imm19 = raw >= 0x40000 ? raw - 0x80000 : raw;
      const dst = i + imm19;
      if (dst >= targetMin && dst <= targetMax) return true;
    }
    // TBZ/TBNZ (imm14)
    if (maskEq(w, 0x7e000000, 0x36000000)) {
      const raw = (w >>> 5) & 0x3fff;
      const imm14 = raw >= 0x2000 ? raw - 0x4000 : raw;
      const dst = i + imm14;
      if (dst >= targetMin && dst <= targetMax) return true;
    }
  }
  return false;
}

/** Pure AArch64 instruction window analyzer (expects up to 48 bytes starting at target entry). */
export function inspectArm64PatchWindow(buf: Buffer, kind: VmpPatchKind = 'inline_hook'): VmpHazardVerdict {
  if (!Buffer.isBuffer(buf) || buf.length < 16) {
    return { ok: true, inspected: false, skippedReason: 'short-or-unreadable-window' };
  }
  const w = readU32Words(buf);
  const n = w.length;

  if (kind === 'inline_hook') {
    // 1. PLT / import trampoline stub (optional BTI + ADRP x16/x17 + LDR x17, [x16/x17, #imm] + BR x17).
    const p0 = (w[0] === 0xd503245f || w[0] === 0xd50324df) ? 1 : 0;
    if (p0 + 2 < n && maskEq(w[p0], 0x9f00001e, 0x90000010)) {
      let hasLdr = false;
      let hasBr = false;
      for (let k = p0 + 1; k <= Math.min(n - 1, p0 + 3); k++) {
        if (maskEq(w[k], 0xffc003de, 0xf9400210)) hasLdr = true;
        if (w[k] === 0xd61f0220 || w[k] === 0xd61f0200) hasBr = true;
      }
      if (hasLdr && hasBr) {
        return {
          ok: false,
          inspected: true,
          code: 'PLT_TRAMPOLINE_HAZARD',
          hazardKind: 'plt-trampoline',
          offsetBytes: p0 * 4,
          error: 'refusing mode=inline patch on an AArch64 PLT import stub (16-byte trampoline clobbers PLT entry / adjacent veneers)',
          hint: 'Use native_hook(mode="got", module=..., symbol=...) or mode="sites" instead of inline-patching a PLT stub, or pass allowVmpHazard:true to force.',
        };
      }
    }

    // 2. <16B tiny function followed by an adjacent function prologue inside [addr, addr+16).
    for (let k = 0; k <= Math.min(2, n - 2); k++) {
      if (!isUnconditionalExit(w[k])) continue;
      if (localBranchTargetsWindow(w, k, k + 1, 3)) continue;
      for (let j = k + 1; j <= Math.min(3, n - 1); j++) {
        if (isAdjacentFunctionPrologue(w[j])) {
          return {
            ok: false,
            inspected: true,
            code: 'SHORT_FUNCTION_PATCH_CLOBBER',
            hazardKind: 'short-function-clobbers-neighbor',
            offsetBytes: j * 4,
            error: `refusing mode=inline patch on <16-byte function (terminator at +0x${(k * 4).toString(16)}, adjacent function prologue at +0x${(j * 4).toString(16)} inside 16B trampoline window)`,
            hint: 'Dobby 16-byte absolute branch patch would overwrite the adjacent function entry. Use native_hook(mode="sites"|"got") or root_watch(mode="x"), or pass allowVmpHazard:true to force.',
          };
        }
      }
      break;
    }

    // 3. Inline UDF / zero / unallocated data inside [addr, addr+16) before any unconditional exit
    // (skipping words immediately following a BL, which are classified more specifically as VMP_LR_DISPATCH_HAZARD below).
    for (let i = 0; i < Math.min(4, n); i++) {
      if (maskEq(w[i], 0xfc000000, 0x94000000) && i + 1 < n && maskEq(w[i + 1], 0xffff0000, 0x00000000)) break;
      if (maskEq(w[i], 0xffff0000, 0x00000000)) {
        return {
          ok: false,
          inspected: true,
          code: 'VMP_INLINE_DATA_HAZARD',
          hazardKind: 'inline-udf-or-data',
          offsetBytes: i * 4,
          error: `refusing mode=inline patch: UDF/inline data word (0x${w[i].toString(16).padStart(8, '0')}) at +0x${(i * 4).toString(16)} inside 16-byte patch window`,
          hint: 'VMP/obfuscated prologues embed metadata or trap words in [addr, addr+16) that Dobby cannot relocate. Use root_watch(backend="ebpf_uprobe"|"perf", mode="x") or mode="sites", or pass allowVmpHazard:true to force.',
        };
      }
      if (isUnconditionalExit(w[i]) && !localBranchTargetsWindow(w, i, i + 1, 3)) break;
    }

    // 4. PC-relative LDR literal loading constants directly from [addr, addr+16).
    for (let i = 0; i < n; i++) {
      if (maskEq(w[i], 0x3b000000, 0x18000000)) {
        const rawImm19 = (w[i] >>> 5) & 0x7ffff;
        const imm19 = rawImm19 >= 0x40000 ? rawImm19 - 0x80000 : rawImm19;
        const targetBytes = (i + imm19) * 4;
        if (targetBytes >= 0 && targetBytes < 16) {
          return {
            ok: false,
            inspected: true,
            code: 'VMP_LITERAL_POOL_HAZARD',
            hazardKind: 'pc-relative-literal-in-patch-window',
            offsetBytes: i * 4,
            error: `refusing mode=inline patch: PC-relative LDR literal at +0x${(i * 4).toString(16)} reads +0x${targetBytes.toString(16)} inside the 16-byte overwritten prologue`,
            hint: 'Patching [addr, addr+16) would corrupt the literal value read by this function. Use root_watch(mode="x") or mode="sites", or pass allowVmpHazard:true to force.',
          };
        }
      }
    }
  }

  // 5. x30 (LR) inline jump-table / VMP metadata dispatcher (applies to BOTH inline_hook and qbdi_trace).
  // Track entry x30 AND any register it is copied into (e.g. `mov x16, x30; ldrsw x17, [x16]; add x16, x16, x17; br x16`).
  let lrAliases = (1 << 30) >>> 0;
  const hasLrAlias = (reg: number) => reg >= 0 && reg <= 30 && (((lrAliases >>> reg) & 1) !== 0);
  const clearLrAlias = (reg: number) => { if (reg >= 0 && reg <= 30) lrAliases = (lrAliases & ~(1 << reg)) >>> 0; };
  const setLrAlias = (reg: number) => { if (reg >= 0 && reg <= 30) lrAliases = (lrAliases | (1 << reg)) >>> 0; };
  for (let i = 0; i < n; i++) {
    const insn = w[i] >>> 0;
    // BL followed immediately by inline UDF/data word: callee reads metadata via caller LR!
    if (maskEq(insn, 0xfc000000, 0x94000000)) {
      if (i + 1 < n && maskEq(w[i + 1], 0xffff0000, 0x00000000)) {
        return {
          ok: false,
          inspected: true,
          code: 'VMP_LR_DISPATCH_HAZARD',
          hazardKind: 'bl-inline-data',
          offsetBytes: i * 4,
          error: `refusing ${kind}: BL at +0x${(i * 4).toString(16)} is followed by inline data (0x${w[i + 1].toString(16).padStart(8, '0')}); VMP stub consumes x30 as a data/dispatch pointer`,
          hint: 'Use zero-patch root_watch(backend="ebpf_uprobe"|"perf", mode="x") so x30 and code bytes stay untouched, or pass allowVmpHazard:true to force.',
        };
      }
      clearLrAlias(30);
      continue;
    }
    if (lrAliases === 0) continue;
    const rd0 = insn & 0x1f;
    const rn = (insn >>> 5) & 0x1f;
    const rm = (insn >>> 16) & 0x1f;
    // Propagate LR alias across `mov Xd, Xm` (`orr Xd, xzr, Xm`: 0xaa0003e0) or `add Xd, Xn, #0` (0x91000000, imm12=0).
    if (maskEq(insn, 0xffe0ffe0, 0xaa0003e0)) {
      if (hasLrAlias(rm)) setLrAlias(rd0); else clearLrAlias(rd0);
      continue;
    }
    if (maskEq(insn, 0xfffffc00, 0x91000000)) {
      if (hasLrAlias(rn)) setLrAlias(rd0); else clearLrAlias(rd0);
      continue;
    }
    if (hasLrAlias(rn)) {
      // Unsigned-immediate load, unscaled/pre/post-index LDUR/LDR, or register-offset LDR/LDRSW using x30 (or an alias) as base pointer.
      const isUnsignedImmLoad = maskEq(insn, 0x3f000000, 0x39000000) && ((insn >>> 22) & 3) !== 0;
      const isUnscaledLoad = maskEq(insn, 0x3f200000, 0x38000000) && ((insn >>> 22) & 3) !== 0;
      const isRegOffsetLoad = maskEq(insn, 0x3f200c00, 0x38200800) && ((insn >>> 22) & 3) !== 0;
      if (isUnsignedImmLoad || isUnscaledLoad || isRegOffsetLoad) {
        return {
          ok: false,
          inspected: true,
          code: 'VMP_LR_DISPATCH_HAZARD',
          hazardKind: rn === 30 ? 'x30-dereference' : 'copied-lr-dereference',
          offsetBytes: i * 4,
          error: `refusing ${kind}: instruction at +0x${(i * 4).toString(16)} dereferences entry x30 (LR${rn === 30 ? '' : ` via x${rn}`}) as a VMP table/metadata pointer`,
          hint: 'Inline hooks and QBDI rewrite x30/code flow and crash x30-indexed VMP dispatchers. Use root_watch(backend="ebpf_uprobe"|"perf", mode="x"), or pass allowVmpHazard:true to force.',
        };
      }
      // ADD Xd, x30/alias, Xm/Wm (extended or shifted) feeding BR Xd or RET Xd
      const isAddExt = maskEq(insn, 0xffe00000, 0x8b200000);
      const isAddShift = maskEq(insn, 0xff200000, 0x8b000000);
      if (isAddExt || isAddShift) {
        for (let k = i + 1; k <= Math.min(n - 1, i + 4); k++) {
          if ((maskEq(w[k], 0xfffffc1f, 0xd61f0000) || maskEq(w[k], 0xfffffc1f, 0xd65f0000)) && ((w[k] >>> 5) & 0x1f) === rd0) {
            return {
              ok: false,
              inspected: true,
              code: 'VMP_LR_DISPATCH_HAZARD',
              hazardKind: rn === 30 ? 'x30-computed-jump' : 'copied-lr-computed-jump',
              offsetBytes: i * 4,
              error: `refusing ${kind}: ADD+BR sequence at +0x${(i * 4).toString(16)} uses entry x30 (LR${rn === 30 ? '' : ` via x${rn}`}) for computed VMP jump dispatch`,
              hint: 'Use zero-patch root_watch(backend="ebpf_uprobe"|"perf", mode="x"), or pass allowVmpHazard:true to force.',
            };
          }
        }
      }
    }
    // Stop tracking entry x30 / alias once overwritten or returned.
    if (maskEq(insn, 0xfffffc1f, 0xd63f0000) || maskEq(insn, 0xfffffc1f, 0xd65f0000)) {
      clearLrAlias(30);
    } else if (maskEq(insn, 0x7e400000, 0x28400000)) {
      clearLrAlias((insn >>> 10) & 0x1f);
      clearLrAlias(rd0); // LDP writing rt/rt2
    }
  }

  // 6. Mid-function hot-loop / basic-block guard (ONLY for trace_session on unnamed raw offsets/addrs):
  // If the first 4 instructions contain NO function prologue and read/use callee-saved registers
  // (x19..x28 / w19..w28) before saving or defining them, inline-hooking that mid-loop PC corrupts
  // live state and can crash the target process. Normal leaf functions only use x0..x17 and pass.
  if (kind === 'trace_session') {
    const checkCount = Math.min(4, n);
    let hasPrologue = false;
    for (let i = 0; i < checkCount; i++) {
      const u = w[i] >>> 0;
      if (
        isAdjacentFunctionPrologue(u) ||
        maskEq(u, 0xffffff3f, 0xd503241f) || // BTI / BTI c / BTI j / BTI jc
        maskEq(u, 0xffc003e0, 0xa98003e0) || // STP Xt1, Xt2, [sp, #imm]!
        maskEq(u, 0xffc003e0, 0x6d8003e0) || // STP Dt1, Dt2, [sp, #imm]!
        maskEq(u, 0xffe00fe0, 0xf8000fe0)    // STR Xt, [sp, #imm]!
      ) {
        hasPrologue = true;
        break;
      }
    }
    if (!hasPrologue) {
      let savedOrDefinedMask = 0;
      for (let i = 0; i < checkCount; i++) {
        const u = w[i] >>> 0;
        const read: number[] = [];
        const saved: number[] = [];
        const written: number[] = [];
        const rd = u & 0x1f;
        const rn = (u >>> 5) & 0x1f;
        const rm = (u >>> 16) & 0x1f;
        const op0 = (u >>> 25) & 0xf;

        if ((op0 & 0xe) === 0x8) {
          // Data Processing — Immediate
          if (maskEq(u, 0x1f000000, 0x11000000)) {
            read.push(rn);
            if (!(((u >>> 29) & 1) === 1 && rd === 31)) written.push(rd);
          } else if (maskEq(u, 0x1f800000, 0x12000000)) {
            read.push(rn);
            written.push(rd);
          } else if (maskEq(u, 0x1f800000, 0x12800000)) {
            if (((u >>> 29) & 3) === 3) read.push(rd); // MOVK reads Rd
            written.push(rd);
          } else if (maskEq(u, 0x1f800000, 0x13000000)) {
            read.push(rn);
            if (((u >>> 29) & 3) === 1) read.push(rd); // BFM reads Rd
            written.push(rd);
          } else if (maskEq(u, 0x1f800000, 0x13800000)) {
            read.push(rn, rm);
            written.push(rd);
          }
        } else if ((op0 & 0xe) === 0xa) {
          // Branches
          if (maskEq(u, 0x7e000000, 0x34000000) || maskEq(u, 0x7e000000, 0x36000000)) {
            read.push(rd); // CBZ/CBNZ/TBZ/TBNZ Rt
          } else if (maskEq(u, 0xfe000000, 0xd6000000)) {
            read.push(rn); // BR/BLR/RET Rn
          }
        } else if ((op0 & 0x5) === 0x4) {
          // Loads and Stores
          if (((u >>> 27) & 7) === 2) {
            // Load/Store pair (STP/LDP/STNP/LDNP)
            const isSimd = ((u >>> 26) & 1) === 1;
            const isLoad = ((u >>> 22) & 1) === 1;
            const rt2 = (u >>> 10) & 0x1f;
            if (!isLoad && !isSimd && rn === 31) {
              saved.push(rd, rt2);
            } else if (!isLoad && !isSimd) {
              read.push(rn, rd, rt2);
            } else if (!isLoad && isSimd) {
              read.push(rn);
            } else {
              read.push(rn);
              if (!isSimd) written.push(rd, rt2);
            }
          } else if (((u >>> 24) & 0x3a) === 0x38) {
            // Load/Store single register (unsigned imm bit24=1, unscaled/pre/post/reg-offset bit24=0)
            const isSimd = ((u >>> 26) & 1) === 1;
            const opc = (u >>> 22) & 3;
            const isStore = !isSimd && opc === 0;
            const isRegOff = ((u >>> 24) & 1) === 0 && ((u >>> 21) & 1) === 1 && ((u >>> 10) & 3) === 2;
            if (isStore && rn === 31) {
              saved.push(rd);
              if (isRegOff) read.push(rm);
            } else if (isStore) {
              read.push(rn, rd);
              if (isRegOff) read.push(rm);
            } else {
              read.push(rn);
              if (isRegOff) read.push(rm);
              if (!isSimd && opc !== 0) written.push(rd);
            }
          }
        } else if ((op0 & 0x7) === 0x5) {
          // Data Processing — Register
          if (maskEq(u, 0x1f000000, 0x0a000000) || maskEq(u, 0x1f000000, 0x0b000000)) {
            read.push(rn, rm);
            written.push(rd);
          } else if (maskEq(u, 0x1f000000, 0x1b000000)) {
            const ra = (u >>> 10) & 0x1f;
            read.push(rn, rm, ra);
            written.push(rd);
          } else if (maskEq(u, 0x1fe00000, 0x1a000000) || maskEq(u, 0x1fe00000, 0x1a800000) || maskEq(u, 0x5fe00000, 0x1ac00000)) {
            read.push(rn, rm);
            written.push(rd);
          } else if (maskEq(u, 0x1fe00000, 0x1a400000)) {
            read.push(rn);
            if (((u >>> 11) & 1) === 0) read.push(rm);
          } else if (maskEq(u, 0x5fe00000, 0x5ac00000)) {
            read.push(rn);
            written.push(rd);
          }
        }

        for (const r of read) {
          if (r >= 19 && r <= 28 && (savedOrDefinedMask & (1 << r)) === 0) {
            return {
              ok: false,
              inspected: true,
              code: 'VMP_PATCH_HAZARD',
              hazardKind: 'mid-function-callee-saved-use',
              offsetBytes: i * 4,
              error: `refusing trace_session on raw address: instruction at +0x${(i * 4).toString(16)} reads callee-saved register x${r}/w${r} without a function prologue`,
              hint: 'target looks like a mid-function block (uses callee-saved registers without prologue); inline-hooking a mid-loop PC corrupts live state and can crash the process — arm the enclosing function entry instead (locate via .eh_frame / vmp_analyze_binary) and narrow with skipInsns/pcRanges, or pass allowVmpHazard:true to override.',
            };
          }
        }
        for (const r of saved) if (r >= 19 && r <= 28) savedOrDefinedMask |= (1 << r);
        for (const r of written) if (r >= 19 && r <= 28) savedOrDefinedMask |= (1 << r);
      }
    }
  }

  return { ok: true, inspected: true };
}

export async function checkLiveVmpHazard(
  sid: string,
  opts: { addr?: string; module?: string; symbol?: string; kind?: VmpPatchKind; allowVmpHazard?: boolean },
  readFn: (session: string, op: string, args: Record<string, unknown>, timeout?: number) => Promise<any> = sendCmd,
): Promise<VmpHazardVerdict> {
  let addr = typeof opts.addr === 'string' ? opts.addr.trim() : '';
  const isNamedSymbol = Boolean(opts.symbol && opts.symbol.trim());
  if (!addr && opts.module && opts.symbol) {
    try {
      const { resolveLiveSymbolAddress } = await import('./module_symbols.ts');
      const resolved = await resolveLiveSymbolAddress(sid, opts.module, opts.symbol);
      if (resolved) addr = resolved;
    } catch {
      /* best-effort symbol resolution; never break hooking on transient read errors */
    }
  }
  if (!addr) return { ok: true, inspected: false, skippedReason: 'no-raw-address' };
  let reply: any;
  try {
    reply = await readFn(sid, 'read', { addr, size: 48 }, 5_000);
  } catch {
    // Android 10-15 --x Execute-Only Memory (XOM) or transient read denial: never block legitimate XOM targets.
    return { ok: true, inspected: false, skippedReason: 'execute-only-or-unreadable-mapping' };
  }
  if (!reply || reply.ok === false || typeof reply.b64 !== 'string') {
    return { ok: true, inspected: false, skippedReason: 'execute-only-or-unreadable-mapping' };
  }
  const buf = Buffer.from(reply.b64, 'base64');
  if (buf.length < 16) {
    return { ok: true, inspected: false, skippedReason: 'short-read-or-execute-only-mapping' };
  }
  const effectiveKind: VmpPatchKind = opts.kind === 'trace_session' && isNamedSymbol ? 'qbdi_trace' : (opts.kind ?? 'inline_hook');
  const verdict = inspectArm64PatchWindow(buf, effectiveKind);
  if (!verdict.ok && opts.allowVmpHazard === true) {
    return {
      ok: true,
      inspected: true,
      bypassed: true,
      hazardKind: verdict.hazardKind,
      warning: verdict.error,
    };
  }
  return verdict;
}
