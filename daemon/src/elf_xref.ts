// "Who references this address?" for an ELF shared object, with the encodings a hand-rolled matcher
// misses. Written because the ad-hoc versions used during the jdgs work silently under-reported:
//
//   - ADD (immediate) with shift = LSL #12: the byte offset lives in imm12 * 0x1000, not imm12.
//   - LDR with a 32-bit / 128-bit destination scales the imm12 by 4 / 16, not 8.
//   - A table is often reached as `adrp page; add base, page, #off` where off is NOT the table start
//     (e.g. add #0xf00 then `ldr [x, #0x110]`), so an exact "lo12 == table offset" matcher finds
//     nothing and the caller concludes "no code references this table" - which is a wrong conclusion,
//     not a missing feature.
//
// The decoders are exported so they can be tested against real instruction words instead of against
// the same assumption that produced them.

export interface ElfSegment {
  /** File offset of the segment. */
  fileOffset: number;
  /** Virtual address the segment is mapped at. */
  vaddr: number;
  /** Bytes present in the file. */
  fileSize: number;
  executable: boolean;
}

export interface ElfReference {
  /** Virtual address of the referencing instruction. */
  site: number;
  /** How the address was formed: exact add, shifted add, load from page, direct branch, ADR, or PC-relative literal load. */
  form: 'add' | 'add-lsl12' | 'ldr' | 'ldr32' | 'ldr128' | 'adrp-only' | 'bl' | 'b' | 'adr' | 'ldr-lit';
  /** The address the instruction / pair actually materializes or targets. */
  value: number;
}

/** ADRP: `1 op immlo[2] 10000 immhi[19] Rd[5]`. Returns the target page or null (64-bit safe, no Int32 << 12 truncation). */
export function decodeAdrp(word: number, pc: number): number | null {
  if (((word & 0x9f000000) >>> 0) !== 0x90000000) return null;
  const immlo = (word >>> 29) & 0x3;
  const immhi = (word >>> 5) & 0x7ffff;
  const imm21 = (immhi << 2) | immlo;
  const signed21 = (imm21 & 0x100000) ? (imm21 - 0x200000) : imm21;
  const basePage = BigInt(pc) & ~0xfffn;
  const target = basePage + BigInt(signed21) * 4096n;
  if (target < 0n) return null;
  return Number(target);
}

/** ADR: `0 immlo[2] 10000 immhi[19] Rd[5]`. Returns target VA or null. */
export function decodeAdr(word: number, pc: number): number | null {
  if (((word & 0x9f000000) >>> 0) !== 0x10000000) return null;
  const immlo = (word >>> 29) & 0x3;
  const immhi = (word >>> 5) & 0x7ffff;
  const imm21 = (immhi << 2) | immlo;
  const signed21 = (imm21 & 0x100000) ? (imm21 - 0x200000) : imm21;
  const target = pc + signed21;
  return target >= 0 ? target : null;
}

/** BL / B (unconditional PC-relative branch, imm26 * 4). Returns { form, target } or null. */
export function decodeBranchImm(word: number, pc: number): { form: 'bl' | 'b'; target: number } | null {
  const top = (word & 0xfc000000) >>> 0;
  if (top !== 0x94000000 && top !== 0x14000000) return null;
  const imm26 = word & 0x03ffffff;
  const signed26 = (imm26 & 0x02000000) ? (imm26 - 0x04000000) : imm26;
  const target = pc + signed26 * 4;
  if (target < 0) return null;
  return { form: top === 0x94000000 ? 'bl' : 'b', target };
}

/** LDR (literal, PC-relative imm19 * 4: 32/64-bit GPR or 32/64/128-bit SIMD). Returns target VA or null. */
export function decodeLdrLiteral(word: number, pc: number): number | null {
  // 00 011 0 00 (32b), 01 011 0 00 (64b), 10 011 0 00 (LDRSW), 00/01/10 011 1 00 (SIMD S/D/Q)
  const op = (word & 0x3b000000) >>> 0;
  if (op !== 0x18000000) return null;
  const opc = (word >>> 30) & 0x3;
  if (opc === 3) return null; // PRFM literal
  const imm19 = (word >>> 5) & 0x7ffff;
  const signed19 = (imm19 & 0x40000) ? (imm19 - 0x80000) : imm19;
  const target = pc + signed19 * 4;
  return target >= 0 ? target : null;
}

/** ADD (immediate), 32/64-bit. Returns { rd, rn, value, shift } or null. */
export function decodeAddImm(word: number): { rd: number; rn: number; imm: number; shift: number; is64: boolean } | null {
  const is64 = ((word & 0xff800000) >>> 0) === 0x91000000;
  const is32 = ((word & 0xff800000) >>> 0) === 0x11000000;
  if (!is64 && !is32) return null;
  const rd = word & 0x1f;
  const rn = (word >>> 5) & 0x1f;
  const imm12 = (word >>> 10) & 0xfff;
  const shift = (word >>> 22) & 0x1 ? 12 : 0;   // sh bit
  return { rd, rn, imm: imm12 << shift, shift, is64 };
}

/** LDR (immediate, unsigned offset). Returns { rt, rn, offset, bytes } or null. */
export function decodeLdrImm(word: number): { rt: number; rn: number; offset: number; bytes: number } | null {
  // 64-bit integer 1111 1001 01, 32-bit integer 1011 1001 01, 128-bit SIMD 0011 1101 01.
  const is64 = ((word & 0xffc00000) >>> 0) === 0xf9400000;
  const is32 = ((word & 0xffc00000) >>> 0) === 0xb9400000;
  const is128 = ((word & 0xffc00000) >>> 0) === 0x3dc00000;
  if (!is64 && !is32 && !is128) return null;
  const rt = word & 0x1f;
  const rn = (word >>> 5) & 0x1f;
  const imm12 = (word >>> 10) & 0xfff;
  const bytes = is64 ? 8 : is32 ? 4 : 16;
  return { rt, rn, offset: imm12 * bytes, bytes };
}

/**
 * Find instructions that materialize or branch to `targetVa` (ADRP+ADD, ADRP+LDR, BL, B, ADR, LDR-literal).
 *
 * When `windowBytes === 0` (exact match default), `value === targetVa` is matched accurately for both
 * `ADD` and `LDR` forms, and an `ADRP` whose register is explicitly consumed to a DIFFERENT offset on
 * the same page is suppressed rather than emitted as a noisy false-positive `adrp-only`.
 */
export function findReferences(
  readU32: (offset: number) => number,
  segments: readonly ElfSegment[],
  targetVa: number,
  windowBytes = 0,
  scanAhead = 4,
): ElfReference[] {
  const out: ElfReference[] = [];
  const page = Math.floor(targetVa / 4096) * 4096;
  const matchesTarget = (val: number) => (windowBytes <= 0 ? val === targetVa : (val >= targetVa && val < targetVa + windowBytes));

  for (const seg of segments) {
    if (!seg.executable) continue;
    const end = seg.fileOffset + seg.fileSize;
    for (let off = seg.fileOffset; off + 4 <= end; off += 4) {
      const word = readU32(off);
      const pc = seg.vaddr + (off - seg.fileOffset);

      // Direct call / tail-call branch (`BL` / `B`)
      const br = decodeBranchImm(word, pc);
      if (br !== null) {
        if (matchesTarget(br.target)) out.push({ site: pc, form: br.form, value: br.target });
        continue;
      }
      // Short-range PC-relative `ADR`
      const adrTarget = decodeAdr(word, pc);
      if (adrTarget !== null) {
        if (matchesTarget(adrTarget)) out.push({ site: pc, form: 'adr', value: adrTarget });
        continue;
      }
      // PC-relative `LDR (literal)`
      const litTarget = decodeLdrLiteral(word, pc);
      if (litTarget !== null) {
        if (matchesTarget(litTarget)) out.push({ site: pc, form: 'ldr-lit', value: litTarget });
        continue;
      }

      // Page-relative `ADRP` + lookahead `ADD`/`LDR`
      const adrpPage = decodeAdrp(word, pc);
      if (adrpPage === null || adrpPage !== page) continue;
      const adrpRd = word & 0x1f;
      let consumed: ElfReference | null = null;
      let consumedOther = false;
      for (let step = 1; step <= scanAhead; step++) {
        const off2 = off + step * 4;
        if (off2 + 4 > end) break;
        const w2 = readU32(off2);
        const add = decodeAddImm(w2);
        if (add && add.rn === adrpRd) {
          const value = adrpPage + add.imm;
          if (matchesTarget(value)) {
            consumed = { site: pc, form: add.shift ? 'add-lsl12' : 'add', value };
            break;
          }
          consumedOther = true;
          if (add.rd === adrpRd) break;
          continue;
        }
        const ldr = decodeLdrImm(w2);
        if (ldr && ldr.rn === adrpRd) {
          const value = adrpPage + ldr.offset;
          if (matchesTarget(value)) {
            const form = ldr.bytes === 8 ? 'ldr' : ldr.bytes === 4 ? 'ldr32' : 'ldr128';
            consumed = { site: pc, form, value };
          } else {
            consumedOther = true;
          }
          break;
        }
      }
      if (consumed) {
        out.push(consumed);
      } else if (!consumedOther) {
        // Page is loaded but not directly consumed in lookahead (e.g. shuffled to another register / indirect use).
        out.push({ site: pc, form: 'adrp-only', value: adrpPage });
      }
    }
  }
  return out;
}

/** Parse ELF64 little-endian program headers into the segment list the scanners need. */
export function elfSegments(buf: Uint8Array): ElfSegment[] {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (dv.getUint32(0, false) !== 0x7f454c46) throw new Error('not an ELF file');
  if (buf[4] !== 2 || buf[5] !== 1) throw new Error('only ELF64 little-endian is supported');
  const phoff = Number(dv.getBigUint64(0x20, true));
  const phentsize = dv.getUint16(0x36, true);
  const phnum = dv.getUint16(0x38, true);
  const segs: ElfSegment[] = [];
  for (let i = 0; i < phnum; i++) {
    const off = phoff + i * phentsize;
    if (dv.getUint32(off, true) !== 1) continue;          // PT_LOAD
    const flags = dv.getUint32(off + 4, true);
    segs.push({
      fileOffset: Number(dv.getBigUint64(off + 8, true)),
      vaddr: Number(dv.getBigUint64(off + 16, true)),
      fileSize: Number(dv.getBigUint64(off + 32, true)),
      executable: (flags & 1) !== 0,
    });
  }
  return segs;
}
