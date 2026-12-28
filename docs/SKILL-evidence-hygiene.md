# Skill: Reverse-Engineering Evidence Hygiene (Evidence Hygiene)

> This Skill addresses another recurring class of failure: **the observation itself is correct, but the step from observation to conclusion is wrong.**
> Each item below corresponds to a real misjudgment, not a theoretical risk.

## 1. Always Run a Sensitivity Scan on a Variable Before Discussing Whether It "Participates"

**Wrong approach**: tested 3 variants and all changed the output → assert "all bytes of this input participate".

**Actual trap encountered**: for an 8-byte input, changing the first 5 bytes changed the entire output, so it was concluded that "all 64 bits participate".
A later byte-by-byte scan revealed: **only the first 5 bytes are effective; the last 3 bytes are completely ignored.**
All earlier searches based on the "full 8 bytes" landed in the wrong input space.

**Correct approach**:

```
For each byte position of the input:
  flip that byte (^0xFF), compare the output
  unchanged → that byte does not participate
  changed → that byte participates
```

Do not sample. **Boundaries can only be found by scanning byte by byte.**

## 2. Sample Normalization Must Derive Parameters Dynamically

**Wrong approach**: measure "the mask used when stripping is 0xC0" in process A, then hardcode it into the script.

**Actual trap encountered**: process A was `0xC0`, process B was `0x40`, and process C was `0x80`.
Hardcoding made samples from other processes all dirty data, and every search based on them was invalid.

**Correct approach**:

```
1. Call twice in a row on the same input to get variants X and Y
2. Differing positions = { i | X[i] != Y[i] }
3. Mask = X[18] ^ Y[18] (pick any differing position)
4. Normalization = XOR the higher variant with the mask down to the lower variant
5. Verify with 8 or more input groups that the normalized results are completely identical
```

**Normalization is only correct if verification passes.** Do not skip step 5.

## 3. "Code Exists" Does Not Mean "Code Executes"

**Wrong approach**: find a complete arithmetic implementation in static disassembly and conclude the algorithm has been found.

**Actual trap encountered**: found a full set of `add/sub/mul/div/mod/and/orr/eor/lsl/asr/lsr` implementations and wrote a detailed analysis.
Only later, setting a comparison breakpoint in the same round, was it found that **that code had 0 hits across the whole call.**

**Correct approach**: any code found statically **must be verified for execution with a same-round comparison breakpoint**.

```
Control group: an address known to hit for sure
Experimental group: the candidate address
Same round, same configuration, same trigger
Control group hits while experimental group has 0 hits → the candidate is unrelated to this analysis
```

## 4. Statistics Must Be Exhaustive, Not Sampled

**Wrong approach**: spot-check 20 instructions, see no multiplicative mixing → assert "there is no multiplicative mixing".

**Correct approach**:

```
All mul in the full image: classify one by one ((x-1)*x predicate / idx*4 addressing / other)
Reachable instruction set: starting from actually executed entries, expand by depth, count op histogram
```

**Sampling can falsify, not prove.** "Not seen" does not mean "not there".

## 5. Absolute Address vs Module Offset

**Wrong approach**: in disassembly see `bl #0x6f9b54ba28` and look up `0x54ba28` directly as an offset.

**Actual trap encountered**: the correct offset is `0x6f9b54ba28 - 0x6f9b510000 = 0x3ba28`.
Using the wrong offset sets a breakpoint +4MB away and always gets 0 hits. This mistake occurred 5 times.

**Correct approach**: first compute `address - module base`, then look up the disassembly table.

## 6. Re-Acquire Runtime Addresses Every Time

**Wrong approach**: hardcode the `state pointer`, `VM base`, and `TID` in the script.

**Actual trap encountered**: all of them become invalid after the target process restarts. This once produced garbled reads and was misjudged as "address invalid".

**Correct approach**:

```
Before each sampling:
  memory_maps        → VM base
  android.os.Process.myTid → TID
  breakpoint read x0 → state pointer
```

## 7. Draw No Conclusions from a Single Sample

The common root cause of items 1, 2, 3, and 4 above is **a single sample / single observation**.

**Rule**: any "pattern" needs at least:
- 3 different inputs
- 2 repeated verifications
- 1 boundary test

If any of the three is missing, mark the conclusion "pending re-check"; it cannot go into deliverables.

## 8. Reports Must Distinguish "Verified" from "Speculated"

```markdown
✅ Measured: 8 payload groups × 2 calls, 8/8 consistent
⚠️ Speculated: may be XX construction (unverified)
❌ Falsified: YY approach (96 combinations, 0 hits)
```

**Do not write speculation as measurement.** Nor write "not measured" as "does not exist".

## In One Sentence

**Observation is cheap; going from observation to conclusion is expensive.** Before drawing any conclusion, ask:
"If this conclusion were wrong, what would that look like? Have I tested that case?"