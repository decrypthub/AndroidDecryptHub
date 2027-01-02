// Host-side precheck for java_call(params, args).
//
// Pure leaf module (no daemon imports) shared by the MCP `java_call` handler and
// the HTTP /api/java/call route. It mirrors agent/src/runtime/java_call.cpp `split_call_params`,
// `normalize_call_type` and `make_java_arg_typed` so we never reject an argument value that the
// agent would marshal and invoke successfully. Two extra guards catch silent C `strtol`/`strtoll`
// corruption on values the agent would otherwise mis-convert without error:
//   - fractional numbers passed to integer primitives (`1.5` used to become `1` via strtol);
//   - out-of-range integers wrapping through `(jbyte)`/`(jshort)`/`(jint)` or JS `1e21` stringifying
//     to scientific notation that `strtoll` reads as `1`.

export interface JavaCallPrecheckOk { ok: true }
export interface JavaCallPrecheckFail {
  ok: false;
  code: 'INVALID_ARGUMENT';
  error: string;
  argIndex?: number;
  hint?: string;
}
export type JavaCallPrecheckResult = JavaCallPrecheckOk | JavaCallPrecheckFail;

const PRIMITIVE_SCALARS = new Set(['boolean', 'byte', 'char', 'short', 'int', 'long', 'float', 'double']);
const NUMERIC_TYPES = new Set([
  'byte', 'short', 'int', 'long', 'float', 'double',
  'java.lang.Byte', 'java.lang.Short', 'java.lang.Integer', 'java.lang.Long',
  'java.lang.Float', 'java.lang.Double', 'java.lang.Number',
]);
const INTEGER_RANGES: Record<string, { min: number; max: number; label: string }> = {
  byte: { min: -128, max: 127, label: '-128..127' },
  short: { min: -32768, max: 32767, label: '-32768..32767' },
  int: { min: -2147483648, max: 2147483647, label: '-2147483648..2147483647' },
};
const BOXED_FOR_PRIMITIVE: Record<string, string> = {
  byte: 'java.lang.Byte',
  short: 'java.lang.Short',
  int: 'java.lang.Integer',
  long: 'java.lang.Long',
  float: 'java.lang.Float',
  double: 'java.lang.Double',
};

/** Exact mirror of java_call.cpp normalize_call_type. */
export function normalizeCallParamType(input: string): string {
  const typeIn = input.replace(/\//g, '.');
  if (
    typeIn === 'void' || typeIn === 'boolean' || typeIn === 'byte' || typeIn === 'char' ||
    typeIn === 'short' || typeIn === 'int' || typeIn === 'long' || typeIn === 'float' || typeIn === 'double'
  ) return typeIn;
  let type = typeIn;
  let dims = 0;
  while (type.length >= 2 && type.slice(-2) === '[]') {
    dims++;
    type = type.slice(0, -2);
  }
  if (!dims) return type;
  let out = '['.repeat(dims);
  if (type === 'boolean') out += 'Z';
  else if (type === 'byte') out += 'B';
  else if (type === 'char') out += 'C';
  else if (type === 'short') out += 'S';
  else if (type === 'int') out += 'I';
  else if (type === 'long') out += 'J';
  else if (type === 'float') out += 'F';
  else if (type === 'double') out += 'D';
  else out += `L${type};`;
  return out;
}

const JVM_DESC_PRIM: Record<string, string> = {
  Z: 'boolean', B: 'byte', C: 'char', S: 'short', I: 'int', J: 'long', F: 'float', D: 'double', V: 'void',
};

/** Exact mirror of java_call.cpp split_jvm_call_descriptor. */
function splitJvmDescriptorParams(desc: string): string[] {
  const close = desc.indexOf(')');
  if (close < 0) return ['<invalid-descriptor>'];
  const out: string[] = [];
  let i = 1;
  while (i < close) {
    while (i < close && /[ \t\r\n]/.test(desc[i])) i++;
    if (i >= close) break;
    let dims = 0;
    while (i < close && desc[i] === '[') { dims++; i++; }
    if (i >= close) { out.push('<invalid-descriptor>'); break; }
    const ch = desc[i++];
    if (ch in JVM_DESC_PRIM) {
      out.push(dims > 0 ? '['.repeat(dims) + ch : JVM_DESC_PRIM[ch]);
    } else if (ch === 'L') {
      const semi = desc.indexOf(';', i);
      if (semi < 0 || semi >= close) { out.push('<invalid-descriptor>'); break; }
      const cls = desc.slice(i, semi).replace(/\//g, '.');
      i = semi + 1;
      out.push(dims > 0 ? '['.repeat(dims) + `L${cls};` : cls);
    } else {
      out.push('<invalid-descriptor>');
      break;
    }
  }
  return out;
}

/** Exact mirror of java_call.cpp split_call_params (JVM descriptors + comma-separated lists). */
export function splitJavaCallParams(params: string): string[] {
  const trimmed = params.trim();
  if (trimmed.startsWith('(')) return splitJvmDescriptorParams(trimmed);
  const out: string[] = [];
  for (const raw of params.split(',')) {
    const item = raw.replace(/^[ \t]+|[ \t]+$/g, '');
    if (item) out.push(normalizeCallParamType(item));
  }
  return out;
}

interface ArrayShape { array: boolean; component: string }

const PRIMITIVE_DESC_MAP: Record<string, string> = {
  Z: 'boolean', B: 'byte', C: 'char', S: 'short', I: 'int', J: 'long', F: 'float', D: 'double',
};

/** Mirrors the array detection inside make_java_arg_typed (Class.getName() forms). */
function detectCppArrayShape(type: string): ArrayShape {
  if (type.length > 2 && type.slice(-2) === '[]') {
    return { array: true, component: type.slice(0, -2) };
  }
  if (type.length > 3 && type[0] === '[' && type[1] === 'L' && type.endsWith(';')) {
    return { array: true, component: type.slice(2, -1) };
  }
  if (type.length === 2 && type[0] === '[' && type[1] in PRIMITIVE_DESC_MAP) {
    return { array: true, component: PRIMITIVE_DESC_MAP[type[1]] };
  }
  if (type.length > 2 && type[0] === '[' && type[1] === '[') {
    return { array: true, component: type.slice(1) };
  }
  if (type === 'byte[]' || type === '[B') return { array: true, component: 'byte' };
  return { array: false, component: '' };
}

/** Human-readable label for a normalized type (descriptors like [Ljava.lang.Object; shown clearly). */
function typeLabel(normalized: string): string {
  if (normalized.startsWith('[')) {
    const primitiveLetter: Record<string, string> = { Z: 'boolean', B: 'byte', C: 'char', S: 'short', I: 'int', J: 'long', F: 'float', D: 'double' };
    const m = /^(\[+)(?:L(.+);|([ZBCSIJFD]))$/.exec(normalized);
    if (m) {
      const base = m[2] ?? primitiveLetter[m[3]] ?? m[3];
      return base + '[]'.repeat(m[1].length);
    }
  }
  return normalized;
}

function fail(error: string, argIndex?: number, hint?: string): JavaCallPrecheckFail {
  return {
    ok: false,
    code: 'INVALID_ARGUMENT',
    error,
    ...(argIndex !== undefined ? { argIndex } : {}),
    ...(hint ? { hint } : {}),
  };
}

const OBJECT_ARRAY_BYTES_HINT =
  'Inside Object[], a plain JSON string becomes java.lang.String, not byte[]. If native code expects a byte[] element (common for signing/dispatch entry points that call JNI GetArrayLength on it — passing String there aborts the VM and kills the target process), wrap each byte[] element as {"$bytesHex":"<hex>"} or {"$bytes":"<utf8>"}.';

function isObjectArgWrapperShape(value: Record<string, unknown>): { ok: true; kind: 'bytes' | 'uri'; hex: boolean; text: string } | { ok: false; error: string } {
  const keys = Object.keys(value);
  if (keys.length !== 1 || (keys[0] !== '$bytes' && keys[0] !== '$bytesHex' && keys[0] !== '$uri')) {
    return { ok: false, error: 'object argument must be exactly {"$bytes":"<utf8>"}, {"$bytesHex":"<hex>"}, or {"$uri":"<uri>"} (no other keys)' };
  }
  const v = value[keys[0]];
  if (typeof v !== 'string') {
    return { ok: false, error: `${keys[0]} value must be a string` };
  }
  if (keys[0] === '$uri') {
    return { ok: true, kind: 'uri', hex: false, text: v };
  }
  if (keys[0] === '$bytesHex' && (v.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(v))) {
    return { ok: false, error: '$bytesHex must be even-length hexadecimal' };
  }
  return { ok: true, kind: 'bytes', hex: keys[0] === '$bytesHex', text: v };
}

function checkTypedValue(type: string, value: unknown, where: string, topArgIndex?: number): JavaCallPrecheckFail | null {
  const label = typeLabel(type);
  const at = topArgIndex !== undefined ? topArgIndex : undefined;
  const wrap = (msg: string): JavaCallPrecheckFail => fail(`${where} (expected ${label}): ${msg}`, at, type === '[Ljava.lang.Object;' || where.includes('[') && label === 'java.lang.Object' ? OBJECT_ARRAY_BYTES_HINT : undefined);

  // 1. $bytes / $bytesHex / $uri wrapper.
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    const wrapper = isObjectArgWrapperShape(value as Record<string, unknown>);
    if ('error' in wrapper) return wrap(wrapper.error);
    if (wrapper.kind === 'uri') {
      if (type !== 'java.net.URI' && type !== 'java.lang.Object') {
        return wrap('a {"$uri"} wrapper can only be passed to java.net.URI or java.lang.Object parameters');
      }
      return null;
    }
    if (PRIMITIVE_SCALARS.has(type) || type === 'java.lang.String' || type === 'java.lang.CharSequence' || type === 'java.lang.Character') {
      return wrap('a {"$bytes"}/{"$bytesHex"} byte[] payload cannot be passed to this parameter type');
    }
    const shape = detectCppArrayShape(type);
    if ((shape.array && shape.component !== 'byte') || (type.startsWith('[') && type !== '[B')) {
      return wrap('a {"$bytes"}/{"$bytesHex"} byte[] payload is a single byte[] and cannot be passed as a non-byte array parameter');
    }
    return null;
  }

  // 2. JSON array value (mirrors `if (arg.kind == 4)`).
  if (Array.isArray(value)) {
    const shape = detectCppArrayShape(type);
    if (!shape.array) return wrap('array value passed to non-array parameter');
    if (['byte', 'boolean', 'char', 'short', 'int', 'long', 'float', 'double'].includes(shape.component)) {
      return wrap('primitive array parameter is not marshalled by the agent (for byte[] pass a UTF-8 string or {"$bytesHex":...}; other primitive arrays only accept null)');
    }
    for (let i = 0; i < value.length; i++) {
      const itemErr = checkTypedValue(shape.component, value[i], `${where}[${i}]`, topArgIndex);
      if (itemErr) {
        if (!itemErr.hint && (type === '[Ljava.lang.Object;' || shape.component === 'java.lang.Object')) {
          itemErr.hint = OBJECT_ARRAY_BYTES_HINT;
        }
        return itemErr;
      }
    }
    return null;
  }

  // 3. null.
  if (value === null || value === undefined) {
    if (value === undefined) return wrap('argument is undefined (pass null explicitly if a null reference is intended)');
    if (PRIMITIVE_SCALARS.has(type)) return wrap('null cannot be passed to primitive ' + label);
    return null;
  }

  // 4. string.
  if (typeof value === 'string') {
    if (type === 'char' || type === 'java.lang.Character') {
      if (Buffer.byteLength(value, 'utf8') !== 1) return wrap('char argument must be exactly one single-byte (ASCII) character');
      return null;
    }
    const shape = detectCppArrayShape(type);
    if (shape.array && shape.component === 'byte') return null; // byte[] accepts UTF-8 string.
    if (
      type === 'java.lang.String' || type === 'java.lang.Object' ||
      type === 'java.lang.CharSequence' || type === 'java.lang.Comparable' ||
      type === 'java.net.URI' || type === 'java.net.URL'
    ) return null;
    if (NUMERIC_TYPES.has(type)) {
      return wrap(`string argument does not match ${label} (numeric primitives require a JSON number, not a numeric string)`);
    }
    if (type === 'boolean' || type === 'java.lang.Boolean') {
      return wrap(`string argument does not match ${label} (boolean requires a JSON true/false literal, not a string)`);
    }
    return wrap(`string argument does not match ${label} (JSON strings marshal only to String/CharSequence/Comparable/Object/byte[]/char/java.net.URI/java.net.URL; for other reference types pass null, use {"$bytes"}/{"$bytesHex"}/{"$uri"} where applicable, or call a wrapper taking String/primitives)`);
  }

  // 5. boolean.
  if (typeof value === 'boolean') {
    if (type === 'boolean' || type === 'java.lang.Boolean' || type === 'java.lang.Object') return null;
    return wrap(`boolean argument does not match ${label}`);
  }

  // 6. number.
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return wrap('number argument must be finite (NaN/Infinity are not valid JSON numbers)');
    const primitiveKey = type in INTEGER_RANGES || type === 'long' || type === 'float' || type === 'double'
      ? type
      : (Object.keys(BOXED_FOR_PRIMITIVE).find((k) => BOXED_FOR_PRIMITIVE[k] === type) ?? '');
    if (primitiveKey && INTEGER_RANGES[primitiveKey]) {
      const range = INTEGER_RANGES[primitiveKey];
      if (!Number.isInteger(value)) {
        return wrap(`${label} requires an integer number, got ${value} (fractional values would be silently truncated by the native parser)`);
      }
      if (value < range.min || value > range.max) {
        return wrap(`${label} value ${value} is out of range ${range.label} (would wrap silently in the native cast)`);
      }
      return null;
    }
    if (primitiveKey === 'long') {
      if (!Number.isSafeInteger(value)) {
        return wrap(`${label} requires a safe integer (-9007199254740991..9007199254740991) without fractions; got ${value} (fractional/scientific values would be misparsed by strtoll)`);
      }
      return null;
    }
    if (primitiveKey === 'float' || primitiveKey === 'double') return null;
    if (type === 'java.lang.Object' || type === 'java.lang.Number') {
      if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
        return wrap(`integer value ${value} exceeds the JavaScript safe-integer range (precision would be lost)`);
      }
      return null;
    }
    return wrap(`number argument does not match ${label}`);
  }

  return wrap(`unsupported argument type ${typeof value}`);
}

/**
 * Validate java_call arguments on Host before dispatching to the target process.
 * Mirrors `make_java_arg` acceptance (zero false positives on calls the agent marshals), plus
 * explicit integer range/integrality checks to stop silent native strtol wrapping/truncation.
 */
export function validateJavaCallArgs(input: { params?: unknown; args?: unknown }): JavaCallPrecheckResult {
  const rawParams = input?.params;
  if (rawParams !== undefined && rawParams !== null && typeof rawParams !== 'string') {
    return fail('java_call params must be a comma-separated parameter type string (e.g. "int,java.lang.Object[]")');
  }
  const paramsText = typeof rawParams === 'string' ? rawParams : '';
  const wanted = splitJavaCallParams(paramsText);
  if (wanted.includes('<invalid-descriptor>')) {
    return fail(`java_call params contains a malformed JVM descriptor: ${JSON.stringify(paramsText)} (expected comma-separated Java types like "android.content.Context,long,java.lang.String,byte[]" or a valid JVM descriptor like "(Landroid/content/Context;JLjava/lang/String;[B)...")`);
  }
  if (wanted.some((t) => t === 'void')) {
    return fail('java_call params must not declare void as a parameter type');
  }
  const args = input?.args === undefined || input?.args === null ? [] : input.args;
  if (!Array.isArray(args)) {
    return fail(
      `java_call args must be a JSON array of argument values, got ${typeof args === 'string' ? 'string' : typeof args} (pass args=[...], not a JSON-encoded string or object)`,
    );
  }
  if (wanted.length !== args.length) {
    const hasObjectArray = wanted.includes('[Ljava.lang.Object;');
    return fail(
      `argument count mismatch: params declares ${wanted.length} type(s) [${wanted.map(typeLabel).join(', ')}] but args has ${args.length} element(s)`,
      undefined,
      (wanted.length === 0 ? 'For a no-arg method pass params:"" (or omit params) and args:[]. Otherwise pass the exact comma-separated params signature matching each argument.' : '') +
      (hasObjectArray ? ' ' + OBJECT_ARRAY_BYTES_HINT : ''),
    );
  }
  for (let i = 0; i < wanted.length; i++) {
    const err = checkTypedValue(wanted[i], args[i], `args[${i}]`, i);
    if (err) return err;
  }
  return { ok: true };
}
