// Capture classification and display projection; no mutable capture store.
import {inputContentPreview} from "../../shared/crypto_view.ts";
import {memCapturePreview} from "./native_hook_args.ts";
import {type CapCategory} from "./host_types.ts";
/** Compatibility counters describe the retired shared POP receiver, not Runtime hook state.
 * A durable journal cursor proves receipt only; actual hooks must be read back separately. */
export const captureStatusSemantics = Object.freeze({
  on: { source: 'legacy-pop-timer', deprecatedFor: 'device-runtime', authoritativeForRuntime: false },
  counters: { source: 'legacy-pop-capStats', deprecatedFor: 'device-runtime', fields: ['seq', 'emitted', 'dropped', 'jdropped', 'backlog', 'sessions', 'liveSessions'] },
  runtime: { source: 'independent-events-journal', field: 'runtime', authoritativeForCaptureState: false },
  captureState: { source: 'capture_controls', action: 'get', endpoint: '/api/capture/controls', fields: 'runtime.methods: active; Native additionally requires authorized=true (ownedSlots alone is not activity)' },
});

// Which crypto family a capture belongs to for the legacy Host filter.
export function familyOf(algo: string): 'tls' | 'asymmetric' | 'hmac' | 'digest' | 'symmetric' | 'aead' {
  if (/TLS/.test(algo)) return 'tls';
  if (/AEAD/i.test(algo)) return 'aead';
  if (/RSA|(^|[^m])EC[^B]|ECDSA|DSA/i.test(algo)) return 'asymmetric';
  if (/Hmac|HMAC/i.test(algo)) return 'hmac';
  if (/MD5|SHA|摘要|Digest/i.test(algo)) return 'digest';
  return 'symmetric';
}


/** Pull the hook identity out of a record's own JSON head (JAVA_HOOK, NATIVE_HOOK, NATIVE_HOOK_MEM). Pure; unknown shapes yield {}. */
export function nativeHookIdentity(func: string, hex: string): { hookId?: number; seq?: number; phase?: string } {
  if (func === 'JAVA_HOOK') {
    const head = Buffer.from(hex.slice(0, 128), 'hex').toString('utf8');
    const hookId = /\{"hookId":(\d+)/.exec(head)?.[1];
    return hookId ? { hookId: Number(hookId) } : {};
  }
  if (func !== 'NATIVE_HOOK' && func !== 'NATIVE_HOOK_MEM') return {};
  // A NATIVE_HOOK event is ~900 bytes: the registers come first and `seq` is near the END, so a
  // "just the head" window silently lost the seq while still finding the hookId (caught in
  // verification, not in the unit test that used a 60-byte fixture). 4096 hex characters = 2048
  // bytes covered every native-hook shape - until the in-hook trace added a sub-object of up to ~3 KB
  // (32 disassembled instructions + a mnemonic histogram), which pushes `seq` past that window again.
  // 16384 hex = 8 KB covers the traced shape with room to spare, and slicing a hex string is cheap.
  const head = Buffer.from(hex.slice(0, 16384), 'hex').toString('utf8');
  const hookId = /\{"hookId":(\d+)/.exec(head)?.[1];
  const seq = /[,{]"seq":(\d+)/.exec(head)?.[1];
  const phase = /"phase":"([a-z]+)"/.exec(head)?.[1];
  return {
    ...(hookId ? { hookId: Number(hookId) } : {}),
    ...(seq ? { seq: Number(seq) } : {}),
    ...(phase ? { phase } : {}),
  };
}


export function hexToPreview(hex: string, max = 80): string {
  let s = '';
  for (let i = 0; i + 1 < hex.length && s.length < max; i += 2) {
    const b = parseInt(hex.slice(i, i + 2), 16);
    s += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.';
  }
  return s;
}


function hexHead(hex: string, maxBytes: number): string {
  let s = '';
  const n = Math.min(hex.length, maxBytes * 2);
  for (let i = 0; i + 1 < n; i += 2) s += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16));
  return s;
}


/**
 * Network-list label for one TLS plaintext.
 * A request becomes `METHOD https://host/path` (path alone when the Host header is absent).
 * A response becomes its status line. Anything else returns '' so the caller keeps the raw preview.
 * `text` may be the real header block, or the dotted preview (`\\r\\n` already collapsed to `.`).
 */
export function httpCapturePreview(text: string): string {
  if (!text) return '';
  const lines = /[\r\n]/.test(text)
    ? text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n')
    : text.split('..');
  const line = (lines[0] ?? '').trim();
  const req = line.match(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\s+(\S+)\s+HTTP\/\d(?:\.\d)?$/i);
  if (req) {
    const method = req[1].toUpperCase();
    const target = req[2];
    if (/^https?:\/\//i.test(target)) return `${method} ${target}`;
    let host = '';
    for (const header of lines.slice(1)) {
      const found = header.match(/^Host:\s*(\S+)/i);
      if (found) { host = found[1]; break; }
    }
    if (host && target.startsWith('/')) return `${method} https://${host}${target}`;
    return `${method} ${target}`;
  }
  const status = line.match(/^HTTP\/\d(?:\.\d)?\s+\d{3}(?:\s+\S+)*/);
  return status ? status[0] : '';
}


/** Preview stored on a capture. TLS records prefer the URL / status line over a raw header dump. */
export function captureDisplayFields(c: {category:string;func:string;path?:string;hex?:string;inl?:number;source?:string}): {inputPreview?:string;activity?:{method:string;object:string;result:string}} {
  if(c.category==='crypto')return {inputPreview:inputContentPreview(c)};
  if(c.category!=='system'&&c.category!=='file')return {};
  let fields:Record<string,unknown>={};
  if(typeof c.hex==='string'&&c.hex.length<=32768&&/^(?:[a-f\d]{2})*$/i.test(c.hex)){
    try{
      const raw=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.from(c.hex,'hex'));
      if(raw.startsWith('{')){const value=JSON.parse(raw);if(value&&typeof value==='object'&&!Array.isArray(value))fields=value;}
      else for(const field of raw.split('\t')){const i=field.indexOf('=');if(i>0)fields[field.slice(0,i)]=field.slice(i+1);}
    }catch{/* Unknown/binary/truncated shapes retain the original preview and raw detail. */}
  }
  const text=(v:unknown)=>typeof v==='string'||typeof v==='number'?String(v):'';
  const thisText=text(fields.this), argText=text(fields.arg);
  const callObj=thisText&&argText?`${thisText} · ${argText}`:(argText||thisText);
  const object=c.path||text(fields.path)||callObj||(text(fields.name)?text(fields.name)+(text(fields.value)?' = '+text(fields.value):''):'');
  const result=text(fields.error)?'异常：'+text(fields.error):fields.ret!==undefined?'返回 '+text(fields.ret):fields.result!==undefined?'结果 '+text(fields.result):'';
  if(!object&&!result&&!text(fields.target))return {};
  return {activity:{method:(text(fields.target)||c.func).slice(0,240),object:object.slice(0,400),result:result.slice(0,160)}};
}


export function previewForCapture(func: string, hex: string): string {
  if (func === 'SSL_write' || func === 'SSL_read') {
    const url = httpCapturePreview(hexHead(hex, 4096));
    if (url) return url;
  }
  if (func === 'NATIVE_HOOK_MEM') {
    const line = memCapturePreview(Buffer.from(hex, 'hex').toString('utf8'));
    if (line) return line.slice(0, 180);
  }
  if (func === 'NATIVE_HOOK') {
    // A traced event is ~4 KB: the raw-JSON preview would show registers and hide the one thing the
    // operator asked for. Parsed only when the trace key is actually present.
    const text = Buffer.from(hex, 'hex').toString('utf8');
    if (text.includes('"trace":')) {
      try {
        const trace = (JSON.parse(text) as { trace?: Record<string, unknown> })?.trace;
        if (trace && typeof trace === 'object') {
          const top = Array.isArray(trace.mnemonics) && trace.mnemonics.length
            ? String((trace.mnemonics[0] as { mnemonic?: unknown })?.mnemonic ?? '')
            : '';
          const seen = Number(trace.seen ?? 0);
          const budget = Number(trace.insns ?? 0);
          return `trace ${seen}/${budget} 条 · ${String(trace.stopReason ?? '')}${top ? ` · ${top} 最多` : ''}`.slice(0, 180);
        }
      } catch { /* fall through to the raw preview */ }
    }
  }
  return hexToPreview(hex);
}

// Which UI axis a capture belongs to. Derived from the agent's func tag so the web can
// split the single stream into 加解密 / 网络 / 文件 / 系统 master-detail panels. The agent
// stamps func: EVP_*/HMAC_* (crypto), SSL_read/write (net), open*/read/write/close (file),
// ptrace/access/faccessat/sysprop/propread (system) — see cmd_capture_start.
export function categoryOf(func: string): CapCategory {
  if (func === 'JAVA_HOOK' || func === 'JAVA_HOOK_BLOB' || func === 'NATIVE_HOOK' || func === 'NATIVE_HOOK_MEM' || func === 'JNI_NATIVE' || func === 'JNI_ONLOAD' || func === 'JNI_ENV') return 'system';
  // A library mapped at runtime belongs with the system/hook observations: it is context for the
  // other records (what appeared, and when), not a payload of its own.
  if (func === 'MODULE_LOAD') return 'system';
  if (func === 'SSL_write' || func === 'SSL_read') return 'net';
  if (/^(open|openat|read|write|close)$/.test(func)) return 'file';
  if (/^(ptrace|access|faccessat|sysprop|propread|__system_property_get|getprop)$/.test(func)) return 'system';
  return 'crypto';
}

export function classify(func: string): { algo: string; op: string } {
  if (func === 'JAVA_HOOK') return { algo: 'Java Hook', op: '方法调用' };
  if (func === 'JAVA_HOOK_BLOB') return { algo: 'Java Hook', op: '二进制块' };
  if (func === 'NATIVE_HOOK') return { algo: 'Native Hook', op: '函数调用' };
  if (func === 'NATIVE_HOOK_MEM') return { algo: '函数参数', op: '入口内容' };
  if (func === 'JNI_NATIVE') return { algo: 'JNI Hook', op: 'RegisterNatives' };
  if (func === 'JNI_ONLOAD') return { algo: 'JNI Hook', op: 'JNI_OnLoad' };
  if (func === 'JNI_ENV') return { algo: 'JNI Hook', op: 'JNIEnv' };
  if (func.startsWith('EVP_Cipher') || func.startsWith('EVP_Encrypt') || func.startsWith('EVP_Decrypt'))
    return { algo: '对称加解密', op: '明文' };
  if (func === 'HMAC_Update' || func === 'EVP_DigestSignUpdate' || func === 'EVP_DigestVerifyUpdate') return { algo: 'HMAC', op: '消息' };
  // EVP_DigestSign/VerifyUpdate+Final also serve JCA Signature (RSA/EC) on this BoringSSL build —
  // the agent disambiguates via EVP_PKEY_id() at Init time and tags the asymmetric case distinctly
  // (see agent_main.c dsign_ctx_* — real call path for Conscrypt's SHA256withECDSA, not ECDSA_sign).
  if (func === 'EVP_DSignUpdate_asym')   return { algo: 'RSA/EC 签名', op: '待签名数据' };
  if (func === 'EVP_DSignFinal_sig')     return { algo: 'RSA/EC 签名', op: '签名结果' };
  if (func === 'EVP_DVerifyUpdate_asym') return { algo: 'RSA/EC 验签', op: '待验签数据' };
  if (func === 'EVP_DVerifyFinal_sig')   return { algo: 'RSA/EC 验签', op: '签名值' };
  if (func.startsWith('EVP_Digest')) return { algo: '摘要 Digest', op: '输入' };
  if (func === 'SSL_write') return { algo: 'TLS', op: '发送明文' };
  if (func === 'SSL_read') return { algo: 'TLS', op: '接收明文' };
  if (func === 'openat' || func === 'open') return { algo: '文件', op: '打开' };
  if (func === 'read') return { algo: '文件', op: '读取' };
  if (func === 'write') return { algo: '文件', op: '写入' };
  if (func === 'close') return { algo: '文件', op: '关闭' };
  if (func === 'ptrace') return { algo: 'ptrace', op: '反调试检测' };
  if (func === 'access' || func === 'faccessat') return { algo: 'access', op: '路径探测' };
  if (func === 'sysprop' || func === 'propread' || func === '__system_property_get') return { algo: '系统属性', op: '读取手机信息' };
  if (func === 'ECDSA_sign_digest')    return { algo: 'RSA/EC 签名', op: '待签名数据' };
  if (func === 'ECDSA_sign_sig')       return { algo: 'RSA/EC 签名', op: '签名结果' };
  if (func === 'ECDSA_verify_digest')  return { algo: 'RSA/EC 验签', op: '待验签数据' };
  if (func === 'ECDSA_verify_sig')     return { algo: 'RSA/EC 验签', op: '签名值' };
  if (func === 'EVP_PKEY_encrypt_in')  return { algo: 'RSA 非对称加密', op: '明文输入' };
  if (func === 'EVP_PKEY_encrypt_out') return { algo: 'RSA 非对称加密', op: '密文输出' };
  if (func === 'EVP_PKEY_decrypt_in')  return { algo: 'RSA 非对称解密', op: '密文输入' };
  if (func === 'EVP_PKEY_decrypt_out') return { algo: 'RSA 非对称解密', op: '明文输出' };
  if (func === 'EVP_AEAD_seal_pt' || func === 'EVP_AEAD_seal_ct')
    return { algo: 'AEAD 加密(GCM/ChaCha20-Poly1305)', op: func === 'EVP_AEAD_seal_pt' ? '明文' : '密文+Tag' };
  if (func === 'EVP_AEAD_open_ct' || func === 'EVP_AEAD_open_pt')
    return { algo: 'AEAD 解密(GCM/ChaCha20-Poly1305)', op: func === 'EVP_AEAD_open_ct' ? '密文+Tag' : '明文' };
  return { algo: func, op: '捕获' };
}
