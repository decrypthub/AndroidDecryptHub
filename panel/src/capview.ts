import {cryptoView as coreCryptoView,inputContentPreview,outputOnlyCapture} from '../../shared/crypto_view';
// 记录 → 视图模型。从旧 index.html 逐行移植的纯函数层，不碰 DOM。
import type { Cap } from './api';
import { panelDisplay } from './store';

export type CatKey = 'digest' | 'hmac' | 'sym' | 'asym' | 'aead' | 'file' | 'sys' | 'net' | 'other';
export const CATLABEL: Record<CatKey, string> = {
  digest: '摘要', hmac: 'HMAC', sym: '对称', asym: '非对称', aead: 'AEAD',
  file: '文件读写', sys: '系统', net: '网络', other: '其它',
};

export function catClass(c: Cap): CatKey {
  if (!c) return 'other';
  if (c.category === 'net') return 'net';
  if (c.category === 'file') return 'file';
  if (c.category === 'system') return 'sys';
  const a = c.algo || '';
  if (/AEAD|GCM|CCM|ChaCha20-Poly1305/i.test(a)) return 'aead';
  if (/Hmac|HMAC/i.test(a)) return 'hmac';
  if (/RSA|EC|DSA|非对称/i.test(a)) return 'asym';
  if (/MD5|SHA|摘要|Digest/i.test(a)) return 'digest';
  return 'sym';
}

function clientJavaHook(op: string, hasBody: boolean): string {
  if (op === 'digest') return 'MessageDigest.digest';
  if (op === 'mac') return hasBody ? 'Mac.doFinal' : 'Mac.init';
  if (op === 'sign') return hasBody ? 'Signature.sign' : 'Signature.initSign';
  if (op === 'verify') return hasBody ? 'Signature.verify' : 'Signature.initVerify';
  if (op === 'init') return 'Cipher.init';
  if (op === 'encrypt' || op === 'decrypt' || op === 'wrap' || op === 'unwrap' || op === 'doFinal')
    return hasBody ? 'Cipher.doFinal' : 'Cipher.init';
  return '';
}
function clientJavaDirection(op: string): string {
  if (op === 'encrypt' || op === 'wrap') return '加密';
  if (op === 'decrypt' || op === 'unwrap') return '解密';
  if (op === 'sign') return '签名';
  if (op === 'verify') return '验签';
  if (op === 'digest') return '哈希';
  if (op === 'mac') return '认证';
  return '';
}
export interface CaptureLength {
  reported?: number; captured?: number; bytes?: number;
  truncated: boolean; inconsistent: boolean;
}
function captureLength(reported: unknown, hex: unknown): CaptureLength {
  const declared = typeof reported === 'number' && Number.isSafeInteger(reported) && reported >= 0 ? reported : undefined;
  const captured = typeof hex === 'string' && /^(?:[a-f\d]{2})*$/i.test(hex) ? hex.length / 2 : undefined;
  return { reported: declared, captured, bytes: declared ?? captured,
    truncated: declared != null && captured != null && captured < declared,
    inconsistent: declared != null && captured != null && captured > declared };
}
export function captureLengths(c: Cap): { input: CaptureLength; output: CaptureLength } {
  return { input: captureLength(c.inl, c.hex), output: captureLength(c.outl, c.outHex) };
}
export function captureLengthText(length: CaptureLength): string {
  if (length.bytes == null) return '未记录';
  if (length.reported == null) return `${length.bytes} B（已捕获）`;
  const extra = length.captured != null && length.captured !== length.reported
    ? ` · 已捕获 ${length.captured} B${length.inconsistent ? '（长度不一致）' : ''}` : '';
  return `${length.reported} B${extra}`;
}
/** A rich Java observation is a call sample, not a reconstruction of accumulated state.
 * Old records do not tell an absent byte argument from an explicitly empty one. */
export function inputEvidence(c: Cap): { fragment:boolean; emptyText:string; note:string; lengthText:string } {
  const length=captureLengths(c).input,fragment=c.source==='java'&&c.category==='crypto';
  if(!fragment)return {fragment:false,emptyText:'（空字节）',note:'',lengthText:captureLengthText(length)};
  if((c.inputScope==='digest-update-chain-before-call'||c.inputScope==='jca-update-chain-before-call')) {
    const complete=c.inputComplete===true&&c.inputGap!==true,truncated=c.inputTruncated===true;
    const terminal=c.cryptoFamily&&c.cryptoFamily!=='digest'?'doFinal':'digest';
    const note=!complete?'按同一加解密对象关联了已观察到的 update 与终结调用字节；存在未观察前缀、Hook 覆盖变化或异常，不能认定为完整输入。':truncated?'运算周期已关联；输入超过采样上限，只保留前缀，不能将截断字节当作完整输入。':`已按同一加解密对象与运算周期串联 update → ${terminal}；输入在调用前采样，输出包含此前 update 的实际产物。`;
    return {fragment:!complete||truncated,emptyText:complete?'（该运算周期输入为空）':'（当前周期未观察到输入字节，完整性未确认）',note,lengthText:(c.inputTotalBytes??String(length.reported??0))+' B（累计观察；保留 '+String(length.captured??0)+' B）'};
  }
  const present=c.inputBytesPresent,nonempty=(length.captured??length.bytes??0)>0;
  return {fragment:true,
    emptyText:present===true?'（本次参数字节为空）':'（本次未捕获输入参数字节）',
    note:nonempty?'仅显示本次调用返回后的参数采样，可能包含输出缓冲区；完整/累积运算输入未记录。':present===true?'本次参数字节为空，不代表整个运算输入为空；累积输入未记录。':'无直接输入的调用或未采集到参数均可能出现此状态；累积输入未记录。',
    lengthText:captureLengthText(length)+'（本次捕获）'};
}
/** Missing capture evidence must never be presented as a proven empty operation. */
export function capturePreviewPlaceholder(c: Cap): string {
  const input=captureLengths(c).input;
  if((c.inputScope==='digest-update-chain-before-call'||c.inputScope==='jca-update-chain-before-call'))return c.inputComplete===true&&c.inputGap!==true?'空输入':'输入链不完整';
  if(c.source==='java'&&c.category==='crypto')return c.inputBytesPresent===true?'本次参数为空':c.inputBytesPresent===false?'未记录输入参数':'输入参数未确认';
  return input.bytes===0&&input.captured===0?'空输入':'无可用预览';
}
export interface CryptoView {
  title: string; direction: string; hook: string; sizeLabel: string;
  truncated: boolean; outputTruncated: boolean; hasKey: boolean; preview: string; show: boolean;
}
export function cryptoView(c: Cap): CryptoView {
  const lengths = captureLengths(c);
  const inBytes = lengths.input.bytes ?? 0;
  const outBytes = lengths.output.bytes ?? 0;
  const truncated = lengths.input.truncated;
  const hasBody = inBytes > 0 || outBytes > 0 || (lengths.input.captured ?? 0) > 0 || (lengths.output.captured ?? 0) > 0;
  const func = c.func || '';
  const native = coreCryptoView(c);
  const java = c.source === 'java' || (!!func && !func.includes('_') && !func.includes('.'));
  const op = c.op || '';
  const hook = java ? (typeof c.javaTarget==='string'&&c.javaTarget?c.javaTarget:(func.includes('.') ? func : clientJavaHook(op, hasBody))) : func;
  const direction = java ? clientJavaDirection(op) : native.direction;
  const compact = (length: CaptureLength) => length.bytes == null ? '' :
    `${length.bytes} B${length.truncated ? ' 截断' : length.inconsistent ? `（捕获 ${length.captured} B，长度不一致）` : ''}`;
  const input = c.source==='java'&&lengths.input.bytes===0?'本次 0 B':compact(lengths.input);
  const output = compact(lengths.output);
  return {
    title: native.title,
    direction, hook,
    sizeLabel: input && output ? `${input} → ${output}` : input || output,
    truncated, outputTruncated: lengths.output.truncated, hasKey: !!(c.hasKey || c.keyHex), preview: inputContentPreview(c), show: hasBody && !outputOnlyCapture(c),
  };
}

/** A request preview never falls back to response data or a diagnostic note. */
export function exchangeInputPreview(ex:{request?:{bodyText?:string;bodyHex?:string;startLine?:string;binary?:boolean}}):string {
  const request=ex.request;if(!request)return '未捕获请求';
  if(request.binary)return request.bodyHex?inputContentPreview({hex:request.bodyHex}):'未捕获请求内容';
  const text=request.bodyText||request.startLine||'';
  return text?inputContentPreview({hex:Array.from(new TextEncoder().encode(text.slice(0,512)),b=>b.toString(16).padStart(2,'0')).join('')}):'未捕获请求内容';
}

export function httpListPreview(text: string | undefined): string {
  const raw = String(text || '');
  const lines = /[\r\n]/.test(raw) ? raw.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n') : raw.split('..');
  const line = (lines[0] || '').trim();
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
    if (host && target.charAt(0) === '/') return `${method} https://${host}${target}`;
    return `${method} ${target}`;
  }
  return line || raw.slice(0, 120);
}

function systemFields(c:Cap):{raw:string;fields:Record<string,unknown>} {
  let raw=String(c.text??c.preview??''),fields:Record<string,unknown>={};
  if(typeof c.hex==='string'&&c.hex.length<=32768&&/^(?:[a-f\d]{2})*$/i.test(c.hex)){
    try{raw=new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(c.hex.match(/../g)??[],p=>parseInt(p,16)));}catch{/* keep recorded text */}
  }
  if(raw.startsWith('{')){try{const parsed=JSON.parse(raw);if(parsed&&typeof parsed==='object'&&!Array.isArray(parsed))fields=parsed;}catch{/* incomplete JSON remains visible */}}
  else for(const part of raw.split('\t')){const i=part.indexOf('=');if(i>0)fields[part.slice(0,i)]=part.slice(i+1);}
  return {raw,fields};
}
const evidenceText=(v:unknown)=>typeof v==='string'||typeof v==='number'?String(v):'';
export function systemPath(c:Cap):string {
  const {fields}=systemFields(c);
  return c.path||evidenceText(fields.path)||((c.func==='open'||c.func==='openat')&&String(c.preview??'').startsWith('/')?String(c.preview):'');
}
export function systemRow(c: Cap): {method:string;object:string;result:string} {
  const activity=c.activity as Record<string,unknown>|undefined;
  if(activity&&typeof activity.method==='string'&&typeof activity.object==='string'&&typeof activity.result==='string')return activity as {method:string;object:string;result:string};
  const {raw,fields}=systemFields(c),text=evidenceText;
  const object=c.path||text(fields.path)||text(fields.arg)||(text(fields.name)?text(fields.name)+(text(fields.value)?' = '+text(fields.value):''):'')||raw;
  const result=text(fields.error)?'异常：'+text(fields.error):fields.ret!==undefined?'返回 '+text(fields.ret):fields.result!==undefined?'结果 '+text(fields.result):'';
  return {method:text(fields.target)||String(c.func||c.algo||'未知调用'),object,result};
}

export function rowLens(c: Cap): string {
  if (c.category === 'net') {
    const shown = httpListPreview(c.preview);
    return shown || `in:${c.inl ?? 0}B`;
  }
  if(c.category==='file'||c.category==='system')return systemRow(c).object||'未记录对象';
  let meta = `in:${c.inl ?? 0}B`;
  if (c.outl) meta += ` · out:${c.outl}B`;
  return meta;
}

export function fmtTime(ts?: number): string {
  if (!ts) return '';
  const d = new Date(ts);
  if (!Number.isFinite(d.getTime())) return '';
  const opts = { hour12: false } as const;
  return panelDisplay.time === 'date' ? d.toLocaleString(undefined, opts) : d.toLocaleTimeString(undefined, opts);
}

export function fmtSize(n?: number): string {
  const v = n ?? 0;
  if (v >= 1048576) return `${(v / 1048576).toFixed(1)}M`;
  if (v >= 1024) return `${(v / 1024).toFixed(1)}K`;
  return `${v}B`;
}
