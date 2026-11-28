import {createHash} from 'node:crypto';
/** Hash only retained bytes on Host, so LAN HTTP browsers need no secure-context WebCrypto. */
export function retainedByteEvidence(c:Record<string,unknown>) {
  const result:Record<string,{capturedBytes:number;sha256:string}>={};
  for(const field of ['hex','outHex','keyHex','ivHex','aadHex']) {
    const hex=c[field];if(typeof hex!=='string'||hex.length>2*1024*1024||!/^(?:[a-f\d]{2})*$/i.test(hex))continue;
    const bytes=Buffer.from(hex,'hex');result[field]={capturedBytes:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex')};
  }
  return result;
}
/** Parse only explicitly supplied rich-capture evidence; never infer an overload from lengths/op. */
export function richCaptureEvidence(c:Record<string,unknown>): {
  recordSchema?:string; javaTarget?:string; javaTargetTruncated?:boolean; javaHookId?:number;
  captureMethodId?:string; inputBytesPresent?:boolean; inputScope?:string;
  outl?:number; keyl?:number; ivl?:number;
  cryptoObjectId?:string; cryptoFlowId?:string; inputTotalBytes?:string; inputUpdateCount?:number;
  inputComplete?:boolean; inputTruncated?:boolean; inputGap?:boolean;
  cryptoFamily?:string; outputTotalBytes?:string; outputComplete?:boolean; outputTruncated?:boolean; outputGap?:boolean;
  aadl?:number; aadTotalBytes?:string; aadUpdateCount?:number; aadComplete?:boolean; aadTruncated?:boolean; aadGap?:boolean;
  initializationObserved?:boolean; keyBytesPresent?:boolean; ivBytesPresent?:boolean;


} {
  const result:any={};
  const integer=(v:unknown)=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0&&v<=0x7fffffff;
  if(c.recordSchema==='java-rich/2'||c.recordSchema==='java-rich/3'||c.recordSchema==='java-rich/4')result.recordSchema=c.recordSchema;
  for(const key of ['outl','keyl','ivl','aadl'] as const)if(integer(c[key]))result[key]=c[key];
  if(typeof c.inputBytesPresent==='boolean')result.inputBytesPresent=c.inputBytesPresent;
  if(c.inputScope==='call-argument-snapshot-after-return'||c.inputScope==='digest-update-chain-before-call'||c.inputScope==='jca-update-chain-before-call')result.inputScope=c.inputScope;
  if(typeof c.javaTargetTruncated==='boolean')result.javaTargetTruncated=c.javaTargetTruncated;
  if(integer(c.javaHookId)&&Number(c.javaHookId)>0)result.javaHookId=c.javaHookId;
  if(typeof c.javaTarget==='string'&&c.javaTarget.length<=255){
    result.javaTarget=c.javaTarget;
    const m=/^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)\.([A-Za-z_$][\w$]*|<init>)\(([A-Za-z\d_.$\[\],;]*)\)$/.exec(c.javaTarget);
    if(m&&c.javaTargetTruncated===false)result.captureMethodId=`java.${m[1]}#${m[2]}(${m[3]})`;
  }
  if(c.recordSchema==='java-rich/3'&&c.inputScope==='digest-update-chain-before-call'||c.recordSchema==='java-rich/4'&&c.inputScope==='jca-update-chain-before-call') {
    for(const key of ['cryptoObjectId','cryptoFlowId','inputTotalBytes'] as const)if(typeof c[key]==='string'&&/^(0|[1-9][0-9]{0,18})$/.test(c[key] as string))result[key]=c[key];
    if(integer(c.inputUpdateCount))result.inputUpdateCount=c.inputUpdateCount;
    for(const key of ['inputComplete','inputTruncated','inputGap'] as const)if(typeof c[key]==='boolean')result[key]=c[key];
  }
  if(c.recordSchema==='java-rich/4'&&c.inputScope==='jca-update-chain-before-call') {
    if(['digest','mac','cipher'].includes(String(c.cryptoFamily)))result.cryptoFamily=c.cryptoFamily;
    for(const key of ['outputTotalBytes','aadTotalBytes'] as const)if(typeof c[key]==='string'&&/^(0|[1-9][0-9]{0,18})$/.test(c[key] as string))result[key]=c[key];
    if(integer(c.aadUpdateCount))result.aadUpdateCount=c.aadUpdateCount;
    for(const key of ['outputComplete','outputTruncated','outputGap','aadComplete','aadTruncated','aadGap','initializationObserved','keyBytesPresent','ivBytesPresent'] as const)if(typeof c[key]==='boolean')result[key]=c[key];
  }
  return result;
}

/** Raw AAD is a detail/retained-byte field, never part of list or live metadata. */
export function richCaptureBytes(c:Record<string,unknown>):{aadHex?:string} {
  if(c.recordSchema!=='java-rich/4'||c.inputScope!=='jca-update-chain-before-call')return {};
  const aad=c.aadHex??c.aad;
  return typeof aad==='string'&&aad.length<=2048&&/^(?:[a-f\d]{2})*$/i.test(aad)?{aadHex:aad}:{};
}
