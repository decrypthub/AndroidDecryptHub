import test from'node:test';import assert from'node:assert/strict';
import{viewModel}from'./support/setup-harness.mjs';
import{readFileSync}from'node:fs';
const vm=viewModel(),sample=extra=>({source:'java',category:'crypto',algo:'SHA-1',op:'digest',inl:3,hex:'616263',inputScope:'digest-update-chain-before-call',cryptoObjectId:'1',cryptoFlowId:'2',inputTotalBytes:'3',inputUpdateCount:2,inputComplete:true,inputGap:false,inputTruncated:false,...extra});
test('digest details describe cumulative input, not a zero-argument call sample',()=>{const info=vm.inputEvidence(sample({}));assert.equal(info.fragment,false);assert.match(info.note,/update → digest/);assert.match(info.lengthText,/累计观察/);assert.doesNotMatch(info.note,/累积输入未记录/);});
test('truncation and missing prefixes cannot be labelled complete empty input',()=>{for(const extra of[{inputComplete:false,inputGap:true},{inputTruncated:true}]){const info=vm.inputEvidence(sample(extra));assert.equal(info.fragment,true);assert.match(info.note,/不能|只保留/);}});
test('known-empty digest cycle differs from historical missing input bytes',()=>{assert.equal(vm.capturePreviewPlaceholder(sample({inl:0,hex:'',inputTotalBytes:'0'})),'空输入');const old=sample({inputScope:'call-argument-snapshot-after-return',inputBytesPresent:false,inl:0,hex:''});assert.equal(vm.capturePreviewPlaceholder(old),'未记录输入参数');assert.match(vm.inputEvidence(old).note,/累积输入未记录/);});

test('complete input-chain identity stays visible for historical digest and current JCA records',()=>{const source=readFileSync(new URL('../src/components/CapDetail.vue',import.meta.url),'utf8');assert.match(source,/aria-label="加解密输入链"/);assert.ok(source.includes("c.inputScope==='digest-update-chain-before-call'||c.inputScope==='jca-update-chain-before-call'"));assert.match(source,/对象 \{\{ c\.cryptoObjectId \}\} \/ 周期 \{\{ c\.cryptoFlowId \}\}/);assert.match(source,/update \{\{ c\.inputUpdateCount \}\} 次/);});

test('HMAC/AES lifecycle evidence uses doFinal and never labels a partial output complete',()=>{
 const c=sample({inputScope:'jca-update-chain-before-call',cryptoFamily:'mac'});assert.match(vm.inputEvidence(c).note,/update → doFinal/);assert.equal(vm.inputEvidence(c).fragment,false);assert.match(vm.inputEvidence({...c,inputGap:true}).note,/不能认定为完整输入/);
 const source=readFileSync(new URL('../src/components/CapDetail.vue',import.meta.url),'utf8');assert.match(source,/aria-label="加解密输出链"/);assert.match(source,/c.outputComplete && !c.outputTruncated && !c.outputGap/);assert.match(source,/AAD ·/);assert.match(source,/c.initializationObserved===false/);
});
