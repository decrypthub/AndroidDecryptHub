import test from'node:test';import assert from'node:assert/strict';
import{richCaptureEvidence}from'../src/capture_origin.ts';
test('Host preserves typed object/cycle/input evidence without time/thread guessing',()=>{
 const raw={recordSchema:'java-rich/3',inputScope:'digest-update-chain-before-call',cryptoObjectId:'11',cryptoFlowId:'22',inputTotalBytes:'4096',inputUpdateCount:3,inputComplete:true,inputTruncated:true,inputGap:false};
 assert.deepEqual(richCaptureEvidence(raw),raw);
});
test('unrecorded historic input is not fabricated into a flow',()=>{const result=richCaptureEvidence({recordSchema:'java-rich/2',inputScope:'call-argument-snapshot-after-return',inputBytesPresent:false});assert.equal(result.cryptoObjectId,undefined);assert.equal(result.inputComplete,undefined);});
