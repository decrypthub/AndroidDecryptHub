import test from 'node:test';
import assert from 'node:assert/strict';
import {MCP_TOOLS} from '../src/mcp.ts';
import {DEVICE_READ_METHODS,DEVICE_WRITE_METHODS,validateRuntimeAgentParams} from '../src/device_protocol.ts';

const tool=MCP_TOOLS.find(t=>t.name==='devices')!;
const target={deviceId:'00000000-0000-4000-8000-000000000001',bootId:'00000000-0000-4000-8000-000000000002',package:'com.fixture.schema',process:'com.fixture.schema',pid:71,uid:10001,starttimeTicks:'1234',agentInstanceId:'a'.repeat(32)};
const hex='a'.repeat(64),max='18446744073709551615';
const paramsSchema=(method:string)=>tool.inputSchema.allOf.find((rule:any)=>rule.if.properties.method.const===method)?.then.properties.params;

// Interpret standard JSON Schema keywords used by this public contract, not a second device
// policy model. The independent production envelope validator below owns runtime semantics.
function matches(s:any,v:any):boolean{
  if(s.oneOf&&s.oneOf.filter((sub:any)=>matches(sub,v)).length!==1)return false;
  if(s.not&&matches(s.not,v))return false;
  if(Object.hasOwn(s,'const')&&v!==s.const||s.enum&&!s.enum.includes(v))return false;
  if(s.type==='object'&&(!v||typeof v!=='object'||Array.isArray(v))||s.type==='string'&&typeof v!=='string'||s.type==='integer'&&!Number.isInteger(v))return false;
  if(typeof v==='string'&&(s.minLength!==undefined&&v.length<s.minLength||s.maxLength!==undefined&&v.length>s.maxLength||s.pattern&&!new RegExp(s.pattern).test(v)))return false;
  if(typeof v==='number'&&(s.minimum!==undefined&&v<s.minimum||s.maximum!==undefined&&v>s.maximum))return false;
  if(v&&typeof v==='object'&&!Array.isArray(v)){
    if(s.required?.some((k:string)=>!Object.hasOwn(v,k)))return false;
    for(const [k,value]of Object.entries(v)){
      if(s.propertyNames&&!matches(s.propertyNames,k))return false;
      if(s.properties?.[k]){if(!matches(s.properties[k],value))return false;}
      else if(s.additionalProperties===false)return false;
    }
  }
  return true;
}

const examples:[string,Record<string,any>][]=[
  ['agent.routes',{package:target.package}],
  ['agent.request.read',{target,op:'ping',args:{}}],
  ['agent.controller.status',{target}],
  ['agent.operations.get',{target,operationId:'original_device-operation_1'}],
  ['agent.controller.claim',{target,leaseMs:60000,expectedControllerVersion:'0'}],
  ['agent.controller.renew',{target,handle:hex,leaseMs:60000,expectedRenewalVersion:max}],
  ['agent.controller.release',{target,handle:hex,expectedControllerVersion:max,cleanup:'owned-only'}],
  ['agent.controller.recover',{target,observedControllerVersion:max,observedResourceVersion:'0',acknowledge:true,disposition:'retain',leaseMs:1000}],
  ['agent.request.controlledRead',{target,handle:hex,op:'native_hook',args:{action:'status'}}],
  ['agent.request.write',{target,handle:hex,op:'capture_start',args:{}}],
  ['agent.events.read',{target,afterSeq:max,limit:8}],
  ['agent.bulk.events',{target,afterSeq:'0',limit:1}],
  ['agent.bulk.authorize',{target,handle:hex,source:'file',transferId:hex}],
  ['agent.bulk.authorize',{target,handle:hex,source:'trace',traceId:max}],
  ['agent.bulk.read',{target,source:'memory',addr:'0XFFFFFFFFFFFFFFFF',size:65536}],
  ['agent.bulk.read',{target,source:'file',dataTicket:hex,transferId:hex,offset:max,size:1}],
  ['agent.bulk.read',{target,source:'trace',dataTicket:hex,traceId:'1',offset:'0',limit:128}],
];

test('public devices contract covers every supported runtime method without M1-only write denial or a global event limit',()=>{
  const methods=[...DEVICE_READ_METHODS,...DEVICE_WRITE_METHODS].filter(m=>m.startsWith('agent.'));
  for(const method of methods){assert.ok(paramsSchema(method),method);const rule=tool.inputSchema.allOf.find((r:any)=>r.if.properties.method.const===method);assert.deepEqual(rule.then.required,['params']);}
  assert.equal(methods.length,14);
  assert.doesNotMatch(tool.description,/M1 writeSupported=false|agent\.request\.write is unsupported|Hook, trace and bulk Dump are not exposed/);
  assert.match(tool.description,/controller\.status\/claim\/renew\/release\/recover/);
  assert.match(tool.description,/independent authenticated DATA connection/);
  assert.equal(tool.inputSchema.properties.params.properties.limit,undefined);
  for(const method of ['agent.events.read','agent.bulk.events']){const s=paramsSchema(method);assert.deepEqual(s.required,['target','afterSeq','limit']);assert.equal(s.properties.limit.maximum,8);assert.equal(s.additionalProperties,false);}
});

test('M2/M3 public conditional params accept production envelopes and reject missing fields, mixed sources and forged envelope keys',()=>{
  for(const [method,value]of examples){
    validateRuntimeAgentParams(method,value,target);assert.equal(matches(paramsSchema(method),value),true,method);
    for(const key of Object.keys(value)){
      const invalid={...value};delete invalid[key];
      assert.throws(()=>validateRuntimeAgentParams(method,invalid,target),undefined,method+' missing '+key);
      assert.equal(matches(paramsSchema(method),invalid),false,method+' schema missing '+key);
    }
    const invalid={...value,actor:'operator'};
    if(method!=='agent.routes')assert.throws(()=>validateRuntimeAgentParams(method,invalid,target),undefined,method+' forged actor');
    assert.equal(matches(paramsSchema(method),invalid),false,method+' schema forged actor');
  }
  const invalid:[string,Record<string,any>][]=[
    ['agent.controller.claim',{target,leaseMs:999,expectedControllerVersion:'0'}],
    ['agent.controller.claim',{target,leaseMs:120001,expectedControllerVersion:'0'}],
    ['agent.controller.renew',{target,handle:hex.toUpperCase(),leaseMs:1000,expectedRenewalVersion:'0'}],
    ['agent.controller.recover',{...examples[7][1],acknowledge:false}],
    ['agent.controller.recover',{...examples[7][1],observedResourceVersion:0}],
    ['agent.request.write',{...examples[9][1],args:{leaseToken:hex}}],
    ['agent.bulk.events',{target,afterSeq:'18446744073709551616',limit:8}],
    ['agent.bulk.events',{target,afterSeq:'01',limit:8}],
    ['agent.bulk.events',{target,afterSeq:0,limit:8}],
    ['agent.bulk.events',{target,afterSeq:'0',limit:9}],
    ['agent.bulk.authorize',{target,handle:hex,source:'file',transferId:hex,traceId:'1'}],
    ['agent.bulk.read',{target,source:'memory',addr:'0x1',size:65537}],
    ['agent.bulk.read',{target,source:'file',transferId:hex,offset:'0',size:8}],
    ['agent.bulk.read',{target,source:'trace',dataTicket:hex,traceId:'1',offset:'0',limit:129}],
  ];
  for(const [method,value]of invalid){assert.throws(()=>validateRuntimeAgentParams(method,value,target),undefined,method);assert.equal(matches(paramsSchema(method),value),false,method);}
});
