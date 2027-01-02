import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import {DeviceError} from '../src/device_protocol.ts';

// Exercise the shipping receipt decoder without a phone or an injection/controller effect.
// The public gateway fixture separately exercises the unchanged transport/operation plumbing.
const source=readFileSync(new URL('../src/runtime_gateway.ts',import.meta.url),'utf8');
const body=source.match(/function checkedResponse\(result:any,expected:RuntimeAgentTarget\):any\{([\s\S]*?)\n\}\nfunction commandResult/);
assert.ok(body,'shipping receipt decoder anchor');
const checked=vm.runInNewContext('(function(result,expected){'+body[1]+'\n})',{DeviceError,targetEqual:(a:any,b:any)=>Object.keys(b).every(k=>a?.[k]===b[k])});
const target={deviceId:'fixture-device',pid:123,starttimeTicks:'456',package:'com.adh.sandbox'};
for(const nested of [true,false])for(const error of ['fixture Method.invoke refusal','fixture retired-address refusal','RETIRED_ADDRESS',{code:'FIXTURE_REFUSED',message:'fixture structured business refusal'}]){
  const message=typeof error==='string'?error:error.message;
  test(`receipt preserves ${nested?'nested':'direct'} business message: ${message}`,()=>{
    const business={ok:false,error};
    const response=nested?{ok:false,operation:{state:'failed',operationId:'runtime-once',response:business}}:business;
    assert.throws(()=>checked({state:'failed',operationId:'device-once',mayHaveExecuted:true,result:{target,response}},target),(e:any)=>{
      assert.equal(e.message,message);
      assert.equal(e.code,typeof error==='object'?error.code:/^[A-Z][A-Z0-9_]{0,63}$/.test(error)?error:'AGENT_REJECTED');
      assert.equal(e.uncertain,false);assert.equal(e.deviceOperationId,'device-once');assert.equal(e.mayHaveExecuted,true);
      return true;
    });
  });
}
test('receipt identity and unknown-state fences still outrank business errors',()=>{
  const rejected={target:{...target,pid:999},response:{ok:false,error:'fixture refusal'}};
  assert.throws(()=>checked({state:'failed',result:rejected},target),(e:any)=>e.code==='TARGET_CHANGED');
  assert.throws(()=>checked({state:'unknown',result:rejected},target),(e:any)=>e.code==='UNKNOWN_EXECUTION');
});
test('large successful live receipt retains target and full response',()=>{
  const response={ok:true,slots:Array.from({length:228},(_,slot)=>({slot,detail:'x'.repeat(200)}))};
  assert.equal(checked({state:'succeeded',result:{target,response}},target),response);
});
test('unwraps nested error code/message instead of echoing DEVICE_OPERATION_FAILED tautology',()=>{
  const inner={target,response:{ok:false,operation:{state:'failed',operationId:'rt-42',error:{code:'CONTROLLER_EXPIRED',message:'lease expired on target'}}}};
  assert.throws(()=>checked({state:'failed',code:'DEVICE_OPERATION_FAILED',operationId:'dev-9',result:inner},target),(e:any)=>{
    assert.equal(e.code,'CONTROLLER_EXPIRED');
    assert.equal(e.message,'lease expired on target');
    return true;
  });
  assert.throws(()=>checked({state:'failed',code:'DEVICE_OPERATION_FAILED',operationId:'dev-10',result:{target,response:{}}},target),(e:any)=>{
    assert.equal(e.code,'DEVICE_OPERATION_FAILED');
    assert.ok(!e.message.includes('DEVICE_OPERATION_FAILED'));
    assert.ok(e.message.includes('dev-10'));
    return true;
  });
});
test('unwraps partial runtimeState business errors for java_hook and java_enum with structured codes',()=>{
  const methodMiss={target,response:{ok:false,operation:{state:'partial',operationId:'rt-43',response:{ok:false,error:'target method not found: ai.x.grok.chat.websocket.a.o(java.lang.String,kotlin.coroutines.Continuation); available overloads: o(java.lang.String,mq0.c)'}}}};
  assert.throws(()=>checked({state:'failed',code:'DEVICE_OPERATION_FAILED',operationId:'dev-11',result:methodMiss},target),(e:any)=>{
    assert.equal(e.code,'METHOD_NOT_FOUND');
    assert.match(e.message,/available overloads: o\(java\.lang\.String,mq0\.c\)/);
    return true;
  });
  const classMiss={target,response:{ok:false,operation:{state:'partial',operationId:'rt-44',response:{ok:false,error:'target class not found: ai.x.grok.NoSuch (classLoader=dalvik.system.PathClassLoader): java.lang.ClassNotFoundException: ai.x.grok.NoSuch'}}}};
  assert.throws(()=>checked({state:'failed',code:'DEVICE_OPERATION_FAILED',operationId:'dev-12',result:classMiss},target),(e:any)=>{
    assert.equal(e.code,'CLASS_NOT_FOUND');
    assert.match(e.message,/PathClassLoader/);
    return true;
  });
});

test('enriches bare CONTROLLER_BUSY, RESOURCE_OWNERSHIP, and Java method already owned errors',()=>{
  assert.throws(()=>checked({state:'failed',code:'CONTROLLER_BUSY',operationId:'dev-20',result:{target,response:{}}},target),(e:any)=>{
    assert.equal(e.code,'CONTROLLER_BUSY');
    assert.match(e.message,/capture_controls\(action="recover"/);
    assert.ok(!e.message.includes('without detail'));
    return true;
  });
  const capOwnership={target,response:{ok:false,operation:{state:'partial',operationId:'rt-50',response:{ok:false,error:'RESOURCE_OWNERSHIP'}}}};
  assert.throws(()=>checked({state:'failed',code:'DEVICE_OPERATION_FAILED',operationId:'dev-21',result:capOwnership},target),(e:any)=>{
    assert.equal(e.code,'RESOURCE_OWNERSHIP');
    assert.match(e.message,/disposition="cleanup"/);
    return true;
  });
  const methodOwned={target,response:{ok:false,operation:{state:'partial',operationId:'rt-51',response:{ok:false,error:'Java method already owned; stop it through its owning controller'}}}};
  assert.throws(()=>checked({state:'failed',code:'DEVICE_OPERATION_FAILED',operationId:'dev-22',result:methodOwned},target),(e:any)=>{
    assert.equal(e.code,'RESOURCE_OWNERSHIP');
    assert.match(e.message,/Java method already owned/);
    return true;
  });
});

test('enriches bare INFLIGHT_UNRESOLVED in both state=failed and !reply.ok branches with controller counters',()=>{
  const failedWithCtrl={
    state:'failed',
    code:'INFLIGHT_UNRESOLVED',
    operationId:'dev-inflight-1',
    result:{
      target,
      response:{
        ok:false,
        error:'INFLIGHT_UNRESOLVED',
        controller:{inflight:1,asyncJobs:2,cleanupRunning:false,state:'unknown'},
      },
    },
  };
  assert.throws(()=>checked(failedWithCtrl,target),(e:any)=>{
    assert.equal(e.code,'INFLIGHT_UNRESOLVED');
    assert.ok(!e.message.includes('without detail'),`unexpected fallback detail: ${e.message}`);
    assert.match(e.message,/inflight=1/);
    assert.match(e.message,/asyncJobs=2/);
    assert.match(e.message,/cleanupRunning=false/);
    assert.match(e.message,/state=unknown/);
    assert.match(e.message,/java_call_result/);
    assert.match(e.message,/analyze_app\(package, forceRestart=true\)/);
    assert.match(e.message,/dev-inflight-1/);
    return true;
  });

  const failedNoCtrl={
    state:'failed',
    code:'INFLIGHT_UNRESOLVED',
    operationId:'dev-inflight-2',
    result:{target,response:{ok:false,error:'INFLIGHT_UNRESOLVED'}},
  };
  assert.throws(()=>checked(failedNoCtrl,target),(e:any)=>{
    assert.equal(e.code,'INFLIGHT_UNRESOLVED');
    assert.ok(!e.message.includes('without detail'));
    assert.match(e.message,/java_call_result/);
    assert.match(e.message,/analyze_app\(package, forceRestart=true\)/);
    return true;
  });

  const succeededNotOk={
    state:'succeeded',
    operationId:'dev-inflight-3',
    result:{
      target,
      response:{
        ok:false,
        error:'INFLIGHT_UNRESOLVED',
        controller:{inflight:1,state:'active'},
      },
    },
  };
  assert.throws(()=>checked(succeededNotOk,target),(e:any)=>{
    assert.equal(e.code,'INFLIGHT_UNRESOLVED');
    assert.ok(!e.message.includes('without detail'));
    assert.match(e.message,/inflight=1/);
    assert.match(e.message,/state=active/);
    assert.match(e.message,/java_call_result/);
    assert.match(e.message,/analyze_app\(package, forceRestart=true\)/);
    return true;
  });
});
