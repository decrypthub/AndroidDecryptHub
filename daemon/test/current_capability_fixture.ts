import {Duplex} from 'node:stream';import {setDevicesForTests} from '../src/device_host.ts';import {withDeviceScope} from '../src/agent_scope.ts';
export function capabilityFixture(replies:Record<string,(params:any)=>any>){
 const deviceId='12345678-1234-4234-9234-123456789abc',bootId='22222222-2222-4222-9222-222222222222',daemonInstanceId='33333333-3333-4333-9333-333333333333';
 const calls:any[]=[],stream=new Duplex({read(){},write(_c,_e,cb){cb();}}),methods=Object.fromEntries(Object.keys(replies).map(k=>[k,k==='scope.replace'?'write':'read']));
 const connection:any={id:'current-capability-fixture',transport:'adb',serial:'fixture-usb',peer:{deviceId,bootId,daemonInstanceId,capabilities:{methods}},rpc:{stream,request:async(method:string,params:any)=>{calls.push({method,params});if(!replies[method])throw Error('unexpected capability '+method);return replies[method](params);}}};
 setDevicesForTests({connectionFor:()=>connection,openDataConnection:async()=>connection}as any);
 return {calls,run:<T>(fn:()=>T)=>withDeviceScope({deviceId,connectionId:connection.id},fn),close(){setDevicesForTests(undefined);stream.destroy();}};
}
