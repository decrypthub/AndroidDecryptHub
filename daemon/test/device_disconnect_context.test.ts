import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport} from '../src/transport/adb_device.ts';
import {DEVICE_BOOTSTRAP,DEVICE_PROTOCOL,DEVICE_SOCKET,deviceFrame} from '../src/device_protocol.ts';
import {Operations,type Principal} from '../src/operations.ts';
import {describeTool} from '../src/operation_registry.ts';
import {executionContext} from '../src/execution_context.ts';

const deviceId='00000000-0000-4000-8000-000000000001',ai:Principal={role:'ai',id:'fixture',source:'test'};
async function fixture(){
  const root=mkdtempSync(join(tmpdir(),'adh-disconnect-context-')),engine=new Operations(join(root,'operations'));
  const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048}),der=publicKey.export({type:'spki',format:'der'}) as Buffer;
  const bootstrap={schemaVersion:1,deviceId,token:'a'.repeat(64),identityFingerprint:createHash('sha256').update(der).digest('hex')};
  const mappings=new Map<number,{server:net.Server;sockets:Set<net.Socket>;remote:string}>(),commands:string[][]=[];
  const run=async(args:string[])=>{
    commands.push([...args]);
    if(args.join(' ')==='devices -l')return 'List of devices attached\nfixture device usb:1 transport_id:13\n';
    assert.deepEqual(args.slice(0,2),['-t','13']);const rest=args.slice(2);
    if(rest.join(' ')==='exec-out su -c cat '+DEVICE_BOOTSTRAP)return JSON.stringify(bootstrap);
    if(rest.join(' ')==='forward --no-rebind tcp:0 localabstract:'+DEVICE_SOCKET){
      const sockets=new Set<net.Socket>(),server=net.createServer(socket=>{
        sockets.add(socket);socket.on('close',()=>sockets.delete(socket));socket.on('error',()=>{});let buffer=Buffer.alloc(0);
        socket.on('data',chunk=>{
          buffer=Buffer.concat([buffer,chunk]);
          while(buffer.length>=4&&buffer.length>=buffer.readUInt32BE()+4){
            const length=buffer.readUInt32BE(),request=JSON.parse(buffer.subarray(4,4+length).toString());buffer=buffer.subarray(4+length);
            const peer={protocol:DEVICE_PROTOCOL,deviceId,bootId:'00000000-0000-4000-8000-000000000002',daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:bootstrap.identityFingerprint,info:{synthetic:true},capabilities:{methods:{'device.state':'read'}},requestId:request.id,clientNonce:request.params.clientNonce};
            const payload=Buffer.from(JSON.stringify(peer));
            socket.write(deviceFrame({protocol:DEVICE_PROTOCOL,id:request.id,ok:true,result:request.method==='device.hello'?{publicKey:der.toString('base64'),payload:payload.toString('base64'),signature:sign('sha256',payload,privateKey).toString('base64')}:{stateRevision:0}}));
          }
        });
      });
      await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));const port=(server.address() as net.AddressInfo).port;
      mappings.set(port,{server,sockets,remote:'localabstract:'+DEVICE_SOCKET});return String(port);
    }
    if(rest.join(' ')==='forward --list')return [...mappings].map(([port,m])=>`fixture tcp:${port} ${m.remote}`).join('\n');
    if(rest[0]==='forward'&&rest[1]==='--remove'){
      const port=Number(rest[2].slice(4)),mapping=mappings.get(port)!;assert.ok(mapping);mapping.sockets.forEach(s=>s.destroy());
      await new Promise<void>(r=>mapping.server.close(()=>r()));mappings.delete(port);return '';
    }
    throw Error('forbidden fake ADB command '+args.join(' '));
  };
  // This is the production adapter, real loopback sockets and coordinator. Only ADB argv and
  // the authenticated peer are synthetic; a replacement fake close() cannot reproduce ALS.
  const devices=new Devices(join(root,'devices.json'),new AdbDeviceTransport(run),id=>engine.invalidateResource('device:'+id));
  const execute=async(args:any)=>{const spec=describeTool('devices',args),s=engine.snapshot(engine.resource(spec));return engine.execute(spec,args,ai,{expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch},()=>args.action==='connect'?devices.connect(args.serial,'13'):devices.disconnect(deviceId,args.connectionId));};
  return {devices,engine,mappings,commands,execute,async close(){await devices.closeAll().catch(()=>{});devices.close();engine.close();for(const m of mappings.values()){m.sockets.forEach(s=>s.destroy());await new Promise<void>(r=>m.server.close(()=>r()));}mappings.clear();rmSync(root,{recursive:true,force:true});}};
}

test('production forward disconnect closes both base/DATA mappings outside the completed socket-creation operation context',async()=>{
  const f=await fixture();try{
    const connected=await f.execute({action:'connect',serial:'fixture'});assert.equal(connected.state,'succeeded');
    const connectionId=f.engine.getOperation(connected.id,true).result.connectionId,base=f.devices.connectionFor({deviceId,connectionId});
    const data=await f.devices.openDataConnection({deviceId,connectionId});assert.equal(f.mappings.size,2);
    let closeContext:string|undefined;base.rpc.stream.once('close',()=>{closeContext=executionContext.getStore()?.operationId;});
    const disconnected=await f.execute({action:'disconnect',deviceId,connectionId});
    console.log(JSON.stringify({state:disconnected.state,code:disconnected.error?.code,ownedMappingsRemaining:f.mappings.size,closeEventInCompletedConnectContext:closeContext===connected.id}));
    assert.equal(disconnected.state,'succeeded');assert.equal(f.mappings.size,0);assert.equal(base.rpc.stream.destroyed,true);assert.equal(data.rpc.stream.destroyed,true);
    assert.equal(f.commands.filter(c=>c.includes('--remove')).length,2);assert.equal(f.engine.getOperation(connected.id).state,'succeeded');
    assert.ok(f.commands.every(c=>!c.includes('reverse')&&!c.includes('--remove-all')));
  }finally{await f.close();}
});

test('disconnect still retains unknown and leaves a replaced DATA mapping untouched; no security assertion is relaxed',async()=>{
  const f=await fixture();try{
    const connected=await f.execute({action:'connect',serial:'fixture'}),connectionId=f.engine.getOperation(connected.id,true).result.connectionId;
    const data=await f.devices.openDataConnection({deviceId,connectionId});f.mappings.get(data.port)!.remote='localabstract:another-owner';
    const disconnected=await f.execute({action:'disconnect',deviceId,connectionId});
    assert.equal(disconnected.state,'unknown');assert.equal(disconnected.error?.code,'FORWARD_CLEANUP_UNCONFIRMED');
    assert.equal(f.mappings.size,1);assert.equal(f.mappings.get(data.port)?.remote,'localabstract:another-owner');
    assert.equal(f.commands.some(c=>c.includes('--remove')&&c.at(-1)==='tcp:'+data.port),false);
    assert.equal(f.engine.getOperation(disconnected.id).state,'unknown');
  }finally{await f.close();}
});

test('peer-initiated base close cleans exact owned forwards without inheriting the completed connect operation',async()=>{
  const f=await fixture();try{
    const connected=await f.execute({action:'connect',serial:'fixture'}),connectionId=f.engine.getOperation(connected.id,true).result.connectionId;
    const base=f.devices.connectionFor({deviceId,connectionId}),data=await f.devices.openDataConnection({deviceId,connectionId});
    let closeContext:string|undefined;const closed=new Promise<void>(resolve=>base.rpc.stream.once('close',()=>{closeContext=executionContext.getStore()?.operationId;resolve();}));
    f.mappings.get(base.port)!.sockets.forEach(s=>s.end());await closed;
    const disconnected=await f.execute({action:'disconnect',deviceId,connectionId});
    console.log(JSON.stringify({peerClosed:true,state:disconnected.state,code:disconnected.error?.code,ownedMappingsRemaining:f.mappings.size,closeEventInCompletedConnectContext:closeContext===connected.id}));
    assert.equal(disconnected.state,'succeeded');assert.equal(f.mappings.size,0);assert.equal(data.rpc.stream.destroyed,true);
    assert.equal(f.engine.getOperation(connected.id).state,'succeeded');assert.equal(f.commands.filter(c=>c.includes('--remove')).length,2);
  }finally{await f.close();}
});

test('repeated peer DATA closes remove only the owned forward and detach their base close listener',async()=>{
 const f=await fixture();try{
  const connected=await f.execute({action:'connect',serial:'fixture'}),connectionId=f.engine.getOperation(connected.id,true).result.connectionId,base=f.devices.connectionFor({deviceId,connectionId});
  const listeners=base.rpc.stream.listenerCount('close');
  for(let i=0;i<12;i++){
   const data=await f.devices.openDataConnection({deviceId,connectionId});assert.equal(f.mappings.size,2);assert.equal(base.rpc.stream.listenerCount('close'),listeners+1);
   f.mappings.get(data.port)!.sockets.forEach(s=>s.end());
   for(let n=0;n<200&&f.mappings.has(data.port);n++)await new Promise(r=>setTimeout(r,2));
   assert.equal(f.mappings.size,1);assert.equal(base.rpc.stream.listenerCount('close'),listeners);assert.equal(base.rpc.stream.destroyed,false);
  }
  assert.equal(f.commands.filter(c=>c.includes('--remove')).length,12);
 }finally{await f.close();}
});
