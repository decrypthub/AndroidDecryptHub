import {join} from 'node:path';
import {DATA_DIR} from "./host_environment.ts";
import {Devices} from './devices.ts';
import {getOperations} from './operation_host.ts';
import {deviceFail} from './device_protocol.ts';
import {assertToolScope} from './agent_scope.ts';

let devices:Devices|undefined;
export function getDevices(){return devices??=new Devices(join(DATA_DIR,'devices.json'),undefined,id=>getOperations().invalidateResource('device:'+id));}
export function setDevicesForTests(value:Devices){if(process.env.ADH_SKIP_ARTIFACT_LOAD!=='1')throw Error('test device adapter is unavailable outside isolated tests');devices=value;}
export async function deviceAction(a:any){
  assertToolScope('devices',a);
  const service=getDevices();
  switch(a.action||'list'){
    case 'list':return {ok:true,...service.list()};
    case 'discover':return {ok:true,...await service.discover(a.transport)};
    case 'connect':{
      if(a.transport==='lan')return service.connectLan(a.deviceId,a.address,a.port);
      if(a.transport&&a.transport!=='adb')return deviceFail('UNSUPPORTED_TRANSPORT','only adb and explicit LAN are implemented');
      return service.connect(String(a.serial||''),a.transportId,a.expectedDeviceId,a.usbMode);
    }
    case 'reconcile':{
      const engine=getOperations(),ids=a.operationIds;
      if(!Array.isArray(ids)||ids.length<1||ids.length>100||new Set(ids).size!==ids.length)return deviceFail('INVALID_ARGUMENT','select 1..100 distinct Host mutation ids');
      const deviceId=typeof a.deviceId==='string'&&a.deviceId.trim()?a.deviceId.trim():engine.inferDeviceIdForOperations(ids);
      if(!deviceId)return deviceFail('INVALID_ARGUMENT','deviceId is required for devices(action="reconcile"); pass the target deviceId from devices(action="list")');
      const seenParents=new Set<string>();
      const selected:Array<{id:string;children:string[];partialSourceEvidence:boolean}>=[];
      for(const id of ids){
        const op=engine.getOperation(id);
        if(seenParents.has(op.id))continue;
        seenParents.add(op.id);
        selected.push({id:op.id,children:engine.deviceSubOperations(op.id,deviceId),partialSourceEvidence:(op.effectsDropped??0)>0});
      }
      const requested=[...new Set(selected.flatMap(row=>row.children))];
      if(requested.length>100)return deviceFail('INVALID_ARGUMENT','selected workflows contain more than 100 Device intents; reconcile fewer Host operations');
      const result=await service.reconcile(deviceId,requested,a.connectionId);
      const rows=result.result?.operations;
      if(!Array.isArray(rows)||rows.length!==requested.length||new Set(rows.map((r:any)=>r.operationId)).size!==requested.length||rows.some((r:any)=>!requested.includes(r.operationId)))return deviceFail('RECONCILIATION_INVALID','device did not return the exact recorded child operation set; no evidence attached');
      const reconciled=selected.map(parent=>{
        const evidence={operations:rows.filter((row:any)=>parent.children.includes(row.operationId)),observedOn:{bootId:result.bootId,connectionId:result.connectionId},notFoundDoesNotProveUnsent:true,replayed:false,partialSourceEvidence:parent.partialSourceEvidence};
        const op=engine.recordDeviceReconciliation(parent.id,deviceId,evidence);
        return {operationId:op.id,hostState:op.state,deviceEvidence:evidence};
      });
      return {ok:true,deviceId,reconciled,replayed:false,hostStateUnchanged:true};
    }
    case 'disconnect':return service.disconnect(a.deviceId,a.connectionId);
    case 'info':return service.call({...a,method:'device.info'});
    case 'capabilities':return service.call({...a,method:'device.capabilities'});
    case 'call':return service.call(a);
    default:return deviceFail('INVALID_ACTION','unknown device action');
  }
}
