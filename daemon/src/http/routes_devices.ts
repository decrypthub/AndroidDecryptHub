import {deviceRequestScope,withDeviceScope} from '../agent_scope.ts';
import {deviceAction,getDevices} from '../device_host.ts';
import {readBody} from "../http_body.ts";
import {sessions} from "../session_store.ts";
import {deviceRpcLive,callDeviceCapability} from '../device_bridge.ts';
import {connectNetDevice} from '../device_actions.ts';
import {parseAdbDevices,realAdbRunner,type AdbRunner} from '../transport/adb_device.ts';
import type {Route,RouteContext} from './types.ts';
/** The observed app's agent session, for the device manager: online first, else the newest dead one. */
export function observedAgentView(serial:string,pkg?:string){
  const candidates=[...sessions.values()].filter(s=>s.deviceBinding?.serial===serial&&s.online&&(!pkg||s.package===pkg));
  if(!pkg){const apps=new Set(candidates.map(s=>s.package));if(apps.size!==1)return null;pkg=candidates[0]?.package;}
  if(!pkg)return null;
  let best:{online:boolean;pid:number;sessionId:string;lastSeen:number;version:string}|null=null;
  for(const session of sessions.values()){
    if(session.package!==pkg||session.deviceBinding?.serial!==serial) continue;
    // 插件版本就是 agent .so 自报的版本（AGENT_VER，与 module.prop 同步升）。面板设备页直接展示。
    const row={online:session.online===true,pid:session.pid,sessionId:session.sessionId,lastSeen:session.lastSeen,
      version:String(session.agentVer??'')};
    if(row.online) return row;
    if(!best||row.lastSeen>best.lastSeen) best=row;
  }
  return best;
}

export function deviceRoutes({req,url,send}:RouteContext,deps:{run?:AdbRunner;list?:()=>any}={}):Route[]{
 const runAdb=deps.run??realAdbRunner;
 return [{path:'/api/devices',handler:async()=>{
  if(req.method==='GET'&&url.searchParams.get('action')==='info'){
   const serial=String(url.searchParams.get('serial')||'').trim();
   try {
        const deviceId=url.searchParams.get('deviceId')||undefined,connectionId=url.searchParams.get('connectionId')||undefined;
        const raw=await withDeviceScope({...(serial?{serial}:{}),...(deviceId?{deviceId}:{}),...(connectionId?{connectionId}:{})},()=>callDeviceCapability('device.metrics',{},serial||undefined));
        const info={...raw,ramFreeBytes:raw.availableRamBytes,screen:raw.display?.width&&raw.display?.height?raw.display.width+'x'+raw.display.height:'',battery:raw.battery?.percent??null};
        return send(200,{ok:true,info});
   }catch(error){return send(502,{ok:false,error:(error as Error).message});}
  }
  if(req.method==='GET' && url.searchParams.get('action')==='list'){
    // This is one exact local USB device, not a paired Device identity or a proxy for the App session.
    let transports:{serial:string;model:string;state:string;link:string;observed:string|false;rpc:boolean;
      net:boolean;agent:{online:boolean;pid:number;sessionId:string;lastSeen:number;version:string}|null}[]=[];
    // One `adb devices -l` per request: the panel polls this every few seconds and each extra
    // spawn queues behind the serialized adb server — the double read used to disagree with
    // itself under contention (transports empty while localUsb said online, or vice versa).
    let devs='';
    if(true){
      try{ devs=await runAdb(['devices','-l'],{timeout:2200}); }
      catch(e){ return send(502,{ok:false,error:(e as Error).message}); }
      transports=parseAdbDevices(devs)
        .map(row=>({serial:row.serial,model:row.model||'',state:row.state,link:row.link,
          observed:(()=>{const online=[...sessions.values()].filter(s=>s.online&&s.deviceBinding?.serial===row.serial);const pkgs=new Set(online.map(s=>s.package));return pkgs.size===1?online[0].package:false;})(),rpc:deviceRpcLive(row.serial),
          net:row.link==='adb-tcp'||row.serial.includes(':'),
          agent:observedAgentView(row.serial)}));
    }
    const run:AdbRunner=devs?(args,opts)=>args.join(' ')==='devices -l'?Promise.resolve(devs):runAdb(args,opts):runAdb;
    const registered=await(deps.list??(()=>deviceAction({action:'list'})))();
    return send(200,{...registered,ok:true,transports,localUsb:null});
  }
  if(req.method==='POST'){
    const args=JSON.parse(await readBody(req)||'{}'),scope=deviceRequestScope(),serial=typeof args.serial==='string'?args.serial:scope?.serial;
    const selector={...(args.deviceId||scope?.deviceId?{deviceId:args.deviceId||scope?.deviceId}:{}),...(args.connectionId||scope?.connectionId?{connectionId:args.connectionId||scope?.connectionId}:{}),...(serial?{serial}:{})};
    const devices=getDevices();
    if(args.action==='disconnect'){
      const c=devices.connectionFor(selector);return send(200,{ok:true,deviceId:c.peer.deviceId,connectionId:c.id,dropped:true,...await devices.disconnect(c.peer.deviceId,c.id)});
    }
    if(args.action==='reconnect'){
      let c;try{c=devices.connectionFor(selector);}catch(error){
        if((error as {code?:string}).code!=='DEVICE_OFFLINE')throw error;
        const connected=serial?await devices.connect(serial,undefined,selector.deviceId):selector.deviceId?await devices.connectLan(selector.deviceId):null;
        if(!connected)return send(409,{ok:false,error:'需要明确设备身份或USB串号'});c=devices.connectionFor({deviceId:connected.deviceId,connectionId:connected.connectionId});
      }
      return send(200,{ok:true,deviceId:c.peer.deviceId,connectionId:c.id,serial:c.serial,link:c.transport==='lan'?null:c.adbLink??'usb',rpc:true,reverse:'skipped',warnings:[],elapsedMs:0});
    }
    if(args.action==='adb-connect'){const r=await connectNetDevice(String(args.address??''));return send(r.ok?200:502,r);}
    return send(200,await deviceAction(args));
  }
  if(req.method==='GET')return send(200,await deviceAction({action:'list'}));
  return send(400,{ok:false,error:'需要有效的设备操作'});
 }}];
}
