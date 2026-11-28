import {assertRequestedTarget,deviceRequestScope,withDeviceScope} from '../agent_scope.ts';
import {deviceAction,getDevices} from '../device_host.ts';
import {legacyDeviceCompatibility} from '../legacy_device.ts';
import {readBody,sessions} from '../state.ts';
import {demoApiRequest,currentLocalObserver,localObserverHost,OWN_APP_FILES_ROUTE,OWN_DEMO_API_ROUTE,retargetObserver} from '../local_observer.ts';
import {hasIndependentDemoFiles,localUsbLink,localUsbView} from '../local_usb_status.ts';
import {changeDemoApi,DemoApiError} from '../demo_api_observer.ts';
import {AppFilesError,readOwnedAppFiles,saveOwnedAppText} from '../owned_app_files.ts';
import {connectDevice,deviceRpcLive,dropDevice,callDeviceCapability} from '../device_bridge.ts';
import {connectNetDevice,reconnectDevice} from '../device_actions.ts';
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

/** 设备静态信息：一次 adb shell 往返，按串号缓存 60s；面板设备页显示型号/RAM/存储/分辨率/电量。 */
const DEVICE_INFO_TTL_MS=60_000;
interface DeviceInfo{model:string;android:string;sdk:number;abi:string;ramBytes:number;ramFreeBytes:number;storageFreeBytes:number;storageTotalBytes:number;screen:string;battery:number|null;}
const deviceInfoCache=new Map<string,{at:number;info:DeviceInfo}>();

function parseDeviceInfo(out:string):DeviceInfo{
  const lines=out.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
  const info:DeviceInfo={model:'',android:'',sdk:0,abi:'',ramBytes:0,ramFreeBytes:0,storageFreeBytes:0,storageTotalBytes:0,screen:'',battery:null};
  info.model=lines[0]??'';
  info.android=lines[1]??'';
  info.sdk=Number(lines[2]??0)||0;
  info.abi=lines[3]??'';
  const mem=/MemTotal:\s*(\d+) kB/.exec(out);
  if(mem) info.ramBytes=Number(mem[1])*1024;
  const memFree=/MemAvailable:\s*(\d+) kB/.exec(out);
  if(memFree) info.ramFreeBytes=Number(memFree[1])*1024;
  // df -k /data 的最后一行：Filesystem 1K-blocks Used Available Use% Mounted
  const dfLine=[...lines].reverse().find(l=>/^\S+\s+\d+\s+\d+\s+\d+\s+\d+%/.test(l));
  if(dfLine){
    const cols=dfLine.split(/\s+/);
    if(cols.length>=4){
      info.storageTotalBytes=(Number(cols[1])||0)*1024;
      info.storageFreeBytes=(Number(cols[3])||0)*1024;
    }
  }
  const size=/Physical size:\s*(\d+x\d+)/.exec(out);
  if(size) info.screen=size[1];
  const level=/level:\s*(\d+)/.exec(out);
  if(level) info.battery=Number(level[1]);
  return info;
}

async function readDeviceInfo(serial:string,run:AdbRunner):Promise<DeviceInfo>{
  const hit=deviceInfoCache.get(serial);
  if(hit&&Date.now()-hit.at<DEVICE_INFO_TTL_MS) return hit.info;
  const script=[
    'getprop ro.product.model','getprop ro.build.version.release','getprop ro.build.version.sdk',
    'getprop ro.product.cpu.abi','grep -E "MemTotal|MemAvailable" /proc/meminfo','df -k /data 2>/dev/null | tail -1',
    'wm size 2>/dev/null | head -1','dumpsys battery 2>/dev/null | grep -m1 level',
  ].join('; ');
  const out=await run(['-s',serial,'shell',script],{timeout:6000});
  const info=parseDeviceInfo(out);
  deviceInfoCache.set(serial,{at:Date.now(),info});
  return info;
}

/** Wrapped by the same router/operation registry as MCP; no privileged second execution path. */
export function deviceRoutes({req,url,send}:RouteContext,deps:{run?:AdbRunner;observer?:ReturnType<typeof currentLocalObserver>;list?:()=>any}={}):Route[]{
  const localObserver=Object.hasOwn(deps,'observer')?deps.observer:currentLocalObserver();
  const runAdb=deps.run??realAdbRunner;
  const online=()=>!!localObserver&&[...sessions.values()].some(s=>
    s.online&&s.package===localObserver.package&&s.deviceBinding?.serial===localObserver.usbSerial);
  return [{path:'/api/devices',handler:async()=>{
  if(req.method==='GET' && url.searchParams.get('action')==='info'){
    const serial=String(url.searchParams.get('serial')||'').trim();
    try{
      if(!legacyDeviceCompatibility()){
        const deviceId=url.searchParams.get('deviceId')||undefined,connectionId=url.searchParams.get('connectionId')||undefined;
        const raw=await withDeviceScope({...(serial?{serial}:{}),...(deviceId?{deviceId}:{}),...(connectionId?{connectionId}:{})},()=>callDeviceCapability('device.metrics',{},serial||undefined));
        const info={...raw,ramFreeBytes:raw.availableRamBytes,screen:raw.display?.width&&raw.display?.height?raw.display.width+'x'+raw.display.height:'',battery:raw.battery?.percent??null};
        return send(200,{ok:true,info});
      }
      if(!serial)return send(400,{ok:false,error:'缺少设备串号。'});
      return send(200,{ok:true,info:await readDeviceInfo(serial,runAdb)});
    }catch(e){
      return send(502,{ok:false,error:(e as Error).message});
    }
  }
  if(req.method==='GET' && url.searchParams.get('action')==='list'){
    // This is one exact local USB device, not a paired Device identity or a proxy for the App session.
    let transports:{serial:string;model:string;state:string;link:string;observed:string|false;rpc:boolean;
      net:boolean;agent:{online:boolean;pid:number;sessionId:string;lastSeen:number;version:string}|null}[]=[];
    // One `adb devices -l` per request: the panel polls this every few seconds and each extra
    // spawn queues behind the serialized adb server — the double read used to disagree with
    // itself under contention (transports empty while localUsb said online, or vice versa).
    let devs='';
    if(!localObserver?.fileBrowserOnly&&!localObserver?.demoApiSerial){
      try{ devs=await runAdb(['devices','-l'],{timeout:2200}); }
      catch(e){ return send(502,{ok:false,error:(e as Error).message}); }
      transports=parseAdbDevices(devs)
        .map(row=>({serial:row.serial,model:row.model||'',state:row.state,link:row.link,
          observed:(()=>{const online=[...sessions.values()].filter(s=>s.online&&s.deviceBinding?.serial===row.serial);const pkgs=new Set(online.map(s=>s.package));return pkgs.size===1?online[0].package:row.serial===localObserver?.usbSerial?localObserver.package:false;})(),rpc:deviceRpcLive(row.serial),
          net:row.link==='adb-tcp'||row.serial.includes(':'),
          agent:observedAgentView(row.serial,row.serial===localObserver?.usbSerial?localObserver.package:undefined)}));
    }
    const run:AdbRunner=devs?(args,opts)=>args.join(' ')==='devices -l'?Promise.resolve(devs):runAdb(args,opts):runAdb;
    const registered=localObserver?{devices:[]}:await(deps.list??(()=>deviceAction({action:'list'})))();
    return send(200,{...registered,ok:true,transports,localUsb:localObserver?await localUsbView(localObserver,online(),run):null});
  }
  if(!legacyDeviceCompatibility()&&req.method==='POST'){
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
  // Panel device management on the local USB entry: connect/disconnect the RPC
  // channel, or move the observation binding to another USB device+app.
  if(localObserver&&req.method==='POST'){
    if(req.headers.origin!=='http://'+localObserverHost)
      return send(403,{ok:false,error:'只能从本机面板管理设备。'});
    let body:any;
    try{body=JSON.parse(await readBody(req)||'{}');}catch{return send(400,{ok:false,error:'缺少有效的请求。'});}
    const action=String(body?.action||'');
    const serial=String(body?.serial||'');
    assertRequestedTarget(serial,typeof body?.package==='string'?body.package:undefined);
    try{
      if(action==='connect'){
        const c=await connectDevice(serial);
        return send(200,{ok:true,serial,deviceId:c.peer.deviceId});
      }
      if(action==='disconnect'){
        const dropped=await dropDevice(serial);
        return send(200,{ok:true,serial,dropped});
      }
      // 重连：ADB 链路 → reverse 隧道 → 设备域通道 → （观察设备）强制 agent 重拨。
      // 三层结果各自返回，面板据此说清楚是哪一层没通。
      if(action==='reconnect'){
        const result=await reconnectDevice(serial);
        return send(result.ok?200:502,result);
      }
      // 无线调试添加：校验 host:port 后 adb connect，并回读这台设备的真实状态。
      if(action==='adb-connect'){
        const result=await connectNetDevice(String(body?.address||''));
        return send(result.ok?200:502,result);
      }
      if(action==='observe'){
        const pkg=String(body?.package||'');
        const next=await retargetObserver(serial,pkg);
        return send(200,{ok:true,serial,package:next.package,pid:next.pid,model:next.model,
          localUsb:await localUsbView(next,false)});
      }
      return send(400,{ok:false,error:'未知的设备操作'});
    }catch(error){
      const code=(error as any)?.code;
      return send(502,{ok:false,error:(error as Error).message,...(code?{code}:{})});
    }
  }
  const args=req.method==='GET'?Object.fromEntries(url.searchParams):JSON.parse(await readBody(req)||'{}');
  const result=await deviceAction(args);return send(result.ok===false?400:200,result);
  }},{path:OWN_DEMO_API_ROUTE,handler:async()=>{
    const target=localObserver?demoApiRequest(localObserver,req.method,url):null;
    if(!localObserver||!target) return send(403,{ok:false,error:'此入口未启用 Demo 的 API 采集。'});
    const write=req.method==='POST';
    if(write&&(req.headers.origin!=='http://'+localObserverHost||
       !/^application\/json(?:\s*;|$)/i.test(String(req.headers['content-type']??'')))) {
      return send(403,{ok:false,error:'只能从本机面板修改 Demo 的 API 采集设置。'});
    }
    let body:unknown;
    if(write){
      const text=await readBody(req,2048);
      try{ body=JSON.parse(text); }catch{ return send(400,{ok:false,error:'缺少有效的 API 设置。'}); }
    }
    try { return send(200,await changeDemoApi(localObserver,body,target.package)); }
    catch(error){
      if(error instanceof DemoApiError) return send(error.status,{ok:false,error:error.message});
      return send(503,{ok:false,error:'暂时无法联系手机上的 Demo。'});
    }
  }},{path:OWN_APP_FILES_ROUTE,handler:async()=>{
    if(!localObserver?.ownFilesSerial) return send(403,{ok:false,error:'此入口未启用调试 APP 的目录。'});
    const onlyFiles=localObserver.fileBrowserOnly===true;
    const independent=hasIndependentDemoFiles(localObserver);
    if(independent&&await localUsbLink(localObserver.usbSerial)!=='online') return send(503,{ok:false,error:'电脑现在连不上这台 USB 手机。'});
    if(!onlyFiles&&!independent&&!online()) return send(409,{ok:false,error:'还没有连上这个 APP。'});
    const root=url.searchParams.get('root')??(onlyFiles?'app':'files');
    const relative=url.searchParams.get('path')??'';
    if(req.method==='POST'){
      if(!onlyFiles||url.searchParams.get('action')!=='save'||req.headers.origin!=='http://'+localObserverHost||
         typeof req.headers['content-type']!=='string'||!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'])){
        return send(403,{ok:false,error:'保存请求不属于本机授权的文件页面。'});
      }
    }
    const body=req.method==='POST'?JSON.parse(await readBody(req,128*1024)):undefined;
    try{
      const result=req.method==='POST'?await saveOwnedAppText(localObserver,root,relative,body):
        await readOwnedAppFiles(localObserver,url.searchParams.get('action')||'',relative,root);
      if(!onlyFiles&&!independent&&!online()) return send(409,{ok:false,error:'当前 APP 会话已断开。'});
      return send(200,result);
    }catch(e){
      if(e instanceof AppFilesError) return send(e.status,{ok:false,error:e.message});
      return send(503,{ok:false,error:'文件操作失败。'});
    }
  }}];
}
