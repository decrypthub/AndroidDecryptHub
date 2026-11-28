import {AsyncLocalStorage} from 'node:async_hooks';

// This marker is created by the server's existing same-origin, loopback panel
// gate. It is never accepted in JSON/headers and conveys no operator/manage role.
const panelIntent=new AsyncLocalStorage<ReadonlySet<string>>();
export function withTrustedPanelIntent<T>(methods:readonly string[],fn:()=>T):T {
  return panelIntent.run(new Set(methods),fn);
}
export function hasTrustedPanelIntent(method:string):boolean{return panelIntent.getStore()?.has(method)===true;}

// Deliberately only the existing product's routine actions. Auth / grants /
// arbitrary Agent writes / recovery are NOT local browser shortcuts.
export const ROUTINE_PANEL_ACTIONS:ReadonlyMap<string,readonly string[]>=new Map([
  ['/api/apps/control',['process.control']],['/api/scope',['scope.patch','scope.replace']],
  ['/api/devices',[]],['/api/capture/families',[]],['/api/unpack/run',['scope.patch','scope.replace','process.control']],
  ['/api/unpack/pull-so',[]],['/api/unpack/dump-so-one',[]],['/api/memory/dump',[]],['/api/module/watch',[]],
]);
export function routinePanelIntent(path:string,headers:Record<string,unknown>,loopback:boolean):readonly string[]|undefined {
  if(!loopback||headers.origin!=='http://'+headers.host||headers['sec-fetch-site']!=='same-origin')return undefined;
  return ROUTINE_PANEL_ACTIONS.get(path);
}
