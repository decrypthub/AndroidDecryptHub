import {AsyncLocalStorage} from 'node:async_hooks';

// This marker is created by the server's existing same-origin, loopback panel
// gate. It is never accepted in JSON/headers and conveys no operator/manage role.
const panelIntent=new AsyncLocalStorage<ReadonlySet<string>>();
export function withTrustedPanelIntent<T>(methods:readonly string[],fn:()=>T):T {
  return panelIntent.run(new Set(methods),fn);
}
export function hasTrustedPanelIntent(method:string):boolean{return panelIntent.getStore()?.has(method)===true;}
