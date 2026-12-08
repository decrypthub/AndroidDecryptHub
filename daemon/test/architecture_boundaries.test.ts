import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import ts from 'typescript';
const root=fileURLToPath(new URL('../../',import.meta.url));
function files(dir:string):string[]{return fs.readdirSync(dir,{withFileTypes:true}).flatMap(e=>e.isDirectory()?files(path.join(dir,e.name)):[path.join(dir,e.name)]);}
function imports(file:string){
 const text=fs.readFileSync(file,'utf8'),source=file.endsWith('.vue')?[...text.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)].map(m=>m[1]).join('\n'):text;
 const sf=ts.createSourceFile(file,source,ts.ScriptTarget.Latest,true),out:Array<{spec:string,typeOnly:boolean}>=[];
 for(const st of sf.statements){
  if(ts.isImportDeclaration(st)&&ts.isStringLiteral(st.moduleSpecifier)){
   const c=st.importClause,b=c?.namedBindings;
   out.push({spec:st.moduleSpecifier.text,typeOnly:!!c?.isTypeOnly||!!b&&ts.isNamedImports(b)&&!c?.name&&b.elements.length>0&&b.elements.every(e=>e.isTypeOnly)});
  }else if(ts.isExportDeclaration(st)&&st.moduleSpecifier&&ts.isStringLiteral(st.moduleSpecifier))out.push({spec:st.moduleSpecifier.text,typeOnly:!!st.isTypeOnly});
 }return out;
}
test('Shared modules stay platform-neutral and the browser panel is removed',()=>{
 assert.equal(fs.existsSync(path.join(root,'panel')),false);
 assert.equal(fs.existsSync(path.join(root,'daemon/src/panel_intent.ts')),false);
 for(const f of files(path.join(root,'shared')).filter(f=>f.endsWith('.ts')))for(const i of imports(f))assert.ok(i.spec.startsWith('.')&&path.resolve(path.dirname(f),i.spec).startsWith(path.join(root,'shared')),f+' must not import a platform or business module');
 for(const f of files(path.join(root,'daemon/src')).filter(f=>f.endsWith('.ts')))for(const i of imports(f))if(i.spec.startsWith('.'))assert.ok(!path.resolve(path.dirname(f),i.spec).startsWith(path.join(root,'panel')),path.relative(root,f)+' must not import the removed panel');
});
test('Host domain modules have no static runtime dependency cycle',()=>{
 const modules=files(path.join(root,'daemon/src')).filter(f=>f.endsWith('.ts')),known=new Set(modules),edges=new Map<string,string[]>();
 for(const f of modules)edges.set(f,imports(f).filter(i=>!i.typeOnly&&i.spec.startsWith('.')).map(i=>path.resolve(path.dirname(f),i.spec)).filter(f=>known.has(f)));
 const active=new Set<string>(),done=new Set<string>();
 function visit(f:string,stack:string[]){
  assert.ok(!active.has(f),'static cycle: '+[...stack,f].map(f=>path.relative(root,f)).join(' -> '));
  if(done.has(f))return;active.add(f);for(const to of edges.get(f)||[])visit(to,[...stack,f]);active.delete(f);done.add(f);
 }for(const f of modules)visit(f,[]);
});
test('state composes recovery/status only; no service facade or leaf-store back edge survives',()=>{
 assert.equal(fs.existsSync(path.join(root,'daemon/src/service.ts')),false);
 const file=path.join(root,'daemon/src/state.ts'),source=fs.readFileSync(file,'utf8'),sf=ts.createSourceFile(file,source,ts.ScriptTarget.Latest,true);
 const exports=sf.statements.filter(st=>ts.canHaveModifiers(st)&&!!ts.getModifiers(st)?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)).flatMap(st=>ts.isFunctionDeclaration(st)&&st.name?[st.name.text]:ts.isVariableStatement(st)?st.declarationList.declarations.map(d=>d.name.getText(sf)):['unexpected']);
 assert.deepEqual(exports.sort(),['OFFLINE_KEEP_PER_PACKAGE','OFFLINE_RETENTION_MS','configStats','pruneSessions','restoreHostState']);assert.ok(source.split('\n').length<170);
 for(const name of ['session_store','host_settings','artifact_store','event_store','capture_store','capture_model','live_events','host_environment','runtime_commands','memory_service'])for(const i of imports(path.join(root,'daemon/src/'+name+'.ts')))assert.notEqual(i.spec,'./state.ts',name+' must not depend on recovery composition');
});
test('Manager has one current Binder protocol and no callback/full-policy compatibility surface',()=>{
 const read=(f:string)=>fs.readFileSync(path.join(root,f),'utf8');
 assert.doesNotMatch(read('device/core/src/main/java/com/adh/core/AdhProtocol.kt'),/MIN_[A-Z_]+_VERSION/);
 assert.doesNotMatch(read('device/core/src/main/aidl/com/adh/daemon/IAdhScopeService.aidl'),/getScopeJson|setScopeJson|getHostEndpoint|setHostEndpoint|setScopeVersionedJson/);
 assert.doesNotMatch(read('device/manager/src/main/java/com/adh/manager/data/DaemonScopeRepository.kt'),/MIN_|rememberHostEndpoint|setScopeJson/);
 assert.doesNotMatch(read('device/daemon/src/main/java/com/adh/daemon/AndroidDeviceBackend.kt'),/"(?:host\.(?:get|set)|legacy\.)/);
 assert.equal(fs.existsSync(path.join(root,'device/core/src/main/java/com/adh/core/HostEndpoint.kt')),false);
});
test('retired bootstrap/reverse-dial helpers are removed, not retained behind switches',()=>{
 for(const name of ['dev_up.sh','verify_v01.sh','verify_v02.sh','verify_v10_events.sh','verify_v37_agent_reconnect.sh','run_native_fixture.mjs'])assert.equal(fs.existsSync(path.join(root,'tools',name)),false,name);
 for(const f of files(path.join(root,'tools')).filter(f=>/\.(sh|ts|mjs)$/.test(f)&&!path.basename(f).startsWith('test_')))assert.doesNotMatch(fs.readFileSync(f,'utf8'),/ADH_AGENT_PORT|ADH_AGENT_CONNECT_PORT|reverse\s+tcp:8761|tools\/dev_up\.sh/,path.relative(root,f));
});
