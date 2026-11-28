import test from 'node:test';
import assert from 'node:assert/strict';
import {routinePanelIntent,hasTrustedPanelIntent,withTrustedPanelIntent} from '../src/panel_intent.ts';
test('only loopback same-origin real browser routine actions get a bounded server marker',()=>{
 const headers={host:'127.0.0.1:8088',origin:'http://127.0.0.1:8088','sec-fetch-site':'same-origin'};
 assert.deepEqual(routinePanelIntent('/api/scope',headers,true),['scope.patch','scope.replace']);
 for(const path of ['/api/java/call','/api/settings/import','/api/operations/control','/api/mcp'])assert.equal(routinePanelIntent(path,headers,true),undefined);
 assert.equal(routinePanelIntent('/api/scope',headers,false),undefined);
 assert.equal(routinePanelIntent('/api/scope',{...headers,origin:'http://evil.example'},true),undefined);
 assert.equal(routinePanelIntent('/api/scope',{...headers,'sec-fetch-site':undefined},true),undefined);
 assert.equal(hasTrustedPanelIntent('scope.replace'),false);
 withTrustedPanelIntent(['scope.replace'],()=>{assert.equal(hasTrustedPanelIntent('scope.replace'),true);assert.equal(hasTrustedPanelIntent('process.control'),false);});
 assert.equal(hasTrustedPanelIntent('scope.replace'),false);
});
