import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {sendBoundedLive,LIVE_CLIENT_BUFFER_MAX} from '../src/live_events.ts';

test('snapshot/live sends check buffered plus UTF-8 payload bytes before enqueueing',()=>{
 let sent=0,closed=0;const client:any={bufferedAmount:LIVE_CLIENT_BUFFER_MAX-4,send(){sent++;},terminate(){closed++;}};
 sendBoundedLive(client,'😀');assert.equal(sent,1);assert.equal(closed,0);
 client.bufferedAmount++;sendBoundedLive(client,'😀');assert.equal(sent,1);assert.equal(closed,1);
 client.bufferedAmount=0;sendBoundedLive(client,'x'.repeat(LIVE_CLIENT_BUFFER_MAX+1));assert.equal(sent,1);assert.equal(closed,2);
 const source=readFileSync(new URL('../src/index.ts',import.meta.url),'utf8');assert.match(source,/sendBoundedLive\(ws,JSON\.stringify\(\{ event: 'snapshot'/);assert.doesNotMatch(source,/ws\.send\(JSON\.stringify\(\{ event: 'snapshot'/);
});
