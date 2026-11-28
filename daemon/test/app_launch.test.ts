import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mayLaunchPackage, pickLauncherComponent, waitForFreshSessions } from '../src/app_launch.ts';

test('pickLauncherComponent finds pkg/activity among resolve-activity noise', () => {
  const out = `priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=true
com.job.android/.SplashActivity
`;
  assert.equal(pickLauncherComponent(out), 'com.job.android/.SplashActivity');
  assert.equal(pickLauncherComponent('nothing here'), null);
});

test('mayLaunchPackage blocks manager and junk', () => {
  assert.equal(mayLaunchPackage('com.job.android'), true);
  assert.equal(mayLaunchPackage('com.adh.manager'), false);
  assert.equal(mayLaunchPackage('../evil'), false);
});

test('waitForFreshSessions settles after the first hit', async () => {
  let n = 0;
  const r = await waitForFreshSessions(
    () => {
      n++;
      return n >= 2 ? [{ connectedAt: 1000 }] : [];
    },
    { sinceMs: 500, timeoutMs: 5_000, settleMs: 50, pollMs: 20 },
  );
  assert.equal(r.ok, true);
  assert.equal(r.sessions.length, 1);
});

test('runtime discovery refreshes without a TCP hello and rejects a settled ghost', async () => {
  let calls=0, online:Array<{connectedAt:number}>=[];
  const found=await waitForFreshSessions(()=>online,{sinceMs:500,timeoutMs:200,settleMs:0,pollMs:1,
    refresh:async()=>{calls++;online=[{connectedAt:1000}];}});
  assert.equal(found.ok,true);assert.equal(calls,2);
  calls=0;online=[];
  const gone=await waitForFreshSessions(()=>online,{sinceMs:500,timeoutMs:200,settleMs:0,pollMs:1,
    refresh:async()=>{calls++;online=calls===1?[{connectedAt:1000}]:[];}});
  assert.equal(gone.ok,false);assert.deepEqual(gone.sessions,[]);assert.match(gone.error!,/退出/);
});

test('failed fresh discovery is not reported as a successful old online row', async () => {
  let calls=0;
  const result=await waitForFreshSessions(()=>[{connectedAt:1000}],{sinceMs:500,timeoutMs:100,settleMs:0,
    refresh:async()=>{if(++calls===2)throw new Error('generation unreadable');}});
  assert.equal(result.ok,false);assert.deepEqual(result.sessions,[]);assert.match(result.error!,/generation unreadable/);
});
