// Execute the real dispatcher branches with side-effect-free backend doubles.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

const root = path.resolve(process.argv[2] || '.');
const source = fs.readFileSync(path.join(root, 'agent/src/bootstrap/agent_cmds.c'), 'utf8');
const bypass = source.slice(source.indexOf('    if (strcmp(action, "crypto")'), source.indexOf('    int did_attach', source.indexOf('static void cmd_java_hook')));
const watchStart = source.indexOf('            // Hardware watchpoint:');
const watch = source.slice(watchStart, source.indexOf('        } else if (strcmp(op, "native_hook")', watchStart));
const helperStart = source.indexOf('static int cmd_hw_watch_tid(');
const helper = helperStart < 0 ? '' : source.slice(helperStart, source.indexOf('\n}\n', helperStart) + 3);
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'adh-glue-'));
const file = path.join(dir, 'glue.c');
const exe = path.join(dir, process.platform === 'win32' ? 'glue.exe' : 'glue');
const code = String.raw`
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>
#include <ctype.h>
#include <errno.h>
#define LOGI(...) ((void)0)
static int accepted, status_value, last_tid, calls;
static char response[8192];
static void send_line(int fd,const char *s){(void)fd;snprintf(response,sizeof(response),"%s",s);}
static void json_escape(const char *s,char *out,size_t n){snprintf(out,n,"%s",s);}
static int json_get_str(const char *s,const char *key,char *out,size_t n){char p[80];snprintf(p,sizeof(p),"\"%s\":\"",key);const char *v=strstr(s,p);if(!v)return 0;v+=strlen(p);size_t len=strcspn(v,"\"");if(len>=n)len=n-1;memcpy(out,v,len);out[len]=0;return 1;}
static long long json_get_num(const char *s,const char *key){char p[80];snprintf(p,sizeof(p),"\"%s\":",key);const char *v=strstr(s,p);return v?strtoll(v+strlen(p),NULL,10):-1;}
static uint64_t adh_controller_current_epoch(void){return 1;}
static int adh_controller_resource_allowed(const char *a,const char *b,uint64_t e){return 1;}
static void adh_java_crypto_arm(void){}
static void adh_ssl_bypass_set_enabled(int x){}
static int adh_ssl_bypass_try_arm(void){return accepted;}
static int adh_ssl_bypass_status(void){return status_value;}
static void adh_ssl_bypass_arm(void){}
static int adh_hw_watch_config_after(int h,const char *s,char *o,size_t n){calls++;snprintf(o,n,"{\"ok\":true}");return 0;}
static int adh_hw_watch_cmd_tid(const char *a,const char *b,int l,const char *m,int slot,int tid,char *o,size_t n){last_tid=tid;calls++;snprintf(o,n,"{\"ok\":true,\"tid\":%d}",tid);return 0;}
static int adh_hw_watch_cmd(const char *a,const char *b,int l,const char *m,int slot,char *o,size_t n){return adh_hw_watch_cmd_tid(a,b,l,m,slot,0,o,n);}
${helper}
static void bypass_command(void){int fd=0;const char *idj="test",*action="bypass";
${bypass}
}
static void watch_command(const char *line){int fd=0;const char *id="test";
${watch}
}
int main(int argc,char **argv){if(argc!=4)return 2;accepted=atoi(argv[1]);status_value=atoi(argv[2]);last_tid=-9;calls=0;if(!strcmp(argv[3],"bypass"))bypass_command();else watch_command(argv[3]);printf("%s\nCALLS=%d TID=%d\n",response,calls,last_tid);return 0;}
`;
try {
  fs.writeFileSync(file, code);
  const cc = spawnSync(process.env.CC || 'gcc', ['-std=c11', '-w', file, '-o', exe], { encoding: 'utf8' });
  assert.equal(cc.status, 0, cc.stderr || cc.error?.message);
  function run(accepted, status, command) {
    const result = spawnSync(exe, [String(accepted), String(status), command], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    return { body: JSON.parse(result.stdout.split(/\r?\n/)[0]), tail: result.stdout.trim().split(/\r?\n/).at(-1) };
  }
  assert.equal(run(0, 1, 'bypass').body.ok, false, 'rejected re-arm cannot report success');
  assert.equal(run(1, -1, 'bypass').body.ok, false, 'immediate worker failure cannot report success');
  for (const status of [1, 2]) {
    const result = run(1, status, 'bypass');
    assert.equal(result.body.ok, true);
    assert.equal(result.body.status, status);
  }
  for (const tid of [undefined, 0, 1, 2147483647]) {
    const command = JSON.stringify({ action: 'set', ...(tid === undefined ? {} : { tid }) });
    const result = run(1, 2, command);
    assert.equal(result.tail, `CALLS=1 TID=${tid ?? 0}`);
  }
  for (const value of ['-1', '2147483648', '4294967296', '9223372036854775807', '9223372036854775808', '1.5', '"1"', 'null']) {
    const result = run(1, 2, `{"action":"set","tid":${value}}`);
    assert.equal(result.body.result.ok, false, value);
    assert.equal(result.tail, 'CALLS=0 TID=-9', value);
  }
  console.log('PASS: real SSL command failure/status and hw_watch tid boundaries (16 cases)');
} finally { fs.rmSync(dir, { recursive: true, force: true }); }
