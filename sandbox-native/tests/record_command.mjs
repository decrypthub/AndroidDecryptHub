// Local evidence recorder. No installation or device access.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
const [label, command, ...args] = process.argv.slice(2);
if (!label || !command) throw new Error('usage: record_command.mjs LABEL COMMAND [ARG...]');
const dir = path.resolve('sandbox-native/.wave4-glue');
fs.mkdirSync(dir, { recursive: true });
const start = new Date().toISOString();
const child = spawn(command, args, { cwd: process.cwd(), windowsHide: true });
const stdout = [], stderr = [];
child.stdout.on('data', b => { stdout.push(b); process.stdout.write(b); });
child.stderr.on('data', b => { stderr.push(b); process.stderr.write(b); });
child.on('error', e => stderr.push(Buffer.from(String(e))));
child.on('close', (status, signal) => {
  fs.writeFileSync(path.join(dir, `${label}.stdout.txt`), Buffer.concat(stdout));
  fs.writeFileSync(path.join(dir, `${label}.stderr.txt`), Buffer.concat(stderr));
  const event = { label, cwd: process.cwd(), command: [command, ...args], start, end: new Date().toISOString(), status, signal };
  fs.appendFileSync(path.join(dir, 'events.jsonl'), JSON.stringify(event) + '\n');
  console.log('\nCOMMAND_EVENT: ' + JSON.stringify(event));
  process.exitCode = status ?? 1;
});
