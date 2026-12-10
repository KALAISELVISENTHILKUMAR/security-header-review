import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { inspect, LIMIT } from './docs/core.mjs';

const fixtures = [
  ['HTTP/2 200\nStrict-Transport-Security: max-age=31536000\nX-Content-Type-Options: nosniff\nContent-Security-Policy: default-src self',0],
  ['HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=0\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy-Report-Only: default-src none\r\n\r\n',2],
  ['HTTP/3 302\nstrict-transport-security: Max-Age = 0009; includeSubDomains\nX-CONTENT-TYPE-OPTIONS: NoSniff\nContent-Security-Policy: default-src none\n\nnot a header',0],
  ['HTTP/1.1 200\nStrict-Transport-Security: max-age=5; max-age=7',3],
  ['HTTP/1.1 200\nContent-Security-Policy:    ',3],
  ['HTTP/1.1 200\nX-Content-Type-Options: nosniff\nX-Content-Type-Options: nosniff',null],
  ['HTTP/1.1 200\nContent-Security-Policy without colon',null],
  ['https://test.invalid',null],
  ['HTTP/2 200\nX-Unchecked: <i>not rendered</i>',3]
];
for (const [i,[input,count]] of fixtures.entries()) test('Python/JS fixture '+(i+1),()=>{
  const p = spawnSync('python3',['-c',"import json, sys; from audit import inspect; print(json.dumps(inspect(sys.stdin.read())))"],{input,encoding:'utf-8'});
  if(count===null){assert.notEqual(p.status,0);assert.throws(()=>inspect(input));return;}
  const js = inspect(input).filter(r=>!r.pass).map(({rule})=>({rule}));
  assert.equal(p.status,0,p.stderr);
  assert.equal(js.length,count);
  assert.deepEqual(js,JSON.parse(p.stdout));
});
test('bounds',()=>assert.throws(()=>inspect('x'.repeat(LIMIT+1))));
