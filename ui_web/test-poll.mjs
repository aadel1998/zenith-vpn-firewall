import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import ts from 'typescript';
import {runInNewContext} from 'node:vm';

// Replay ten timer ticks while an engine reply is stalled.
const app = readFileSync(new URL('./src/App.tsx', import.meta.url), 'utf8');
const effect = app.slice(app.indexOf('useEffect(() => {'), app.indexOf('}, [loadSnapshot]);') + 19);
let tick, calls = 0;
runInNewContext(ts.transpile(effect), {
  useEffect: fn => fn(), loadSnapshot: () => Promise.resolve(),
  setInterval: fn => { tick = fn }, lastEventIdRef: {current: 0}, connectedRef: {current:true},
  bridge: {isWebView: () => true, getEvents: () => { calls++; return new Promise(() => {}) }}
});
await new Promise(resolve => setImmediate(resolve));
for (let i=0; i<10; i++) tick();
console.log('Requests during ten stalled ticks:', calls);
assert.equal(calls,1);
