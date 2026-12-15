import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import assert from 'node:assert/strict';
import ts from 'typescript';

const source = readFileSync(new URL('./src/lib/bridge.ts', import.meta.url), 'utf8');
let receive, timer, message;
const webview = {
  addEventListener(_, handler) { receive = handler },
  postMessage(msg) { message = msg }
};
const exports = {};
runInNewContext(ts.transpile(source, {module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022}), {
  exports, window: {chrome: {webview}},
  setTimeout(fn, ms) { assert.equal(ms, 60000); return timer = fn },
  clearTimeout(fn) { assert.equal(fn, timer); timer = null }
});
const {bridge} = exports;
const first = bridge.getSnapshot();
receive({data:{id:message.id, ok:true, result:42}});
assert.equal(await first, 42);
assert.equal(timer, null);
const second = bridge.getSnapshot();
timer();
await assert.rejects(second, /timed out/);
assert.equal(bridge.pending.size, 0);
receive({data:{id:message.id, ok:true}});
webview.postMessage = () => { throw Error('send failed') };
await assert.rejects(bridge.getSnapshot(), /send failed/);
assert.equal(timer, null);
assert.equal(bridge.pending.size, 0);
