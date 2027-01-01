const {test} = require("node:test");
const assert = require("node:assert/strict");
const {createHash, webcrypto} = require("node:crypto");
const {readFileSync} = require("node:fs");
const {join} = require("node:path");
const {runInNewContext} = require("node:vm");

const source = readFileSync(join(__dirname, "../backend/app/static/local-file.js"), "utf8");
const harmless = Buffer.from("Shield browser test only");
const sha = data => createHash("sha256").update(data).digest("hex");

function screen() {
  const nodes = {}, calls = [];
  function get(id) {
    return nodes[id] ??= {files:[], value:"", dataset:{}, handlers:{},
      addEventListener(name, cb) {this.handlers[name] = cb;}};
  }
  const catalog = Buffer.from(JSON.stringify({sha256:[sha(harmless)]}));
  get("local-file").dataset.catalog = sha(catalog).slice(0,12);
  const window = {crypto:webcrypto,addEventListener(){}};
  runInNewContext(source, {window, document:{getElementById:get}, crypto:webcrypto,
    TextDecoder, fetch:async (url, init)=>{
      calls.push({url,init});
      return {ok:true, arrayBuffer:async()=>catalog};
    }});
  function select(data) {
    get("local-sample").files = [data];
    get("local-sample").handlers.change();
  }
  return {get,select,calls,check:get("local-check").handlers.click};
}

test("a catalog hit warns even when the publisher hash matches", async ()=>{
  const {get,select,calls,check} = screen();
  get("expected-hash").value = sha(harmless);
  select({size:harmless.length, arrayBuffer:async()=>harmless});
  await check();
  assert.match(get("local-verdict").textContent, /Published sample match/);
  assert.equal(get("local-result").dataset.alert,"yes");
  assert.equal(calls.length,1);
  assert.equal(calls[0].init.credentials,"omit");
  assert.equal(calls[0].init.body,undefined);
  assert.match(calls[0].url,/^\/static\/file-indicators\.json\?v=[a-f0-9]{12}$/);
});

test("clearing a file during a read suppresses both the comparison and the result", async ()=>{
  const {get,select,calls,check} = screen();
  let resolve;
  select({size:harmless.length,arrayBuffer:()=>new Promise(r=>resolve=r)});
  const work = check();
  get("local-sample").files = [];
  get("local-clear").handlers.click();
  resolve(harmless);
  await work;
  assert.equal(calls.length,0);
  assert.equal(get("local-result").hidden,true);
  assert.equal(get("local-hash").textContent,"");
  assert.equal(get("local-check").disabled,true);
});

test("invalid sizes are rejected before reading bytes or downloading indicators", async ()=>{
  const {get,select,calls,check} = screen();
  for (const size of [0,16*1024*1024+1]) {
    select({size, arrayBuffer:()=>assert.fail()});
    await check();
    assert.equal(get("local-check").disabled,true);
    assert.match(get("local-status").textContent,/nonempty/);
  }
  assert.equal(calls.length,0);
});
