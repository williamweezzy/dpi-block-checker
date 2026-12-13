import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readFile, unlink, writeFile} from 'node:fs/promises';
import {homedir, tmpdir} from 'node:os';
import {join} from 'node:path';
import {loadConfig} from '../config.mjs';
import {createCheburcheck} from '../cheburcheck.mjs';
import {runProbes} from '../ssh-probes.mjs';
import {canManage, createNodeManager} from '../node-settings.mjs';

function tempFile(t) {
  const file = join(tmpdir(), 'ip-observatory-test-' + randomUUID() + '.json');
  t.after(() => unlink(file).catch(error => {
    if (error.code !== 'ENOENT') throw error;
  }));
  return file;
}

test('A fresh install and the example start without nodes or credentials', async t => {
  const config = await loadConfig(tempFile(t), {});
  assert.deepEqual(config, {host:'127.0.0.1', port:8080, token:'', defaultMode:'browser', nodes:[]});
  assert.deepEqual(await loadConfig(new URL('../config.example.json', import.meta.url), {}), config);
  assert.equal((await runProbes({}, undefined, undefined, config.nodes)).status, 503);
});

test('Configured nodes keep their order and the UI defaults to TCP/ICMP', async t => {
  const file = tempFile(t);
  await writeFile(file, '\uFEFF' + JSON.stringify({nodes:[
    {id:'office',label:'Офис',host:'office-ssh',key:'~/.ssh/office'},
    {id:'local',local:true,country:'RU'},
  ]}));
  const {nodes, defaultMode} = await loadConfig(file,{});
  assert.equal(defaultMode, 'ssh');
  assert.deepEqual(nodes.map(n => n.id), ['office', 'local']);
  assert.equal(nodes[0].key, join(homedir(),'.ssh','office'));
  assert.equal(nodes[1].label, 'local');
  const job = {ips:['1.1.1.1'],port:443,node:'unknown'};
  assert.equal((await runProbes(job, undefined, undefined, nodes)).status, 400);
  assert.equal((await runProbes({...job,node:'office',ips:['127.0.0.1']}, undefined, undefined, nodes)).status, 400);
});

test('Environment overrides for existing local and restricted nodes', async t => {
  const file = tempFile(t);
  await writeFile(file,JSON.stringify({defaultMode:'dpi',port:8081,cheburcheckApiToken:'example',nodes:[
    {id:'home',host:'first'}, {id:'vps',host:'second'}, {id:'vps2',host:'third',forcedCommand:true},
  ]}));
  const config = await loadConfig(file,{
    IP_OBSERVER_PORT:'9090',IP_OBSERVER_HOME_LOCAL:'1',IP_OBSERVER_VPS_KEY:'key1',
    IP_OBSERVER_VPS_KNOWN_HOSTS:'hosts',IP_OBSERVER_VPS2_KEY:'key2',CHEBURCHECK_API_TOKEN:' override ',
  });
  assert.equal(config.port,9090);
  assert.equal(config.token,'override');
  assert.equal(config.defaultMode,'dpi');
  assert.equal(config.nodes[0].local,true);
  assert.equal(config.nodes[1].forcedCommand,true);
  assert.equal(config.nodes[1].knownHosts,'hosts');
  assert.equal(config.nodes[1].key,'key1');
  assert.equal(config.nodes[2].forcedCommand,true);
  assert.equal(config.nodes[2].key,'key2');
});

test('Invalid config is rejected without echoing credentials', async t => {
  const file = tempFile(t);
  for (const settings of [
    {port:0}, {nodes:{}}, {nodes:[{id:'both',host:'alias'}]}, {nodes:[{id:'a',host:'-V'}]},
    {nodes:[{id:'a',host:'alias'},{id:'a',local:true}]}, {nodes:[{id:'a',host:'alias',local:true}]},
    {nodes:[{id:'a',host:'alias',password:'private-value'}]},
  ]) {
    await writeFile(file,JSON.stringify(settings));
    await assert.rejects(loadConfig(file,{}), error => error.message.includes('config.json') && !error.message.includes('private-value'));
  }
  await writeFile(file,'{"cheburcheckApiToken":"private-value",}');
  await assert.rejects(loadConfig(file,{}), error => error.message.includes('JSON') && !error.message.includes('private-value'));
});

test('Node management is limited to the server and an explicitly configured address', () => {
  assert.ok(canManage('::1'));
  assert.ok(canManage('::ffff:127.0.0.1'));
  assert.ok(canManage('192.0.2.1', undefined, '192.0.2.1'));
  assert.ok(canManage('192.0.2.2', '192.0.2.2'));
  assert.equal(canManage('192.0.2.3', '192.0.2.2', '192.0.2.1'), false);
  assert.equal(canManage('192.0.2.2'), false);
});

test('Editing nodes preserves private settings, environment overrides and concurrent changes', async t => {
  const file = tempFile(t);
  const settings = {cheburcheckApiToken:'test-only',nodes:[
    {id:'home',label:'Home',host:'hidden-host'},
    {id:'vps',label:'Remote',host:'remote',key:'private-path',forcedCommand:true},
  ]};
  await writeFile(file,JSON.stringify(settings));
  const api = createNodeManager(settings, file, {IP_OBSERVER_HOME_LOCAL:'1'});
  const {data} = await api.handle({action:'list'});
  assert.doesNotMatch(JSON.stringify(data), /test-only|hidden-host|private-path/);
  const fields = {label:'New', country:'ru', local:false, host:'office',sshPort:2222,keyName:'id_office'};
  const add = {action:'save',revision:data.revision,id:null,fields};
  const [result, stale] = await Promise.all([api.handle(add),api.handle(add)]);
  assert.equal(result.status,200);
  assert.equal(stale.status,409);
  assert.equal((await api.handle(add)).status,409);
  const id = result.data.nodes[2].id;
  assert.equal(api.active()[2].sshPort,2222);
  assert.equal(api.active()[2].key,join(homedir(),'.ssh','id_office'));
  let revision = result.data.revision;
  for (const action of ['first','toggle','remove']) {
    const saved = await api.handle({action,id,revision});
    assert.equal(saved.status,200);
    revision = saved.data.revision;
    assert.equal(api.active()[0].id,action === 'first' ? id : 'home');
  }
  assert.deepEqual(JSON.parse(await readFile(file,'utf8')),settings);
  await writeFile(file,'{}');
  assert.equal((await api.handle({action:'toggle',id:'home',revision})).status,409);
  assert.equal(await readFile(file,'utf8'),'{}');
});

test('Invalid SSH options and arbitrary paths cannot be supplied by the editor', async t => {
  const file = tempFile(t);
  const api = createNodeManager({}, file, {});
  const {data:{revision}} = await api.handle({action:'list'});
  for (const invalid of [{host:'-oProxyCommand=bad'}, {host:'invalid:123'}, {sshPort:0}, {keyName:'../test'}]) {
    const fields = {label:'Test',country:'',local:false,host:'office',...invalid};
    assert.equal((await api.handle({action:'save',id:null,revision,fields})).status,400);
  }
  const fields = {label:'Test', country:'', local:true, key:'private-path', id:'home', adminIp:'192.0.2.2'};
  const result = await api.handle({action:'save',id:null,revision,fields});
  assert.equal(result.status,200);
  assert.notEqual(api.active()[0].id,'home');
  assert.doesNotMatch(await readFile(file,'utf8'), /adminIp|private-path/);
});

test('Only scanners get the token, incomplete responses stay partial and are cached', async t => {
  const cacheFile = tempFile(t);
  const calls = [];
  const request = async (url, options) => {
    calls.push({url:String(url),auth:options.headers.Authorization});
    if (calls.length === 1) return Response.json({target:'1.1.1.1',blocked:false,id:'one'});
    return new Response([
      'event: started','data: {"online_probes":2}','',
      'event: result','data: {"probe_id":7,"verdicts":["ok"]}','',
      'event: done','data: {"online_probes":2,"response_count":1}','','',
    ].join('\n'),{headers:{'Content-Type':'text/event-stream'}});
  };
  const api = await createCheburcheck({token:'example-token',cacheFile,request});
  const result = await api.check('1.1.1.1',true);
  assert.equal(result.data.scan.complete,false);
  assert.equal(result.data.scan.results.length,1);
  assert.equal((await api.check('1.1.1.1',true)).data.scanCached,true);
  assert.deepEqual(calls,[
    {url:'https://cheburcheck.ru/api/v1/check?target=1.1.1.1',auth:undefined},
    {url:'https://cheburcheck.ru/api/v1/probe/one',auth:'Bearer example-token'},
  ]);
  assert.equal((await readFile(cacheFile,'utf8')).includes('example-token'),false);
  const withoutToken = await createCheburcheck({token:'',cacheFile,request});
  assert.equal((await withoutToken.check('1.1.1.1',true)).status,503);
  assert.equal((await withoutToken.check('1.1.1.1',false)).data.scan,undefined);
  assert.equal(calls.length,2);
});
