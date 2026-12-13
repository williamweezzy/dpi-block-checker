import http from 'node:http';
import worker from './dist/server/index.js';
import {runProbes} from './ssh-probes.mjs';
import {parseConfig, projectDir, readSettings} from './config.mjs';
import {listProjectKeys} from './node-connection.mjs';
import {canManage, createNodeManager} from './node-settings.mjs';
import {createCheburcheck} from './cheburcheck.mjs';
import {publicIP} from './web/ip.js';

const settings = await readSettings();
const {host, port, token} = parseConfig(settings);
const manager = createNodeManager(settings);
try { await listProjectKeys(projectDir); }
catch { console.warn('Папка keys/ недоступна. Проверьте права на каталог проекта.'); }
delete process.env.CHEBURCHECK_API_TOKEN;
const base = new URL('http://' + (host.includes(':') ? '[' + host + ']' : host) + ':' + port);
const loopback = new URL('http://127.0.0.1:' + port);
const cheburcheck = await createCheburcheck({token, cacheFile:process.env.CHEBURCHECK_CACHE_FILE});
let probing = false;
http.createServer(async (request, response) => {
  response.setHeader('X-Frame-Options', 'DENY');
  const json = (status, data) => response.writeHead(status, {
    'Content-Type':'application/json; charset=utf-8', 'Cache-Control':'no-store',
  }).end(JSON.stringify(data));
  try {
    const {remoteAddress, localAddress} = request.socket;
    // An SSH local forward to a LAN listener originates on the server itself.
    const forwarded = remoteAddress === localAddress && request.headers.host === loopback.host;
    if (!forwarded && request.headers.host !== base.host) return json(403, {error:'Неверный адрес сайта.'});
    const origin = forwarded ? loopback.origin : base.origin;
    const url = new URL(request.url, origin);
    const editable = canManage(remoteAddress, settings.adminIp, localAddress);
    if (url.pathname === '/api/nodes') {
      if (request.method !== 'POST') return json(405, {error:'Метод не поддерживается.'});
      if (!editable || request.headers.origin !== origin || request.headers['content-type'] !== 'application/json') {
        return json(403, {error:'Управление узлами с этого устройства запрещено.'});
      }
      let size = 0;
      const body = [];
      for await (const chunk of request) {
        size += chunk.length;
        if (size > 4096) return json(413, {error:'Слишком большой запрос.'});
        body.push(chunk);
      }
      let input;
      try { input = JSON.parse(Buffer.concat(body)); }
      catch { return json(400, {error:'Некорректный JSON.'}); }
      if (input?.action === 'keys') {
        try { return json(200, {keys:await listProjectKeys(projectDir)}); }
        catch { return json(500, {error:'Папка keys/ недоступна. Проверьте права на каталог проекта.'}); }
      }
      if (probing && input?.action !== 'list') return json(409, {error:'Дождитесь окончания проверки.'});
      const {status, data} = await manager.handle(input);
      return json(status, data);
    }
    if (url.pathname === '/api/cheburcheck') {
      if (request.method === 'GET') return json(200, {scanners:cheburcheck.scanners});
      if (request.method !== 'POST') return json(405, {code:405});
      if (request.headers.origin !== origin || request.headers['content-type'] !== 'application/json') {
        return json(403, {code:403});
      }
      const body = [];
      let size = 0;
      for await (const chunk of request) {
        size += chunk.length;
        if (size > 1024) return json(413, {code:413});
        body.push(chunk);
      }
      let input;
      try { input = JSON.parse(Buffer.concat(body)); }
      catch { return json(400, {code:400}); }
      const ip = publicIP(input?.ip);
      if (!ip || typeof input.scan !== 'boolean' || Object.keys(input).length !== 2) return json(400, {code:400});
      const controller = new AbortController();
      response.once('close', () => controller.abort());
      const {status, data, retryAfter} = await cheburcheck.check(ip, input.scan, controller.signal);
      if (response.destroyed) return;
      if (retryAfter) response.setHeader('Retry-After', String(retryAfter));
      return json(status, data ?? {code:status, retryAfter});
    }
    if (url.pathname === '/api/probes') {
      if (request.method === 'GET') return json(200, {
        nodes:manager.active().map(({id, label}) => ({id, label})), defaultMode:manager.defaultMode, editable,
      });
      if (request.method !== 'POST') return json(405, {error:'Метод не поддерживается.'});
      if (request.headers.origin !== origin || request.headers['content-type'] !== 'application/json') {
        return json(403, {error:'Проверку можно запустить с локальной страницы.'});
      }
      if (probing) return json(409, {error:'Дождитесь завершения текущего запуска.'});
      const body = [];
      let size = 0;
      for await (const chunk of request) {
        size += chunk.length;
        if (size > 65536) return json(413, {error:'Задание слишком большое.'});
        body.push(chunk);
      }
      if (probing) return json(409, {error:'Дождитесь завершения текущего запуска.'});
      let job;
      try { job = JSON.parse(Buffer.concat(body)); }
      catch { return json(400, {error:'Некорректный JSON.'}); }
      const controller = new AbortController();
      response.once('close', () => controller.abort());
      const stream = request.headers.accept === 'application/x-ndjson';
      const emit = stream ? event => {
        if (response.destroyed) return;
        if (!response.headersSent) response.writeHead(200, {
          'Content-Type':'application/x-ndjson; charset=utf-8', 'Cache-Control':'no-store',
        });
        response.write(JSON.stringify(event) + '\n');
      } : undefined;
      probing = true;
      try {
        const {status, ...data} = await runProbes(job, controller.signal, emit, manager.active());
        if (!response.destroyed) {
          if (response.headersSent) response.end();
          else json(status, data);
        }
      } finally {
        probing = false;
      }
      return;
    }
    const result = await worker.fetch(new Request(url, {method: request.method}));
    response.writeHead(result.status, Object.fromEntries(result.headers));
    response.end(Buffer.from(await result.arrayBuffer()));
  } catch {
    if (response.headersSent) response.destroy();
    else response.writeHead(500).end('Internal server error');
  }
}).listen(port, host, () => console.log(base.origin));
