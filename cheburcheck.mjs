import {mkdir, readFile, rename, writeFile} from 'node:fs/promises';
import {homedir} from 'node:os';
import {dirname, join} from 'node:path';
import {publicIP} from './web/ip.js';

const api = 'https://cheburcheck.ru/api/v1/';
const hour = 3600000;
const cacheLimit = 4096;

async function readScan(response) {
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  const results = new Map();
  let pending = '', event = '', data = [];
  let expected = null, done = false;
  try {
    while (!done) {
      const chunk = await reader.read();
      if (chunk.done) break;
      pending += chunk.value;
      let end;
      while (!done && (end = pending.indexOf('\n')) !== -1) {
        const line = pending.slice(0, end).replace(/\r$/, '');
        pending = pending.slice(end + 1);
        if (line.startsWith('event:')) event = line.slice(6).trim();
        if (line.startsWith('data:')) data.push(line.slice(5).trimStart());
        if (line || !data.length) continue;
        const item = JSON.parse(data.join('\n'));
        if (event === 'started' || event === 'done') {
          if (Number.isSafeInteger(item.online_probes) && item.online_probes >= 0) expected = item.online_probes;
          done = event === 'done';
        } else if (event === 'result' && item.probe_id != null && Array.isArray(item.verdicts)) {
          results.set(String(item.probe_id), {
            id:String(item.probe_id), region:item.region, provider:item.provider,
            verdicts:item.verdicts.filter(value => typeof value === 'string'), cached:item.cached === true,
          });
        }
        event = '';
        data = [];
      }
    }
  } catch (error) {
    if (!results.size) throw error;
  } finally {
    void reader.cancel().catch(() => {});
  }
  return {results:[...results.values()], expected, complete:done && expected !== null && results.size >= expected};
}

export async function createCheburcheck({
  token = process.env.CHEBURCHECK_API_TOKEN?.trim(),
  cacheFile = join(homedir(), '.cache', 'ip-observatory', 'cheburcheck.json'),
  request = fetch,
} = {}) {
  const cache = new Map();
  let active, retryUntil = 0, lastRequestAt = 0;
  try {
    const stored = JSON.parse(await readFile(cacheFile, 'utf8'));
    for (const [ip, value] of Object.entries(stored).slice(-cacheLimit)) {
      if (value?.list?.expires > Date.now()) cache.set(ip, value);
    }
  } catch (error) {
    if (error.code !== 'ENOENT') console.warn('Не удалось прочитать кэш CheburCheck.');
  }

  const limited = () => ({
    status:429, retryAfter:Math.max(1, Math.ceil((retryUntil - Date.now()) / 1000)),
  });

  async function upstream(url, headers, timeout, canStart) {
    const delay = 350 - (Date.now() - lastRequestAt);
    if (delay > 0) await new Promise(resolve => setTimeout(resolve, delay));
    if (canStart && !canStart()) return null;
    lastRequestAt = Date.now();
    const response = await request(url, {headers, redirect:'error', signal:AbortSignal.timeout(timeout)});
    if (response.ok) return response;
    await response.body?.cancel();
    if (response.status !== 429) throw {status:response.status};
    const retry = response.headers.get('Retry-After')?.trim() || '';
    const now = Date.now();
    const until = /^\d+$/.test(retry) ? now + 1000 * Number(retry) : Date.parse(retry);
    retryUntil = Number.isFinite(until) ? Math.max(now + 1000, until) : now + 60000;
    throw limited();
  }

  async function persist(ip, entry) {
    cache.delete(ip);
    cache.set(ip, entry);
    if (cache.size > cacheLimit) cache.delete(cache.keys().next().value);
    try {
      await mkdir(dirname(cacheFile), {recursive:true, mode:0o700});
      const temporary = cacheFile + '.tmp-' + process.pid;
      await writeFile(temporary, JSON.stringify(Object.fromEntries(cache)), {mode:0o600});
      await rename(temporary, cacheFile);
    } catch {
      console.warn('Не удалось записать кэш CheburCheck.');
    }
  }

  function failure(error) {
    return error.status ? error : {status:error.name === 'TimeoutError' ? 504 : 502};
  }

  async function lookup(ip, wantsScan, entry) {
    const cached = Boolean(entry);
    let updated = false;
    try {
      if (!entry) {
        const url = new URL('check', api);
        url.searchParams.set('target', ip);
        const started = Date.now();
        const response = await upstream(url, {Accept:'application/json'}, 9000);
        const result = await response.json();
        if (publicIP(result?.target) !== ip || typeof result.blocked !== 'boolean') return {status:502};
        const cdn = Object.entries(result.cdn_providers || {}).flatMap(([provider, ranges]) =>
          Array.isArray(ranges) ? ranges.filter(item => typeof item?.cidr === 'string')
            .map(item => ({provider, cidr:item.cidr})) : []);
        const data = {
          blocked:result.blocked, blocked_subnets:result.blocked_subnets, cdn, whitelist:result.whitelist,
          geo:result.geo, reverse_lookup:result.reverse_lookup, ms:Date.now() - started,
        };
        const id = typeof result.id === 'string' && result.id.length ? result.id : null;
        entry = {list:{data, id, expires:Date.now() + 6 * hour}};
        updated = true;
      }
      const data = {...entry.list.data, cached};
      if (cached) data.ms = null;
      if (!wantsScan()) return {status:200, data};
      if (entry.scan?.expires > Date.now()) return {status:200, data:{...data, scan:entry.scan.data, scanCached:true}};
      if (!entry.list.id) return {status:200, data:{...data, scanError:400}};
      if (Date.now() < retryUntil) {
        return {status:200, data:{...data, scanError:429, retryAfter:limited().retryAfter}};
      }
      try {
        const url = api + 'probe/' + encodeURIComponent(entry.list.id);
        const response = await upstream(url, {Accept:'text/event-stream', Authorization:'Bearer ' + token}, 90000, wantsScan);
        if (!response) return {status:200, data};
        if (!response.headers.get('content-type')?.toLowerCase().startsWith('text/event-stream')) {
          await response.body?.cancel();
          return {status:200, data:{...data, scanError:502}};
        }
        data.scan = await readScan(response);
        entry.scan = {data:data.scan, expires:Date.now() + (data.scan.results.length ? 3 * hour : 15 * 60000)};
        updated = true;
      } catch (error) {
        const {status, retryAfter} = failure(error);
        Object.assign(data, {scanError:status, retryAfter});
      }
      return {status:200, data};
    } catch (error) {
      return failure(error);
    } finally {
      if (updated) await persist(ip, entry);
    }
  }

  return {
    scanners:Boolean(token),
    check(ip, scan, signal) {
      if (scan && !token) return {status:503};
      const clients = [signal];
      const wantsScan = () => scan && clients.some(client => !client?.aborted);
      const candidate = cache.get(ip);
      const entry = candidate?.list.expires > Date.now() ? candidate : null;
      if (entry && (!scan || entry.scan?.expires > Date.now() || !entry.list.id)) return lookup(ip, wantsScan, entry);
      if (Date.now() < retryUntil && !entry) return limited();
      if (active) {
        if (active.ip === ip && active.scan === scan) {
          active.clients.push(signal);
          return active.result;
        }
        return {status:409};
      }
      const result = lookup(ip, wantsScan, entry).finally(() => { active = null; });
      active = {ip, scan, clients, result};
      return result;
    },
  };
}
