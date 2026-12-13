import {publicIP} from './ip.js';
import {setupNodes} from './nodes.js';

const $ = id => document.getElementById(id);
const limit = 1000;
const waiting = 'В очереди';
const success = 'Ответ получен';
const partial = 'Частичный ответ';
const tcpOpen = 'TCP доступен';
const tcpRefused = 'TCP отклонён';
const icmpReply = 'Ответ ICMP';
const routeTarget = 'Ответ с IP';
const routePrefix = 'Ответ из префикса';
const routeDenied = 'Запрет на маршруте';
const routeUnreachable = 'Маршрут недоступен';
const legacyDpi = 'Доступен по методике CheburCheck';
const dpiFarther = 'Ответ за DPI';
const failure = 'Ошибка';
const noAnswer = 'Нет ответа';
const unknown = 'Не определено';
const tspuSuspect = 'Вероятная блокировка ТСПУ';
const flagged = 'Есть в списках';
const clear = 'Нет в списках';
const scannerVerdicts = {
  ok:'доступен', uncertain:'не определено', cdn_block:'блокировка CDN', sni_block:'блокировка SNI',
  dns_spoofing:'подмена DNS', tspu_block:'блокировка ТСПУ', whitelist:'белый список',
};
const reportStates = new Set([success, partial, failure, noAnswer, unknown, tspuSuspect,
  tcpOpen, tcpRefused, icmpReply, routeTarget, routePrefix, routeDenied, routeUnreachable, dpiFarther]);
const replyStates = new Set([success, tcpOpen, tcpRefused, icmpReply, routeTarget]);
let currentRun = null;
let busy = false;
let cancelRequested = false;
let activeController = null;
let sortKey = 'ip';
let ascending = true;
let displayed = [];
let scannersReady = false;
let cheburcheckReady = false;
let checkingIP = null;

function startRun(run) {
  currentRun = run;
  $('filter').value = '';
  $('search').value = '';
  $('checkProgress').textContent = '';
}

function readList() {
  let text = $('ips').value;
  if (/<\/?[a-z][\s\w:-]*[\s/>]/i.test(text)) {
    const template = document.createElement('template');
    template.innerHTML = text;
    template.content.querySelectorAll('script,style,template').forEach(element => element.remove());
    const walker = document.createTreeWalker(template.content, NodeFilter.SHOW_TEXT);
    const parts = [];
    while (walker.nextNode()) parts.push(walker.currentNode.data);
    text = parts.join(' ');
  }
  const tokens = text.match(/[\p{L}\d_.:%]+/gu) || [];
  const parsed = tokens.filter(token => token.includes('.') || token.includes(':'))
    .map(token => {
      const candidate = token.replace(/\.$/, '');
      const addressWithPort = candidate.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/);
      return publicIP(addressWithPort?.[1] || candidate);
    });
  const ips = [...new Set(parsed.filter(Boolean))];
  $('count').textContent = ips.length + ' IP';
  return ips;
}

function readJob() {
  const ips = readList();
  const mode = $('mode').value;
  const port = mode === 'dpi' ? 443 : Number($('port').value);
  if (!ips.length || ips.length > limit) throw Error('Введите от 1 до 1000 публичных IP-адресов за запуск.');
  if (!$('port').checkValidity() || !Number.isInteger(port) || port < 1) throw Error('Укажите порт от 1 до 65535.');
  if ($('mode').value === 'dpi') return {ips, port:443, method:'dpi'};
  if ($('mode').value === 'route') {
    return {ips, port, method:'route', prefix:$('prefix').value.trim(), reference:$('reference').value.trim()};
  }
  return {ips, port, method:'tcp-icmp', trace:$('mode').value === 'ssh' && $('trace').checked};
}

function reportMessage(message) { $('progress').textContent = message; }

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], {type}));
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 3000);
}

function sourceName(run) {
  const {kind, label, country, local, node} = run.source;
  if (kind === 'browser') return 'Браузер';
  if (node === 'both') return label;
  const type = kind === 'probe' ? 'Импорт' : local ? 'Локально' : 'SSH';
  return [label, country !== 'XX' && country, type].filter(Boolean).join(' · ');
}

function badgeTone(state) {
  if ([success, tcpOpen].includes(state)) return 'green';
  return [waiting, tcpRefused, icmpReply, routeTarget, routePrefix, dpiFarther].includes(state) ? 'cyan' : 'amber';
}

function showDetails(container, value) {
  if (!value) return;
  const details = document.createElement('details');
  const label = document.createElement('summary');
  label.textContent = 'Подробности проверки';
  const text = document.createElement('p');
  text.textContent = value;
  details.append(label, text);
  container.append(details);
}

function matchesState(row, state) {
  return row.state === state || row.nodes?.some(node => node.state === state);
}

function updateFilter(rows) {
  const filter = $('filter');
  const previous = filter.value;
  const states = new Set();
  for (const row of rows) {
    states.add(row.state);
    for (const node of row.nodes || []) states.add(node.state);
  }
  const options = [...states].sort((a,b) => a.localeCompare(b,'ru'));
  filter.replaceChildren(new Option('Все статусы',''), ...options.map(state => new Option(state,state)));
  if (states.has(previous)) filter.value = previous;
}

function render() {
  const run = currentRun;
  const rows = run?.rows || [];
  const canCheckRows = cheburcheckReady && rows.length > 0;
  $('filters').hidden = $('foot').hidden = !rows.length;
  $('cheburcheckColumn').hidden = !canCheckRows;
  $('cancelCheck').hidden = checkingIP === null;
  $('cancelCheck').disabled = cancelRequested;
  $('import').disabled = busy;
  $('manageNodes').disabled = $('addFirstNode').disabled = busy;
  $('clearResults').disabled = busy || !rows.length;
  $('repeat').disabled = busy || !run;
  $('repeat').textContent = run?.source.kind === 'probe' ? 'Задание для повтора' : 'Повторить запуск';
  $('start').disabled = busy;
  $('cancel').hidden = !busy || checkingIP !== null;
  $('cancel').disabled = cancelRequested;
  $('export').disabled = !rows.length;
  $('total').textContent = rows.length;
  const primary = rows[0]?.nodes?.[0];
  $('statusHelp').hidden = !primary;
  $('statusHelp').textContent = primary
    ? 'Счётчики и сортировка по статусу и времени — по узлу «' + primary.label + '». Фильтр учитывает все узлы.' : '';
  const route = run?.method === 'route';
  $('okLabel').textContent = route ? 'Ответ цели или сети' : run?.method === 'dpi' ? 'Есть ответ на пробу' : 'Есть ответ';
  $('badLabel').textContent = route ? 'Другие результаты' : 'Без подтверждения';
  const replies = rows.filter(row => replyStates.has(row.state) || [routePrefix, dpiFarther].includes(row.state)).length;
  const pending = rows.filter(row => row.state === waiting).length;
  $('ok').textContent = replies;
  $('bad').textContent = rows.length - replies - pending;
  $('pending').textContent = pending;
  const query = $('search').value.trim().toLowerCase();
  updateFilter(rows);
  const filter = $('filter').value;
  displayed = rows.filter(row => row.ip.includes(query) && (!filter || matchesState(row, filter)))
    .sort((a,b) => (busy && run.source.kind === 'ssh'
      ? Number(a.state === waiting) - Number(b.state === waiting)
      : 0) || (sortKey === 'ms'
      ? a.ms === null ? (b.ms === null ? 0 : 1) : b.ms === null ? -1 : (ascending ? 1 : -1) * (a.ms - b.ms)
      : (ascending ? 1 : -1) * a[sortKey].localeCompare(b[sortKey], 'ru', {numeric:true})));
  const frag = document.createDocumentFragment();
  for (const row of displayed) {
    const measurements = row.nodes || [row];
    const lines = measurements.map(() => document.createElement('tr'));
    const tr = lines[0];
    function cell(value, target = tr) {
      const td = target.insertCell();
      td.textContent = value;
      return td;
    }
    function note(td, value) {
      const small = document.createElement('small');
      small.textContent = value;
      td.append(small);
    }
    const address = cell(row.ip);
    address.className = 'ip-cell';
    address.rowSpan = measurements.length;
    const retry = document.createElement('button');
    retry.textContent = run.source.kind === 'probe' ? 'Задание' : 'Повторить';
    retry.setAttribute('aria-label', retry.textContent + ' · ' + row.ip);
    retry.disabled = busy;
    retry.addEventListener('click', () => repeat(run,[row.ip]));
    address.append(retry);
    for (const [index, node] of measurements.entries()) {
      const line = lines[index];
      if (index) line.className = 'next-node';
      const source = cell(row.nodes ? node.label : sourceName(run), line);
      source.className = 'source-cell';
      if (row.nodes && !index) note(source, 'Основной');
      const badge = document.createElement('span');
      badge.className = 'tag ' + badgeTone(node.state);
      badge.textContent = node.state;
      const status = cell('',line);
      status.className = 'status-cell';
      status.append(badge);
      const ms = cell(node.ms == null ? '—' : node.ms + ' мс',line);
      ms.className = 'time-cell';
      if (node.metric) note(ms, node.metric);
      const summary = cell(node.summary,line);
      if (node.error) note(summary, node.error);
      showDetails(summary, node.details);
    }
    if (canCheckRows) {
      const result = row.cheburcheck;
      const external = cell('');
      external.className = 'cheburcheck-cell';
      external.rowSpan = measurements.length;
      const check = document.createElement('button');
      check.type = 'button';
      check.textContent = checkingIP === row.ip ? 'Проверяем…' : scannersReady ? 'Проверить' : 'Сверить списки';
      check.setAttribute('aria-label', check.textContent + ' через CheburCheck · ' + row.ip);
      check.disabled = busy || row.state === waiting;
      check.addEventListener('click', () => checkRow(row));
      external.append(check);
      if (result?.availability) note(external, result.availability);
      if (result?.state && result.state !== unknown) note(external, result.state);
      if (result?.error) note(external, result.error);
      showDetails(external, [result?.summary, result?.details].filter(Boolean).join(' '));
    }
    frag.append(...lines);
  }
  $('rows').replaceChildren(frag);
  $('table').hidden = !displayed.length;
  $('empty').hidden = displayed.length > 0;
  $('empty').querySelector('h3').textContent = rows.length ? 'Совпадений нет' : 'Здесь появятся результаты';
  $('empty').querySelector('p').textContent = rows.length ? 'Измените поисковый запрос или фильтр.' : 'Запустите проверку или импортируйте отчёт.';
  $('foot').textContent = 'Записей: ' + displayed.length + ' из ' + rows.length;
}

async function browserProbe(ip, port, signal) {
  const address = ip.includes(':') ? '[' + ip + ']' : ip;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5200);
  const start = performance.now();
  try {
    const response = await fetch('https://' + address + ':' + port + '/', {
      mode:'no-cors', cache:'no-store', credentials:'omit', redirect:'error', referrerPolicy:'no-referrer', signal:AbortSignal.any([signal, controller.signal])
    });
    const opaque = response.type === 'opaque';
    return {ip,state:success,ms:Math.round(performance.now()-start),metric:'HTTPS',error:'',
      summary: opaque ? 'HTTPS откликнулся. HTTP-код скрыт браузером.' : 'Получен HTTP-код ' + response.status + '.'};
  } catch {
    if (signal.aborted) return null;
    if (controller.signal.aborted) return {ip,state:noAnswer,ms:null,metric:'',error:'Тайм-аут 5,2 с',
      summary:'Запрос не завершился в срок через текущую сеть.'};
    return {ip,state:unknown,ms:null,metric:'',error:'Сбой браузерного запроса',
      summary:'Возможны ошибка TLS, переадресация, сбой сети или ограничение браузера.'};
  } finally { clearTimeout(timer); }
}

function cheburcheckError(code, retryAfter) {
  if (code === 429) return 'Лимит CheburCheck. Повторите через ' + (retryAfter || 60) + ' с.';
  if (code === 409) return 'CheburCheck ещё обрабатывает предыдущий запрос.';
  if (code === 401) return 'CheburCheck отклонил токен или контекст проверки.';
  if (code === 402) return 'Недостаточно кредитов CheburCheck.';
  if (code === 504) return 'Тайм-аут CheburCheck.';
  return 'Ошибка CheburCheck · HTTP ' + code;
}

function scannerAvailability(scan) {
  const verdicts = scan?.results.flatMap(result => result.verdicts) ?? [];
  if (verdicts.includes('tspu_block')) return 'Обнаружена блокировка ТСПУ';
  if (verdicts.some(value => ['cdn_block', 'sni_block', 'dns_spoofing'].includes(value))) {
    return 'Обнаружены ограничения';
  }
  if (scan?.complete && scan.results.length && scan.results.every(result =>
    result.verdicts.includes('ok') && result.verdicts.every(value => ['ok', 'whitelist'].includes(value)))) {
    return 'Блокировка ТСПУ не выявлена';
  }
  return verdicts.includes('ok') ? 'Есть доступные маршруты' : 'Доступность не подтверждена';
}

async function registryProbe(ip, scan, signal) {
  const fail = error => ({ip,state:unknown,ms:null,metric:'',error,summary:'Сверка по спискам не завершена.'});
  try {
    const response = await fetch('/api/cheburcheck', {
      method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ip, scan}),
      cache:'no-store', signal:AbortSignal.any([signal, AbortSignal.timeout(scan ? 105000 : 12000)]),
    });
    if (!response.ok) return fail(cheburcheckError(response.status, response.headers.get('Retry-After')));
    const data = await response.json();
    if (typeof data.blocked !== 'boolean') return fail('Неожиданный ответ API');
    const findings = [];
    if (Array.isArray(data.blocked_subnets) && data.blocked_subnets.length) {
      findings.push('Подсети из списка: ' + data.blocked_subnets.map(item =>
        typeof item === 'string' ? item : item?.cidr || item?.subnet || JSON.stringify(item)).join(', '));
    }
    if (Array.isArray(data.cdn) && data.cdn.length) {
      findings.push('Сети CDN: ' + data.cdn.map(item => item.provider + ' ' + item.cidr).join(', '));
    }
    if (data.whitelist && (!Array.isArray(data.whitelist) || data.whitelist.length)) findings.push('Есть в белом списке');
    if (data.geo?.asn) findings.push(data.geo.asn + (data.geo.organisation ? ' · ' + data.geo.organisation : ''));
    if (Array.isArray(data.reverse_lookup) && data.reverse_lookup.length) {
      findings.push('PTR: ' + data.reverse_lookup.join(', '));
    }
    const verdict = data.blocked ? 'IP найден в списках блокировок.' : 'IP не найден в списках блокировок.';
    if (data.cached) findings.push('Списки · результат из кэша');
    let details = '';
    if (data.scan) {
      const {results, expected, complete} = data.scan;
      const count = results.length + (expected === null ? '' : ' из ' + expected);
      findings.unshift('Ответы сканеров: ' + count + (complete ? '' : ' (частично)') +
        (data.scanCached ? ' · из кэша' : ''));
      details = results.map(result => {
        const node = [result.region, result.provider].filter(Boolean).join(' · ') || 'Сканер ' + result.id;
        const verdicts = result.verdicts.map(value => Object.hasOwn(scannerVerdicts, value) ? scannerVerdicts[value] : value);
        return node + ' — ' + (verdicts.join(', ') || 'нет вердикта') + (result.cached ? ' (кэш сервиса)' : '');
      }).join(' · ');
    }
    const error = data.scanError === 400 ? 'Сканеры недоступны для этого адреса.' :
      data.scanError ? cheburcheckError(data.scanError, data.retryAfter) : '';
    return {ip,state:data.blocked ? flagged : clear,ms:Number.isFinite(data.ms) ? data.ms : null,
      metric:data.cached ? 'Списки · кэш' : 'Списки · API',error,details,
      availability:scan ? scannerAvailability(data.scan) : undefined,
      summary:[verdict,...findings].join(' · ').slice(0,1200)};
  } catch (error) {
    if (signal.aborted) return fail('Проверка отменена');
    return fail(error.name === 'TimeoutError' ? 'Тайм-аут API' : 'Не удалось получить ответ API');
  }
}

async function runBrowser(job) {
  if (busy) return;
  busy = true;
  cancelRequested = false;
  activeController = new AbortController();
  const run = {date:new Date().toISOString(),port:job.port,source:{kind:'browser'},
    rows:job.ips.map(ip => ({ip,state:waiting,ms:null,metric:'',error:'',summary:'Ожидает проверки.'}))};
  startRun(run);
  render();
  let next = 0;
  let completed = 0;
  reportMessage('Проверка HTTPS · 0 из ' + job.ips.length);
  async function worker() {
    while (next < job.ips.length && !cancelRequested) {
      const index = next++;
      const row = await browserProbe(job.ips[index], job.port, activeController.signal);
      if (!row) return;
      run.rows[index] = row;
      completed++;
      reportMessage('Проверка HTTPS · ' + completed + ' из ' + job.ips.length);
      if (completed % 8 === 0) render();
    }
  }
  try {
    await Promise.all(Array.from({length:Math.min(8,job.ips.length)},worker));
    reportMessage((cancelRequested ? 'Проверка отменена' : 'Проверка завершена') + ' · ' + completed + ' из ' + job.ips.length);
  } finally {
    if (cancelRequested) run.rows = run.rows.map(row => row.state === waiting
      ? {...row,state:unknown,error:'Проверка отменена',summary:'Результат не получен.'} : row);
    activeController = null;
    busy = false;
    render();
  }
}

async function checkRow(row) {
  if (busy || !cheburcheckReady || row.state === waiting) return;
  const scan = scannersReady;
  if (scan && !window.confirm('Отправить ' + row.ip + ' в CheburCheck и запустить сканеры? Если нет результата в кэше, сервис может списать кредиты.')) return;
  const progress = $('checkProgress');
  checkingIP = row.ip;
  busy = true;
  cancelRequested = false;
  activeController = new AbortController();
  const signal = activeController.signal;
  try {
    progress.textContent = 'CheburCheck · ' + row.ip + ' · проверяем…';
    render();
    const result = await registryProbe(row.ip, scan, signal);
    if (!signal.aborted) row.cheburcheck = result;
    progress.textContent = 'CheburCheck · ' + row.ip + ' · ' +
      (signal.aborted ? 'отменено' : result.error || result.availability || result.state);
  } finally {
    checkingIP = null;
    busy = false;
    activeController = null;
    render();
  }
}

function saveJob(job) { download('job.json',JSON.stringify(job,null,2),'application/json'); }
function repeat(run, ips) {
  if (run.source.kind === 'ssh') return runSSH({ips,port:run.port,node:run.source.node,
    trace:run.trace ?? false,method:run.method,prefix:run.prefix,reference:run.reference});
  if (run.source.kind === 'browser') return runBrowser({ips,port:run.port});
  saveJob({ips,port:run.port,method:run.method,trace:run.trace,prefix:run.prefix,reference:run.reference});
  reportMessage('Задание сохранено. Запустите его на исходном узле и импортируйте новый отчёт.');
}

function normalizeState(state) {
  return state === legacyDpi ? dpiFarther : state;
}

function importReport(payload) {
  const {port, country, label, date, rows} = payload;
  if (payload.schema !== 'ip-observatory-probe-v1' || !Number.isInteger(port) || port < 1 || port > 65535 ||
      typeof country !== 'string' || !/^[A-Z]{2}$/.test(country) || typeof label !== 'string' ||
      !label.trim() || label.length > 80 || typeof date !== 'string' || !Number.isFinite(Date.parse(date)) ||
      !Array.isArray(rows) || !rows.length || rows.length > limit) throw Error('Ожидается отчёт, созданный скриптом probe.py.');
  const seen = new Set();
  const normalized = rows.map(row => {
    const ip = publicIP(row.ip ?? '');
    if (!ip || seen.has(ip) || !reportStates.has(normalizeState(row.state)) ||
        (row.ms !== null && (!Number.isFinite(row.ms) || row.ms < 0)) ||
        !['','TCP','ICMP','TCP-маршрут'].includes(row.metric) ||
        typeof row.error !== 'string' || typeof row.summary !== 'string') throw Error('Отчёт содержит некорректную строку.');
    seen.add(ip);
    return {ip,state:normalizeState(row.state),ms:row.ms,metric:row.metric,error:row.error.slice(0,150),
      summary:row.summary.slice(0,400),details:typeof row.details === 'string' ? row.details.slice(0,800) : ''};
  });
  const source = {kind:'probe',country,label:label.trim()};
  const method = payload.method ?? 'tcp-icmp';
  if (!['tcp-icmp','route','dpi'].includes(method) || (method === 'dpi' && port !== 443)) {
    throw Error('Некорректный способ проверки.');
  }
  startRun({date,port,source,rows:normalized,method,trace:payload.trace === true,
    prefix:typeof payload.prefix === 'string' ? payload.prefix : '',
    reference:typeof payload.reference === 'string' ? payload.reference : ''});
  reportMessage('Импортировано адресов: ' + normalized.length + '.');
  render();
}

function summarizeNodes(ip, nodes) {
  const primary = nodes[0];
  const answered = nodes.filter(node => replyStates.has(node.state)).length;
  return {ip,state:primary.state,ms:primary.ms,metric:primary.metric,error:primary.error,
    summary:primary.summary + ' Узлов с прямым ответом — ' + answered + ' из ' + nodes.length + '.',
    details:primary.details ?? '',nodes};
}

async function runSSH(job) {
  if (busy) return;
  busy = true;
  cancelRequested = false;
  activeController = new AbortController();
  const live = new Map();
  const settings = {port:job.port,trace:job.trace ?? false,method:job.method,
    prefix:job.prefix,reference:job.reference};
  let combined = null;
  let paint = null;
  render();
  reportMessage('Запускаем проверку · ' + job.ips.length + ' IP');

  function showProgress() {
    paint = null;
    refreshCombined();
    reportMessage([...live.values()].map(({run, count, error}) =>
      run.source.label + ' — ' + count + '/' + job.ips.length + (error ? ' · ' + error : '')).join(' · '));
    render();
  }

  function refreshCombined() {
    if (!combined) return;
    const nodeRuns = Array.from(live.values(), entry => entry.run);
    combined.rows = job.ips.map((ip,index) => summarizeNodes(ip,nodeRuns.map(run => ({
      id:run.source.node,
      label:run.source.label,
      ...run.rows[index],
    }))));
  }

  function updateRow(entry, row) {
    const index = entry.positions.get(row.ip);
    if (index === undefined) return;
    if (entry.run.rows[index].state === waiting) entry.count++;
    entry.run.rows[index] = {...row, state:normalizeState(row.state)};
  }

  function receive(event) {
    if (event.type === 'start') {
      const run = {date:new Date().toISOString(),...settings,
        source:{kind:'ssh',country:event.country,local:event.local,label:event.label,node:event.id},
        rows:job.ips.map(ip => ({ip,state:waiting,ms:null,metric:'',error:'',summary:'Ожидает проверки.'}))};
      const positions = new Map(job.ips.map((ip,index) => [ip,index]));
      if (!live.size) {
        if (job.node === 'both') {
          combined = {date:run.date,...settings,
            source:{kind:'ssh',label:'Все узлы',node:'both'},rows:[]};
        }
        startRun(combined || run);
      }
      live.set(event.id,{run, positions, count:0});
    } else {
      const entry = live.get(event.id);
      if (event.type === 'row') updateRow(entry,event.row);
      if (event.type === 'finish') {
        for (const row of event.report?.rows ?? []) updateRow(entry,row);
        entry.error = event.error;
        entry.finished = true;
      }
    }
    if (paint === null) paint = setTimeout(showProgress,100);
  }

  try {
    const response = await fetch('/api/probes', {
      method:'POST', headers:{'Content-Type':'application/json',Accept:'application/x-ndjson'},
      body:JSON.stringify(job),signal:activeController.signal,
    });
    if (!response.ok) throw Error((await response.json()).error);
    if (!response.headers.get('Content-Type')?.startsWith('application/x-ndjson')) {
      for (const result of (await response.json()).results) {
        receive({...result,type:'start'});
        receive({...result,type:'finish'});
      }
    } else {
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = '';
      try {
        for (;;) {
          const {value,done} = await reader.read();
          if (done) break;
          const lines = (buffer + value).split('\n');
          buffer = lines.pop();
          for (const line of lines) receive(JSON.parse(line));
        }
      } finally {
        await reader.cancel();
      }
      if (buffer || !live.size || [...live.values()].some(entry => !entry.finished)) {
        throw Error('Поток результатов прервался.');
      }
    }
  } catch (error) {
    if (!cancelRequested) reportMessage('Не удалось выполнить проверку. ' + error.message);
  } finally {
    clearTimeout(paint);
    activeController = null;
    busy = false;
    for (const entry of live.values()) {
      entry.run.rows = entry.run.rows.map(row => row.state === waiting
        ? {...row,state:unknown,error:cancelRequested ? 'Проверка отменена' : entry.error || 'Проверка прервана',
            summary:'Результат не получен.'}
        : row);
    }
    refreshCombined();
    if (cancelRequested) {
      reportMessage('Проверка отменена. Полученные результаты показаны в таблице.');
      render();
    } else if (live.size && [...live.values()].every(entry => entry.finished)) showProgress();
    else render();
  }
}

function cancelCheck() {
  if (!busy) return;
  cancelRequested = true;
  activeController?.abort();
  $('cancel').disabled = true;
  if (checkingIP !== null) {
    $('cancelCheck').disabled = true;
    $('checkProgress').textContent = 'Отмена проверки…';
  } else reportMessage('Отмена проверки…');
}
$('cancel').addEventListener('click',cancelCheck);
$('cancelCheck').addEventListener('click',cancelCheck);

$('ips').addEventListener('input',readList);
const modes = {
  browser:['HTTPS из браузера','Запрос идёт из вашей сети. Сертификат для домена, перенаправление или ограничения браузера могут помешать проверке по IP.'],
  ssh:['TCP и ICMP','Узел проверяет TCP-порт и отправляет ping. Отказ TCP или ответ ICMP показывает отклик, но не подтверждает доступность сервиса.'],
  route:['Трассировка TCP','Показывает, кто ответил по пути к IP. Чтобы проверить сеть хостера, добавьте её префикс и при необходимости тестовый IP.'],
  dpi:['ТСПУ · свои узлы','Узел проверяет TCP/443 и ICMP. Если прямого ответа нет, он проверяет маршрут. Для оценки фильтрации нужен калибратор DPI на узле.'],
};
function showModeOptions() {
  const mode = $('mode').value;
  $('modeTitle').textContent = modes[mode][0];
  $('modeHint').textContent = modes[mode][1];
  $('nodeLabel').hidden = mode === 'browser';
  $('traceOptions').hidden = mode !== 'ssh';
  $('routeOptions').hidden = mode !== 'route';
  $('port').disabled = mode === 'dpi';
  if (mode === 'dpi') $('port').value = '443';
}
$('mode').addEventListener('change',showModeOptions);
showModeOptions();
function applyNodes({nodes,defaultMode,editable}) {
  const previous = $('node').value;
  const wasSingle = $('node').options.length === 1;
  const mode = $('mode').value;
  $('manageNodes').hidden = false;
  $('manageNodes').dataset.readOnly = String(!editable);
  $('addFirstNode').hidden = !editable || nodes.length > 0;
  $('nodeHint').textContent = nodes.length ? '' : editable
    ? 'Добавьте свой Linux-узел для TCP, ICMP и трассировки.' : 'Нет включённых узлов.';
  $('node').replaceChildren();
  $('mode').replaceChildren(new Option(modes.browser[0], 'browser'));
  if (nodes.length) {
    if (nodes.length > 1) $('node').append(new Option('Все узлы','both'));
    $('node').append(...nodes.map(node => new Option(node.label,node.id)));
    if (!wasSingle && nodes.some(node => node.id === previous)) $('node').value = previous;
    for (const id of ['ssh','route','dpi']) $('mode').append(new Option(modes[id][0],id));
    $('mode').value = previous || busy ? mode : defaultMode || 'ssh';
  }
  showModeOptions();
}
setupNodes(applyNodes);
fetch('/api/probes', {cache:'no-store'}).then(async response => {
  if (response.status === 404) return;
  if (!response.ok) throw Error();
  applyNodes(await response.json());
}).catch(() => { $('nodeHint').textContent = 'Список узлов недоступен. Проверьте локальный сервер.'; });
fetch('/api/cheburcheck', {cache:'no-store'}).then(async response => {
  if (response.status === 404) return;
  if (!response.ok) throw Error();
  const {scanners} = await response.json();
  scannersReady = scanners === true;
  cheburcheckReady = true;
  $('cheburcheckInfo').hidden = false;
  $('cheburcheckHint').textContent = scannersReady
    ? 'Кнопка «Проверить» отправит один IP из таблицы в сервис. Перед запуском сканеров потребуется подтверждение.'
    : 'Кнопка «Сверить списки» отправит один IP из таблицы в сервис. Для сканеров укажите свой API-токен в config.json.';
  render();
}).catch(() => {
  $('cheburcheckInfo').hidden = false;
  $('cheburcheckHint').textContent = 'Не удалось получить настройки CheburCheck.';
});
$('upload').addEventListener('click',() => $('txt').click());
$('import').addEventListener('click',() => $('report').click());
$('txt').addEventListener('change',async event => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  try {
    if (file.size > 2000000) throw Error('Размер файла превышает 2 МБ.');
    $('ips').value = await file.text();
    readList();
    reportMessage('Список загружен.');
  } catch (error) { reportMessage(error.message); }
});
$('report').addEventListener('change',async event => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  try {
    if (busy) throw Error('Дождитесь завершения текущего запуска.');
    if (file.size > 4000000) throw Error('Размер отчёта превышает 4 МБ.');
    const payload = JSON.parse(await file.text());
    if (busy) throw Error('Дождитесь завершения текущего запуска.');
    importReport(payload);
  } catch (error) { reportMessage('Импорт не удался. ' + error.message); }
});
$('form').addEventListener('submit',event => {
  event.preventDefault();
  try {
    const mode = $('mode').value;
    if (['ssh', 'route', 'dpi'].includes(mode)) void runSSH({...readJob(),node:$('node').value});
    else void runBrowser(readJob());
  }
  catch (error) { reportMessage(error.message); }
});
$('job').addEventListener('click',() => {
  try { saveJob(readJob()); reportMessage('Задание сохранено.'); }
  catch (error) { reportMessage(error.message); }
});
$('repeat').addEventListener('click',() => {
  const run = currentRun;
  if (run) repeat(run,run.rows.map(row => row.ip));
});
const clearDialog = $('clearDialog');
$('clearResults').addEventListener('click',() => {
  clearDialog.returnValue = '';
  clearDialog.showModal();
});
clearDialog.addEventListener('close',() => {
  if (clearDialog.returnValue !== 'clear' || busy) return;
  startRun(null);
  reportMessage('Результаты очищены.');
  render();
  $('ips').focus();
});
$('filter').addEventListener('change',render);
$('search').addEventListener('input',render);
for (const button of document.querySelectorAll('[data-sort]')) {
  button.addEventListener('click',() => {
    const key = button.dataset.sort;
    ascending = key === sortKey ? !ascending : true;
    sortKey = key;
    for (const th of button.closest('tr').cells) th.removeAttribute('aria-sort');
    button.closest('th').setAttribute('aria-sort',ascending ? 'ascending' : 'descending');
    render();
  });
}

$('export').addEventListener('change',event => {
  const format = event.target.value;
  event.target.value = '';
  const run = currentRun;
  if (!run || !format) return;
  const rows = displayed;
  if (format === 'json') {
    download('ip-results.json',JSON.stringify({...run,rows},null,2),'application/json');
    return;
  }
  function csv(value) {
    const raw = String(value ?? '');
    const safe = /^[\s]*[=+@-]|^[\t\r\n]/.test(raw) ? "'" + raw : raw;
    return '"' + safe.replaceAll('"','""') + '"';
  }
  const header = ['IP','Статус','Источник','Порт','Задержка, мс','Показатель','Ошибка','Вывод','Подробности','Дата'];
  const records = rows.map(row => [row.ip,row.state,sourceName(run),run.port,row.ms,row.metric,row.error,row.summary,row.details,run.date]);
  if (run.source.node === 'both') {
    header.push('Статусы узлов');
    records.forEach((record,index) => record.push(rows[index].nodes.map(node => node.label + ': ' + node.state).join(' · ')));
  }
  if (rows.some(row => row.cheburcheck)) {
    header.push('CheburCheck', 'Списки и ответы сканеров', 'Вердикты сканеров', 'Ошибка CheburCheck');
    records.forEach((record,index) => {
      const result = rows[index].cheburcheck;
      record.push(result?.availability, result?.summary, result?.details, result?.error);
    });
  }
  download('ip-results.csv','\ufeff' + [header,...records].map(record => record.map(csv).join(';')).join('\r\n'),'text/csv;charset=utf-8');
});

readList();
render();
