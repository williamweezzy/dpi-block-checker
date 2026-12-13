import {execFile} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {BlockList, isIP, createServer} from 'node:net';
import {publicIP} from './web/ip.js';
import {fileURLToPath} from 'node:url';
import {createInterface} from 'node:readline';

const probePath = fileURLToPath(new URL('./web/probe.py', import.meta.url));
const source = await readFile(probePath, 'utf8');
const remote = 'timeout 2100 python3 -X utf8 -';
const homePassword = process.env.IP_OBSERVER_HOME_PASSWORD;
delete process.env.IP_OBSERVER_HOME_PASSWORD;

function compareControlledRoutes(results) {
  const reports = results.filter(result => result.report);
  const reachable = new Map();
  const suspected = new Map();
  for (const {label, report} of reports) {
    for (const row of report.rows) {
      if (row.state === 'TCP доступен') reachable.set(row.ip, label);
      if (row.state === 'Вероятная блокировка ТСПУ' && !row.silent_with_control) suspected.set(row.ip, label);
    }
  }
  for (const {report} of reports) {
    for (const row of report.rows) {
      if (!row.silent_with_control || row.state !== 'Не определено' || !reachable.has(row.ip)) continue;
      row.details += ' TCP/443 доступен с узла «' + reachable.get(row.ip) + '».';
      if (suspected.has(row.ip)) {
        row.state = 'Вероятная блокировка ТСПУ';
        row.details += ' Косвенная оценка по совпадению с узлом «' + suspected.get(row.ip) +
          '», измерившим границу DPI. Возможны различия маршрутов.';
      }
    }
  }
}

function run(command, args, script, signal, onRow) {
  return new Promise((resolve, reject) => {
    let report;
    let invalid = false;
    const child = execFile(command, args, {
      windowsHide:true, timeout:2110000, maxBuffer:4_000_000, signal,
    }, (error, stdout, stderr) => {
      if (!error) {
        if (report && !invalid) resolve(report);
        else reject(Error('Узел вернул некорректный отчёт.'));
      } else if (stderr.includes('Only public unicast IP addresses are accepted')) {
        reject(Error('Узел принимает только публичные unicast IP-адреса.'));
      } else {
        reject(Error('Не удалось запустить проверку. Проверьте доступ к узлу и наличие Python 3.10+.'));
      }
    });
    createInterface({input:child.stdout}).on('line', line => {
      try {
        const event = JSON.parse(line);
        if (event.row) onRow(event.row);
        else if (event.schema === 'ip-observatory-probe-v1') report = event;
        else invalid = true;
      } catch {
        invalid = true;
      }
    });
    child.stdin.on('error', () => {});
    child.stdin.end(script, 'utf8');
  });
}

async function homeWithPassword(node, script, signal, onRow) {
  const pipe = '\\\\.\\pipe\\ip-observatory-' + randomUUID();
  const server = createServer(socket => {
    server.close();
    socket.end(homePassword + '\n');
  });
  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(pipe, resolve);
    });
    return await run('plink', [
      '-batch', '-ssh', '-T', '-hostkey', node.plinkHostKey,
      '-pwfile', pipe, ...(node.sshPort ? ['-P', String(node.sshPort)] : []), node.host, remote,
    ], script, signal, onRow);
  } finally {
    if (server.listening) server.close();
  }
}

export async function runProbes(job, signal, emit, nodes) {
  if (!nodes.length) return {status:503, error:'Добавьте или включите узел в разделе «Узлы».'};
  const {ips, port, node = 'both', trace = false, method = 'tcp-icmp', prefix = '', reference = ''} = job ?? {};
  if (!Array.isArray(ips) || ips.length < 1 || ips.length > 1000 ||
      ips.some(ip => !publicIP(ip) || !isIP(ip)) ||
      !Number.isInteger(port) || port < 1 || port > 65535 || typeof trace !== 'boolean' ||
      (node !== 'both' && !nodes.some(item => item.id === node)) || !['dpi', 'route', 'tcp-icmp'].includes(method)) {
    return {status:400, error:'Передайте от 1 до 1000 публичных IP, корректный порт, способ проверки и узел.'};
  }
  if (method === 'dpi' && port !== 443) {
    return {status:400, error:'Режим «ТСПУ» использует TCP/443.'};
  }
  if (prefix !== '' || reference !== '') {
    const parts = typeof prefix === 'string' && prefix.length <= 49
      ? /^([a-f0-9:.]+)\/(\d{1,3})$/i.exec(prefix) : null;
    const version = parts ? isIP(parts[1]) : 0;
    const length = parts ? Number(parts[2]) : 0;
    if (method !== 'route' || !version || length < 1 || length > (version === 4 ? 32 : 128)) {
      return {status:400, error:'Укажите префикс сети хостера в формате CIDR.'};
    }
    if (reference !== '') {
      const family = version === 4 ? 'ipv4' : 'ipv6';
      const range = new BlockList();
      range.addSubnet(parts[1], length, family);
      if (!publicIP(reference) || isIP(reference) !== version ||
          !range.check(reference, family)) {
        return {status:400, error:'Тестовый IP должен входить в указанный префикс.'};
      }
    }
  }
  const task = JSON.stringify({ips, port, trace, method, prefix, reference, stream:Boolean(emit)});
  const data = Buffer.from(task).toString('base64');
  const chosen = nodes.filter(item => node === 'both' || item.id === node);
  const compare = node === 'both' && method === 'dpi';
  const results = await Promise.all(chosen.map(async item => {
    const nodeInfo = {id:item.id, label:item.label, country:item.country, local:item.local};
    emit?.({type:'start', ...nodeInfo});
    const onRow = row => emit?.({type:'row', ...nodeInfo, row});
    const script = 'import base64\n' +
      'scope = {"__name__": "ip_probe"}\n' +
      'exec(compile(base64.b64decode("' + Buffer.from(source).toString('base64') + '"), "probe.py", "exec"), scope)\n' +
      'import json\n' +
      'print(json.dumps(scope["make_report"](json.loads(base64.b64decode("' + data + '")), ' +
      JSON.stringify(item.country) + ', ' + JSON.stringify(item.label) + ')))\n';
    try {
      const options = ['-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
        '-o', 'ConnectTimeout=8', '-o', 'ServerAliveInterval=20', '-o', 'ServerAliveCountMax=2'];
      if (item.sshPort) options.push('-p', String(item.sshPort));
      if (item.key) options.push('-o', 'IdentitiesOnly=yes', '-i', item.key);
      if (item.knownHosts) options.push('-o', 'UserKnownHostsFile="' + item.knownHosts.replaceAll('\\', '/') + '"');
      let report;
      if (item.local) {
        report = await run('python3', ['-X', 'utf8', probePath, '-', item.country, item.label],
          task, signal, onRow);
      } else if (item.forcedCommand) {
        report = await run('ssh', [...options, item.host], task, signal, onRow);
        report.label = item.label;
        report.country = item.country;
      } else if (item.id === 'home' && homePassword && item.plinkHostKey) {
        report = await homeWithPassword(item, script, signal, onRow);
      } else {
        report = await run('ssh', [...options, item.host, remote], script, signal, onRow);
      }
      const result = {...nodeInfo, report};
      if (!compare) emit?.({type:'finish', ...result});
      return result;
    } catch (error) {
      const result = {...nodeInfo, error:error.message};
      if (!compare) emit?.({type:'finish', ...result});
      return result;
    }
  }));
  if (compare) {
    compareControlledRoutes(results);
    for (const result of results) emit?.({type:'finish', ...result});
  }
  return {status:200, results};
}
