import {execFile} from 'node:child_process';
import {access, constants, lstat, mkdir, readdir} from 'node:fs/promises';
import {dirname, join} from 'node:path';
import {validKeyName} from './config.mjs';

export async function listProjectKeys(directory) {
  const folder = join(directory, 'keys');
  await mkdir(folder, {recursive:true, mode:0o700});
  if (!(await lstat(folder)).isDirectory()) throw Error('Проверьте папку keys/.');
  const entries = await readdir(folder, {withFileTypes:true});
  return entries.filter(entry => entry.isFile() && validKeyName(entry.name))
    .map(entry => entry.name).sort();
}

export async function sshOptions(node) {
  const options = ['-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
    '-o', 'ConnectTimeout=8', '-o', 'ServerAliveInterval=20', '-o', 'ServerAliveCountMax=2'];
  if (node.sshPort) options.push('-p', String(node.sshPort));
  if (node.key) {
    if (node.projectKey) {
      let file;
      try {
        const folder = await lstat(dirname(node.key));
        file = await lstat(node.key);
        if (!folder.isDirectory() || !file.isFile()) throw Error();
        await access(node.key, constants.R_OK);
      } catch {
        throw Error('Файл ключа недоступен. Проверьте папку keys/ и права пользователя сайта.');
      }
      if (process.platform !== 'win32' && (file.mode & 0o077)) {
        throw Error('Закройте доступ других пользователей к ключу. На Linux задайте файлу права 600.');
      }
    }
    options.push('-o', 'IdentitiesOnly=yes', '-i', node.key);
  }
  if (node.knownHosts) options.push('-o', 'UserKnownHostsFile="' + node.knownHosts.replaceAll('\\', '/') + '"');
  return options;
}

function failure(error, stderr, local) {
  if (error.code === 'ENOENT') return local ? 'На сервере сайта не найден python3.' : 'На сервере сайта не найден клиент OpenSSH.';
  if (error.killed || /timed out/i.test(stderr)) return 'Истекло время подключения. Проверьте SSH-адрес, порт и доступ к сети.';
  if (/REMOTE HOST IDENTIFICATION HAS CHANGED/i.test(stderr)) return 'Ключ сервера изменился. Уточните отпечаток у владельца узла перед подключением.';
  if (/host key verification failed/i.test(stderr)) return 'Сервер пока не подтверждён. Выполните команду первого входа из инструкции и сверьте отпечаток.';
  if (/load key|identity file|invalid format|bad permissions/i.test(stderr)) return 'Не удалось прочитать закрытый ключ. Проверьте его формат, имя и права доступа.';
  if (/permission denied|authentication failed/i.test(stderr)) return 'SSH отклонил вход. Проверьте имя пользователя, ключ и наличие открытого ключа на узле.';
  if (/connection refused|no route|resolve hostname|network is unreachable/i.test(stderr)) return 'Нет соединения с узлом. Проверьте SSH-адрес и порт.';
  return 'Не удалось запустить проверку. На узле нужны Linux и Python 3.10+' + (local ? '.' : ', для SSH также нужна команда timeout.');
}

// Use the same non-interactive SSH options and Python stdin transport as the probe.
// The check does not contact any target IP or modify the remote host.
export async function checkConnection(node) {
  const program = node.local ? 'python3' : 'ssh';
  const args = node.local ? ['-X', 'utf8', '-'] :
    [...await sshOptions(node), node.host, 'timeout 8 python3 -X utf8 -'];
  const script = [
    'import sys, shutil, json',
    'print(json.dumps({"linux":sys.platform == "linux", "version":list(sys.version_info[:2]),',
    ' "ping":bool(shutil.which("ping")), "trace":bool(shutil.which("traceroute"))}))',
  ].join('\n');
  const output = await new Promise((resolve, reject) => {
    const child = execFile(program, args, {windowsHide:true, timeout:18000, maxBuffer:16384},
      (error, stdout, stderr) => {
        if (error) reject(Error(failure(error, stderr, node.local)));
        else resolve(stdout);
      });
    child.stdin.on('error', () => {}); // The process callback reports an early exit.
    child.stdin.end(script + '\n');
  });
  let result;
  try { result = JSON.parse(output.trim()); }
  catch { throw Error('Узел вернул неожиданный ответ. Проверьте, что SSH разрешает запуск Python.'); }
  if (result?.linux !== true) throw Error('Для узла требуется Linux.');
  const [major, minor] = Array.isArray(result.version) ? result.version : [];
  if (major !== 3 || !Number.isInteger(minor) || minor < 10) throw Error('Обновите Python на узле до версии 3.10 или новее.');
  const missing = [!result.ping && 'ping', !result.trace && 'traceroute'].filter(Boolean);
  return (node.local ? 'Локальный узел доступен' : 'SSH работает') + ', Python 3.' + minor + '.' +
    (missing.length ? ' Для части проверок не хватает утилит — ' + missing.join(', ') + '.' : '');
}
