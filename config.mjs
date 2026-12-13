import {readFile} from 'node:fs/promises';
import {homedir} from 'node:os';
import {dirname, join} from 'node:path';
import {isIP} from 'node:net';
import {fileURLToPath} from 'node:url';

function invalid(message) {
  throw new Error('config.json — ' + message);
}

function checkFields(value, fields, section) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) invalid(section + ' должен быть объектом.');
  if (Object.keys(value).some(key => !fields.includes(key))) {
    invalid('Неизвестный параметр в разделе «' + section + '». Проверьте названия полей.');
  }
}

function filePath(value, field) {
  if (value === undefined) return;
  if (typeof value !== 'string' || !value.trim() || /[\r\n\0]/.test(value)) invalid('Проверьте путь ' + field + '.');
  return value.startsWith('~/') ? join(homedir(), value.slice(2)) : value;
}

export const configFile = new URL('./config.json', import.meta.url);
export const projectDir = dirname(fileURLToPath(configFile));

export function validKeyName(name) {
  return typeof name === 'string' && /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$/.test(name) &&
    !/(\.pub|\.ppk|\.txt|\.md|\.json|\.bak|\.log|\.)$|^(known_hosts.*|authorized_keys|config)$/i.test(name);
}

export async function readSettings(file = configFile) {
  try {
    return JSON.parse((await readFile(file, 'utf8')).replace(/^\uFEFF/, ''));
  } catch (error) {
    // JSON parser diagnostics may include the API token.
    if (error instanceof SyntaxError) invalid('Ошибка JSON. Проверьте запятые, скобки и двойные кавычки.');
    if (error.code === 'ENOENT') return {};
    throw error;
  }
}

export async function loadConfig(file = configFile, env = process.env) {
  return parseConfig(await readSettings(file), env, dirname(file instanceof URL ? fileURLToPath(file) : file));
}

export function parseConfig(settings, env = process.env, directory = projectDir) {
  checkFields(settings, ['host', 'port', 'nodes', 'cheburcheckApiToken', 'defaultMode', 'adminIp'], 'Файл');
  if (settings.adminIp !== undefined && !isIP(settings.adminIp)) invalid('Укажите один IP в adminIp.');
  const host = env.IP_OBSERVER_HOST ?? settings.host ?? '127.0.0.1';
  const port = env.IP_OBSERVER_PORT === undefined ? settings.port ?? 8080 : Number(env.IP_OBSERVER_PORT);
  const token = env.CHEBURCHECK_API_TOKEN ?? settings.cheburcheckApiToken ?? '';
  const defaultMode = settings.defaultMode ?? 'ssh';
  if (typeof host !== 'string' || !(isIP(host) || /^[a-z0-9][a-z0-9.-]*$/i.test(host))) invalid('Проверьте host.');
  if (!Number.isInteger(port) || port < 1 || port > 65535) invalid('Укажите port от 1 до 65535.');
  if (typeof token !== 'string' || /\s/.test(token.trim())) invalid('Укажите только токен CheburCheck без Bearer.');
  if (!['ssh','route','dpi','browser'].includes(defaultMode)) invalid('Проверьте defaultMode.');
  const ids = new Set();
  const entries = settings.nodes ?? [];
  if (!Array.isArray(entries)) invalid('nodes должен быть массивом.');
  const nodes = entries.map((node, index) => {
    const section = 'nodes[' + index + ']';
    checkFields(node, ['id','label','country','host','local','key','knownHosts','forcedCommand','plinkHostKey','sshPort','enabled'], section);
    const {id, label = id, country = 'XX'} = node;
    if (typeof id !== 'string' || !/^[a-z0-9_-]{1,40}$/i.test(id) || id === 'both' || ids.has(id)) {
      invalid(section + ' — нужен уникальный id из латинских букв, цифр, - или _. Значение both занято.');
    }
    ids.add(id);
    if (typeof label !== 'string' || !label.trim() || label.length > 80 || /[\r\n\0]/.test(label)) {
      invalid(section + ' — укажите label длиной от 1 до 80 символов.');
    }
    if (typeof country !== 'string' || !/^[A-Z]{2}$/.test(country)) invalid(section + ' — проверьте двухбуквенный код country.');
    for (const field of ['local','forcedCommand','enabled']) {
      if (node[field] !== undefined && typeof node[field] !== 'boolean') invalid(section + ' — ' + field + ' принимает true или false.');
    }
    if (node.local && node.host !== undefined) invalid(section + ' — выберите local или host.');
    if (!node.local && (typeof node.host !== 'string' || node.host.length > 320 ||
        !/^(?:[\w.][\w.-]*@)?[\w.:][\w.:-]*$/.test(node.host) ||
        (node.host.includes(':') && isIP(node.host.split('@').at(-1)) !== 6))) {
      invalid(section + ' — укажите SSH-адрес user@host, псевдоним SSH или local: true.');
    }
    if (node.sshPort !== undefined && (!Number.isInteger(node.sshPort) || node.sshPort < 1 || node.sshPort > 65535)) {
      invalid(section + ' — порт SSH должен быть от 1 до 65535.');
    }
    if (node.plinkHostKey !== undefined && (typeof node.plinkHostKey !== 'string' || !/^SHA256:[\w+/=]+$/.test(node.plinkHostKey))) {
      invalid(section + ' — проверьте plinkHostKey.');
    }
    // Keep the environment overrides of existing installations.
    const local = node.local || (id === 'home' && env.IP_OBSERVER_HOME_LOCAL === '1');
    const key = filePath((id === 'vps' && env.IP_OBSERVER_VPS_KEY) || (id === 'vps2' && env.IP_OBSERVER_VPS2_KEY) || node.key, 'key');
    const projectKey = key?.startsWith('keys/');
    if (projectKey && !validKeyName(key.slice(5))) invalid(section + ' — проверьте имя файла в keys/.');
    const legacyHosts = id === 'vps' && env.IP_OBSERVER_VPS_KNOWN_HOSTS;
    return {...node, label:label.trim(), country, local, projectKey, key:projectKey ? join(directory, key) : key,
      knownHosts:filePath(legacyHosts || node.knownHosts, 'knownHosts'),
      forcedCommand:Boolean(node.forcedCommand || legacyHosts)};
  });
  return {host, port, token:token.trim(), nodes, defaultMode:nodes.length ? defaultMode : 'browser'};
}
