import {randomUUID} from 'node:crypto';
import {rename, unlink, writeFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {dirname, basename} from 'node:path';
import {configFile, parseConfig, readSettings, validKeyName} from './config.mjs';
import {checkConnection} from './node-connection.mjs';

export function canManage(address, adminIp, localAddress) {
  const ip = address?.replace(/^::ffff:/, '');
  return ip === '127.0.0.1' || ip === '::1' || Boolean(ip && (ip === adminIp || ip === localAddress));
}

function changeNode(nodes, current, action, id, fields) {
  const index = nodes.findIndex(node => node.id === id);
  const existing = nodes[index];
  if (!existing && (action !== 'save' || id !== null)) throw Error('Узел не найден. Обновите список.');
  if (action === 'remove') {
    nodes.splice(index, 1);
    return;
  }
  if (action === 'first') {
    nodes.unshift(...nodes.splice(index, 1));
    return;
  }
  if (action === 'toggle') {
    nodes[index] = {...existing, enabled:existing.enabled === false};
    return;
  }
  if (action !== 'save' || !fields || typeof fields !== 'object' ||
      typeof fields.label !== 'string' || typeof fields.country !== 'string' ||
      typeof fields.local !== 'boolean') throw Error('Проверьте параметры узла.');
  const node = existing ? {...existing} : {id:randomUUID()};
  if (existing && current[index].local !== fields.local) throw Error('Тип существующего узла изменить нельзя.');
  node.label = fields.label.trim();
  node.country = fields.country.trim().toUpperCase() || 'XX';
  if (!existing && fields.local) node.local = true;
  if (!fields.local) {
    if (typeof fields.host !== 'string') throw Error('Укажите SSH-адрес.');
    node.host = fields.host.trim();
    if (fields.sshPort == null) delete node.sshPort;
    else node.sshPort = fields.sshPort;
    // The browser may select a key by filename, never read it or supply its contents.
    if (fields.keyName || fields.keySource === 'project') {
      if (!validKeyName(fields.keyName)) throw Error('Выберите файл закрытого ключа без пути и пробелов.');
      node.key = (fields.keySource === 'project' ? 'keys/' : '~/.ssh/') + fields.keyName;
    } else if (fields.resetKey === true) delete node.key;
  }
  if (existing) nodes[index] = node;
  else nodes.push(node);
}

function canCheck(node) {
  return node.local || (!node.forcedCommand && !node.plinkHostKey);
}

export function createNodeManager(initial, file = fileURLToPath(configFile), env = process.env, check = checkConnection) {
  let settings = initial;
  const directory = dirname(file);
  let parsed = parseConfig(settings, env, directory);
  let revision = randomUUID();
  let writing = false;

  function active() {
    return parsed.nodes.filter(node => node.enabled !== false);
  }

  function view(message) {
    return {status:200, data:{revision, message, defaultMode:parsed.defaultMode, nodes:parsed.nodes.map(node => ({
      id:node.id, label:node.label, country:node.country, enabled:node.enabled !== false,
      local:node.local, host:node.local ? undefined : node.host, sshPort:node.sshPort,
      canCheck:canCheck(node), projectKey:node.projectKey ? basename(node.key) : undefined,
      hasKey:Boolean(node.key), managedKey:Boolean(node.plinkHostKey ||
        (node.id === 'vps' && env.IP_OBSERVER_VPS_KEY) || (node.id === 'vps2' && env.IP_OBSERVER_VPS2_KEY)),
    }))}};
  }

  async function handle(input) {
    if (input?.action === 'list') return view();
    if (writing || input?.revision !== revision) {
      return {status:409,data:{error:'Список изменился. Откройте «Узлы» заново.'}};
    }
    const next = {...settings, nodes:[...(settings.nodes || [])]};
    writing = true;
    const temp = file + '.tmp-' + randomUUID();
    try {
      let validated, message;
      try {
        const previous = parsed.nodes.find(node => node.id === input.id);
        if (input.action === 'test') {
          if (!previous || !canCheck(previous)) throw Error('Для этого узла используйте обычную проверку IP.');
          return view(await check(previous));
        }
        changeNode(next.nodes, parsed.nodes, input.action, input.id, input.fields);
        validated = parseConfig(next, env, directory);
        if (input.action === 'save') {
          const node = previous ? validated.nodes.find(node => node.id === input.id) : validated.nodes.at(-1);
          const changed = !previous || ['host','sshPort','key'].some(field => node[field] !== previous[field]);
          if (changed && canCheck(node)) message = await check(node);
        }
      } catch (error) {
        return {status:400,data:{error:error.message}};
      }
      if (JSON.stringify(await readSettings(file)) !== JSON.stringify(settings)) {
        return {status:409,data:{error:'Файл настроек изменился на диске. Перезапустите приложение.'}};
      }
      await writeFile(temp, JSON.stringify(next, null, 2) + '\n', {mode:0o600, flag:'wx'});
      await rename(temp, file);
      settings = next;
      parsed = validated;
      revision = randomUUID();
      return view(message);
    } catch {
      await unlink(temp).catch(error => {
        if (error.code !== 'ENOENT') console.warn('Не удалось удалить временный файл настроек.');
      });
      return {status:500,data:{error:'Проверьте config.json и право записи в каталог проекта.'}};
    } finally {
      writing = false;
    }
  }

  return {active, handle, get defaultMode() { return active().length ? parsed.defaultMode : 'browser'; }};
}
