const $ = id => document.getElementById(id);

export function setupNodes(onChange) {
  const dialog = $('nodeDialog');
  const form = $('nodeForm');
  const message = $('nodeMessage');
  let revision, editing, pending = false;

  function updateFields() {
    const local = $('nodeType').value === 'local';
    $('localHelp').hidden = !local;
    $('sshFields').disabled = $('sshFields').hidden = local;
    $('nodeKey').disabled = $('resetKey').checked || Boolean(editing?.managedKey);
  }

  function edit(node) {
    editing = node;
    form.reset();
    $('nodeOverview').hidden = true;
    form.hidden = false;
    message.textContent = '';
    $('nodesTitle').textContent = node ? 'Настройки узла' : 'Новый узел';
    $('nodeName').value = node?.label ?? '';
    $('nodeCountry').value = node && node.country !== 'XX' ? node.country : '';
    $('nodeType').value = node?.local ? 'local' : 'ssh';
    $('nodeType').disabled = Boolean(node);
    $('nodeHost').value = node?.host ?? '';
    $('nodePort').value = node?.sshPort ?? '';
    $('resetKeyLabel').hidden = !node?.hasKey || node.managedKey;
    $('nodeKey').placeholder = node?.hasKey ? 'Оставить текущий' : 'По умолчанию';
    $('keyHelp').textContent = node?.managedKey ? 'Способ входа задан на сервере.' :
      'Укажите только имя файла, например id_ed25519. Не вставляйте ключ или пароль. Пустые поля оставляют текущие настройки SSH.';
    updateFields();
    $('nodeName').focus();
  }

  function list(nodes) {
    editing = null;
    form.hidden = true;
    $('nodeOverview').hidden = false;
    $('nodesTitle').textContent = 'Узлы';
    const primary = nodes.find(node => node.enabled);
    $('nodeIntro').textContent = !nodes.length ? 'Добавьте Linux-сервер для проверок из его сети.' :
      primary ? 'При проверке со всех узлов основной узел задаёт статус и время в таблице.' :
        'Все узлы выключены. Включите узел для проверки из его сети.';
    $('nodeList').replaceChildren();
    for (const node of nodes) {
      const row = document.createElement('article');
      const name = document.createElement('h3');
      name.textContent = node.label;
      const info = document.createElement('p');
      info.textContent = [node.local ? 'Локально' : node.host + (node.sshPort ? ' · порт ' + node.sshPort : ''),
        node.country !== 'XX' && node.country, node === primary && 'Основной', !node.enabled && 'Выключен'].filter(Boolean).join(' · ');
      const controls = document.createElement('div');
      controls.className = 'controls';
      function button(title, handler) {
        const button = document.createElement('button');
        button.textContent = title;
        button.setAttribute('aria-label', title + ' · ' + node.label);
        button.addEventListener('click', handler);
        controls.append(button);
      }
      button('Настроить', () => edit(node));
      button(node.enabled ? 'Выключить' : 'Включить', () => request('toggle',node.id));
      if (node.enabled && node !== primary) button('Сделать основным', () => request('first',node.id));
      button('Удалить', () => {
        if (window.confirm('Удалить узел «' + node.label + '» из настроек? Файлы на сервере и ключи SSH сохранятся.')) {
          void request('remove',node.id);
        }
      });
      row.append(name, info, controls);
      $('nodeList').append(row);
    }
  }

  async function request(action, id = null, fields, create = false) {
    if (pending) return;
    pending = true;
    dialog.setAttribute('aria-busy','true');
    $('nodeOverview').inert = form.inert = true;
    message.textContent = action === 'list' ? 'Загрузка…' : 'Сохранение…';
    try {
      const response = await fetch('/api/nodes', {
        method:'POST', headers:{'Content-Type':'application/json'}, cache:'no-store',
        body:JSON.stringify({action,id,fields,revision}), signal:AbortSignal.timeout(10000),
      });
      const result = await response.json();
      if (!response.ok) {
        message.textContent = result.error || 'Не удалось сохранить узел.';
        return;
      }
      revision = result.revision;
      list(result.nodes);
      onChange({nodes:result.nodes.filter(node => node.enabled),defaultMode:result.defaultMode,editable:true});
      message.textContent = action === 'list' ? '' : 'Настройки сохранены.';
      if (create) edit(null);
    } catch {
      message.textContent = 'Сервер не ответил. Откройте список заново и проверьте настройки.';
    } finally {
      pending = false;
      dialog.removeAttribute('aria-busy');
      $('nodeOverview').inert = form.inert = false;
      if (dialog.open) (form.hidden ? $('newNode') : $('nodeName')).focus();
    }
  }

  function open(create) {
    if (pending) return;
    $('nodeOverview').hidden = form.hidden = true;
    $('nodesTitle').textContent = 'Узлы';
    dialog.showModal();
    void request('list', null, undefined, create);
  }
  $('manageNodes').addEventListener('click', () => open(false));
  $('addFirstNode').addEventListener('click', () => open(true));
  $('closeNodes').addEventListener('click', () => dialog.close());
  $('nodeType').addEventListener('change', updateFields);
  $('resetKey').addEventListener('change', updateFields);
  $('newNode').addEventListener('click', () => edit(null));
  $('cancelNode').addEventListener('click', () => request('list'));
  form.addEventListener('submit', event => {
    event.preventDefault();
    const local = $('nodeType').value === 'local';
    const fields = {label:$('nodeName').value, country:$('nodeCountry').value, local};
    if (!local) Object.assign(fields, {
      host:$('nodeHost').value, sshPort:$('nodePort').valueAsNumber || null,
      keyName:$('nodeKey').disabled ? '' : $('nodeKey').value.trim(), resetKey:$('resetKey').checked,
    });
    void request('save',editing?.id ?? null,fields);
  });
}
