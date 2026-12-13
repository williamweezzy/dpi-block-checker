const $ = id => document.getElementById(id);

export function setupNodes(onChange) {
  const dialog = $('nodeDialog');
  const form = $('nodeForm');
  const message = $('nodeMessage');
  let revision, editing, pending = false;
  const choice = $('keyChoice');
  let keyRequest = 0;

  async function loadKeys() {
    const requestId = ++keyRequest;
    $('refreshKeys').disabled = true;
    try {
      const response = await fetch('/api/nodes', {
        method:'POST', headers:{'Content-Type':'application/json'}, body:'{"action":"keys"}',
        cache:'no-store', signal:AbortSignal.timeout(6000),
      });
      if (requestId !== keyRequest) return;
      if (!response.ok) throw Error();
      const {keys} = await response.json();
      if (requestId !== keyRequest) return;
      const previous = choice.value;
      for (const option of [...choice.options]) if (option.value.startsWith('keys/')) option.remove();
      for (const key of keys) choice.add(new Option('keys/' + key, 'keys/' + key), choice.options.length - 1);
      if (previous.startsWith('keys/') && !keys.includes(previous.slice(5))) {
        choice.add(new Option(previous + ' · файл отсутствует',previous));
      }
      choice.value = previous;
      updateFields();
    } catch {
      if (requestId === keyRequest) message.textContent = 'Не удалось прочитать папку keys/ на сервере сайта.';
    } finally {
      if (requestId === keyRequest) $('refreshKeys').disabled = false;
    }
  }

  function firstLogin() {
    const host = $('nodeHost').value.trim();
    const port = $('nodePort').valueAsNumber;
    const key = choice.value === 'home' ? '~/.ssh/' + $('nodeKey').value.trim() :
      choice.value === 'keep' && editing?.projectKey ? 'keys/' + editing.projectKey :
        choice.value.startsWith('keys/') ? choice.value : '';
    const valid = /^(?:[\w.][\w.-]*@)?[\w.:][\w.:-]*$/.test(host) &&
      (!key || /^(keys\/|~\/\.ssh\/)[\w][\w.-]*$/.test(key)) && $('nodePort').validity.valid;
    $('copyCommand').hidden = !valid;
    $('copyCommand').textContent = 'Скопировать команду';
    $('sshCommand').textContent = valid
      ? 'ssh -o StrictHostKeyChecking=ask' + (port ? ' -p ' + port : '') +
        (key ? ' -o IdentitiesOnly=yes -i ' + key : '') + ' ' + host + ' "python3 --version && command -v timeout"'
      : 'Заполните SSH-адрес в форме, чтобы увидеть команду первого входа.';
  }

  function updateFields() {
    const local = $('nodeType').value === 'local';
    $('localHelp').hidden = !local;
    $('sshFields').disabled = $('sshFields').hidden = local;
    $('customKey').hidden = choice.value !== 'home';
    $('nodeKey').disabled = $('customKey').hidden;
    $('nodeKey').required = !$('customKey').hidden;
    $('keyHelp').textContent = editing?.managedKey ? 'Способ входа задан на сервере.' :
      choice.value === 'home' ? 'Введите только имя файла. Ключ должен быть в ~/.ssh/ пользователя сайта.' :
      'Для своего ключа положите файл в keys/ на сервере сайта и нажмите «Обновить». Закрытый ключ и пароль в форму не вставляйте.';
    const changed = !editing || (!local && (editing.host !== $('nodeHost').value.trim() ||
      (editing.sshPort || null) !== ($('nodePort').valueAsNumber || null) ||
      choice.value === 'home' || choice.value.startsWith('keys/') || (editing.hasKey && choice.value === 'default')));
    const verify = changed && (!editing || editing.canCheck);
    $('saveNode').textContent = !editing ? 'Проверить и добавить' : verify ? 'Проверить и сохранить' : 'Сохранить';
    $('saveHint').textContent = verify
      ? 'Сначала проверим ' + (local ? 'Linux и Python' : 'вход по SSH, Python и timeout') + '. При ошибке настройки не изменятся.'
      : editing?.canCheck ? 'Изменения вступят в силу сразу.' : 'Для этого подключения проверка доступна при запуске задания с IP.';
    firstLogin();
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
    $('sshGuide').open = false;
    $('sshGuide').hidden = Boolean(node && !node.canCheck);
    keyRequest++;
    choice.replaceChildren();
    if (node?.hasKey || node?.managedKey) choice.add(new Option(node.projectKey ? 'Текущий · keys/' + node.projectKey : 'Оставить текущий ключ', 'keep'));
    choice.add(new Option('Использовать настройки SSH','default'));
    choice.add(new Option('Другой файл в ~/.ssh/','home'));
    choice.disabled = $('refreshKeys').hidden = Boolean(node?.managedKey);
    if (!choice.disabled && !node?.local) void loadKeys();
    updateFields();
    $('nodeName').focus();
  }

  function list(nodes, readOnly = false) {
    keyRequest++;
    editing = null;
    form.hidden = true;
    $('nodeOverview').hidden = false;
    $('viewOnly').hidden = !readOnly;
    $('newNode').hidden = readOnly;
    $('nodesTitle').textContent = 'Узлы';
    const primary = nodes.find(node => node.enabled);
    $('nodeIntro').textContent = !nodes.length ? (readOnly ? 'Нет активных узлов.' : 'Добавьте Linux-сервер для проверок из его сети.') :
      primary ? 'При выборе «Все узлы» каждый узел получает своё задание. Счётчики относятся к основному узлу.' :
        'Все узлы выключены. Включите узел для проверки из его сети.';
    $('nodeList').replaceChildren();
    for (const node of nodes) {
      const row = document.createElement('article');
      const name = document.createElement('h3');
      name.textContent = node.label;
      if (readOnly) {
        if (node === primary) name.textContent += ' · Основной';
        row.append(name);
        $('nodeList').append(row);
        continue;
      }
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
      if (node.canCheck) button('Проверить связь', () => request('test',node.id));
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
    message.textContent = action === 'list' ? 'Загрузка…' : ['test','save'].includes(action) ? 'Проверяем настройки…' : 'Сохранение…';
    try {
      const response = await fetch('/api/nodes', {
        method:'POST', headers:{'Content-Type':'application/json'}, cache:'no-store',
        body:JSON.stringify({action,id,fields,revision}), signal:AbortSignal.timeout(25000),
      });
      const result = await response.json();
      if (!response.ok) {
        message.textContent = result.error || 'Не удалось сохранить узел.';
        if (response.status === 400 && !form.hidden && !$('sshGuide').hidden) $('sshGuide').open = true;
        return;
      }
      revision = result.revision;
      list(result.nodes);
      onChange({nodes:result.nodes.filter(node => node.enabled),defaultMode:result.defaultMode,editable:true});
      message.textContent = [result.message, action === 'list' || action === 'test' ? '' : 'Настройки сохранены.'].filter(Boolean).join(' ');
      if (create) edit(null);
    } catch {
      message.textContent = 'Сервер не ответил. Откройте список заново и проверьте настройки.';
    } finally {
      pending = false;
      dialog.removeAttribute('aria-busy');
      $('nodeOverview').inert = form.inert = false;
      if (dialog.open) {
        (form.hidden ? $('newNode') : $('nodeName')).focus({preventScroll:true});
        if (message.textContent) message.scrollIntoView({block:'nearest'});
        else dialog.scrollTop = 0;
      }
    }
  }

  function open(create) {
    if (pending) return;
    $('nodeOverview').hidden = form.hidden = true;
    $('nodesTitle').textContent = 'Узлы';
    dialog.showModal();
    if ($('manageNodes').dataset.readOnly === 'true') {
      message.textContent = '';
      list([...$('node').options].filter(item => item.value !== 'both').map(item => ({label:item.text,enabled:true})),true);
      return;
    }
    void request('list', null, undefined, create);
  }
  $('manageNodes').addEventListener('click', () => open(false));
  $('addFirstNode').addEventListener('click', () => open(true));
  $('closeNodes').addEventListener('click', () => dialog.close());
  form.addEventListener('input',updateFields);
  $('refreshKeys').addEventListener('click',loadKeys);
  $('copyCommand').addEventListener('click', async () => {
    const command = $('sshCommand');
    try {
      await navigator.clipboard.writeText(command.textContent);
      $('copyCommand').textContent = 'Команда скопирована';
    } catch {
      const range = document.createRange();
      range.selectNodeContents(command);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      $('copyCommand').textContent = 'Скопируйте выделенный текст';
    }
  });
  $('newNode').addEventListener('click', () => edit(null));
  $('cancelNode').addEventListener('click', () => request('list'));
  form.addEventListener('submit', event => {
    event.preventDefault();
    const local = $('nodeType').value === 'local';
    const fields = {label:$('nodeName').value, country:$('nodeCountry').value, local};
    if (!local) Object.assign(fields, {
      host:$('nodeHost').value, sshPort:$('nodePort').valueAsNumber || null,
      keySource:choice.value.startsWith('keys/') ? 'project' : choice.value,
      keyName:choice.value.startsWith('keys/') ? choice.value.slice(5) : choice.value === 'home' ? $('nodeKey').value.trim() : '',
      resetKey:choice.value === 'default',
    });
    void request('save',editing?.id ?? null,fields);
  });
}
