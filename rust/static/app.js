// Console behaviour, in one file so it can be linted, cached and reviewed.
// Every page gets this; each block exits quietly when its markup is absent.
(() => {
  const root = document.documentElement;

  // Theme toggle: theme.js already applied the saved scheme before paint.
  const toggle = () => {
    const next = root.dataset.theme === 'light' ? 'dark' : 'light';
    root.dataset.theme = next;
    try {
      localStorage.setItem('wg-theme', next);
    } catch (e) {}
  };
  document.querySelectorAll('[data-theme-toggle], #theme').forEach((b) => {
    b.addEventListener('click', toggle);
  });

  // Countdowns ("剩 4 分") on the approval cards.
  const tick = () => {
    document.querySelectorAll('.left[data-exp]').forEach((el) => {
      const left = Number(el.dataset.exp) - Math.floor(Date.now() / 1000);
      if (left <= 0) {
        el.textContent = '已到期';
        el.classList.add('due');
        return;
      }
      el.classList.remove('due');
      el.textContent = left >= 60 ? '剩 ' + Math.floor(left / 60) + ' 分' : '剩 ' + left + ' 秒';
    });
  };
  if (document.querySelector('.left[data-exp]')) {
    tick();
    setInterval(tick, 1000);
  }

  // Approve/deny: a real dialog instead of window.confirm().
  const dlg = document.getElementById('dlg');
  const ok = document.getElementById('dlgok');
  let target = null;
  if (dlg && ok) {
    document.querySelectorAll('[data-act]').forEach((b) => {
      b.addEventListener('click', () => {
        target = b.dataset.href;
        const deny = b.dataset.act === 'deny';
        document.getElementById('dlgtitle').textContent = deny ? '确认拒绝？' : '确认克隆？';
        document.getElementById('dlgtext').textContent = deny
          ? '拒绝「' + b.dataset.name + '」后不能撤销，手机会收到“已拒绝”。'
          : '把「' + b.dataset.name + '」复制一份进集合，原条目不受影响。';
        ok.className = deny ? 'btn danger' : 'btn';
        dlg.showModal();
      });
    });
    const cancel = dlg.querySelector('[data-close]');
    if (cancel) cancel.addEventListener('click', () => dlg.close());
    ok.addEventListener('click', () => {
      if (target) location.href = target;
    });
  }

  // Click-to-copy on .mono values that opt in with data-copy.
  document.addEventListener('click', (ev) => {
    const el = ev.target.closest('[data-copy]');
    if (!el) return;
    const text = el.dataset.copy || el.textContent.trim();
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(text).then(
      () => {
        el.classList.add('copied');
        setTimeout(() => el.classList.remove('copied'), 1200);
      },
      () => {}
    );
  });

  // Toast: dismissable, and it should not stick around forever.
  const toast = document.getElementById('toast');
  if (toast) {
    const x = document.createElement('button');
    x.textContent = '×';
    x.setAttribute('aria-label', '关闭提示');
    x.addEventListener('click', () => toast.remove());
    toast.appendChild(x);
    setTimeout(() => toast.remove(), 4000);
    if (history.replaceState) history.replaceState(null, '', location.pathname);
  }

  // Backup panel: download is a plain link; restore posts the file back with
  // the typed word and reports how many rows were added versus skipped.
  const bkFile = document.getElementById('bkfile');
  const bkWord = document.getElementById('bkword');
  const bkGo = document.getElementById('bkgo');
  const bkMsg = document.getElementById('bkmsg');
  if (bkFile && bkWord && bkGo && bkMsg) {
    let bundle = null;
    const sync = () => {
      bkGo.disabled = !(bundle && bkWord.value.trim() === '恢复');
    };
    bkFile.addEventListener('change', async () => {
      bundle = null;
      bkMsg.textContent = '';
      const f = bkFile.files && bkFile.files[0];
      if (!f) {
        sync();
        return;
      }
      try {
        bundle = JSON.parse(await f.text());
        bkMsg.textContent =
          '读到 ' + f.name + '（' + Math.round(f.size / 1024) + ' KB），确认后才写入。';
      } catch (e) {
        bkMsg.textContent = '这不是备份 JSON：' + e.message;
      }
      sync();
    });
    bkWord.addEventListener('input', sync);
    bkGo.addEventListener('click', async () => {
      if (!bundle) return;
      bkGo.disabled = true;
      bkMsg.textContent = '导入中…';
      try {
        const r = await fetch('/ui/backup/import', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ confirm: bkWord.value.trim(), data: bundle }),
        });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(j.error || 'HTTP ' + r.status);
        const p = j.report || {};
        const row = (k) => (p[k] ? '+' + p[k].added + ' / 跳过 ' + p[k].skipped : '0');
        const kept = (j.report && j.report.refused) || [];
        bkMsg.textContent =
          '已导入：设备 ' + row('devices') + ' 台，审批记录 ' + row('requests') + ' 条，推送订阅 ' + row('push_subs') + ' 条。' +
          (kept.length
            ? '另有 ' + kept.length + ' 条记录这台机器已经不认（旧版本写入或写坏的行），无法带回；完整历史留在备份文件里。'
            : '');
        bkWord.value = '';
        bundle = null;
        bkFile.value = '';
      } catch (e) {
        bkMsg.textContent = '失败：' + e.message;
      }
      sync();
    });
  }

  // Rotation panel: same confirm-word pattern as restore, and the token is
// shown once — copy it into the MCP client before leaving the page.
(() => {
  const wrap = document.getElementById('rotatewrap');
  if (!wrap) return;
  const word = document.getElementById('rtword');
  const go = document.getElementById('rtgo');
  const msg = document.getElementById('rtmsg');
  const radios = wrap.querySelectorAll('input[name="rtwhat"]');
  const sync = () => { go.disabled = word.value.trim() !== '轮换'; };
  word.addEventListener('input', sync);
  sync();
  go.addEventListener('click', async () => {
    const what = [...radios].find(r => r.checked)?.value || 'approve';
    go.disabled = true;
    msg.textContent = '轮换中…';
    try {
      const r = await fetch('/ui/rotate', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ what, confirm: word.value.trim() }),
      });
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
      word.value = '';
      sync();
      msg.textContent = j.note + ' 指纹 ' + j.fingerprint +
        (j.value ? '\n新 token：' + j.value : '') +
        (j.relogin ? '\n正在退出登录…' : '');
      if (j.relogin) setTimeout(() => location.href = '/ui/lock', 1500);
    } catch (e) {
      msg.textContent = '没轮换成功：' + e.message;
    }
  });
})();

// First visit: open the push panel so "开启推送" is one tap away.
  try {
    const pw = document.getElementById('pushwrap');
    if (pw) {
      if (!localStorage.getItem('wg-push-once')) {
        pw.open = true;
        localStorage.setItem('wg-push-once', '1');
      }
      pw.addEventListener('toggle', () => {
        if (pw.open) localStorage.setItem('wg-push-once', '1');
      });
    }
  } catch (e) {}
})();
