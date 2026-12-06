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
