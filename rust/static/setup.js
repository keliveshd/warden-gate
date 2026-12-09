// First-run wizard. The page is a template; everything it needs from the server
// arrives as data-* attributes on #wiz, so this file has no server-side
// placeholders and can be cached by the browser like any other asset.
(() => {
  const W = document.getElementById('wiz');
  if (!W) return;

  const TOKEN = W.dataset.token || '';
  const COLL = W.dataset.coll || '';
  const LABEL = W.dataset.label || '';
  const ORG = W.dataset.org || '';

  const $ = (s) => document.querySelector(s);
  const STATE = { orgs: [], colls: [], probed: false };

  // Five steps, one decision each. Going back keeps what you typed; the chips
  // above mark done / current / not yet so you always know where you are.
  const SEEN = new Set([1]);
  function show(n) {
    SEEN.add(n);
    document.querySelectorAll('.step').forEach((s) => { s.hidden = Number(s.dataset.step) !== n; });
    document.querySelectorAll('.stepchip').forEach((c) => {
      const k = Number(c.dataset.step);
      c.classList.toggle('on', k === n);
      c.classList.toggle('done', k !== n && SEEN.has(k));
      c.setAttribute('aria-current', k === n ? 'step' : 'false');
    });
    if (n === 5) summarize();
    const first = document.querySelector('.step:not([hidden]) input, .step:not([hidden]) select');
    if (first) first.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }

  // One validator per step, so an error appears where the mistake is instead of
  // on the last screen.
  function validate(n) {
    if (n === 2) {
      if (!$('#host').value.trim().startsWith('http')) return ['#host', 'Vaultwarden 地址要以 http(s):// 开头'];
      if (!$('#email').value.includes('@')) return ['#email', '填账号邮箱'];
      const m = authMode();
      if (m !== 'manual' && !$('#password').value) {
        return ['#password', m === 'key' ? '要一次口令才能派生密钥' : '填 gate 账号的口令'];
      }
      if (m === 'key' && !$('#client_id').value.trim()) return ['#client_id', '这个方案需要 API key：client_id 与 client_secret 都要填'];
    }
    if (n === 3 && !document.querySelector('#colls input[type=checkbox]:checked')) {
      return [null, '至少勾选一个集合'];
    }
    if (n === 4 && !$('#public_base').value.trim().startsWith('http')) {
      return ['#public_base', '对外地址要以 http(s):// 开头'];
    }
    return null;
  }

  function status(el, msg, ok) { el.textContent = msg; el.className = ok ? 'ok' : 'err'; }

  async function post(url, body) {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    const j = await r.json().catch(() => ({ error: 'HTTP ' + r.status }));
    if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
    return j;
  }

  function labelFor(c) {
    return c.label || c.name || c.id.slice(0, 8);
  }

  function renderColls() {
    const box = $('#colls');
    box.innerHTML = '';
    const org = $('#org').value;
    const rows = STATE.colls.filter((c) => !org || !c.organization_id || c.organization_id === org);
    if (!rows.length && COLL) rows.push({ id: COLL, label: LABEL });
    rows.forEach((c, i) => {
      const row = document.createElement('label');
      row.className = 'coll';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.value = c.id;
      cb.checked = i === 0;
      const name = document.createElement('span');
      name.className = 'cname';
      name.textContent = c.name || c.id;
      const lab = document.createElement('input');
      lab.className = 'clabel';
      lab.value = labelFor(c);
      lab.placeholder = '显示名';
      row.appendChild(cb);
      row.appendChild(name);
      row.appendChild(lab);
      box.appendChild(row);
    });
  }

  function fill() {
    const org = $('#org');
    org.innerHTML = '';
    const orgs = STATE.orgs.length
      ? STATE.orgs
      : [...new Set(STATE.colls.map((c) => c.organization_id))].map((id) => ({ id, name: id }));
    if (!orgs.length) org.innerHTML = '<option value="">（手填：先跳过测试）</option>';
    for (const o of orgs) {
      const op = document.createElement('option');
      op.value = o.id;
      op.textContent = o.name || o.id;
      org.appendChild(op);
    }
    if (!STATE.probed && ORG) {
      const op = document.createElement('option');
      op.value = ORG;
      op.textContent = ORG;
      org.appendChild(op);
      org.value = ORG;
    }
    renderColls();
  }

  $('#org').addEventListener('change', fill);

  $('#probe').addEventListener('click', async () => {
    const el = $('#probe-status');
    status(el, '连接中…（要跑一次 KDF，通常 1–3 秒）', true);
    try {
      const j = await post('/setup/probe', {
        token: TOKEN,
        host: $('#host').value,
        email: $('#email').value,
        password: $('#password').value,
        client_id: $('#client_id').value,
        client_secret: $('#client_secret').value,
      });
      STATE.orgs = j.orgs || [];
      STATE.colls = j.collections || [];
      STATE.probed = true;
      fill();
      status(el, '连接正常：' + STATE.orgs.length + ' 个组织 / ' + STATE.colls.length + ' 个集合', true);
      show(3);
    } catch (e) {
      status(el, e.message, false);
    }
  });

  $('#skip-probe').addEventListener('click', () => show(3));

  document.querySelectorAll('[data-next]').forEach((b) =>
    b.addEventListener('click', () => {
      const target = Number(b.dataset.next);
      const problem = validate(target - 1);
      if (problem) {
        const [sel, msg] = problem;
        const box = $('#step-status');
        if (box) status(box, msg, false);
        if (sel && $(sel)) $(sel).focus();
        return;
      }
      show(target);
    }),
  );
  document.querySelectorAll('[data-back]').forEach((b) => b.addEventListener('click', () => show(Number(b.dataset.back))));
  document.querySelectorAll('[data-back]').forEach((b) => b.addEventListener('click', () => show(Number(b.dataset.back))));

  function authMode() {
    const el = document.querySelector('input[name=auth_mode]:checked');
    return el ? el.value : 'account';
  }

  // One place decides what the chosen scheme needs, so nothing that does not
  // apply to it stays on screen (an empty password field in "临时授权" reads as
  // "you must fill this" even though you must not).
  function applyMode() {
    const m = authMode();
    const box = $('#modes');
    if (box) box.dataset.mode = m;

    const passField = $('#pass-field');
    const needKey = $('#needkey');
    const keyGroup = $('#apikey-group');
    const has2fa = $('#has2fa');
    const pw = $('#password');
    const pl = $('#pass-label');

    // 1. Password: account and key both need one (different reasons); manual hides it.
    if (passField) passField.hidden = m === 'manual';
    if (m === 'manual' && pw) pw.value = '';
    if (pl && pw) {
      if (m === 'account') {
        pl.textContent = '口令（存入 SETUP_FILE，供自动登录）';
        pw.placeholder = 'gate 账号的主口令';
      } else if (m === 'key') {
        pl.textContent = '口令（只算一次密钥，不保存）';
        pw.placeholder = '只在保存时用一次';
      }
    }

    // 2. API key：key 方案必填；account 方案只在勾了"有两步验证"时出现；manual 永不出现。
    if (needKey) needKey.hidden = m !== 'account';
    if (m !== 'account' && has2fa) has2fa.checked = false;
    const wantsKey = m === 'key' || (m === 'account' && !!(has2fa && has2fa.checked));
    if (keyGroup) keyGroup.hidden = !wantsKey;
    if (!wantsKey) {
      if ($('#client_id')) $('#client_id').value = '';
      if ($('#client_secret')) $('#client_secret').value = '';
    }

    const emailLabel = $('#email-label');
    if (emailLabel) {
      // Each scheme fills the email field for a different reason: manual only
      // remembers it for the pre-filled grant form, key derives once and never
      // logs in again, account keeps signing in.
      if (m === 'manual') {
        emailLabel.textContent = '账号邮箱（记录用，临时授权会预填）';
      } else if (m === 'key') {
        emailLabel.textContent = '账号邮箱（用于派生密钥，不再登录）';
      } else {
        emailLabel.textContent = '账号邮箱（gate 专用账号，不是你的个人账号）';
      }
    }

    const hint = $('#mode-hint');
    if (hint) {
      if (m === 'account') {
        hint.textContent = wantsKey
          ? '正在用 API key 登录：它跳过两步验证，口令仍会存下来供自动登录。'
          : '口令存进 SETUP_FILE（0600），运行期由它自动登录。账号若开了两步验证，勾上上面那行再填 API key。';
      } else if (m === 'key') {
        hint.textContent = '口令只用于这一次派生，落盘不含口令；API key 必填，重启后靠它换 token。';
      } else {
        hint.textContent = '向导不保存凭据：这里只记地址、邮箱、组织与集合。第一次同步前到审批台点「临时授权」。';
      }
    }
  }

  document.querySelectorAll('input[name=auth_mode]').forEach((r) => r.addEventListener('change', applyMode));
  if ($('#has2fa')) $('#has2fa').addEventListener('change', applyMode);
  applyMode();

  function chosen() {
    return [...document.querySelectorAll('#colls input[type=checkbox]')]
      .filter((cb) => cb.checked)
      .map((cb) => ({
        id: cb.value,
        label: cb.closest('label').querySelector('.clabel').value.trim() || cb.value.slice(0, 8),
      }));
  }

  function payload() {
    const colls = chosen();
    return {
      token: TOKEN,
      bw_host: $('#host').value,
      bw_email: $('#email').value,
      bw_password: $('#password').value,
      bw_client_id: $('#client_id').value,
      bw_client_secret: $('#client_secret').value,
      org_id: $('#org').value,
      collections: colls,
      collection_id: colls.length ? colls[0].id : '',
      collection_label: colls.length ? colls[0].label : '',
      public_base: $('#public_base').value,
      auth_mode: authMode(),
    };
  }

  function summarize() {
    const p = payload();
    const rows = [
      ['保险库', p.bw_host],
      ['账号', p.bw_email],
      ['组织', p.org_id],
      ['集合', p.collections.map((c) => c.label).join(', ')],
      ['对外地址', p.public_base],
    ];
    $('#summary').innerHTML = rows
      .map(
        ([k, v]) =>
          '<dt style="display:inline;color:#8b93a7">' + k + '</dt><dd style="display:inline;margin:0 0 0 .4rem">' +
          (v || '—').replace(/[<>&]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;' }[c])) +
          '</dd><br>',
      )
      .join('');
  }

  $('#save').addEventListener('click', async () => {
    const el = $('#save-status');
    $('#save').disabled = true;
    status(el, '写入中…', true);
    try {
      await post('/setup/save', payload());
      status(el, '已写入，等待重启…', true);
      let tries = 0;
      const timer = setInterval(async () => {
        tries += 1;
        try {
          const r = await fetch('/healthz', { cache: 'no-store' });
          if (r.ok) {
            clearInterval(timer);
            // key mode keeps the derived key in setup.json; send the operator
            // straight to the unlock page that reads it back into this browser,
            // so nobody has to copy 88 characters by hand.
            location.href = authMode() === 'key'
              ? '/ui/login?next=%2Fui%2Funlock%3Fenroll%3D1'
              : '/ui/login';
            return;
          }
        } catch (e) { /* restarting */ }
        if (tries > 80) {
          clearInterval(timer);
          status(el, '重启超时，检查容器状态与日志', false);
        }
      }, 1500);
    } catch (e) {
      $('#save').disabled = false;
      status(el, e.message, false);
    }
  });

  show(1);
  fill();
})();
