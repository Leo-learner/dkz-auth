'use strict';

(() => {
  const THEME_KEY = 'dkz.THEME';
  const KNOWN_PATHS = new Set(['/', '/login', '/register', '/reauth', '/account']);

  const params = new URLSearchParams(window.location.search);
  const redirectUrl = params.get('redirect_url') || '';
  const pathname = window.location.pathname.replace(/\/+$/, '') || '/';
  let mode = pathname === '/register' ? 'register' : 'login';
  let currentUser = null;

  const $ = (id) => document.getElementById(id);

  // =========================================================================
  // 3-Mode Theme Switcher (亮色（默认） / 深色 / 跟随系统)
  // =========================================================================
  const themeToggleBtn = $('theme-toggle');
  const themeMenu = $('theme-menu');
  const themeMenuItems = themeMenu ? [...themeMenu.querySelectorAll('[data-theme-choice]')] : [];
  const themeColorMeta = $('theme-color-meta');
  const colorSchemeMql = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  function readSavedTheme() {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      return ['light', 'dark', 'system'].includes(saved) ? saved : 'light';
    } catch {
      return 'light';
    }
  }

  function writeSavedTheme(value) {
    try {
      localStorage.setItem(THEME_KEY, value);
    } catch {}
  }

  function updateThemeColorMeta(themeMode) {
    if (!themeColorMeta) return;
    const isDark = themeMode === 'dark' || (themeMode === 'system' && Boolean(colorSchemeMql && colorSchemeMql.matches));
    themeColorMeta.setAttribute('content', isDark ? '#05070E' : '#F6F8FC');
  }

  function applyThemeMode(themeMode, persist = true) {
    const valid = ['light', 'dark', 'system'].includes(themeMode) ? themeMode : 'light';
    document.documentElement.dataset.theme = valid;
    if (persist) writeSavedTheme(valid);
    for (const item of themeMenuItems) {
      const active = item.dataset.themeChoice === valid;
      item.classList.toggle('active', active);
      item.setAttribute('aria-checked', active ? 'true' : 'false');
    }
    if (themeToggleBtn) {
      const labels = { light: '当前：亮色', dark: '当前：深色', system: '当前：跟随系统' };
      themeToggleBtn.title = `${labels[valid]}（点击切换）`;
    }
    updateThemeColorMeta(valid);
  }

  function hideThemeMenu() {
    if (!themeMenu || !themeToggleBtn) return;
    themeMenu.hidden = true;
    themeToggleBtn.setAttribute('aria-expanded', 'false');
  }

  function openThemeMenu() {
    if (!themeMenu || !themeToggleBtn) return;
    if (!themeMenu.hidden) {
      hideThemeMenu();
      return;
    }
    themeMenu.hidden = false;
    themeToggleBtn.setAttribute('aria-expanded', 'true');
    const rect = themeToggleBtn.getBoundingClientRect();
    const menuW = themeMenu.offsetWidth || 164;
    const left = Math.max(10, Math.min(window.innerWidth - menuW - 10, rect.right - menuW));
    themeMenu.style.left = `${left}px`;
    themeMenu.style.top = `${rect.bottom + 8}px`;
  }

  function initTheme() {
    applyThemeMode(readSavedTheme(), false);
    if (colorSchemeMql) {
      const onSchemeChange = () => {
        if (document.documentElement.dataset.theme === 'system') {
          updateThemeColorMeta('system');
        }
      };
      if (typeof colorSchemeMql.addEventListener === 'function') {
        colorSchemeMql.addEventListener('change', onSchemeChange);
      } else if (typeof colorSchemeMql.addListener === 'function') {
        colorSchemeMql.addListener(onSchemeChange);
      }
    }

    if (themeToggleBtn) {
      themeToggleBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        openThemeMenu();
      });
    }

    for (const item of themeMenuItems) {
      item.addEventListener('click', (e) => {
        e.stopPropagation();
        applyThemeMode(item.dataset.themeChoice || 'light', true);
        hideThemeMenu();
      });
    }

    document.addEventListener('click', (e) => {
      if (themeMenu && !themeMenu.hidden && !themeMenu.contains(e.target) && e.target !== themeToggleBtn) {
        hideThemeMenu();
      }
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') hideThemeMenu();
    });

    window.addEventListener('resize', hideThemeMenu);
  }

  // =========================================================================
  // Password Visibility Toggles
  // =========================================================================
  for (const btn of document.querySelectorAll('.pw-toggle')) {
    btn.addEventListener('click', () => {
      const targetId = btn.dataset.target;
      const input = targetId ? $(targetId) : null;
      if (!input) return;
      const nextShow = input.type === 'password';
      input.type = nextShow ? 'text' : 'password';
      btn.setAttribute('aria-pressed', nextShow ? 'true' : 'false');
      btn.setAttribute('aria-label', nextShow ? '隐藏密码' : '显示密码');
    });
  }

  // =========================================================================
  // Helpers: Messages, Safe Redirect, Safe DOM Identity Rendering
  // =========================================================================
  const showMsg = (text, type = 'error') => {
    const el = $('msg');
    if (!el) return;
    el.textContent = text;
    el.className = 'msg ' + type;
  };

  const clearMsg = () => {
    const el = $('msg');
    if (!el) return;
    el.textContent = '';
    el.className = 'msg';
  };

  function parseSafeRedirect(target) {
    if (!target) return null;
    try {
      const u = new URL(target, window.location.origin);
      const ok =
        (u.protocol === 'https:' && (u.hostname === 'dkz12345.com' || u.hostname.endsWith('.dkz12345.com'))) ||
        (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1'));
      return ok ? u : null;
    } catch {
      return null;
    }
  }

  function safeRedirect(target) {
    const u = parseSafeRedirect(target);
    if (!u) return false;
    window.location.href = u.href;
    return true;
  }

  function updateRedirectPill() {
    const pill = $('redirect-pill');
    const hostEl = $('redirect-host');
    if (!pill || !hostEl) return;
    const u = parseSafeRedirect(redirectUrl);
    if (u && u.origin !== window.location.origin) {
      hostEl.textContent = `完成后将返回 ${u.hostname}`;
      pill.classList.remove('hidden');
    } else {
      pill.classList.add('hidden');
    }
  }

  function renderUserBox(container, user, { showId = false } = {}) {
    if (!container || !user) return;
    container.textContent = '';

    const displayName = user.name || user.username || '?';
    const initial = Array.from(displayName.trim())[0]?.toUpperCase() || 'D';

    const avatar = document.createElement('div');
    avatar.className = 'user-avatar';
    avatar.setAttribute('aria-hidden', 'true');
    avatar.textContent = initial;

    const details = document.createElement('div');
    details.className = 'user-details';

    const nameRow = document.createElement('div');
    nameRow.className = 'user-name-row';

    const nameEl = document.createElement('strong');
    nameEl.textContent = displayName;
    nameRow.appendChild(nameEl);

    if (user.role && user.role !== 'user') {
      const roleEl = document.createElement('span');
      roleEl.className = 'role-pill';
      roleEl.textContent = user.role;
      nameRow.appendChild(roleEl);
    }

    const handleEl = document.createElement('span');
    handleEl.className = 'user-handle';
    handleEl.textContent = `@${user.username}`;

    details.appendChild(nameRow);
    details.appendChild(handleEl);

    if (showId && user.id) {
      const idEl = document.createElement('span');
      idEl.className = 'user-id mono';
      idEl.textContent = `ID: ${user.id}`;
      details.appendChild(idEl);
    }

    container.appendChild(avatar);
    container.appendChild(details);
  }

  function setButtonLoading(btn, loading, loadingText) {
    if (!btn) return;
    if (loading) {
      btn.dataset.origText = btn.textContent;
      btn.disabled = true;
      if (loadingText) btn.textContent = loadingText;
    } else {
      btn.disabled = false;
      if (btn.dataset.origText) {
        btn.textContent = btn.dataset.origText;
        delete btn.dataset.origText;
      }
    }
  }

  function revealCard() {
    const boot = $('boot-pill');
    const card = $('auth-card');
    if (boot) boot.classList.add('hidden');
    if (card) card.classList.remove('hidden');
  }

  function showOnlyView(viewId) {
    for (const id of ['auth-view', 'reauth-view', 'account-view', 'error-view']) {
      const el = $(id);
      if (el) el.classList.toggle('hidden', id !== viewId);
    }
    revealCard();
  }

  function showErrorView({ code = '404', title = '页面未找到', description = '您访问的页面不存在或链接已失效。', allowRetry = false } = {}) {
    clearMsg();
    $('title').textContent = title;
    $('subtitle').textContent = '请检查访问地址，或返回统一账号中心。';
    $('redirect-pill')?.classList.add('hidden');
    const codeEl = $('error-code');
    const descEl = $('error-desc');
    const retryBtn = $('error-retry-btn');
    const homeBtn = $('error-home-btn');
    if (codeEl) codeEl.textContent = code;
    if (descEl) descEl.textContent = description;
    if (retryBtn) retryBtn.classList.toggle('hidden', !allowRetry);
    if (homeBtn) {
      homeBtn.classList.toggle('primary', !allowRetry);
      homeBtn.classList.toggle('secondary', allowRetry);
    }
    showOnlyView('error-view');
  }

  // =========================================================================
  // Auth Mode Tabs (Login / Register)
  // =========================================================================
  function setTab(nextMode) {
    mode = nextMode;
    clearMsg();
    const isReg = mode === 'register';
    $('tab-login').classList.toggle('active', !isReg);
    $('tab-login').setAttribute('aria-selected', !isReg ? 'true' : 'false');
    $('tab-register').classList.toggle('active', isReg);
    $('tab-register').setAttribute('aria-selected', isReg ? 'true' : 'false');
    $('display-name-wrap').classList.toggle('hidden', !isReg);
    $('password-hint')?.classList.toggle('hidden', !isReg);
    $('submit-btn').textContent = isReg ? '注册并登录' : '登录';
    $('title').textContent = isReg ? '创建统一账号' : '统一登录';
    $('subtitle').textContent = isReg
      ? '注册一个 dkz12345.com 统一账号，跨站点畅行无阻。'
      : '使用用户名和密码登录，一次登录即可访问所有 dkz12345.com 站点。';
    $('password').autocomplete = isReg ? 'new-password' : 'current-password';
  }

  $('tab-login').onclick = () => setTab('login');
  $('tab-register').onclick = () => setTab('register');

  // =========================================================================
  // Form Submissions
  // =========================================================================
  $('auth-form').onsubmit = async (e) => {
    e.preventDefault();
    clearMsg();
    const submitBtn = $('submit-btn');
    const body = {
      username: $('username').value.trim(),
      password: $('password').value,
    };
    if (mode === 'register') body.displayName = $('displayName').value.trim();

    setButtonLoading(submitBtn, true, mode === 'register' ? '正在创建…' : '正在登录…');
    try {
      const res = await fetch(mode === 'register' ? '/api/register' : '/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showMsg(data.error || '操作失败');
        return;
      }
      if (!safeRedirect(redirectUrl)) window.location.href = '/account';
    } catch {
      showMsg('网络连接异常，请稍后重试。');
    } finally {
      setButtonLoading(submitBtn, false);
    }
  };

  $('reauth-form').onsubmit = async (e) => {
    e.preventDefault();
    clearMsg();
    const submitBtn = $('reauth-submit');
    setButtonLoading(submitBtn, true, '正在验证…');
    try {
      const res = await fetch('/api/reauth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: $('reauth-password').value }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showMsg(data.error || '验证失败');
        return;
      }
      if (!safeRedirect(redirectUrl)) window.location.href = '/account';
    } catch {
      showMsg('网络连接异常，请稍后重试。');
    } finally {
      setButtonLoading(submitBtn, false);
    }
  };

  const profileForm = $('profile-form');
  if (profileForm) {
    profileForm.onsubmit = async (e) => {
      e.preventDefault();
      clearMsg();
      const input = $('profile-display-name');
      const submitBtn = $('profile-submit');
      const displayName = input ? input.value.trim() : '';
      if (!displayName) {
        showMsg('请输入有效的昵称。');
        return;
      }
      setButtonLoading(submitBtn, true, '保存中…');
      try {
        const res = await fetch('/api/profile', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ displayName }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          showMsg(data.error || '昵称更新失败');
          return;
        }
        if (currentUser) {
          currentUser.name = data.displayName || displayName;
          renderUserBox($('account-user'), currentUser, { showId: true });
        }
        showMsg('昵称已更新。', 'ok');
      } catch {
        showMsg('网络连接异常，请稍后重试。');
      } finally {
        setButtonLoading(submitBtn, false);
      }
    };
  }

  $('pw-form').onsubmit = async (e) => {
    e.preventDefault();
    clearMsg();
    const submitBtn = $('pw-submit');
    setButtonLoading(submitBtn, true, '正在更新…');
    try {
      const res = await fetch('/api/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          currentPassword: $('cur-pw').value,
          newPassword: $('new-pw').value,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showMsg(data.error || '修改失败');
        return;
      }
      $('cur-pw').value = '';
      $('new-pw').value = '';
      showMsg('密码已更新，其他设备会话已失效。', 'ok');
    } catch {
      showMsg('网络连接异常，请稍后重试。');
    } finally {
      setButtonLoading(submitBtn, false);
    }
  };

  const doLogout = async (all) => {
    try {
      await fetch(all ? '/api/logout-all' : '/api/logout', { method: 'POST' });
    } catch {}
    window.location.href = '/login' + (redirectUrl ? '?redirect_url=' + encodeURIComponent(redirectUrl) : '');
  };

  $('logout-btn').onclick = () => doLogout(false);
  $('logout-all-btn').onclick = () => doLogout(true);
  $('reauth-logout').onclick = () => doLogout(false);

  const errorHomeBtn = $('error-home-btn');
  if (errorHomeBtn) {
    errorHomeBtn.onclick = () => {
      window.location.href = '/login' + (redirectUrl ? '?redirect_url=' + encodeURIComponent(redirectUrl) : '');
    };
  }

  const errorRetryBtn = $('error-retry-btn');
  if (errorRetryBtn) {
    errorRetryBtn.onclick = () => {
      boot();
    };
  }

  // =========================================================================
  // Initial Session Boot
  // =========================================================================
  async function boot() {
    if (pathname === '/error' || !KNOWN_PATHS.has(pathname)) {
      const isExplicitError = pathname === '/error';
      const customMessage = params.get('message') || params.get('error');
      const customCode = params.get('code') || (isExplicitError ? 'AUTH ERROR' : '404 NOT FOUND');
      showErrorView({
        code: customCode,
        title: isExplicitError ? '认证未能完成' : '页面未找到',
        description: customMessage || (isExplicitError ? '本次认证请求未能通过，请返回重新登录。' : '您访问的页面不存在，或链接已过期。'),
      });
      return;
    }

    updateRedirectPill();

    try {
      const res = await fetch('/api/me');
      if (res.ok) {
        const { user } = await res.json();
        currentUser = user;

        if (pathname === '/reauth') {
          $('title').textContent = '安全验证';
          $('subtitle').textContent = '目标站点需要近期密码验证，请重新输入密码继续。';
          renderUserBox($('reauth-user'), user);
          showOnlyView('reauth-view');
          $('reauth-password')?.focus();
          return;
        }

        if (pathname === '/login' && redirectUrl && safeRedirect(redirectUrl)) return;

        $('title').textContent = '账号中心';
        $('subtitle').textContent = '管理您的 dkz12345.com 统一身份与安全设置。';
        renderUserBox($('account-user'), user, { showId: true });

        const profileInput = $('profile-display-name');
        if (profileInput) profileInput.value = user.name || user.username || '';

        const validRedirect = parseSafeRedirect(redirectUrl);
        if (validRedirect) {
          const continueBtn = $('continue-btn');
          const labelEl = continueBtn.querySelector('.btn-label');
          if (labelEl) {
            labelEl.textContent = validRedirect.origin !== window.location.origin
              ? `继续前往 ${validRedirect.hostname}`
              : '返回刚才的页面';
          }
          continueBtn.classList.remove('hidden');
          continueBtn.onclick = () => safeRedirect(redirectUrl);
        }

        showOnlyView('account-view');
      } else if (res.status === 401) {
        setTab(mode);
        showOnlyView('auth-view');
        $('username')?.focus();
      } else {
        showErrorView({
          code: `HTTP ${res.status}`,
          title: '服务暂时不可用',
          description: '统一账号服务返回了异常状态，请稍后重试。',
          allowRetry: true,
        });
      }
    } catch {
      showErrorView({
        code: 'NETWORK ERROR',
        title: '无法连接到账号中心',
        description: '请检查您的网络连接后重试。',
        allowRetry: true,
      });
    }
  }

  initTheme();
  boot();
})();
