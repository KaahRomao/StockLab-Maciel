/* StockLab v1.5 - autenticação local.
   Demonstração: contas, solicitações e sessão ficam só neste navegador (localStorage e sessionStorage).
   Isto organiza o acesso, mas não substitui um login com servidor. */
(() => {
  'use strict';

  const USERS_KEY = 'stocklab.users.v1';
  const REQUESTS_KEY = 'stocklab.requests.v1';
  const SESSION_KEY = 'stocklab.session.v1';
  const FAILS_KEY = 'stocklab.auth.fails.v1';

  const MIN_PASSWORD = 8;
  const MAX_FAILS = 5;
  const LOCK_MS = 30 * 1000;
  const PBKDF2_ROUNDS = 100000;
  const DUMMY_SALT = '00000000000000000000000000000000';

  const scriptTag = document.currentScript;

  /* ---------- Armazenamento ---------- */

  const read = (store, key, fallback) => {
    try {
      const value = JSON.parse(window[store].getItem(key));
      return value ?? fallback;
    }
    catch {
      return fallback;
    }
  };

  const write = (store, key, value) => {
    try {
      window[store].setItem(key, JSON.stringify(value));
    }
    catch {
      throw new Error('O navegador não conseguiu salvar os dados localmente.');
    }
  };

  const erase = (store, key) => {
    try {
      window[store].removeItem(key);
    }
    catch {
      /* sem acesso ao armazenamento: não há o que remover */
    }
  };

  const saveUsers = users => write('localStorage', USERS_KEY, users);

  function loadUsers() {
    const stored = read('localStorage', USERS_KEY, []);
    const users = Array.isArray(stored) ? stored : [];

    /* Contas criadas antes dos perfis: a primeira vira administradora. */
    if (users.length && !users.some(u => u.role)) {
      const migrated = users.map((u, i) => ({ ...u, role: i === 0 ? 'admin' : 'user' }));

      try {
        saveUsers(migrated);
      }
      catch {
        /* sem gravação: usa a migração só nesta leitura */
      }

      return migrated;
    }

    return users;
  }

  const loadRequests = () => {
    const stored = read('localStorage', REQUESTS_KEY, []);
    return Array.isArray(stored) ? stored : [];
  };

  const saveRequests = requests => write('localStorage', REQUESTS_KEY, requests);

  /* ---------- Senhas ---------- */

  const toHex = buffer => [...new Uint8Array(buffer)]
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');

  const randomHex = size => toHex(crypto.getRandomValues(new Uint8Array(size)));

  async function hashPassword(password, salt) {
    if (!window.crypto?.subtle) {
      throw new Error('Este navegador não permite proteger a senha aqui. Abra o sistema por HTTPS ou localhost.');
    }

    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: encoder.encode(salt), iterations: PBKDF2_ROUNDS, hash: 'SHA-256' },
      key,
      256
    );

    return toHex(bits);
  }

  /* ---------- Validações ---------- */

  const cleanText = value => String(value ?? '').trim().replace(/\s+/g, ' ');

  const cleanEmail = value => String(value ?? '').trim().toLowerCase();

  function checkName(name) {
    if (name.length < 2) throw new Error('Informe seu nome completo.');
    if (name.length > 60) throw new Error('O nome pode ter no máximo 60 caracteres.');
  }

  function checkEmail(email) {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error('Informe um e-mail válido.');
  }

  function checkPassword(password) {
    const valid = password.length >= MIN_PASSWORD && /[A-Za-z]/.test(password) && /\d/.test(password);

    if (!valid) {
      throw new Error(`A senha precisa ter pelo menos ${MIN_PASSWORD} caracteres, com letras e números.`);
    }
  }

  /* ---------- Limite de tentativas ---------- */

  function assertNotLocked() {
    const fails = read('localStorage', FAILS_KEY, { count: 0, until: 0 });
    const secondsLeft = Math.ceil((fails.until - Date.now()) / 1000);

    if (secondsLeft > 0) {
      throw new Error(`Muitas tentativas. Tente novamente em ${secondsLeft} segundos.`);
    }
  }

  function registerFailure() {
    const fails = read('localStorage', FAILS_KEY, { count: 0, until: 0 });
    const count = fails.count + 1;

    write('localStorage', FAILS_KEY, count >= MAX_FAILS
      ? { count: 0, until: Date.now() + LOCK_MS }
      : { count, until: 0 });
  }

  const clearFailures = () => erase('localStorage', FAILS_KEY);

  /* ---------- Sessão ---------- */

  const readSession = () => read('sessionStorage', SESSION_KEY, null) || read('localStorage', SESSION_KEY, null);

  function startSession(userId, remember) {
    erase('sessionStorage', SESSION_KEY);
    erase('localStorage', SESSION_KEY);
    write(remember ? 'localStorage' : 'sessionStorage', SESSION_KEY, { userId, remember: Boolean(remember) });
  }

  function endSession() {
    erase('sessionStorage', SESSION_KEY);
    erase('localStorage', SESSION_KEY);
  }

  const toPublic = (user, session) => ({
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role ?? 'user',
    isAdmin: user.role === 'admin',
    createdAt: user.createdAt,
    remember: Boolean(session?.remember)
  });

  function currentRecord() {
    const session = readSession();
    if (!session) return null;

    return loadUsers().find(u => u.id === session.userId) ?? null;
  }

  function current() {
    const record = currentRecord();
    return record ? toPublic(record, readSession()) : null;
  }

  function requireRecord() {
    const record = currentRecord();
    if (!record) throw new Error('Sua sessão expirou. Entre novamente.');

    return record;
  }

  function requireAdmin() {
    const record = requireRecord();
    if (record.role !== 'admin') throw new Error('Apenas administradores podem fazer isso.');

    return record;
  }

  async function verifyPassword(record, password) {
    assertNotLocked();

    const ok = await hashPassword(String(password ?? ''), record.salt) === record.hash;

    if (ok) clearFailures();
    else registerFailure();

    return ok;
  }

  /* ---------- Acesso: configuração inicial, solicitação e entrada ---------- */

  async function createFirstAdmin({ name, email, password, remember }) {
    if (loadUsers().length) {
      throw new Error('A configuração inicial já foi feita. Solicite acesso a um administrador.');
    }

    name = cleanText(name);
    email = cleanEmail(email);
    password = String(password ?? '');

    checkName(name);
    checkEmail(email);
    checkPassword(password);

    const salt = randomHex(16);
    const user = {
      id: randomHex(8),
      name,
      email,
      salt,
      hash: await hashPassword(password, salt),
      role: 'admin',
      createdAt: new Date().toISOString()
    };

    saveUsers([user]);
    startSession(user.id, remember);

    return toPublic(user, readSession());
  }

  async function requestAccount({ name, email, password, note }) {
    if (!loadUsers().length) {
      throw new Error('Ainda não há administrador. Faça primeiro a configuração inicial.');
    }

    name = cleanText(name);
    email = cleanEmail(email);
    password = String(password ?? '');
    note = cleanText(note).slice(0, 120);

    checkName(name);
    checkEmail(email);
    checkPassword(password);

    if (loadUsers().some(u => u.email === email)) {
      throw new Error('Já existe uma conta com este e-mail. Use a aba Entrar.');
    }

    const requests = loadRequests();

    if (requests.some(r => r.email === email && r.status === 'pending')) {
      throw new Error('Já existe uma solicitação em análise para este e-mail.');
    }

    const salt = randomHex(16);
    const request = {
      id: randomHex(8),
      name,
      email,
      note,
      salt,
      hash: await hashPassword(password, salt),
      status: 'pending',
      createdAt: new Date().toISOString()
    };

    /* Uma nova solicitação substitui uma anterior que tenha sido recusada. */
    saveRequests([...requests.filter(r => r.email !== email), request]);
  }

  async function signIn({ email, password, remember }) {
    email = cleanEmail(email);
    password = String(password ?? '');

    if (!email || !password) throw new Error('Informe e-mail e senha.');

    assertNotLocked();

    const user = loadUsers().find(u => u.email === email);

    /* Só revela o andamento da solicitação a quem acertou a senha cadastrada nela. */
    if (!user) {
      const request = loadRequests().find(r => r.email === email);

      if (request && await hashPassword(password, request.salt) === request.hash) {
        throw new Error(request.status === 'pending'
          ? 'Sua solicitação ainda está em análise. Aguarde a aprovação de um administrador.'
          : 'Sua solicitação de acesso foi recusada. Procure um administrador.');
      }
    }

    const hash = await hashPassword(password, user ? user.salt : DUMMY_SALT);

    if (!user || hash !== user.hash) {
      registerFailure();
      throw new Error('E-mail ou senha incorretos.');
    }

    clearFailures();
    startSession(user.id, remember);

    return toPublic(user, readSession());
  }

  const signOut = () => endSession();

  /* ---------- Administração das solicitações ---------- */

  function listRequests() {
    requireAdmin();

    return loadRequests()
      .map(({ id, name, email, note, status, createdAt }) => ({ id, name, email, note, status, createdAt }))
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }

  function pendingCount() {
    return current()?.isAdmin
      ? loadRequests().filter(r => r.status === 'pending').length
      : 0;
  }

  function approveRequest(id, role = 'user') {
    requireAdmin();

    const requests = loadRequests();
    const request = requests.find(r => r.id === id && r.status === 'pending');

    if (!request) throw new Error('Solicitação não encontrada.');

    const users = loadUsers();

    if (users.some(u => u.email === request.email)) {
      throw new Error('Já existe uma conta com este e-mail.');
    }

    saveUsers([...users, {
      id: randomHex(8),
      name: request.name,
      email: request.email,
      salt: request.salt,
      hash: request.hash,
      role: role === 'admin' ? 'admin' : 'user',
      createdAt: new Date().toISOString()
    }]);

    saveRequests(requests.filter(r => r.id !== id));
  }

  function rejectRequest(id) {
    requireAdmin();

    const requests = loadRequests();

    if (!requests.some(r => r.id === id && r.status === 'pending')) {
      throw new Error('Solicitação não encontrada.');
    }

    saveRequests(requests.map(r => r.id === id
      ? { ...r, status: 'rejected', decidedAt: new Date().toISOString() }
      : r));
  }

  function removeRequest(id) {
    requireAdmin();
    saveRequests(loadRequests().filter(r => r.id !== id));
  }

  /* ---------- Ações da própria conta ---------- */

  function updateProfile({ name, email }) {
    const record = requireRecord();

    name = cleanText(name);
    email = cleanEmail(email);

    checkName(name);
    checkEmail(email);

    const users = loadUsers();

    if (users.some(u => u.id !== record.id && u.email === email)) {
      throw new Error('Já existe uma conta com este e-mail.');
    }

    if (loadRequests().some(r => r.email === email && r.status === 'pending')) {
      throw new Error('Este e-mail tem uma solicitação de acesso em análise.');
    }

    saveUsers(users.map(u => u.id === record.id ? { ...u, name, email } : u));

    return current();
  }

  async function changePassword({ currentPassword, newPassword, confirmPassword }) {
    const record = requireRecord();

    if (!await verifyPassword(record, currentPassword)) {
      throw new Error('A senha atual está incorreta.');
    }

    newPassword = String(newPassword ?? '');

    if (newPassword !== String(confirmPassword ?? '')) {
      throw new Error('A confirmação não confere com a nova senha.');
    }

    checkPassword(newPassword);

    if (newPassword === currentPassword) {
      throw new Error('A nova senha deve ser diferente da atual.');
    }

    const salt = randomHex(16);
    const hash = await hashPassword(newPassword, salt);

    saveUsers(loadUsers().map(u => u.id === record.id ? { ...u, salt, hash } : u));
  }

  async function deleteAccount({ password }) {
    const record = requireRecord();

    if (record.role === 'admin' && loadUsers().filter(u => u.role === 'admin').length === 1) {
      throw new Error('Esta é a única conta de administrador e não pode ser excluída.');
    }

    if (!await verifyPassword(record, password)) {
      throw new Error('Senha incorreta.');
    }

    saveUsers(loadUsers().filter(u => u.id !== record.id));
    endSession();
  }

  function setRemember(remember) {
    const session = readSession();

    if (session) startSession(session.userId, remember);
  }

  const initials = name => {
    const parts = cleanText(name).split(' ').filter(Boolean);
    if (!parts.length) return '?';

    const first = parts[0][0];
    const last = parts.length > 1 ? parts[parts.length - 1][0] : '';

    return (first + last).toUpperCase();
  };

  window.Auth = Object.freeze({
    MIN_PASSWORD,
    hasUsers: () => loadUsers().length > 0,
    current,
    createFirstAdmin,
    requestAccount,
    signIn,
    signOut,
    listRequests,
    pendingCount,
    approveRequest,
    rejectRequest,
    removeRequest,
    updateProfile,
    changePassword,
    deleteAccount,
    setRemember,
    initials
  });

  /* ---------- Integração com as páginas ---------- */

  if (scriptTag?.hasAttribute('data-require-login') && !current()) {
    location.replace('login.html');
  }

  if (scriptTag?.hasAttribute('data-redirect-if-logged') && current()) {
    location.replace('index.html');
  }

  document.addEventListener('DOMContentLoaded', () => {
    const user = current();
    const avatar = document.getElementById('user-avatar');
    const logout = document.getElementById('logout-btn');

    if (avatar && user) {
      const pending = pendingCount();

      avatar.textContent = initials(user.name);
      avatar.title = `${user.name} (${user.email})`
        + (pending ? ` · ${pending} solicitação(ões) de acesso em análise` : '');

      if (pending) avatar.style.boxShadow = '0 0 0 3px #f5b942';
    }

    if (logout) {
      logout.addEventListener('click', () => {
        signOut();
        location.replace('login.html');
      });
    }
  });
})();
