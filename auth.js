/* StockLab v1.5 - autenticação local.
   Demonstração: contas e sessão ficam só neste navegador (localStorage e sessionStorage).
   Isto organiza o acesso, mas não substitui um login com servidor. */
(() => {
  'use strict';

  const USERS_KEY = 'stocklab.users.v1';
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

  const loadUsers = () => {
    const users = read('localStorage', USERS_KEY, []);
    return Array.isArray(users) ? users : [];
  };

  const saveUsers = users => write('localStorage', USERS_KEY, users);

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

  const cleanName = value => String(value ?? '').trim().replace(/\s+/g, ' ');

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

  async function verifyPassword(record, password) {
    assertNotLocked();

    const ok = await hashPassword(String(password ?? ''), record.salt) === record.hash;

    if (ok) clearFailures();
    else registerFailure();

    return ok;
  }

  /* ---------- Ações da conta ---------- */

  async function signUp({ name, email, password, remember }) {
    name = cleanName(name);
    email = cleanEmail(email);
    password = String(password ?? '');

    checkName(name);
    checkEmail(email);
    checkPassword(password);

    const users = loadUsers();

    if (users.some(u => u.email === email)) {
      throw new Error('Já existe uma conta com este e-mail.');
    }

    const salt = randomHex(16);
    const user = {
      id: randomHex(8),
      name,
      email,
      salt,
      hash: await hashPassword(password, salt),
      createdAt: new Date().toISOString()
    };

    saveUsers([...users, user]);
    startSession(user.id, remember);

    return toPublic(user, readSession());
  }

  async function signIn({ email, password, remember }) {
    email = cleanEmail(email);
    password = String(password ?? '');

    if (!email || !password) throw new Error('Informe e-mail e senha.');

    assertNotLocked();

    const user = loadUsers().find(u => u.email === email);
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

  function updateProfile({ name, email }) {
    const record = requireRecord();

    name = cleanName(name);
    email = cleanEmail(email);

    checkName(name);
    checkEmail(email);

    const users = loadUsers();

    if (users.some(u => u.id !== record.id && u.email === email)) {
      throw new Error('Já existe uma conta com este e-mail.');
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
    const parts = cleanName(name).split(' ').filter(Boolean);
    if (!parts.length) return '?';

    const first = parts[0][0];
    const last = parts.length > 1 ? parts[parts.length - 1][0] : '';

    return (first + last).toUpperCase();
  };

  window.Auth = Object.freeze({
    MIN_PASSWORD,
    hasUsers: () => loadUsers().length > 0,
    current,
    signUp,
    signIn,
    signOut,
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
      avatar.textContent = initials(user.name);
      avatar.title = `${user.name} (${user.email})`;
    }

    if (logout) {
      logout.addEventListener('click', () => {
        signOut();
        location.replace('login.html');
      });
    }
  });
})();
