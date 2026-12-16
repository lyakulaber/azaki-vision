// Login: entschlüsselt die App (app.enc) mit dem Passwort direkt im Browser.
// Ohne richtiges Passwort ist der App-Code nicht lesbar.
(() => {
  const me = document.currentScript;
  const SRC = me.dataset.app;
  const LS = 'azaki-vision.key'; // eigener Name: gleiche Domain wie das Management-Tool
  const gate = document.getElementById('gate');
  const form = document.getElementById('gateForm');
  const pw = document.getElementById('gatePw');
  const keep = document.getElementById('gateKeep');
  const msg = document.getElementById('gateMsg');
  const btn = form.querySelector('button');
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const toB64 = (u) => btoa(String.fromCharCode(...u));
  const store = {
    get() { try { return localStorage.getItem(LS) || sessionStorage.getItem(LS); } catch { return null; } },
    set(v, long) { try { (long ? localStorage : sessionStorage).setItem(LS, v); } catch {} },
    clear() { try { localStorage.removeItem(LS); sessionStorage.removeItem(LS); } catch {} },
  };
  let pkg;
  const getPkg = async () => pkg || (pkg = await fetch(SRC, { cache: 'no-cache' }).then((r) => { if (!r.ok) throw new Error('load'); return r.json(); }));

  // Prüft und entschlüsselt ein Paket; null = falscher Schlüssel
  async function open(raw, p) {
    const iv = b64(p.iv), ct = b64(p.ct);
    const macKey = await crypto.subtle.importKey('raw', raw.slice(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const data = new Uint8Array(iv.length + ct.length); data.set(iv); data.set(ct, iv.length);
    if (!(await crypto.subtle.verify('HMAC', macKey, b64(p.mac), data))) return null;
    const encKey = await crypto.subtle.importKey('raw', raw.slice(0, 32), 'AES-CBC', false, ['decrypt']);
    return crypto.subtle.decrypt({ name: 'AES-CBC', iv }, encKey, ct);
  }
  async function unlock(raw) {
    const plain = await open(raw, await getPkg());
    if (!plain) return false;
    const code = new TextDecoder().decode(plain);
    // Die App lädt damit ihre verschlüsselten Startbilder
    window.azakiOpen = async (url) => {
      const r = await fetch(url);
      const bytes = r.ok && await open(raw, await r.json());
      if (!bytes) throw new Error(url);
      return bytes;
    };
    gate.remove(); document.body.classList.remove('locked');
    const s = document.createElement('script'); s.textContent = code; document.body.appendChild(s);
    return true;
  }
  async function derive(password) {
    const p = await getPkg();
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: b64(p.salt), iterations: p.iter, hash: 'SHA-256' }, base, 512));
  }

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!pw.value) return pw.focus();
    msg.textContent = ''; btn.disabled = true; btn.textContent = 'Wird geprüft …';
    try {
      const raw = await derive(pw.value);
      if (await unlock(raw)) { store.set(toB64(raw), keep.checked); return; }
      msg.textContent = 'Das Passwort stimmt nicht.';
    } catch {
      msg.textContent = 'Die App konnte nicht geladen werden. Bitte Verbindung prüfen.';
    }
    btn.disabled = false; btn.textContent = 'Anmelden'; pw.select();
  });

  // Gespeicherter Schlüssel: direkt öffnen
  const saved = store.get();
  (saved ? unlock(b64(saved)).catch(() => false) : Promise.resolve(false)).then((ok) => {
    if (ok) return;
    if (saved) store.clear();
    gate.hidden = false; pw.focus();
  });
})();
