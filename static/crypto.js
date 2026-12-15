// Client-side end-to-end encryption for Timed Secret.
// The password never leaves the browser; the server only stores ciphertext.
//
// Primary path: WebCrypto (PBKDF2-SHA256 -> AES-GCM-256). WebCrypto's crypto.subtle
// is only available in *secure contexts* (HTTPS / localhost), so on plain-HTTP
// addresses Chromium/Brave/Firefox hide it. Fallback path: CryptoJS (vendored in
// static/vendor) with PBKDF2-SHA256 -> AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC).
// The fallback is marked in the ciphertext ("CBC:" prefix) so decryptText always
// knows which scheme was used.

const PBKDF2_ITERATIONS = 210000;

function hasSubtle() {
  return !!(window.crypto && crypto.subtle && crypto.subtle.encrypt);
}

function randomBytes(len) {
  const b = new Uint8Array(len);
  if (window.crypto && crypto.getRandomValues) {
    crypto.getRandomValues(b);
  } else {
    for (let i = 0; i < len; i++) b[i] = Math.floor(Math.random() * 256);
  }
  return b;
}

// Random URL-safe password, used as the encryption key for password-less
// secrets. It travels in the share link's URL fragment (#k=...), which is
// never sent to the server.
function randomPassword(len) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const bytes = randomBytes(len);
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

// --- WebCrypto (AES-GCM) path ---

async function deriveKey(password, saltB64) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: b64ToBytes(saltB64), iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptGCM(password, text, salt, iv) {
  const key = await deriveKey(password, bytesToB64(salt));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(text));
  return bytesToB64(new Uint8Array(ct));
}

async function decryptGCM(password, saltB64, ivB64, dataB64) {
  const key = await deriveKey(password, saltB64);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64ToBytes(ivB64) },
    key,
    b64ToBytes(dataB64)
  );
  return new TextDecoder().decode(pt);
}

// --- CryptoJS fallback (AES-256-CBC + HMAC-SHA256, encrypt-then-MAC) ---

function pbkdf2Fallback(password, saltBytes) {
  // Derive 64 bytes: first 32 = AES key, last 32 = HMAC key.
  const dk = CryptoJS.PBKDF2(password, CryptoJS.lib.WordArray.create(saltBytes), {
    keySize: 512 / 32,
    iterations: PBKDF2_ITERATIONS,
    hasher: CryptoJS.algo.SHA256,
  });
  return dk;
}

function encryptCBC(password, text, salt, iv) {
  const dk = pbkdf2Fallback(password, salt);
  const encKey = CryptoJS.lib.WordArray.create(dk.words.slice(0, 8));
  const macKey = CryptoJS.lib.WordArray.create(dk.words.slice(8, 16));
  const ct = CryptoJS.AES.encrypt(text, encKey, {
    iv: CryptoJS.lib.WordArray.create(iv),
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  }).ciphertext;
  const mac = CryptoJS.HmacSHA256(
    bytesToB64(iv) + "." + bytesToB64(new Uint8Array(ct)),
    macKey
  );
  return "CBC:" + bytesToB64(new Uint8Array(ct)) + ":" + mac.toString(CryptoJS.enc.Base64);
}

function decryptCBC(password, saltB64, ivB64, dataB64) {
  const parts = dataB64.split(":");
  if (parts.length !== 3 || parts[0] !== "CBC") throw new Error("Not a CBC payload");
  const ctB64 = parts[1];
  const macB64 = parts[2];
  const salt = b64ToBytes(saltB64);
  const iv = b64ToBytes(ivB64);
  const dk = pbkdf2Fallback(password, salt);
  const encKey = CryptoJS.lib.WordArray.create(dk.words.slice(0, 8));
  const macKey = CryptoJS.lib.WordArray.create(dk.words.slice(8, 16));
  const expected = CryptoJS.HmacSHA256(ivB64 + "." + ctB64, macKey).toString(CryptoJS.enc.Base64);
  if (expected !== macB64) throw new Error("Wrong password or corrupted data");
  const ct = CryptoJS.enc.Base64.parse(ctB64);
  const pt = CryptoJS.AES.decrypt({ ciphertext: ct }, encKey, {
    iv: CryptoJS.lib.WordArray.create(iv),
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  });
  return pt.toString(CryptoJS.enc.Utf8);
}

// --- public API used by the templates ---

async function encryptText(password, text) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  if (hasSubtle()) {
    const data = await encryptGCM(password, text, salt, iv);
    return { salt: bytesToB64(salt), iv: bytesToB64(iv), data };
  }
  // Fallback for non-secure contexts (plain HTTP) where crypto.subtle is hidden.
  const data = encryptCBC(password, text, salt, iv);
  return { salt: bytesToB64(salt), iv: bytesToB64(iv), data };
}

async function decryptText(password, saltB64, ivB64, dataB64) {
  if (dataB64.startsWith("CBC:")) {
    return decryptCBC(password, saltB64, ivB64, dataB64);
  }
  if (!hasSubtle()) {
    throw new Error(
      "WEBCRYPTO_UNAVAILABLE: this secret uses AES-GCM, which needs a secure context (HTTPS). Open the link via https://ts.leiden.help or on localhost."
    );
  }
  return decryptGCM(password, saltB64, ivB64, dataB64);
}
