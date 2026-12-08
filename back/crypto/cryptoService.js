/**
 * Servicio de Criptografía Local (AES-256-GCM + PBKDF2)
 * Usa la Web Crypto API nativa del navegador / WebView de Android.
 */

const PBKDF2_ITERATIONS = 150000;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;

export function isCryptoAvailable() {
  return Boolean(globalThis.crypto && globalThis.crypto.subtle);
}

function bytesToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function generateSalt() {
  const salt = new Uint8Array(SALT_LENGTH);
  globalThis.crypto.getRandomValues(salt);
  return bytesToBase64(salt);
}

export async function deriveKey(masterPassword, saltBase64) {
  if (!isCryptoAvailable()) {
    throw new Error("Web Crypto API no está disponible en este contexto.");
  }

  const encoder = new TextEncoder();
  const keyMaterial = await globalThis.crypto.subtle.importKey(
    "raw",
    encoder.encode(masterPassword),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );

  const saltBytes = base64ToBytes(saltBase64);

  return globalThis.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encryptJson(data, cryptoKey) {
  const iv = new Uint8Array(IV_LENGTH);
  globalThis.crypto.getRandomValues(iv);

  const encoder = new TextEncoder();
  const encoded = encoder.encode(JSON.stringify(data));

  const cipherBuffer = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    cryptoKey,
    encoded
  );

  return {
    iv: bytesToBase64(iv),
    cipherText: bytesToBase64(new Uint8Array(cipherBuffer)),
  };
}

export async function decryptJson(encryptedPayload, cryptoKey) {
  const iv = base64ToBytes(encryptedPayload.iv);
  const cipherBytes = base64ToBytes(encryptedPayload.cipherText);

  const plainBuffer = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    cryptoKey,
    cipherBytes
  );

  const decoder = new TextDecoder();
  return JSON.parse(decoder.decode(plainBuffer));
}

export function generateStrongPassword(length = 16) {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const numbers = "23456789";
  const symbols = "!@#$%&*_-+=";
  const all = upper + lower + numbers + symbols;

  const required = [upper, lower, numbers, symbols];
  const randomValues = new Uint32Array(length);
  globalThis.crypto.getRandomValues(randomValues);

  const chars = [];
  for (let i = 0; i < required.length && i < length; i++) {
    const pool = required[i];
    chars.push(pool[randomValues[i] % pool.length]);
  }
  for (let i = chars.length; i < length; i++) {
    chars.push(all[randomValues[i] % all.length]);
  }

  // Mezcla segura Fisher-Yates
  const shuffleValues = new Uint32Array(chars.length);
  globalThis.crypto.getRandomValues(shuffleValues);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = shuffleValues[i] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  return chars.join("");
}
