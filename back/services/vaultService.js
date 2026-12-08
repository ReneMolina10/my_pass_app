/**
 * Servicio Principal de la Bóveda (Backend Local)
 * Soporta contraseñas, bases de datos, accesos a servidores y claves/APIs
 * con cifrado local AES-256-GCM en IndexedDB.
 */

import {
  deriveKey,
  encryptJson,
  decryptJson,
  generateSalt,
  generateStrongPassword,
  isCryptoAvailable,
} from "../crypto/cryptoService.js";
import { getVaultRecord, hasVault, saveVaultRecord } from "../db/localDb.js";

const VERIFIER_TOKEN = "MIS_CONTRASENAS_VERIFIED_V1";

export const RECORD_TYPES = {
  PASSWORD: "password",
  DATABASE: "database",
  SERVER: "server",
  SECRET: "secret",
};

// Estado volátil en memoria (se borra completamente al bloquear)
const session = {
  key: null,
  masterPassword: null,
  salt: null,
  verifier: null,
  createdAt: null,
  entries: [],
};

function createId() {
  if (globalThis.crypto && typeof globalThis.crypto.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  return `rec_${Date.now()}_${Math.random().toString(16).slice(2)}`;
}

function assertUnlocked() {
  if (!session.key) {
    throw new Error("La bóveda está bloqueada. Inicia sesión con tu clave maestra o huella.");
  }
}

function cleanStr(val) {
  return typeof val === "string" ? val.trim() : "";
}

function normalizeEntry(raw, existing = null) {
  const type = Object.values(RECORD_TYPES).includes(raw.type)
    ? raw.type
    : existing?.type || RECORD_TYPES.PASSWORD;

  const title = cleanStr(raw.title);
  if (!title) {
    throw new Error("Escribe un nombre o título para identificar el registro.");
  }

  const now = new Date().toISOString();
  const base = {
    id: existing?.id || createId(),
    type,
    title,
    category: cleanStr(raw.category) || defaultCategoryFor(type),
    environment: cleanStr(raw.environment),
    notes: cleanStr(raw.notes),
    createdAt: existing?.createdAt || now,
    updatedAt: now,
  };

  if (type === RECORD_TYPES.DATABASE) {
    const engine = cleanStr(raw.engine) || "PostgreSQL";
    const host = cleanStr(raw.host);
    const port = cleanStr(raw.port);
    const dbName = cleanStr(raw.dbName);
    const username = cleanStr(raw.username);
    const password = typeof raw.password === "string" ? raw.password : "";
    const sslMode = cleanStr(raw.sslMode) || "Prefer";

    if (!host && engine !== "SQLite") {
      throw new Error("Indica el Host o IP del servidor de base de datos.");
    }
    return { ...base, engine, host, port, dbName, username, password, sslMode };
  }

  if (type === RECORD_TYPES.SERVER) {
    const protocol = cleanStr(raw.protocol) || "SSH";
    const host = cleanStr(raw.host);
    const port = cleanStr(raw.port);
    const username = cleanStr(raw.username);
    const password = typeof raw.password === "string" ? raw.password : "";
    const privateKey = typeof raw.privateKey === "string" ? raw.privateKey.trim() : "";

    if (!host) {
      throw new Error("Indica el Host, dominio o IP del servidor.");
    }
    return { ...base, protocol, host, port, username, password, privateKey };
  }

  if (type === RECORD_TYPES.SECRET) {
    const endpoint = cleanStr(raw.endpoint);
    const apiKey = typeof raw.apiKey === "string" ? raw.apiKey.trim() : "";
    const secretValue = typeof raw.secretValue === "string" ? raw.secretValue : "";

    if (!apiKey && !secretValue) {
      throw new Error("Ingresa al menos la API Key o el valor secreto/token.");
    }
    return { ...base, endpoint, apiKey, secretValue };
  }

  // Tipo PASSWORD por defecto
  const username = cleanStr(raw.username);
  const password = typeof raw.password === "string" ? raw.password : "";
  const url = cleanStr(raw.url);

  if (!username || !password) {
    throw new Error("Completa el usuario/correo y la contraseña.");
  }
  return { ...base, username, password, url };
}

function defaultCategoryFor(type) {
  switch (type) {
    case RECORD_TYPES.DATABASE:
      return "Bases de datos";
    case RECORD_TYPES.SERVER:
      return "Servidores";
    case RECORD_TYPES.SECRET:
      return "APIs / Claves";
    default:
      return "General";
  }
}

async function persistSessionEntries() {
  assertUnlocked();
  const payload = await encryptJson({ entries: session.entries }, session.key);
  await saveVaultRecord({
    version: 2,
    salt: session.salt,
    verifier: session.verifier,
    payload,
    createdAt: session.createdAt,
    updatedAt: new Date().toISOString(),
  });
}

export function buildConnectionString(entry) {
  if (!entry || entry.type !== RECORD_TYPES.DATABASE) return "";
  const user = encodeURIComponent(entry.username || "");
  const pass = encodeURIComponent(entry.password || "");
  const auth = user ? (pass ? `${user}:${pass}@` : `${user}@`) : "";
  const host = entry.host || "localhost";
  const port = entry.port ? `:${entry.port}` : "";
  const db = entry.dbName || "";
  const engine = (entry.engine || "").toLowerCase();

  if (engine.includes("postgres")) {
    const ssl = entry.sslMode && entry.sslMode !== "Disable" ? `?sslmode=${entry.sslMode.toLowerCase()}` : "";
    return `postgresql://${auth}${host}${port}/${db}${ssl}`;
  }
  if (engine.includes("mysql") || engine.includes("maria")) {
    return `mysql://${auth}${host}${port}/${db}`;
  }
  if (engine.includes("mongo")) {
    return `mongodb://${auth}${host}${port}/${db}`;
  }
  if (engine.includes("redis")) {
    return `redis://${auth}${host}${port}${db ? `/${db}` : ""}`;
  }
  if (engine.includes("sql server") || engine.includes("mssql")) {
    return `Server=${host}${entry.port ? `,${entry.port}` : ""};Database=${db};User Id=${entry.username || ""};Password=${entry.password || ""};`;
  }
  if (engine.includes("sqlite")) {
    return db || host;
  }
  return `${engine}://${auth}${host}${port}/${db}`;
}

export function buildServerCommand(entry) {
  if (!entry || entry.type !== RECORD_TYPES.SERVER) return "";
  const protocol = (entry.protocol || "SSH").toUpperCase();
  const host = entry.host || "";
  const userPrefix = entry.username ? `${entry.username}@` : "";
  const port = entry.port || "";

  if (protocol === "SSH") {
    return `ssh ${userPrefix}${host}${port && port !== "22" ? ` -p ${port}` : ""}`;
  }
  if (protocol === "SFTP") {
    return `sftp ${port && port !== "22" ? `-P ${port} ` : ""}${userPrefix}${host}`;
  }
  return `${protocol.toLowerCase()}://${userPrefix}${host}${port ? `:${port}` : ""}`;
}

export const vaultService = {
  isCryptoAvailable,
  RECORD_TYPES,
  buildConnectionString,
  buildServerCommand,

  async isInitialized() {
    return hasVault();
  },

  isUnlocked() {
    return Boolean(session.key);
  },

  getActiveMasterPassword() {
    assertUnlocked();
    return session.masterPassword;
  },

  lock() {
    session.key = null;
    session.masterPassword = null;
    session.salt = null;
    session.verifier = null;
    session.createdAt = null;
    session.entries = [];
  },

  async createVault(masterPassword) {
    if (!isCryptoAvailable()) {
      throw new Error("El cifrado AES-256 requiere abrir la app desde localhost, HTTPS o la app Android.");
    }
    if (!masterPassword || masterPassword.length < 6) {
      throw new Error("La clave maestra debe tener al menos 6 caracteres.");
    }

    const salt = generateSalt();
    const key = await deriveKey(masterPassword, salt);
    const verifier = await encryptJson({ token: VERIFIER_TOKEN }, key);
    const createdAt = new Date().toISOString();

    session.key = key;
    session.masterPassword = masterPassword;
    session.salt = salt;
    session.verifier = verifier;
    session.createdAt = createdAt;
    session.entries = [];

    await persistSessionEntries();
    return { count: 0 };
  },

  async unlockVault(masterPassword) {
    if (!isCryptoAvailable()) {
      throw new Error("El cifrado AES-256 requiere abrir la app desde localhost, HTTPS o la app Android.");
    }
    if (!masterPassword) {
      throw new Error("Ingresa tu clave maestra.");
    }

    const record = await getVaultRecord();
    if (!record) {
      throw new Error("Aún no existe una bóveda creada en este dispositivo.");
    }

    try {
      const key = await deriveKey(masterPassword, record.salt);
      const verified = await decryptJson(record.verifier, key);
      if (verified?.token !== VERIFIER_TOKEN) {
        throw new Error("Verificación inválida.");
      }

      const decryptedPayload = await decryptJson(record.payload, key);
      const rawEntries = Array.isArray(decryptedPayload?.entries) ? decryptedPayload.entries : [];

      // Compatibilidad automática con registros v1
      session.entries = rawEntries.map((item) => ({
        type: RECORD_TYPES.PASSWORD,
        ...item,
      }));
      session.key = key;
      session.masterPassword = masterPassword;
      session.salt = record.salt;
      session.verifier = record.verifier;
      session.createdAt = record.createdAt;

      return { count: session.entries.length };
    } catch {
      this.lock();
      throw new Error("Clave maestra incorrecta. Inténtalo de nuevo.");
    }
  },

  async reloadFromLocalDb() {
    if (!session.masterPassword) return false;
    await this.unlockVault(session.masterPassword);
    return true;
  },

  listEntries({ query = "", type = "all" } = {}) {
    assertUnlocked();
    const q = query.trim().toLowerCase();

    return session.entries
      .filter((item) => {
        const entryType = item.type || RECORD_TYPES.PASSWORD;
        if (type !== "all" && entryType !== type) return false;
        if (!q) return true;

        const searchable = [
          item.title,
          item.username,
          item.category,
          item.environment,
          item.host,
          item.port,
          item.dbName,
          item.engine,
          item.protocol,
          item.url,
          item.endpoint,
          item.notes,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();

        return searchable.includes(q);
      })
      .sort((a, b) => new Date(b.updatedAt) - new Date(a.updatedAt))
      .map((item) => ({ ...item }));
  },

  getEntryById(id) {
    assertUnlocked();
    const found = session.entries.find((item) => item.id === id);
    return found ? { ...found } : null;
  },

  async addEntry(data) {
    assertUnlocked();
    const entry = normalizeEntry(data);
    session.entries.unshift(entry);
    await persistSessionEntries();
    return { ...entry };
  },

  async updateEntry(id, data) {
    assertUnlocked();
    const index = session.entries.findIndex((item) => item.id === id);
    if (index === -1) {
      throw new Error("No se encontró el registro a actualizar.");
    }

    const updated = normalizeEntry(data, session.entries[index]);
    session.entries[index] = updated;
    await persistSessionEntries();
    return { ...updated };
  },

  async deleteEntry(id) {
    assertUnlocked();
    const next = session.entries.filter((item) => item.id !== id);
    if (next.length === session.entries.length) {
      throw new Error("No se encontró el registro a eliminar.");
    }
    session.entries = next;
    await persistSessionEntries();
    return true;
  },

  generatePassword(length = 18) {
    return generateStrongPassword(length);
  },

  async exportEncryptedBackup() {
    assertUnlocked();
    const record = await getVaultRecord();
    if (!record) {
      throw new Error("No hay datos para exportar.");
    }
    return JSON.stringify(
      {
        app: "Mis Contraseñas",
        formatVersion: 2,
        exportedAt: new Date().toISOString(),
        encryptedVault: record,
      },
      null,
      2
    );
  },

  async importEncryptedBackup(jsonText) {
    let parsed;
    try {
      parsed = JSON.parse(jsonText);
    } catch {
      throw new Error("El archivo no es un JSON válido.");
    }

    const encryptedVault = parsed?.encryptedVault;
    if (
      !encryptedVault ||
      !encryptedVault.salt ||
      !encryptedVault.verifier?.iv ||
      !encryptedVault.verifier?.cipherText ||
      !encryptedVault.payload?.iv ||
      !encryptedVault.payload?.cipherText
    ) {
      throw new Error("El archivo no corresponde a un respaldo cifrado válido de Mis Contraseñas.");
    }

    await saveVaultRecord({
      version: encryptedVault.version || 2,
      salt: encryptedVault.salt,
      verifier: encryptedVault.verifier,
      payload: encryptedVault.payload,
      createdAt: encryptedVault.createdAt || new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });

    this.lock();
    return true;
  },
};
