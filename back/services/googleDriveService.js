/**
 * Servicio de Sincronización con Google Drive Privado (appDataFolder)
 * y Registro de Dispositivos Vinculados (Multi-dispositivo: Android + Web/PC).
 *
 * ZERO-KNOWLEDGE: Solo se suben archivos JSON ya cifrados con AES-256-GCM.
 */

import { getVaultRecord, saveVaultRecord } from "../db/localDb.js";
import { getWebClientId, setWebClientId } from "../config/googleConfig.js";
import { APP_VERSION } from "./updaterService.js";

const DRIVE_API = "https://www.googleapis.com/drive/v3/files";
const DRIVE_UPLOAD_API = "https://www.googleapis.com/upload/drive/v3/files";
const VAULT_FILE_NAME = "mis-contrasenas-vault.json";
const DEVICES_FILE_NAME = "mis-contrasenas-devices.json";
const DEVICE_ID_KEY = "mis_contrasenas_device_id";
const LAST_SYNC_KEY = "mis_contrasenas_last_cloud_sync";
const PENDING_PUSH_KEY = "mis_contrasenas_pending_cloud_push";
const DRIVE_WEB_SCOPES =
  "https://www.googleapis.com/auth/drive.appdata https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile";

const authState = {
  signedIn: false,
  email: "",
  name: "",
  photoUrl: "",
  accessToken: "",
  devices: [],
  lastSyncAt: readStorage(LAST_SYNC_KEY, ""),
  pendingPush: readStorage(PENDING_PUSH_KEY, "") === "1",
  syncing: false,
};

let gisLoadPromise = null;
let syncInFlightPromise = null;

function readStorage(key, fallback = "") {
  try {
    return localStorage.getItem(key) || fallback;
  } catch {
    return fallback;
  }
}

function writeStorage(key, value) {
  try {
    if (value) localStorage.setItem(key, value);
    else localStorage.removeItem(key);
  } catch {
    // Ignorar
  }
}

function getNativePlugin() {
  return globalThis.Capacitor?.Plugins?.GoogleDriveAuth || null;
}

function getOrCreateDeviceId() {
  let id = readStorage(DEVICE_ID_KEY, "");
  if (!id) {
    id =
      globalThis.crypto && typeof globalThis.crypto.randomUUID === "function"
        ? globalThis.crypto.randomUUID()
        : `dev_${Date.now()}_${Math.random().toString(16).slice(2)}`;
    writeStorage(DEVICE_ID_KEY, id);
  }
  return id;
}

function detectWebDeviceInfo() {
  const ua = navigator.userAgent || "";
  let browser = "Navegador Web";
  if (ua.includes("Edg/")) browser = "Microsoft Edge";
  else if (ua.includes("Chrome/")) browser = "Google Chrome";
  else if (ua.includes("Firefox/")) browser = "Firefox";
  else if (ua.includes("Safari/")) browser = "Safari";

  let os = "Web";
  if (ua.includes("Windows")) os = "Windows";
  else if (ua.includes("Android")) os = "Android Web";
  else if (ua.includes("iPhone") || ua.includes("iPad")) os = "iOS";
  else if (ua.includes("Mac OS")) os = "macOS";
  else if (ua.includes("Linux")) os = "Linux";

  return {
    deviceName: `${browser} (${os})`,
    osVersion: os,
    platform: "Web",
  };
}

async function getCurrentDeviceMetadata() {
  const native = getNativePlugin();
  let info = null;
  if (native) {
    try {
      info = await native.getDeviceInfo();
    } catch {
      info = null;
    }
  }
  if (!info) {
    info = detectWebDeviceInfo();
  }
  return {
    id: getOrCreateDeviceId(),
    name: info.deviceName || "Dispositivo",
    os: info.osVersion || info.platform || "Desconocido",
    platform: info.platform || "Web",
    appVersion: APP_VERSION,
  };
}

function loadGoogleIdentityScript() {
  if (globalThis.google?.accounts?.oauth2) {
    return Promise.resolve();
  }
  if (gisLoadPromise) return gisLoadPromise;

  gisLoadPromise = new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = "https://accounts.google.com/gsi/client";
    script.async = true;
    script.defer = true;
    script.onload = () => resolve();
    script.onerror = () => reject(new Error("No se pudo cargar Google Identity Services."));
    document.head.appendChild(script);
  });
  return gisLoadPromise;
}

async function webSignInInteractive() {
  const clientId = getWebClientId();
  if (!clientId) {
    throw new Error(
      "Para iniciar sesión con Google desde el navegador PC, configura primero el 'Web Client ID' en Ajustes."
    );
  }
  await loadGoogleIdentityScript();

  const token = await new Promise((resolve, reject) => {
    const tokenClient = globalThis.google.accounts.oauth2.initTokenClient({
      client_id: clientId,
      scope: DRIVE_WEB_SCOPES,
      callback: (resp) => {
        if (resp.error) {
          reject(new Error(resp.error_description || resp.error));
        } else if (resp.access_token) {
          resolve(resp.access_token);
        } else {
          reject(new Error("No se recibió token de acceso de Google."));
        }
      },
    });
    tokenClient.requestAccessToken({ prompt: "consent" });
  });

  const userResp = await fetch("https://www.googleapis.com/oauth2/v3/userinfo", {
    headers: { Authorization: `Bearer ${token}` },
  });
  const profile = userResp.ok ? await userResp.json() : {};

  authState.signedIn = true;
  authState.accessToken = token;
  authState.email = profile.email || "";
  authState.name = profile.name || profile.email || "Cuenta Google";
  authState.photoUrl = profile.picture || "";
  return getStatusSnapshot();
}

async function ensureValidToken() {
  if (authState.accessToken) return authState.accessToken;

  const native = getNativePlugin();
  if (native) {
    const res = await native.getTokenSilent();
    if (res?.signedIn && res?.accessToken) {
      authState.signedIn = true;
      authState.accessToken = res.accessToken;
      authState.email = res.email || "";
      authState.name = res.name || res.email || "";
      authState.photoUrl = res.photoUrl || "";
      return authState.accessToken;
    }
  }
  throw new Error("Inicia sesión con tu cuenta de Google para sincronizar.");
}

async function driveFetch(url, options = {}, retried = false) {
  const token = await ensureValidToken();
  const headers = {
    ...(options.headers || {}),
    Authorization: `Bearer ${token}`,
  };
  const resp = await fetch(url, { ...options, headers });

  if (resp.status === 401 && !retried && getNativePlugin()) {
    authState.accessToken = "";
    await ensureValidToken();
    return driveFetch(url, options, true);
  }
  return resp;
}

async function findAppDataFile(fileName) {
  const q = encodeURIComponent(`name='${fileName}' and 'appDataFolder' in parents and trashed=false`);
  const url = `${DRIVE_API}?spaces=appDataFolder&q=${q}&fields=files(id,name,modifiedTime)&pageSize=5`;
  const resp = await driveFetch(url);
  if (!resp.ok) {
    throw new Error(`Error consultando Drive privado (HTTP ${resp.status}).`);
  }
  const data = await resp.json();
  return Array.isArray(data.files) && data.files.length > 0 ? data.files[0] : null;
}

async function readAppDataJson(fileName) {
  const file = await findAppDataFile(fileName);
  if (!file) return null;

  const resp = await driveFetch(`${DRIVE_API}/${file.id}?alt=media`);
  if (!resp.ok) {
    throw new Error(`Error leyendo ${fileName} de Drive (HTTP ${resp.status}).`);
  }
  const content = await resp.json();
  return { fileId: file.id, modifiedTime: file.modifiedTime, content };
}

async function writeAppDataJson(fileName, jsonObject, existingFileId = null) {
  const boundary = `mis_contrasenas_${Date.now()}`;
  const metadata = existingFileId
    ? { name: fileName }
    : { name: fileName, parents: ["appDataFolder"] };

  const body =
    `--${boundary}\r\n` +
    `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
    `${JSON.stringify(metadata)}\r\n` +
    `--${boundary}\r\n` +
    `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
    `${JSON.stringify(jsonObject)}\r\n` +
    `--${boundary}--`;

  const url = existingFileId
    ? `${DRIVE_UPLOAD_API}/${existingFileId}?uploadType=multipart`
    : `${DRIVE_UPLOAD_API}?uploadType=multipart`;

  const resp = await driveFetch(url, {
    method: existingFileId ? "PATCH" : "POST",
    headers: {
      "Content-Type": `multipart/related; boundary=${boundary}`,
    },
    body,
  });

  if (!resp.ok) {
    throw new Error(`Error guardando ${fileName} en Drive (HTTP ${resp.status}).`);
  }
  return resp.json();
}

function getStatusSnapshot() {
  return {
    isNative: Boolean(getNativePlugin()),
    signedIn: authState.signedIn,
    email: authState.email,
    name: authState.name,
    photoUrl: authState.photoUrl,
    currentDeviceId: getOrCreateDeviceId(),
    devices: authState.devices.map((d) => ({ ...d })),
    lastSyncAt: authState.lastSyncAt,
    pendingPush: authState.pendingPush,
    syncing: authState.syncing,
    webClientId: getWebClientId(),
  };
}

function setPendingPush(flag) {
  authState.pendingPush = Boolean(flag);
  writeStorage(PENDING_PUSH_KEY, flag ? "1" : "");
}

async function registerOrVerifyCurrentDevice() {
  const meta = await getCurrentDeviceMetadata();
  const existingDoc = await readAppDataJson(DEVICES_FILE_NAME);
  const now = new Date().toISOString();

  let devices = Array.isArray(existingDoc?.content?.devices) ? existingDoc.content.devices : [];
  const existingIdx = devices.findIndex((d) => d.id === meta.id);

  if (existingIdx !== -1 && devices[existingIdx].revoked) {
    // Este dispositivo fue desvinculado desde otro equipo
    await googleDriveService.signOut();
    throw new Error("Este dispositivo fue desvinculado desde otro equipo. Vuelve a iniciar sesión si deseas conectarlo.");
  }

  const updatedDevice = {
    id: meta.id,
    name: meta.name,
    os: meta.os,
    platform: meta.platform,
    appVersion: meta.appVersion,
    linkedAt: existingIdx !== -1 ? devices[existingIdx].linkedAt : now,
    lastSeenAt: now,
    revoked: false,
  };

  if (existingIdx !== -1) {
    devices[existingIdx] = updatedDevice;
  } else {
    devices.unshift(updatedDevice);
  }

  // Ordenar por última actividad (más reciente primero) y ocultar dispositivos revocados antiguos
  const activeDevices = devices.filter((d) => !d.revoked);
  await writeAppDataJson(DEVICES_FILE_NAME, { updatedAt: now, devices }, existingDoc?.fileId || null);

  authState.devices = activeDevices.sort(
    (a, b) => new Date(b.lastSeenAt || 0) - new Date(a.lastSeenAt || 0)
  );
  return authState.devices;
}

export const googleDriveService = {
  getStatus: getStatusSnapshot,
  getWebClientId,
  setWebClientId,

  async tryRestoreSession() {
    const native = getNativePlugin();
    if (!native) return getStatusSnapshot();

    try {
      const res = await native.getTokenSilent();
      if (res?.signedIn && res?.accessToken) {
        authState.signedIn = true;
        authState.accessToken = res.accessToken;
        authState.email = res.email || "";
        authState.name = res.name || res.email || "";
        authState.photoUrl = res.photoUrl || "";
      }
    } catch {
      // Sin internet o sin sesión previa: seguir en modo offline sin molestar
    }
    return getStatusSnapshot();
  },

  async signIn() {
    const native = getNativePlugin();
    if (native) {
      const res = await native.signIn();
      authState.signedIn = Boolean(res?.signedIn);
      authState.accessToken = res?.accessToken || "";
      authState.email = res?.email || "";
      authState.name = res?.name || res?.email || "Cuenta Google";
      authState.photoUrl = res?.photoUrl || "";
      return getStatusSnapshot();
    }
    return webSignInInteractive();
  },

  async signOut() {
    const native = getNativePlugin();
    if (native) {
      try {
        await native.signOut();
      } catch {
        // Ignorar
      }
    }
    authState.signedIn = false;
    authState.accessToken = "";
    authState.email = "";
    authState.name = "";
    authState.photoUrl = "";
    authState.devices = [];
    return getStatusSnapshot();
  },

  async refreshDevices() {
    if (!authState.signedIn) return [];
    return registerOrVerifyCurrentDevice();
  },

  async unlinkDevice(targetDeviceId) {
    if (!authState.signedIn) {
      throw new Error("Inicia sesión con Google primero.");
    }
    const existingDoc = await readAppDataJson(DEVICES_FILE_NAME);
    const now = new Date().toISOString();
    const devices = Array.isArray(existingDoc?.content?.devices) ? existingDoc.content.devices : [];

    const nextDevices = devices.map((d) =>
      d.id === targetDeviceId ? { ...d, revoked: true, revokedAt: now } : d
    );

    await writeAppDataJson(
      DEVICES_FILE_NAME,
      { updatedAt: now, devices: nextDevices },
      existingDoc?.fileId || null
    );

    authState.devices = nextDevices
      .filter((d) => !d.revoked)
      .sort((a, b) => new Date(b.lastSeenAt || 0) - new Date(a.lastSeenAt || 0));

    if (targetDeviceId === getOrCreateDeviceId()) {
      await this.signOut();
      return { selfUnlinked: true, devices: [] };
    }
    return { selfUnlinked: false, devices: authState.devices };
  },

  /**
   * Sincroniza la bóveda cifrada local (IndexedDB) con Google Drive privado (appDataFolder)
   * y actualiza el registro de dispositivos vinculados. Evita llamadas concurrentes.
   */
  async syncVault() {
    if (!authState.signedIn) {
      throw new Error("Inicia sesión con Google para sincronizar.");
    }
    if (syncInFlightPromise) {
      return syncInFlightPromise;
    }

    syncInFlightPromise = (async () => {
      authState.syncing = true;
      try {
        await registerOrVerifyCurrentDevice();

        const localRecord = await getVaultRecord();
        const cloudDoc = await readAppDataJson(VAULT_FILE_NAME);
        const cloudVault = cloudDoc?.content?.encryptedVault || null;

        const now = new Date().toISOString();
        let action = "up_to_date";

        if (cloudVault && !localRecord) {
          await saveVaultRecord({
            version: cloudVault.version || 2,
            salt: cloudVault.salt,
            verifier: cloudVault.verifier,
            payload: cloudVault.payload,
            createdAt: cloudVault.createdAt || now,
            updatedAt: cloudVault.updatedAt || now,
          });
          setPendingPush(false);
          action = "pulled";
        } else if (localRecord && !cloudVault) {
          await writeAppDataJson(
            VAULT_FILE_NAME,
            {
              app: "Mis Contraseñas",
              formatVersion: 2,
              updatedAt: localRecord.updatedAt || now,
              updatedByDeviceId: getOrCreateDeviceId(),
              encryptedVault: localRecord,
            },
            cloudDoc?.fileId || null
          );
          setPendingPush(false);
          action = "pushed";
        } else if (localRecord && cloudVault) {
          const localTs = new Date(localRecord.updatedAt || 0).getTime();
          const cloudTs = new Date(cloudVault.updatedAt || 0).getTime();

          if (cloudTs > localTs && !authState.pendingPush) {
            await saveVaultRecord({
              version: cloudVault.version || 2,
              salt: cloudVault.salt,
              verifier: cloudVault.verifier,
              payload: cloudVault.payload,
              createdAt: cloudVault.createdAt || now,
              updatedAt: cloudVault.updatedAt || now,
            });
            action = "pulled";
          } else if (localTs > cloudTs || authState.pendingPush) {
            await writeAppDataJson(
              VAULT_FILE_NAME,
              {
                app: "Mis Contraseñas",
                formatVersion: 2,
                updatedAt: localRecord.updatedAt || now,
                updatedByDeviceId: getOrCreateDeviceId(),
                encryptedVault: localRecord,
              },
              cloudDoc?.fileId || null
            );
            setPendingPush(false);
            action = "pushed";
          }
        }

        authState.lastSyncAt = now;
        writeStorage(LAST_SYNC_KEY, now);
        return {
          action,
          lastSyncAt: now,
          devices: authState.devices,
        };
      } finally {
        authState.syncing = false;
        syncInFlightPromise = null;
      }
    })();

    return syncInFlightPromise;
  },

  async pushLocalVaultIfSignedIn() {
    // Marcar cambio pendiente incluso si estamos offline para subirlo al reconectar
    setPendingPush(true);
    if (!authState.signedIn) return null;
    try {
      return await this.syncVault();
    } catch {
      // Sin internet: queda pendiente y se subirá automáticamente al reconectar
      return null;
    }
  },
};
