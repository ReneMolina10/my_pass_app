/**
 * Capa de Base de Datos Local (IndexedDB)
 * Almacena únicamente la bóveda cifrada en el dispositivo Android.
 */

const DB_NAME = "MisContrasenasDB";
const DB_VERSION = 1;
const STORE_NAME = "vault";
const VAULT_RECORD_ID = "main_vault";

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: "id" });
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("No se pudo abrir la base de datos local."));
  });
}

export async function getVaultRecord() {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readonly");
    const store = tx.objectStore(STORE_NAME);
    const req = store.get(VAULT_RECORD_ID);

    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error || new Error("Error al leer la bóveda local."));
    tx.oncomplete = () => db.close();
  });
}

export async function hasVault() {
  const record = await getVaultRecord();
  return Boolean(record);
}

export async function saveVaultRecord(vaultData) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const store = tx.objectStore(STORE_NAME);
    const record = {
      id: VAULT_RECORD_ID,
      ...vaultData,
    };

    const req = store.put(record);
    req.onsuccess = () => resolve(record);
    req.onerror = () => reject(req.error || new Error("Error al guardar la bóveda local."));
    tx.oncomplete = () => db.close();
  });
}

export async function clearVault() {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const store = tx.objectStore(STORE_NAME);
    const req = store.delete(VAULT_RECORD_ID);

    req.onsuccess = () => resolve(true);
    req.onerror = () => reject(req.error || new Error("Error al borrar la bóveda local."));
    tx.oncomplete = () => db.close();
  });
}
