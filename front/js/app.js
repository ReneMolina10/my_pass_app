/**
 * Controlador Frontend de Mis Contraseñas
 * Soporta contraseñas, bases de datos, servidores, APIs/claves,
 * desbloqueo por huella dactilar y actualizaciones OTA sin reinstalar.
 */

import { backend } from "../../back/index.js";

const { RECORD_TYPES } = backend.vault;

const DB_DEFAULT_PORTS = {
  PostgreSQL: "5432",
  MySQL: "3306",
  MariaDB: "3306",
  MongoDB: "27017",
  "SQL Server": "1433",
  Redis: "6379",
  Oracle: "1521",
  SQLite: "",
};

const SERVER_DEFAULT_PORTS = {
  SSH: "22",
  SFTP: "22",
  RDP: "3389",
  FTP: "21",
  HTTPS: "443",
};

const ui = {
  cryptoWarning: document.getElementById("cryptoWarning"),
  authScreen: document.getElementById("authScreen"),
  vaultScreen: document.getElementById("vaultScreen"),
  biometricOnlyBox: document.getElementById("biometricOnlyBox"),
  biometricUnlockBtn: document.getElementById("biometricUnlockBtn"),
  bioAuthError: document.getElementById("bioAuthError"),
  showMasterFallbackBtn: document.getElementById("showMasterFallbackBtn"),
  authCard: document.getElementById("authCard"),
  authCardTitle: document.getElementById("authCardTitle"),
  authCardDesc: document.getElementById("authCardDesc"),
  authForm: document.getElementById("authForm"),
  masterPassword: document.getElementById("masterPassword"),
  confirmField: document.getElementById("confirmField"),
  confirmPassword: document.getElementById("confirmPassword"),
  authError: document.getElementById("authError"),
  authSubmitBtn: document.getElementById("authSubmitBtn"),
  authImportWrap: document.getElementById("authImportWrap"),
  authGoogleRestoreBtn: document.getElementById("authGoogleRestoreBtn"),
  authImportBtn: document.getElementById("authImportBtn"),
  authVersionLabel: document.getElementById("authVersionLabel"),

  vaultCount: document.getElementById("vaultCount"),
  settingsBtn: document.getElementById("settingsBtn"),
  lockBtn: document.getElementById("lockBtn"),
  otaBanner: document.getElementById("otaBanner"),
  otaBannerTitle: document.getElementById("otaBannerTitle"),
  otaBannerText: document.getElementById("otaBannerText"),
  otaBannerBtn: document.getElementById("otaBannerBtn"),
  searchInput: document.getElementById("searchInput"),
  typeFilterBar: document.getElementById("typeFilterBar"),
  entriesContainer: document.getElementById("entriesContainer"),
  emptyState: document.getElementById("emptyState"),
  addBtn: document.getElementById("addBtn"),

  entryModal: document.getElementById("entryModal"),
  modalTitle: document.getElementById("modalTitle"),
  closeModalBtn: document.getElementById("closeModalBtn"),
  cancelModalBtn: document.getElementById("cancelModalBtn"),
  entryForm: document.getElementById("entryForm"),
  entryId: document.getElementById("entryId"),
  entryType: document.getElementById("entryType"),
  typeSelector: document.getElementById("typeSelector"),
  entryTitleLabel: document.getElementById("entryTitleLabel"),
  entryTitle: document.getElementById("entryTitle"),
  entryEnv: document.getElementById("entryEnv"),
  fieldsPassword: document.getElementById("fieldsPassword"),
  entryCategory: document.getElementById("entryCategory"),
  entryUrl: document.getElementById("entryUrl"),
  fieldsDatabase: document.getElementById("fieldsDatabase"),
  dbEngine: document.getElementById("dbEngine"),
  dbSsl: document.getElementById("dbSsl"),
  dbHost: document.getElementById("dbHost"),
  dbPort: document.getElementById("dbPort"),
  dbName: document.getElementById("dbName"),
  fieldsServer: document.getElementById("fieldsServer"),
  srvProtocol: document.getElementById("srvProtocol"),
  srvPort: document.getElementById("srvPort"),
  srvHost: document.getElementById("srvHost"),
  fieldsCredentials: document.getElementById("fieldsCredentials"),
  entryUserLabel: document.getElementById("entryUserLabel"),
  entryUser: document.getElementById("entryUser"),
  entryPassLabel: document.getElementById("entryPassLabel"),
  entryPass: document.getElementById("entryPass"),
  generatePassBtn: document.getElementById("generatePassBtn"),
  fieldsServerKey: document.getElementById("fieldsServerKey"),
  srvPrivateKey: document.getElementById("srvPrivateKey"),
  fieldsSecret: document.getElementById("fieldsSecret"),
  secEndpoint: document.getElementById("secEndpoint"),
  secApiKey: document.getElementById("secApiKey"),
  secValue: document.getElementById("secValue"),
  entryNotes: document.getElementById("entryNotes"),
  entryError: document.getElementById("entryError"),

  settingsModal: document.getElementById("settingsModal"),
  closeSettingsBtn: document.getElementById("closeSettingsBtn"),
  cloudBadge: document.getElementById("cloudBadge"),
  cloudStatusText: document.getElementById("cloudStatusText"),
  cloudDisconnectedBox: document.getElementById("cloudDisconnectedBox"),
  webClientIdWrap: document.getElementById("webClientIdWrap"),
  webClientIdInput: document.getElementById("webClientIdInput"),
  saveWebClientIdBtn: document.getElementById("saveWebClientIdBtn"),
  googleSignInBtn: document.getElementById("googleSignInBtn"),
  cloudConnectedBox: document.getElementById("cloudConnectedBox"),
  cloudAccountName: document.getElementById("cloudAccountName"),
  cloudAccountEmail: document.getElementById("cloudAccountEmail"),
  cloudLastSync: document.getElementById("cloudLastSync"),
  cloudSyncBtn: document.getElementById("cloudSyncBtn"),
  googleSignOutBtn: document.getElementById("googleSignOutBtn"),
  refreshDevicesBtn: document.getElementById("refreshDevicesBtn"),
  linkedDevicesList: document.getElementById("linkedDevicesList"),
  bioBadge: document.getElementById("bioBadge"),
  bioStatusText: document.getElementById("bioStatusText"),
  bioToggleBtn: document.getElementById("bioToggleBtn"),
  otaVersionBadge: document.getElementById("otaVersionBadge"),
  otaUrlInput: document.getElementById("otaUrlInput"),
  saveOtaUrlBtn: document.getElementById("saveOtaUrlBtn"),
  checkOtaBtn: document.getElementById("checkOtaBtn"),
  otaResultBox: document.getElementById("otaResultBox"),
  otaResultText: document.getElementById("otaResultText"),
  applyOtaBtn: document.getElementById("applyOtaBtn"),
  resetOtaBtn: document.getElementById("resetOtaBtn"),
  exportBackupBtn: document.getElementById("exportBackupBtn"),
  importBackupBtn: document.getElementById("importBackupBtn"),
  importFileInput: document.getElementById("importFileInput"),

  toast: document.getElementById("toast"),
};

const state = {
  vaultExists: false,
  selectedType: "all",
  searchQuery: "",
  revealedIds: new Set(),
  expandedIds: new Set(),
  showingMasterFallback: false,
  bioStatus: { supported: false, available: false, enabled: false, reason: "" },
  otaInfo: { supported: false, activeVersion: backend.APP_VERSION, isUsingOta: false, updateUrl: "" },
  pendingOta: null,
  lastOtaCheckAt: 0,
  lastCloudSyncTriggerAt: 0,
  cloudSyncInterval: null,
  toastTimer: null,
  inactivityTimer: null,
  autoBioAttempted: false,
};

const INACTIVITY_LOCK_MS = 5 * 60 * 1000;

function showToast(message) {
  ui.toast.textContent = message;
  ui.toast.classList.remove("hidden");
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => {
    ui.toast.classList.add("hidden");
  }, 2600);
}

function showError(el, message) {
  el.textContent = message;
  el.classList.remove("hidden");
}

function hideError(el) {
  el.textContent = "";
  el.classList.add("hidden");
}

function resetInactivityTimer() {
  clearTimeout(state.inactivityTimer);
  if (!backend.vault.isUnlocked()) return;
  state.inactivityTimer = setTimeout(() => {
    lockVault("Bóveda bloqueada por inactividad");
  }, INACTIVITY_LOCK_MS);
}

async function copyText(text, label) {
  if (!text) {
    showToast(`No hay ${label.toLowerCase()} para copiar`);
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
    showToast(`${label} copiado`);
  } catch {
    showToast("No se pudo copiar al portapapeles");
  }
}

/* =================================================== */
/* BIOMETRÍA (HUELLA DACTILAR)                         */
/* =================================================== */
async function refreshBiometricStatus() {
  state.bioStatus = await backend.biometric.getStatus();

  const canQuickUnlock = state.vaultExists && state.bioStatus.available && state.bioStatus.enabled;
  ui.biometricOnlyBox.classList.toggle("hidden", !canQuickUnlock);
  ui.authCard.classList.toggle("hidden", canQuickUnlock && !state.showingMasterFallback);
  ui.showMasterFallbackBtn.textContent = state.showingMasterFallback
    ? "Ocultar clave maestra"
    : "Usar clave maestra";

  if (!state.bioStatus.supported) {
    ui.bioBadge.textContent = "Solo Android";
    ui.bioStatusText.textContent = state.bioStatus.reason;
    ui.bioToggleBtn.disabled = true;
    ui.bioToggleBtn.textContent = "Disponible en app Android";
    return;
  }

  if (!state.bioStatus.available) {
    ui.bioBadge.textContent = "No configurado";
    ui.bioStatusText.textContent = state.bioStatus.reason;
    ui.bioToggleBtn.disabled = true;
    ui.bioToggleBtn.textContent = "Configura una huella en Android";
    return;
  }

  ui.bioToggleBtn.disabled = false;
  if (state.bioStatus.enabled) {
    ui.bioBadge.textContent = "Activa";
    ui.bioStatusText.textContent =
      "Tu clave maestra está protegida en Android Keystore y se desbloquea con tu huella.";
    ui.bioToggleBtn.textContent = "Desactivar huella dactilar";
    ui.bioToggleBtn.className = "btn btn-danger-ghost btn-block";
  } else {
    ui.bioBadge.textContent = "Inactiva";
    ui.bioStatusText.textContent =
      "Activa tu huella dactilar para entrar rápido sin escribir tu clave maestra.";
    ui.bioToggleBtn.textContent = "Activar huella dactilar";
    ui.bioToggleBtn.className = "btn btn-primary btn-block";
  }
}

async function unlockWithBiometric() {
  hideError(ui.authError);
  hideError(ui.bioAuthError);
  try {
    const secret = await backend.biometric.authenticate();
    await backend.vault.unlockVault(secret);
    showToast("Desbloqueado con huella dactilar");
    showVaultScreen();
  } catch (err) {
    const msg = err?.message || "";
    if (msg && !msg.toLowerCase().includes("cancel") && !msg.toLowerCase().includes("maestra")) {
      showError(ui.bioAuthError, msg);
    }
  }
}

/* =================================================== */
/* ACTUALIZACIONES OTA SIN REINSTALAR                  */
/* =================================================== */
async function refreshOtaInfo() {
  try {
    state.otaInfo = await backend.updater.getInfo();
  } catch {
    state.otaInfo = {
      supported: false,
      activeVersion: backend.APP_VERSION,
      isUsingOta: false,
      updateUrl: "",
    };
  }

  const tag = state.otaInfo.isUsingOta
    ? `v${state.otaInfo.activeVersion} (OTA)`
    : `v${state.otaInfo.activeVersion}`;
  ui.otaVersionBadge.textContent = tag;
  ui.authVersionLabel.textContent = `${tag} · Cifrado local AES-256-GCM`;
  ui.otaUrlInput.value = state.otaInfo.updateUrl || "";
  ui.resetOtaBtn.classList.toggle("hidden", !state.otaInfo.isUsingOta);

  if (!state.otaInfo.supported) {
    ui.saveOtaUrlBtn.disabled = true;
    ui.checkOtaBtn.disabled = true;
  }
}

async function silentCheckOta(force = false) {
  if (!state.otaInfo.supported || !state.otaInfo.updateUrl) return;
  const now = Date.now();
  if (!force && now - state.lastOtaCheckAt < 60000) return;
  state.lastOtaCheckAt = now;

  try {
    const result = await backend.updater.checkUpdate(state.otaInfo.updateUrl);
    if (result?.hasUpdate) {
      state.pendingOta = result;
      ui.otaBannerTitle.textContent = `Existe una nueva versión (v${result.remoteVersion})`;
      ui.otaBannerText.textContent = result.notes || "Lista para instalar sin reinstalar la app";
      ui.otaBannerBtn.textContent = "Actualizar";
      ui.otaBannerBtn.disabled = false;
      ui.otaBanner.classList.remove("hidden");
    } else {
      ui.otaBanner.classList.add("hidden");
    }
  } catch {
    // Sin conexión o error silencioso: la app sigue 100% offline.
  }
}

async function applyPendingOta() {
  if (!state.pendingOta) return;
  ui.applyOtaBtn.disabled = true;
  ui.otaBannerBtn.disabled = true;
  ui.otaBannerBtn.textContent = "Actualizando...";
  showToast(`Descargando v${state.pendingOta.remoteVersion}...`);
  try {
    await backend.updater.downloadAndApply(state.pendingOta);
    showToast("Actualización aplicada. Recargando...");
  } catch (err) {
    showToast(err?.message || "No se pudo aplicar la actualización");
    ui.applyOtaBtn.disabled = false;
    ui.otaBannerBtn.disabled = false;
    ui.otaBannerBtn.textContent = "Actualizar";
  }
}

/* =================================================== */
/* GOOGLE DRIVE PRIVADO Y DISPOSITIVOS VINCULADOS      */
/* =================================================== */
function formatShortDate(iso) {
  if (!iso) return "Sin sincronizar aún";
  try {
    return new Date(iso).toLocaleString("es", {
      day: "2-digit",
      month: "short",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return iso;
  }
}

function renderLinkedDevices(devices, currentDeviceId) {
  ui.linkedDevicesList.textContent = "";
  if (!devices || devices.length === 0) {
    const empty = document.createElement("p");
    empty.className = "settings-desc";
    empty.textContent = "Aún no hay dispositivos registrados. Pulsa Sincronizar ahora.";
    ui.linkedDevicesList.append(empty);
    return;
  }

  for (const dev of devices) {
    const isCurrent = dev.id === currentDeviceId;
    const item = document.createElement("div");
    item.className = "device-item";

    const info = document.createElement("div");
    info.className = "device-info";

    const nameRow = document.createElement("div");
    nameRow.className = "device-name-row";

    const nameEl = document.createElement("span");
    nameEl.className = "device-name";
    nameEl.textContent = dev.name || "Dispositivo";
    nameRow.append(nameEl);

    if (isCurrent) {
      const tag = document.createElement("span");
      tag.className = "badge badge-current";
      tag.textContent = "Este dispositivo";
      nameRow.append(tag);
    }

    const meta = document.createElement("span");
    meta.className = "device-meta";
    meta.textContent = `${dev.os || dev.platform || ""} · v${dev.appVersion || "?"} · Última actividad: ${formatShortDate(dev.lastSeenAt)}`;

    info.append(nameRow, meta);

    const unlinkBtn = document.createElement("button");
    unlinkBtn.type = "button";
    unlinkBtn.className = "btn btn-ghost btn-danger-ghost btn-xs";
    unlinkBtn.textContent = "Desvincular";
    unlinkBtn.addEventListener("click", async () => {
      const msg = isCurrent
        ? "¿Desvincular este dispositivo de tu cuenta Google? Tus datos locales seguirán intactos."
        : `¿Desvincular "${dev.name}" de tu cuenta Google Drive privada?`;
      if (!window.confirm(msg)) return;
      try {
        await backend.cloud.unlinkDevice(dev.id);
        renderCloudStatus();
        showToast(isCurrent ? "Dispositivo desvinculado" : `"${dev.name}" desvinculado`);
      } catch (err) {
        showToast(err?.message || "No se pudo desvincular el dispositivo");
      }
    });

    item.append(info, unlinkBtn);
    ui.linkedDevicesList.append(item);
  }
}

function renderCloudStatus() {
  const status = backend.cloud.getStatus();
  ui.webClientIdWrap.classList.toggle("hidden", status.isNative);
  if (!status.isNative) {
    ui.webClientIdInput.value = status.webClientId || "";
  }

  if (status.signedIn) {
    ui.cloudBadge.textContent = "Conectado";
    ui.cloudBadge.className = "badge badge-current";
    ui.cloudDisconnectedBox.classList.add("hidden");
    ui.cloudConnectedBox.classList.remove("hidden");
    ui.cloudAccountName.textContent = status.name || "Cuenta Google";
    ui.cloudAccountEmail.textContent = status.email || "";
    ui.cloudLastSync.textContent = `Última sincronización: ${formatShortDate(status.lastSyncAt)}`;
    renderLinkedDevices(status.devices, status.currentDeviceId);
  } else {
    ui.cloudBadge.textContent = "Desconectado";
    ui.cloudBadge.className = "badge";
    ui.cloudDisconnectedBox.classList.remove("hidden");
    ui.cloudConnectedBox.classList.add("hidden");
  }
}

function updateVaultHeaderMeta(totalCount = null) {
  const count = totalCount !== null ? totalCount : (backend.vault.isUnlocked() ? backend.vault.listEntries().length : 0);
  const countLabel = count === 1 ? "1 registro" : `${count} registros`;
  const cloud = backend.cloud.getStatus();

  let cloudLabel = `v${state.otaInfo.activeVersion}`;
  if (cloud.signedIn) {
    if (cloud.syncing) cloudLabel = "Sincronizando Drive...";
    else if (cloud.pendingPush) cloudLabel = "Pendiente de red";
    else cloudLabel = "Drive sincronizado";
  }

  ui.vaultCount.textContent = `${countLabel} · ${cloudLabel}`;
}

async function syncCloudVault({ silent = false, force = false } = {}) {
  const status = backend.cloud.getStatus();
  if (!status.signedIn) return null;

  const now = Date.now();
  if (!force && silent && now - state.lastCloudSyncTriggerAt < 12000 && !status.pendingPush) {
    return null;
  }
  state.lastCloudSyncTriggerAt = now;

  try {
    if (backend.vault.isUnlocked()) {
      ui.vaultCount.textContent = `${backend.vault.listEntries().length} registros · Sincronizando Drive...`;
    }
    const res = await backend.cloud.syncVault();
    renderCloudStatus();

    if (res.action === "pulled") {
      state.vaultExists = true;
      if (backend.vault.isUnlocked()) {
        try {
          await backend.vault.reloadFromLocalDb();
          renderEntries();
          showToast("Actualizado desde Google Drive");
        } catch {
          lockVault("Se descargó una bóveda desde Drive. Ingresa tu clave maestra.");
        }
      } else {
        updateAuthScreenMode();
        if (!silent) showToast("Bóveda descargada desde Google Drive. Ingresa tu clave maestra.");
      }
    } else if (res.action === "pushed") {
      if (backend.vault.isUnlocked()) updateVaultHeaderMeta();
      if (!silent) showToast("Bóveda cifrada guardada en Google Drive privado");
    } else {
      if (backend.vault.isUnlocked()) updateVaultHeaderMeta();
      if (!silent) showToast("Todo sincronizado con Google Drive");
    }
    return res;
  } catch (err) {
    renderCloudStatus();
    if (backend.vault.isUnlocked()) updateVaultHeaderMeta();
    if (!silent) {
      showToast(err?.message || "No se pudo sincronizar con Google Drive");
    }
    return null;
  }
}

async function autoPushCloudAfterMutation() {
  if (backend.vault.isUnlocked()) updateVaultHeaderMeta();
  await backend.cloud.pushLocalVaultIfSignedIn();
  renderCloudStatus();
  if (backend.vault.isUnlocked()) updateVaultHeaderMeta();
}

/* =================================================== */
/* PANTALLAS AUTH / BÓVEDA                             */
/* =================================================== */
function updateAuthScreenMode() {
  hideError(ui.authError);
  ui.masterPassword.value = "";
  ui.confirmPassword.value = "";

  if (state.vaultExists) {
    ui.authCardTitle.textContent = "Desbloquear bóveda";
    ui.authCardDesc.textContent =
      "Ingresa tu clave maestra o usa tu huella dactilar para acceder a tus registros locales.";
    ui.confirmField.classList.add("hidden");
    ui.authSubmitBtn.textContent = "Entrar a Mis Contraseñas";
    ui.masterPassword.placeholder = "Escribe tu clave maestra";
  } else {
    ui.authCardTitle.textContent = "Configura tu clave maestra";
    ui.authCardDesc.textContent =
      "Crea una clave maestra para cifrar tu bóveda local. Después podrás activar la huella dactilar en Ajustes.";
    ui.confirmField.classList.remove("hidden");
    ui.authSubmitBtn.textContent = "Crear mi bóveda local";
    ui.masterPassword.placeholder = "Mínimo 6 caracteres";
  }
}

function showVaultScreen() {
  ui.authScreen.classList.add("hidden");
  ui.vaultScreen.classList.remove("hidden");
  renderEntries();
  resetInactivityTimer();
  silentCheckOta();
  syncCloudVault({ silent: true });
}

function lockVault(reason = "Bóveda bloqueada") {
  backend.vault.lock();
  state.revealedIds.clear();
  state.expandedIds.clear();
  state.showingMasterFallback = false;
  clearTimeout(state.inactivityTimer);
  closeEntryModal();
  closeSettingsModal();
  ui.vaultScreen.classList.add("hidden");
  ui.authScreen.classList.remove("hidden");
  updateAuthScreenMode();
  refreshBiometricStatus();
  showToast(reason);
}

/* =================================================== */
/* RENDER DE REGISTROS (4 TIPOS)                       */
/* =================================================== */
function makeMetaItem(label, value, full = false) {
  const wrap = document.createElement("div");
  wrap.className = full ? "meta-item full" : "meta-item";
  const lbl = document.createElement("span");
  lbl.className = "meta-label";
  lbl.textContent = label;
  const val = document.createElement("span");
  val.className = "meta-val";
  val.textContent = value;
  wrap.append(lbl, val);
  return wrap;
}

function makeSecretRow(secretValue, entryId, labelPrefix = "") {
  const isRevealed = state.revealedIds.has(entryId);
  const box = document.createElement("div");
  box.className = "entry-secret";

  const text = document.createElement("span");
  const masked = "•".repeat(Math.min(Math.max(secretValue.length, 6), 14));
  text.textContent = isRevealed ? `${labelPrefix}${secretValue}` : `${labelPrefix}${masked}`;

  const toggleBtn = document.createElement("button");
  toggleBtn.type = "button";
  toggleBtn.className = "btn btn-ghost";
  toggleBtn.textContent = isRevealed ? "Ocultar" : "Ver";
  toggleBtn.addEventListener("click", () => {
    if (state.revealedIds.has(entryId)) {
      state.revealedIds.delete(entryId);
    } else {
      state.revealedIds.add(entryId);
    }
    renderEntries();
  });

  box.append(text, toggleBtn);
  return box;
}

function renderEntries() {
  const entries = backend.vault.listEntries({
    query: state.searchQuery,
    type: state.selectedType,
  });

  const totalCount = backend.vault.listEntries().length;
  updateVaultHeaderMeta(totalCount);

  ui.entriesContainer.textContent = "";

  if (entries.length === 0) {
    ui.emptyState.classList.remove("hidden");
    if (totalCount > 0) {
      ui.emptyState.querySelector("h2").textContent = "Sin coincidencias";
      ui.emptyState.querySelector("p").textContent =
        "Prueba con otro término de búsqueda o cambia el filtro superior.";
    } else {
      ui.emptyState.querySelector("h2").textContent = "Tu bóveda está vacía";
      ui.emptyState.querySelector("p").innerHTML =
        "Pulsa el botón <strong>+</strong> para guardar contraseñas, bases de datos, servidores o API keys.";
    }
    return;
  }

  ui.emptyState.classList.add("hidden");
  const fragment = document.createDocumentFragment();

  for (const entry of entries) {
    const type = entry.type || RECORD_TYPES.PASSWORD;
    const isExpanded = state.expandedIds.has(entry.id);

    const card = document.createElement("article");
    card.className = isExpanded ? "entry-card expanded" : "entry-card";

    // Fila compacta en una sola línea + botón expandir/colapsar
    const row = document.createElement("div");
    row.className = "entry-row";

    const rowMain = document.createElement("div");
    rowMain.className = "entry-row-main";

    const titleEl = document.createElement("h3");
    titleEl.className = "entry-title";
    titleEl.textContent = entry.title;
    rowMain.append(titleEl);

    const rowRight = document.createElement("div");
    rowRight.className = "entry-row-right";

    const typeBadge = document.createElement("span");
    if (type === RECORD_TYPES.DATABASE) {
      typeBadge.className = "badge badge-db";
      typeBadge.textContent = entry.engine || "BD";
    } else if (type === RECORD_TYPES.SERVER) {
      typeBadge.className = "badge badge-server";
      typeBadge.textContent = entry.protocol || "Servidor";
    } else if (type === RECORD_TYPES.SECRET) {
      typeBadge.className = "badge badge-secret";
      typeBadge.textContent = "API";
    } else {
      typeBadge.className = "badge";
      typeBadge.textContent = entry.category || "Clave";
    }
    rowRight.append(typeBadge);

    if (entry.environment) {
      const envBadge = document.createElement("span");
      envBadge.className = "badge badge-env";
      envBadge.textContent = entry.environment;
      rowRight.append(envBadge);
    }

    const collapseBtn = document.createElement("button");
    collapseBtn.type = "button";
    collapseBtn.className = "collapse-btn";
    collapseBtn.setAttribute("aria-expanded", String(isExpanded));
    collapseBtn.setAttribute("aria-label", isExpanded ? "Colapsar información" : "Expandir información");
    collapseBtn.innerHTML =
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"></polyline></svg>';

    const toggleExpand = () => {
      if (state.expandedIds.has(entry.id)) {
        state.expandedIds.delete(entry.id);
        state.revealedIds.delete(entry.id);
      } else {
        state.expandedIds.add(entry.id);
      }
      renderEntries();
    };

    row.addEventListener("click", toggleExpand);
    collapseBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      toggleExpand();
    });

    rowRight.append(collapseBtn);
    row.append(rowMain, rowRight);
    card.append(row);

    // Contenido desplegable (solo si está expandido)
    if (isExpanded) {
      const body = document.createElement("div");
      body.className = "entry-body";

      const subEl = document.createElement("p");
      subEl.className = "entry-subtitle";
      if (type === RECORD_TYPES.DATABASE) {
        subEl.textContent = `${entry.host || "local"}${entry.port ? `:${entry.port}` : ""}${entry.dbName ? ` / ${entry.dbName}` : ""}`;
      } else if (type === RECORD_TYPES.SERVER) {
        subEl.textContent = `${entry.username ? `${entry.username}@` : ""}${entry.host}${entry.port ? `:${entry.port}` : ""}`;
      } else if (type === RECORD_TYPES.SECRET) {
        subEl.textContent = entry.endpoint || "Clave / Token privado";
      } else {
        subEl.textContent = entry.username || "";
      }
      if (subEl.textContent) body.append(subEl);

      // Detalles técnicos por tipo
      if (type === RECORD_TYPES.DATABASE) {
        const grid = document.createElement("div");
        grid.className = "meta-grid";
        if (entry.username) grid.append(makeMetaItem("Usuario", entry.username));
        if (entry.dbName) grid.append(makeMetaItem("Base de datos", entry.dbName));
        if (entry.host) grid.append(makeMetaItem("Host : Puerto", `${entry.host}${entry.port ? `:${entry.port}` : ""}`));
        if (entry.sslMode) grid.append(makeMetaItem("SSL", entry.sslMode));
        body.append(grid);
        if (entry.password) body.append(makeSecretRow(entry.password, entry.id));
      } else if (type === RECORD_TYPES.SERVER) {
        const grid = document.createElement("div");
        grid.className = "meta-grid";
        grid.append(makeMetaItem("Host / IP", `${entry.host}${entry.port ? `:${entry.port}` : ""}`));
        if (entry.username) grid.append(makeMetaItem("Usuario", entry.username));
        if (entry.privateKey) grid.append(makeMetaItem("Clave SSH / PEM", "Guardada y cifrada", true));
        body.append(grid);
        if (entry.password) body.append(makeSecretRow(entry.password, entry.id));
      } else if (type === RECORD_TYPES.SECRET) {
        const grid = document.createElement("div");
        grid.className = "meta-grid";
        if (entry.apiKey) grid.append(makeMetaItem("API Key / ID", entry.apiKey, true));
        if (entry.endpoint) grid.append(makeMetaItem("Endpoint", entry.endpoint, true));
        if (grid.children.length > 0) body.append(grid);
        if (entry.secretValue) body.append(makeSecretRow(entry.secretValue, entry.id));
      } else {
        if (entry.url) {
          const grid = document.createElement("div");
          grid.className = "meta-grid";
          grid.append(makeMetaItem("URL", entry.url, true));
          body.append(grid);
        }
        body.append(makeSecretRow(entry.password, entry.id));
      }

      if (entry.notes) {
        const notesEl = document.createElement("p");
        notesEl.className = "entry-notes";
        notesEl.textContent = entry.notes;
        body.append(notesEl);
      }

      // Acciones rápidas según el tipo
      const actions = document.createElement("div");
      actions.className = "entry-actions";

      if (type === RECORD_TYPES.DATABASE) {
        const uriBtn = document.createElement("button");
        uriBtn.type = "button";
        uriBtn.className = "btn btn-primary";
        uriBtn.textContent = "Copiar URI";
        uriBtn.addEventListener("click", () =>
          copyText(backend.vault.buildConnectionString(entry), "Cadena de conexión")
        );
        actions.append(uriBtn);

        if (entry.password) {
          const passBtn = document.createElement("button");
          passBtn.type = "button";
          passBtn.className = "btn btn-secondary";
          passBtn.textContent = "Copiar clave";
          passBtn.addEventListener("click", () => copyText(entry.password, "Contraseña BD"));
          actions.append(passBtn);
        }
      } else if (type === RECORD_TYPES.SERVER) {
        const cmdBtn = document.createElement("button");
        cmdBtn.type = "button";
        cmdBtn.className = "btn btn-primary";
        cmdBtn.textContent = entry.protocol === "SSH" ? "Copiar SSH" : "Copiar acceso";
        cmdBtn.addEventListener("click", () =>
          copyText(backend.vault.buildServerCommand(entry), "Comando de acceso")
        );
        actions.append(cmdBtn);

        if (entry.password) {
          const passBtn = document.createElement("button");
          passBtn.type = "button";
          passBtn.className = "btn btn-secondary";
          passBtn.textContent = "Copiar clave";
          passBtn.addEventListener("click", () => copyText(entry.password, "Contraseña"));
          actions.append(passBtn);
        }
        if (entry.privateKey) {
          const keyBtn = document.createElement("button");
          keyBtn.type = "button";
          keyBtn.className = "btn btn-secondary";
          keyBtn.textContent = "Copiar PEM";
          keyBtn.addEventListener("click", () => copyText(entry.privateKey, "Clave privada SSH"));
          actions.append(keyBtn);
        }
      } else if (type === RECORD_TYPES.SECRET) {
        if (entry.apiKey) {
          const keyBtn = document.createElement("button");
          keyBtn.type = "button";
          keyBtn.className = "btn btn-secondary";
          keyBtn.textContent = "Copiar Key";
          keyBtn.addEventListener("click", () => copyText(entry.apiKey, "API Key"));
          actions.append(keyBtn);
        }
        if (entry.secretValue) {
          const secBtn = document.createElement("button");
          secBtn.type = "button";
          secBtn.className = "btn btn-primary";
          secBtn.textContent = "Copiar Secret";
          secBtn.addEventListener("click", () => copyText(entry.secretValue, "Secret / Token"));
          actions.append(secBtn);
        }
      } else {
        const userBtn = document.createElement("button");
        userBtn.type = "button";
        userBtn.className = "btn btn-secondary";
        userBtn.textContent = "Copiar usuario";
        userBtn.addEventListener("click", () => copyText(entry.username, "Usuario"));

        const passBtn = document.createElement("button");
        passBtn.type = "button";
        passBtn.className = "btn btn-primary";
        passBtn.textContent = "Copiar clave";
        passBtn.addEventListener("click", () => copyText(entry.password, "Contraseña"));
        actions.append(userBtn, passBtn);
      }

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-ghost";
      editBtn.textContent = "Editar";
      editBtn.addEventListener("click", () => openEntryModal(entry));

      const deleteBtn = document.createElement("button");
      deleteBtn.type = "button";
      deleteBtn.className = "btn btn-ghost btn-danger-ghost";
      deleteBtn.textContent = "Eliminar";
      deleteBtn.addEventListener("click", async () => {
        if (!window.confirm(`¿Eliminar "${entry.title}" de tu bóveda local?`)) return;
        try {
          await backend.vault.deleteEntry(entry.id);
          state.revealedIds.delete(entry.id);
          state.expandedIds.delete(entry.id);
          renderEntries();
          showToast("Registro eliminado");
          autoPushCloudAfterMutation();
        } catch (err) {
          showToast(err.message);
        }
      });

      actions.append(editBtn, deleteBtn);
      body.append(actions);
      card.append(body);
    }

    fragment.append(card);
  }

  ui.entriesContainer.append(fragment);
}

/* =================================================== */
/* MODAL AGREGAR / EDITAR                              */
/* =================================================== */
function setFormType(type) {
  ui.entryType.value = type;
  ui.typeSelector.querySelectorAll(".type-pill").forEach((pill) => {
    pill.classList.toggle("active", pill.dataset.type === type);
  });

  ui.fieldsPassword.classList.toggle("hidden", type !== RECORD_TYPES.PASSWORD);
  ui.fieldsDatabase.classList.toggle("hidden", type !== RECORD_TYPES.DATABASE);
  ui.fieldsServer.classList.toggle("hidden", type !== RECORD_TYPES.SERVER);
  ui.fieldsServerKey.classList.toggle("hidden", type !== RECORD_TYPES.SERVER);
  ui.fieldsSecret.classList.toggle("hidden", type !== RECORD_TYPES.SECRET);
  ui.fieldsCredentials.classList.toggle("hidden", type === RECORD_TYPES.SECRET);

  if (type === RECORD_TYPES.DATABASE) {
    ui.entryTitleLabel.textContent = "Nombre de la base de datos *";
    ui.entryTitle.placeholder = "Ej. BD Clientes Producción";
    ui.entryUserLabel.textContent = "Usuario de BD";
    ui.entryPassLabel.textContent = "Contraseña de BD";
    if (!ui.dbPort.value) ui.dbPort.value = DB_DEFAULT_PORTS[ui.dbEngine.value] || "";
  } else if (type === RECORD_TYPES.SERVER) {
    ui.entryTitleLabel.textContent = "Nombre del servidor *";
    ui.entryTitle.placeholder = "Ej. VPS Ubuntu DigitalOcean";
    ui.entryUserLabel.textContent = "Usuario (ej. root, ubuntu)";
    ui.entryPassLabel.textContent = "Contraseña / Passphrase";
    if (!ui.srvPort.value) ui.srvPort.value = SERVER_DEFAULT_PORTS[ui.srvProtocol.value] || "";
  } else if (type === RECORD_TYPES.SECRET) {
    ui.entryTitleLabel.textContent = "Servicio o proyecto *";
    ui.entryTitle.placeholder = "Ej. Stripe, OpenAI, Firebase";
  } else {
    ui.entryTitleLabel.textContent = "Aplicación o sitio *";
    ui.entryTitle.placeholder = "Ej. Gmail, Banco, Instagram";
    ui.entryUserLabel.textContent = "Usuario o correo *";
    ui.entryPassLabel.textContent = "Contraseña *";
  }
}

function openEntryModal(entry = null) {
  hideError(ui.entryError);
  ui.entryForm.reset();

  for (const id of ["entryPass", "secValue"]) {
    const input = document.getElementById(id);
    const btn = document.querySelector(`[data-target="${id}"]`);
    if (input) input.type = "password";
    if (btn) btn.textContent = "Ver";
  }

  if (entry) {
    const type = entry.type || RECORD_TYPES.PASSWORD;
    ui.modalTitle.textContent = "Editar registro";
    ui.entryId.value = entry.id;
    ui.entryTitle.value = entry.title || "";
    ui.entryEnv.value = entry.environment || "";
    ui.entryCategory.value = entry.category || "General";
    ui.entryUrl.value = entry.url || "";
    ui.dbEngine.value = entry.engine || "PostgreSQL";
    ui.dbSsl.value = entry.sslMode || "Prefer";
    ui.dbHost.value = entry.host || "";
    ui.dbPort.value = entry.port || "";
    ui.dbName.value = entry.dbName || "";
    ui.srvProtocol.value = entry.protocol || "SSH";
    ui.srvHost.value = entry.host || "";
    ui.srvPort.value = entry.port || "";
    ui.srvPrivateKey.value = entry.privateKey || "";
    ui.entryUser.value = entry.username || "";
    ui.entryPass.value = entry.password || "";
    ui.secEndpoint.value = entry.endpoint || "";
    ui.secApiKey.value = entry.apiKey || "";
    ui.secValue.value = entry.secretValue || "";
    ui.entryNotes.value = entry.notes || "";
    setFormType(type);
  } else {
    ui.modalTitle.textContent = "Nuevo registro";
    ui.entryId.value = "";
    const defaultType = state.selectedType !== "all" ? state.selectedType : RECORD_TYPES.PASSWORD;
    setFormType(defaultType);
  }

  ui.entryModal.classList.remove("hidden");
  ui.entryTitle.focus();
}

function closeEntryModal() {
  ui.entryModal.classList.add("hidden");
  ui.entryForm.reset();
  ui.entryId.value = "";
  hideError(ui.entryError);
}

/* =================================================== */
/* MODAL AJUSTES                                       */
/* =================================================== */
async function openSettingsModal() {
  await Promise.all([refreshBiometricStatus(), refreshOtaInfo()]);
  renderCloudStatus();
  ui.otaResultBox.classList.add("hidden");
  ui.applyOtaBtn.classList.add("hidden");
  ui.settingsModal.classList.remove("hidden");

  if (backend.cloud.getStatus().signedIn) {
    backend.cloud
      .refreshDevices()
      .then(() => renderCloudStatus())
      .catch(() => {});
  }
}

function closeSettingsModal() {
  ui.settingsModal.classList.add("hidden");
}

/* =================================================== */
/* RESPALDO EXPORTAR / IMPORTAR                        */
/* =================================================== */
async function handleExportBackup() {
  try {
    const backupJson = await backend.vault.exportEncryptedBackup();
    const blob = new Blob([backupJson], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    const stamp = new Date().toISOString().slice(0, 10);
    link.href = url;
    link.download = `mis-contrasenas-respaldo-${stamp}.json`;
    link.click();
    URL.revokeObjectURL(url);
    showToast("Respaldo cifrado descargado");
  } catch (err) {
    showToast(err.message);
  }
}

function triggerImportBackup() {
  ui.importFileInput.value = "";
  ui.importFileInput.click();
}

/* =================================================== */
/* EVENTOS                                             */
/* =================================================== */
function bindEvents() {
  // Mostrar/ocultar contraseñas
  document.querySelectorAll(".toggle-visibility").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.target);
      if (!input) return;
      const showing = input.type === "text";
      input.type = showing ? "password" : "text";
      btn.textContent = showing ? "Ver" : "Ocultar";
    });
  });

  // Huella en pantalla de inicio y respaldo con clave maestra
  ui.biometricUnlockBtn.addEventListener("click", unlockWithBiometric);
  ui.showMasterFallbackBtn.addEventListener("click", () => {
    state.showingMasterFallback = !state.showingMasterFallback;
    refreshBiometricStatus();
    if (state.showingMasterFallback) {
      ui.masterPassword.focus();
    }
  });

  // Login / crear bóveda
  ui.authForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    hideError(ui.authError);

    const password = ui.masterPassword.value;
    const confirm = ui.confirmPassword.value;

    ui.authSubmitBtn.disabled = true;
    try {
      if (state.vaultExists) {
        await backend.vault.unlockVault(password);
        showToast("Bóveda desbloqueada");
      } else {
        if (password.length < 6) {
          throw new Error("La clave maestra debe tener al menos 6 caracteres.");
        }
        if (password !== confirm) {
          throw new Error("Las claves maestras no coinciden.");
        }
        await backend.vault.createVault(password);
        state.vaultExists = true;
        showToast("Bóveda local creada y cifrada");
      }
      ui.masterPassword.value = "";
      ui.confirmPassword.value = "";
      showVaultScreen();
    } catch (err) {
      showError(ui.authError, err.message || "Error al acceder a la bóveda.");
    } finally {
      ui.authSubmitBtn.disabled = false;
    }
  });

  ui.authGoogleRestoreBtn.addEventListener("click", async () => {
    ui.authGoogleRestoreBtn.disabled = true;
    hideError(ui.authError);
    try {
      await backend.cloud.signIn();
      const res = await syncCloudVault({ silent: false });
      if (res && res.action !== "pulled" && !state.vaultExists) {
        showToast("Conectado a Google Drive (aún no hay bóveda guardada en la nube; créala abajo).");
      }
    } catch (err) {
      showError(ui.authError, err?.message || "No se pudo conectar con Google Drive.");
    } finally {
      ui.authGoogleRestoreBtn.disabled = false;
    }
  });

  ui.authImportBtn.addEventListener("click", triggerImportBackup);

  // Filtros y búsqueda
  ui.searchInput.addEventListener("input", () => {
    state.searchQuery = ui.searchInput.value;
    renderEntries();
  });

  ui.typeFilterBar.addEventListener("click", (e) => {
    const chip = e.target.closest(".chip");
    if (!chip) return;
    ui.typeFilterBar.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
    chip.classList.add("active");
    state.selectedType = chip.dataset.type;
    renderEntries();
  });

  // Topbar y banner OTA
  ui.lockBtn.addEventListener("click", () => lockVault());
  ui.settingsBtn.addEventListener("click", openSettingsModal);
  ui.otaBannerBtn.addEventListener("click", applyPendingOta);

  // Modal agregar / editar
  ui.addBtn.addEventListener("click", () => openEntryModal());
  ui.closeModalBtn.addEventListener("click", closeEntryModal);
  ui.cancelModalBtn.addEventListener("click", closeEntryModal);
  ui.entryModal.addEventListener("click", (e) => {
    if (e.target === ui.entryModal) closeEntryModal();
  });

  ui.typeSelector.addEventListener("click", (e) => {
    const pill = e.target.closest(".type-pill");
    if (!pill) return;
    setFormType(pill.dataset.type);
  });

  ui.dbEngine.addEventListener("change", () => {
    ui.dbPort.value = DB_DEFAULT_PORTS[ui.dbEngine.value] || "";
  });

  ui.srvProtocol.addEventListener("change", () => {
    ui.srvPort.value = SERVER_DEFAULT_PORTS[ui.srvProtocol.value] || "";
  });

  ui.generatePassBtn.addEventListener("click", () => {
    ui.entryPass.value = backend.vault.generatePassword(18);
    ui.entryPass.type = "text";
    const toggle = document.querySelector('[data-target="entryPass"]');
    if (toggle) toggle.textContent = "Ocultar";
    showToast("Clave segura generada");
  });

  ui.entryForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    hideError(ui.entryError);

    const type = ui.entryType.value;
    const payload = {
      type,
      title: ui.entryTitle.value,
      environment: ui.entryEnv.value,
      notes: ui.entryNotes.value,
    };

    if (type === RECORD_TYPES.DATABASE) {
      payload.engine = ui.dbEngine.value;
      payload.sslMode = ui.dbSsl.value;
      payload.host = ui.dbHost.value;
      payload.port = ui.dbPort.value;
      payload.dbName = ui.dbName.value;
      payload.username = ui.entryUser.value;
      payload.password = ui.entryPass.value;
    } else if (type === RECORD_TYPES.SERVER) {
      payload.protocol = ui.srvProtocol.value;
      payload.host = ui.srvHost.value;
      payload.port = ui.srvPort.value;
      payload.username = ui.entryUser.value;
      payload.password = ui.entryPass.value;
      payload.privateKey = ui.srvPrivateKey.value;
    } else if (type === RECORD_TYPES.SECRET) {
      payload.endpoint = ui.secEndpoint.value;
      payload.apiKey = ui.secApiKey.value;
      payload.secretValue = ui.secValue.value;
    } else {
      payload.category = ui.entryCategory.value;
      payload.url = ui.entryUrl.value;
      payload.username = ui.entryUser.value;
      payload.password = ui.entryPass.value;
    }

    try {
      if (ui.entryId.value) {
        await backend.vault.updateEntry(ui.entryId.value, payload);
        showToast("Registro actualizado");
      } else {
        await backend.vault.addEntry(payload);
        showToast("Registro cifrado guardado");
      }
      closeEntryModal();
      renderEntries();
      autoPushCloudAfterMutation();
    } catch (err) {
      showError(ui.entryError, err.message);
    }
  });

  // Modal Ajustes
  ui.closeSettingsBtn.addEventListener("click", closeSettingsModal);
  ui.settingsModal.addEventListener("click", (e) => {
    if (e.target === ui.settingsModal) closeSettingsModal();
  });

  ui.saveWebClientIdBtn.addEventListener("click", () => {
    backend.cloud.setWebClientId(ui.webClientIdInput.value);
    showToast("Web Client ID guardado");
  });

  ui.googleSignInBtn.addEventListener("click", async () => {
    ui.googleSignInBtn.disabled = true;
    try {
      await backend.cloud.signIn();
      renderCloudStatus();
      await syncCloudVault({ silent: false });
    } catch (err) {
      showToast(err?.message || "No se pudo iniciar sesión con Google");
    } finally {
      ui.googleSignInBtn.disabled = false;
    }
  });

  ui.cloudSyncBtn.addEventListener("click", async () => {
    ui.cloudSyncBtn.disabled = true;
    try {
      await syncCloudVault({ silent: false, force: true });
    } finally {
      ui.cloudSyncBtn.disabled = false;
    }
  });

  ui.googleSignOutBtn.addEventListener("click", async () => {
    await backend.cloud.signOut();
    renderCloudStatus();
    showToast("Sesión de Google cerrada (tus datos locales siguen aquí)");
  });

  ui.refreshDevicesBtn.addEventListener("click", async () => {
    try {
      await backend.cloud.refreshDevices();
      renderCloudStatus();
      showToast("Lista de dispositivos actualizada");
    } catch (err) {
      showToast(err?.message || "No se pudo actualizar la lista");
    }
  });

  ui.bioToggleBtn.addEventListener("click", async () => {
    try {
      if (state.bioStatus.enabled) {
        await backend.biometric.disable();
        showToast("Huella dactilar desactivada");
      } else {
        const master = backend.vault.getActiveMasterPassword();
        await backend.biometric.enable(master);
        showToast("Huella dactilar activada");
      }
      await refreshBiometricStatus();
    } catch (err) {
      showToast(err?.message || "No se pudo cambiar el estado de la huella");
    }
  });

  ui.saveOtaUrlBtn.addEventListener("click", async () => {
    try {
      await backend.updater.setUpdateUrl(ui.otaUrlInput.value);
      await refreshOtaInfo();
      showToast("URL de actualizaciones guardada");
    } catch (err) {
      showToast(err?.message || "URL inválida");
    }
  });

  ui.checkOtaBtn.addEventListener("click", async () => {
    ui.checkOtaBtn.disabled = true;
    ui.otaResultBox.classList.remove("hidden");
    ui.applyOtaBtn.classList.add("hidden");
    ui.otaResultText.textContent = "Buscando actualizaciones...";
    try {
      const url = ui.otaUrlInput.value.trim();
      if (url) {
        await backend.updater.setUpdateUrl(url);
      }
      const res = await backend.updater.checkUpdate(url);
      if (res.hasUpdate) {
        state.pendingOta = res;
        ui.otaResultText.textContent = `Nueva versión v${res.remoteVersion} disponible${res.notes ? `: ${res.notes}` : "."}`;
        ui.applyOtaBtn.classList.remove("hidden");
      } else {
        ui.otaResultText.textContent = `Ya tienes la versión más reciente (v${res.currentVersion}).`;
      }
    } catch (err) {
      ui.otaResultText.textContent = err?.message || "Error al buscar actualizaciones.";
    } finally {
      ui.checkOtaBtn.disabled = false;
    }
  });

  ui.applyOtaBtn.addEventListener("click", applyPendingOta);

  ui.resetOtaBtn.addEventListener("click", async () => {
    if (!window.confirm("¿Restaurar la app a la versión original incluida en el APK? Tus contraseñas NO se borrarán.")) {
      return;
    }
    try {
      await backend.updater.resetToBundled();
      showToast("Restaurando versión base...");
    } catch (err) {
      showToast(err?.message || "No se pudo restaurar");
    }
  });

  // Exportar / Importar respaldo
  ui.exportBackupBtn.addEventListener("click", handleExportBackup);
  ui.importBackupBtn.addEventListener("click", triggerImportBackup);

  ui.importFileInput.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      await backend.vault.importEncryptedBackup(text);
      await backend.biometric.disable();
      state.vaultExists = true;
      closeSettingsModal();
      lockVault("Respaldo importado. Ingresa tu clave maestra.");
    } catch (err) {
      showToast(err?.message || "No se pudo importar el respaldo");
    }
  });

  // Inactividad y comprobación OTA al volver a abrir la app
  ["click", "keydown", "touchstart"].forEach((evt) => {
    document.addEventListener(evt, resetInactivityTimer, { passive: true });
  });

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      silentCheckOta();
      syncCloudVault({ silent: true });
    }
  });

  window.addEventListener("online", () => {
    syncCloudVault({ silent: true, force: true });
  });

  // Sincronización automática periódica cada 45s mientras la app está abierta
  clearInterval(state.cloudSyncInterval);
  state.cloudSyncInterval = setInterval(() => {
    if (document.visibilityState === "visible" && navigator.onLine) {
      syncCloudVault({ silent: true });
    }
  }, 45000);
}

async function init() {
  if (!backend.isCryptoAvailable()) {
    ui.cryptoWarning.classList.remove("hidden");
  }

  try {
    state.vaultExists = await backend.vault.isInitialized();
  } catch {
    state.vaultExists = false;
  }

  await Promise.all([
    refreshOtaInfo(),
    refreshBiometricStatus(),
    backend.cloud.tryRestoreSession(),
  ]);
  renderCloudStatus();
  updateAuthScreenMode();
  bindEvents();

  // Comprobar actualizaciones OTA y sincronizar Drive automáticamente al abrir
  silentCheckOta(true);
  syncCloudVault({ silent: true, force: true });

  // Si ya hay bóveda y huella activa, ofrecer el diálogo biométrico al abrir
  if (state.vaultExists && state.bioStatus.available && state.bioStatus.enabled && !state.autoBioAttempted) {
    state.autoBioAttempted = true;
    setTimeout(unlockWithBiometric, 300);
  }
}

init();
