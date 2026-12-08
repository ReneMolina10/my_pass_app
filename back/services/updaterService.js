/**
 * Servicio de Actualizaciones OTA (sin reinstalar el APK)
 */

export const APP_VERSION = "1.2.0";
export const DEFAULT_UPDATE_URL =
  "https://raw.githubusercontent.com/ReneMolina10/my_pass_app/main/release/update.json";

function getPlugin() {
  return globalThis.Capacitor?.Plugins?.OtaUpdater || null;
}

export const updaterService = {
  isNativeSupported() {
    return Boolean(getPlugin());
  },

  async getInfo() {
    const plugin = getPlugin();
    if (!plugin) {
      return {
        supported: false,
        appVersion: APP_VERSION,
        otaVersion: "",
        activeVersion: APP_VERSION,
        isUsingOta: false,
        updateUrl: DEFAULT_UPDATE_URL,
      };
    }

    const info = await plugin.getCurrentInfo();
    return {
      supported: true,
      appVersion: info.appVersion || APP_VERSION,
      otaVersion: info.otaVersion || "",
      activeVersion: info.activeVersion || APP_VERSION,
      isUsingOta: Boolean(info.isUsingOta),
      updateUrl: info.updateUrl || DEFAULT_UPDATE_URL,
    };
  },

  async setUpdateUrl(url) {
    const plugin = getPlugin();
    if (!plugin) {
      throw new Error("Las actualizaciones OTA funcionan dentro de la app Android.");
    }
    return plugin.setUpdateUrl({ url: (url || "").trim() });
  },

  async checkUpdate(url = "") {
    const plugin = getPlugin();
    if (!plugin) {
      throw new Error("Las actualizaciones OTA funcionan dentro de la app Android.");
    }
    return plugin.checkUpdate({ url: (url || "").trim() });
  },

  async downloadAndApply(updateData = {}) {
    const plugin = getPlugin();
    if (!plugin) {
      throw new Error("Las actualizaciones OTA funcionan dentro de la app Android.");
    }
    const version = updateData.version || updateData.remoteVersion || "";
    const bundleUrl = updateData.bundleUrl || "";
    const sha256 = updateData.sha256 || "";
    return plugin.downloadAndApply({ version, bundleUrl, sha256 });
  },

  async resetToBundled() {
    const plugin = getPlugin();
    if (!plugin) {
      throw new Error("Solo disponible en la app Android.");
    }
    return plugin.resetToBundled();
  },
};
