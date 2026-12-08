/**
 * Servicio de Biometría (Huella dactilar nativa de Android via BiometricVaultPlugin)
 */

function getPlugin() {
  return globalThis.Capacitor?.Plugins?.BiometricVault || null;
}

export const biometricService = {
  isNativeSupported() {
    return Boolean(getPlugin());
  },

  async getStatus() {
    const plugin = getPlugin();
    if (!plugin) {
      return {
        supported: false,
        available: false,
        enabled: false,
        reason: "La huella dactilar funciona únicamente dentro de la app Android.",
      };
    }

    try {
      const avail = await plugin.isAvailable();
      const saved = await plugin.hasSavedSecret();
      return {
        supported: true,
        available: Boolean(avail?.available),
        enabled: Boolean(saved?.enabled),
        reason: avail?.reason || "",
      };
    } catch (err) {
      return {
        supported: true,
        available: false,
        enabled: false,
        reason: err?.message || "No se pudo consultar el sensor biométrico.",
      };
    }
  },

  async enable(masterPassword) {
    const plugin = getPlugin();
    if (!plugin) {
      throw new Error("La huella dactilar solo está disponible en la app Android.");
    }
    return plugin.enableBiometric({ secret: masterPassword });
  },

  async authenticate() {
    const plugin = getPlugin();
    if (!plugin) {
      throw new Error("La huella dactilar solo está disponible en la app Android.");
    }
    const res = await plugin.authenticateAndGetSecret({
      title: "Desbloquear Mis Contraseñas",
      subtitle: "Usa tu huella dactilar para abrir tu bóveda local",
    });
    if (!res?.secret) {
      throw new Error("No se pudo recuperar la clave protegida.");
    }
    return res.secret;
  },

  async disable() {
    const plugin = getPlugin();
    if (!plugin) return { enabled: false };
    return plugin.disableBiometric();
  },
};
