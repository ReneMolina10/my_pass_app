/**
 * Configuración de Google OAuth para uso en navegadores Web (PC / tablet / iOS).
 * En Android nativo NO hace falta pegar ningún Client ID aquí porque Google Play Services
 * valida automáticamente el paquete com.miscontrasenas.app + huella SHA-1.
 */

const WEB_CLIENT_ID_STORAGE_KEY = "mis_contrasenas_google_web_client_id";

// Si creas un "ID de cliente OAuth para aplicación web" en Google Cloud Console,
// puedes pegarlo aquí (o configurarlo desde Ajustes cuando abras la app en PC).
export const DEFAULT_WEB_CLIENT_ID = "";

export function getWebClientId() {
  try {
    const saved = localStorage.getItem(WEB_CLIENT_ID_STORAGE_KEY);
    return (saved || DEFAULT_WEB_CLIENT_ID || "").trim();
  } catch {
    return DEFAULT_WEB_CLIENT_ID;
  }
}

export function setWebClientId(clientId) {
  const clean = (clientId || "").trim();
  try {
    if (clean) {
      localStorage.setItem(WEB_CLIENT_ID_STORAGE_KEY, clean);
    } else {
      localStorage.removeItem(WEB_CLIENT_ID_STORAGE_KEY);
    }
  } catch {
    // Ignorar en entornos sin localStorage
  }
  return clean;
}
