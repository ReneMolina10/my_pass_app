/**
 * Punto de entrada del Backend Local (fachada para el Frontend).
 */

import { vaultService } from "./services/vaultService.js";
import { biometricService } from "./services/biometricService.js";
import { updaterService, APP_VERSION } from "./services/updaterService.js";
import { googleDriveService } from "./services/googleDriveService.js";
import { isCryptoAvailable } from "./crypto/cryptoService.js";

export const backend = {
  APP_VERSION,
  vault: vaultService,
  biometric: biometricService,
  updater: updaterService,
  cloud: googleDriveService,
  isCryptoAvailable,
};
