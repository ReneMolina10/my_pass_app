# Mis Contraseñas (App Android Local v1.1.0)

Bóveda Android 100% local y cifrada (AES-256-GCM) para guardar **contraseñas**, **bases de datos**, **accesos a servidores (SSH/SFTP/RDP/PEM)** y **API Keys / Secretos**, con **desbloqueo por huella dactilar** y **actualizaciones OTA sin reinstalar el APK**.

## Estructura del proyecto

```text
mis contraseñas/
├── front/                        # FRONTEND (interfaz móvil Android)
│   ├── index.html                # Pantalla de inicio, bóveda y ajustes
│   ├── manifest.json             # Manifiesto móvil
│   ├── css/styles.css            # Diseño táctil modo oscuro
│   └── js/app.js                 # Lógica de interfaz
├── back/                         # BACKEND LOCAL (sin internet)
│   ├── index.js                  # Punto de entrada del backend
│   ├── crypto/cryptoService.js   # Cifrado AES-256-GCM + PBKDF2
│   ├── db/localDb.js             # Base de datos local IndexedDB
│   └── services/
│       ├── vaultService.js       # CRUD cifrado (contraseñas, BD, servidores, APIs)
│       ├── biometricService.js   # Puente a huella dactilar Android
│       └── updaterService.js     # Puente a actualizaciones OTA sin reinstalar
├── android/                      # Proyecto nativo Android (Capacitor)
│   └── app/src/main/java/com/miscontrasenas/app/
│       ├── MainActivity.java
│       ├── BiometricVaultPlugin.java   # Huella + Android Keystore
│       └── OtaUpdaterPlugin.java       # Actualizaciones OTA HTTPS + SHA-256
├── scripts/
│   ├── dev-server.js             # Servidor local para probar en PC
│   ├── build-android.js          # Empaqueta front/ y back/ en www/
│   └── release-ota.js            # Genera release/bundle-X.Y.Z.zip + update.json
└── MisContrasenas.apk            # APK listo para instalar en Android
```

## Cómo actualizar tu app sin reinstalar el APK (OTA vía GitHub)

Tu APK ya viene preconfigurado con el repositorio `https://github.com/ReneMolina10/my_pass_app` (`release/update.json`).

1. Cuando hagas cambios en `front/` o `back/`, sube la versión en `package.json` y `back/services/updaterService.js` (por ejemplo a `1.2.0`).
2. Genera el paquete OTA (ya apunta automáticamente a tu repo de GitHub):
   ```bash
   npm run release:ota -- --notes "Descripción de la mejora"
   ```
3. Sube los cambios a GitHub (`git add . && git commit -m "v1.2.0" && git push`).
4. Abre la app en tu celular: detectará automáticamente la nueva versión y podrás aplicarla en 1 toque sin reinstalar el APK.

*(El repositorio de GitHub debe ser **Público** para que la app descargue `release/update.json` sin token. Nunca subas tus respaldos personales `.json` al repositorio; tus contraseñas viven únicamente cifradas en tu teléfono).*

## Otros comandos útiles

- Probar en navegador: `npm start`
- Recompilar el APK completo (si cambias código nativo Java): `npm run android:apk`
