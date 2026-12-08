package com.miscontrasenas.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import androidx.annotation.NonNull;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.FragmentActivity;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Plugin nativo Android para desbloqueo con huella dactilar (BiometricPrompt)
 * y almacenamiento cifrado en Android Keystore (AES-256-GCM).
 */
@CapacitorPlugin(name = "BiometricVault")
public class BiometricVaultPlugin extends Plugin {

    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "MisContrasenasBiometricKey";
    private static final String PREFS_NAME = "mis_contrasenas_biometric_prefs";
    private static final String KEY_CIPHERTEXT = "encrypted_master_secret";
    private static final String KEY_IV = "encrypted_master_iv";
    private static final int AUTHENTICATORS =
        BiometricManager.Authenticators.BIOMETRIC_STRONG | BiometricManager.Authenticators.BIOMETRIC_WEAK;

    @PluginMethod
    public void isAvailable(PluginCall call) {
        BiometricManager manager = BiometricManager.from(getContext());
        int result = manager.canAuthenticate(AUTHENTICATORS);

        JSObject ret = new JSObject();
        ret.put("available", result == BiometricManager.BIOMETRIC_SUCCESS);
        ret.put("code", result);

        switch (result) {
            case BiometricManager.BIOMETRIC_SUCCESS:
                ret.put("reason", "Huella dactilar disponible");
                break;
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED:
                ret.put("reason", "No hay huellas registradas en los ajustes de Android");
                break;
            case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE:
                ret.put("reason", "Este dispositivo no tiene sensor biométrico");
                break;
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE:
                ret.put("reason", "El sensor biométrico no está disponible en este momento");
                break;
            default:
                ret.put("reason", "Biometría no disponible");
                break;
        }
        call.resolve(ret);
    }

    @PluginMethod
    public void hasSavedSecret(PluginCall call) {
        SharedPreferences prefs = getContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        boolean enabled = prefs.contains(KEY_CIPHERTEXT) && prefs.contains(KEY_IV);
        JSObject ret = new JSObject();
        ret.put("enabled", enabled);
        call.resolve(ret);
    }

    @PluginMethod
    public void enableBiometric(PluginCall call) {
        String secret = call.getString("secret");
        if (secret == null || secret.isEmpty()) {
            call.reject("Se requiere la clave maestra para activar la huella dactilar.");
            return;
        }

        BiometricManager manager = BiometricManager.from(getContext());
        if (manager.canAuthenticate(AUTHENTICATORS) != BiometricManager.BIOMETRIC_SUCCESS) {
            call.reject("Tu dispositivo no tiene huella dactilar configurada.");
            return;
        }

        FragmentActivity activity = getActivity();
        if (activity == null) {
            call.reject("Actividad no disponible.");
            return;
        }

        activity.runOnUiThread(() -> {
            BiometricPrompt.PromptInfo promptInfo = new BiometricPrompt.PromptInfo.Builder()
                .setTitle("Activar huella dactilar")
                .setSubtitle("Confirma tu huella para desbloquear Mis Contraseñas")
                .setNegativeButtonText("Cancelar")
                .setAllowedAuthenticators(AUTHENTICATORS)
                .build();

            BiometricPrompt prompt = new BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(@NonNull BiometricPrompt.AuthenticationResult result) {
                        try {
                            saveEncryptedSecret(secret);
                            JSObject ret = new JSObject();
                            ret.put("enabled", true);
                            call.resolve(ret);
                        } catch (Exception ex) {
                            call.reject("No se pudo cifrar la clave en el Keystore: " + ex.getMessage());
                        }
                    }

                    @Override
                    public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                        call.reject(errString.toString());
                    }

                    @Override
                    public void onAuthenticationFailed() {
                        // Android muestra el aviso de reintento en el diálogo nativo.
                    }
                }
            );

            prompt.authenticate(promptInfo);
        });
    }

    @PluginMethod
    public void authenticateAndGetSecret(PluginCall call) {
        SharedPreferences prefs = getContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        if (!prefs.contains(KEY_CIPHERTEXT) || !prefs.contains(KEY_IV)) {
            call.reject("El acceso con huella dactilar no está activado.");
            return;
        }

        FragmentActivity activity = getActivity();
        if (activity == null) {
            call.reject("Actividad no disponible.");
            return;
        }

        String title = call.getString("title", "Desbloquear Mis Contraseñas");
        String subtitle = call.getString("subtitle", "Coloca tu huella en el sensor");

        activity.runOnUiThread(() -> {
            BiometricPrompt.PromptInfo promptInfo = new BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButtonText("Usar clave maestra")
                .setAllowedAuthenticators(AUTHENTICATORS)
                .build();

            BiometricPrompt prompt = new BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(@NonNull BiometricPrompt.AuthenticationResult result) {
                        try {
                            String secret = readDecryptedSecret();
                            JSObject ret = new JSObject();
                            ret.put("secret", secret);
                            call.resolve(ret);
                        } catch (Exception ex) {
                            clearStoredSecret();
                            call.reject("La clave biométrica expiró. Ingresa con tu clave maestra y vuelve a activarla.");
                        }
                    }

                    @Override
                    public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                        call.reject(errString.toString());
                    }

                    @Override
                    public void onAuthenticationFailed() {
                        // Reintento manejado por el sistema Android.
                    }
                }
            );

            prompt.authenticate(promptInfo);
        });
    }

    @PluginMethod
    public void disableBiometric(PluginCall call) {
        clearStoredSecret();
        JSObject ret = new JSObject();
        ret.put("enabled", false);
        call.resolve(ret);
    }

    private SecretKey getOrCreateSecretKey() throws Exception {
        KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
        keyStore.load(null);

        if (keyStore.containsAlias(KEY_ALIAS)) {
            KeyStore.Entry entry = keyStore.getEntry(KEY_ALIAS, null);
            if (entry instanceof KeyStore.SecretKeyEntry) {
                return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
            }
        }

        KeyGenerator keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build();

        keyGenerator.init(spec);
        return keyGenerator.generateKey();
    }

    private void saveEncryptedSecret(String plainSecret) throws Exception {
        SecretKey secretKey = getOrCreateSecretKey();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey);

        byte[] iv = cipher.getIV();
        byte[] cipherBytes = cipher.doFinal(plainSecret.getBytes(StandardCharsets.UTF_8));

        SharedPreferences prefs = getContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        prefs
            .edit()
            .putString(KEY_CIPHERTEXT, Base64.encodeToString(cipherBytes, Base64.NO_WRAP))
            .putString(KEY_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
            .apply();
    }

    private String readDecryptedSecret() throws Exception {
        SharedPreferences prefs = getContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        String cipherB64 = prefs.getString(KEY_CIPHERTEXT, null);
        String ivB64 = prefs.getString(KEY_IV, null);

        if (cipherB64 == null || ivB64 == null) {
            throw new IllegalStateException("No existe clave cifrada guardada.");
        }

        SecretKey secretKey = getOrCreateSecretKey();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, Base64.decode(ivB64, Base64.NO_WRAP));
        cipher.init(Cipher.DECRYPT_MODE, secretKey, spec);

        byte[] plainBytes = cipher.doFinal(Base64.decode(cipherB64, Base64.NO_WRAP));
        return new String(plainBytes, StandardCharsets.UTF_8);
    }

    private void clearStoredSecret() {
        SharedPreferences prefs = getContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        prefs.edit().remove(KEY_CIPHERTEXT).remove(KEY_IV).apply();
        try {
            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
            keyStore.load(null);
            if (keyStore.containsAlias(KEY_ALIAS)) {
                keyStore.deleteEntry(KEY_ALIAS);
            }
        } catch (Exception ignored) {
            // No es crítico si la entrada ya no existe.
        }
    }
}
