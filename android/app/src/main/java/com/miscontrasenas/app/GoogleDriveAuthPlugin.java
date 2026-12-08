package com.miscontrasenas.app;

import android.accounts.Account;
import android.content.Intent;
import android.os.Build;
import androidx.activity.result.ActivityResult;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.ActivityCallback;
import com.getcapacitor.annotation.CapacitorPlugin;
import com.google.android.gms.auth.GoogleAuthUtil;
import com.google.android.gms.auth.UserRecoverableAuthException;
import com.google.android.gms.auth.api.signin.GoogleSignIn;
import com.google.android.gms.auth.api.signin.GoogleSignInAccount;
import com.google.android.gms.auth.api.signin.GoogleSignInClient;
import com.google.android.gms.auth.api.signin.GoogleSignInOptions;
import com.google.android.gms.common.api.ApiException;
import com.google.android.gms.common.api.Scope;
import com.google.android.gms.tasks.Task;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Plugin nativo Android para iniciar sesión con Google y obtener token OAuth2
 * restringido únicamente a la carpeta privada appDataFolder de Google Drive.
 */
@CapacitorPlugin(name = "GoogleDriveAuth")
public class GoogleDriveAuthPlugin extends Plugin {

    private static final String DRIVE_APPDATA_SCOPE = "https://www.googleapis.com/auth/drive.appdata";
    private static final String OAUTH_SCOPE_STRING = "oauth2:" + DRIVE_APPDATA_SCOPE;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    private GoogleSignInClient buildClient() {
        GoogleSignInOptions gso = new GoogleSignInOptions.Builder(GoogleSignInOptions.DEFAULT_SIGN_IN)
            .requestEmail()
            .requestProfile()
            .requestScopes(new Scope(DRIVE_APPDATA_SCOPE))
            .build();
        return GoogleSignIn.getClient(getActivity(), gso);
    }

    @PluginMethod
    public void getDeviceInfo(PluginCall call) {
        String manufacturer = Build.MANUFACTURER != null ? Build.MANUFACTURER.trim() : "Android";
        String model = Build.MODEL != null ? Build.MODEL.trim() : "Dispositivo";
        String displayName = model.toLowerCase().startsWith(manufacturer.toLowerCase())
            ? model
            : (capitalize(manufacturer) + " " + model);

        JSObject ret = new JSObject();
        ret.put("deviceName", displayName);
        ret.put("manufacturer", manufacturer);
        ret.put("model", model);
        ret.put("osVersion", "Android " + Build.VERSION.RELEASE);
        ret.put("platform", "Android");
        call.resolve(ret);
    }

    @PluginMethod
    public void signIn(PluginCall call) {
        try {
            Intent intent = buildClient().getSignInIntent();
            startActivityForResult(call, intent, "handleSignInResult");
        } catch (Exception ex) {
            call.reject("No se pudo iniciar Google Sign-In: " + ex.getMessage());
        }
    }

    @ActivityCallback
    private void handleSignInResult(PluginCall call, ActivityResult result) {
        if (call == null) return;
        try {
            Task<GoogleSignInAccount> task = GoogleSignIn.getSignedInAccountFromIntent(result.getData());
            GoogleSignInAccount account = task.getResult(ApiException.class);
            if (account == null || account.getAccount() == null) {
                call.reject("No se seleccionó ninguna cuenta de Google.");
                return;
            }
            fetchTokenAndResolve(call, account, true);
        } catch (ApiException ex) {
            int code = ex.getStatusCode();
            if (code == 12501) {
                call.reject("Inicio de sesión cancelado.");
            } else if (code == 10) {
                call.reject(
                    "Error 10 (DEVELOPER_ERROR): Configura el ID de cliente OAuth Android en Google Cloud Console con paquete com.miscontrasenas.app y tu SHA-1."
                );
            } else {
                call.reject("Error de Google Sign-In (código " + code + "): " + ex.getMessage());
            }
        } catch (Exception ex) {
            call.reject("No se pudo completar el inicio de sesión: " + ex.getMessage());
        }
    }

    @ActivityCallback
    private void handleConsentResult(PluginCall call, ActivityResult result) {
        if (call == null) return;
        GoogleSignInAccount account = GoogleSignIn.getLastSignedInAccount(getContext());
        if (account == null || account.getAccount() == null) {
            call.reject("No se pudo confirmar el permiso de Google Drive privado.");
            return;
        }
        fetchTokenAndResolve(call, account, false);
    }

    @PluginMethod
    public void getTokenSilent(PluginCall call) {
        GoogleSignInAccount account = GoogleSignIn.getLastSignedInAccount(getContext());
        if (account == null || account.getAccount() == null) {
            JSObject ret = new JSObject();
            ret.put("signedIn", false);
            call.resolve(ret);
            return;
        }
        fetchTokenAndResolve(call, account, false);
    }

    @PluginMethod
    public void signOut(PluginCall call) {
        GoogleSignInAccount account = GoogleSignIn.getLastSignedInAccount(getContext());
        if (account != null && account.getAccount() != null) {
            final Account androidAccount = account.getAccount();
            executor.execute(() -> {
                try {
                    String token = GoogleAuthUtil.getToken(getContext(), androidAccount, OAUTH_SCOPE_STRING);
                    GoogleAuthUtil.clearToken(getContext(), token);
                } catch (Exception ignored) {
                    // Ignorar si ya expiró
                }
            });
        }

        buildClient()
            .signOut()
            .addOnCompleteListener(task -> {
                JSObject ret = new JSObject();
                ret.put("signedIn", false);
                call.resolve(ret);
            });
    }

    private void fetchTokenAndResolve(PluginCall call, GoogleSignInAccount googleAccount, boolean allowConsentPrompt) {
        final Account androidAccount = googleAccount.getAccount();
        if (androidAccount == null) {
            call.reject("Cuenta de Google no disponible.");
            return;
        }

        executor.execute(() -> {
            try {
                String token = GoogleAuthUtil.getToken(getContext(), androidAccount, OAUTH_SCOPE_STRING);
                JSObject ret = new JSObject();
                ret.put("signedIn", true);
                ret.put("email", googleAccount.getEmail() != null ? googleAccount.getEmail() : "");
                ret.put("name", googleAccount.getDisplayName() != null ? googleAccount.getDisplayName() : "");
                ret.put("photoUrl", googleAccount.getPhotoUrl() != null ? googleAccount.getPhotoUrl().toString() : "");
                ret.put("accessToken", token);
                call.resolve(ret);
            } catch (UserRecoverableAuthException consentEx) {
                if (allowConsentPrompt && consentEx.getIntent() != null) {
                    getActivity().runOnUiThread(() ->
                        startActivityForResult(call, consentEx.getIntent(), "handleConsentResult")
                    );
                } else {
                    JSObject ret = new JSObject();
                    ret.put("signedIn", false);
                    ret.put("needsConsent", true);
                    call.resolve(ret);
                }
            } catch (Exception ex) {
                call.reject("No se pudo obtener acceso a Google Drive privado: " + ex.getMessage());
            }
        });
    }

    private String capitalize(String s) {
        if (s == null || s.isEmpty()) return "";
        return Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }
}
