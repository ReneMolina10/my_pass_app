package com.miscontrasenas.app;

import android.os.Bundle;
import com.getcapacitor.BridgeActivity;
import com.getcapacitor.ServerPath;

public class MainActivity extends BridgeActivity {

    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(BiometricVaultPlugin.class);
        registerPlugin(OtaUpdaterPlugin.class);
        registerPlugin(GoogleDriveAuthPlugin.class);
        super.onCreate(savedInstanceState);
    }

    @Override
    protected void load() {
        String savedOtaPath = OtaUpdaterPlugin.getSavedBundlePath(this);
        if (savedOtaPath != null) {
            bridgeBuilder.setServerPath(new ServerPath(ServerPath.PathType.BASE_PATH, savedOtaPath));
        }
        super.load();
    }
}
