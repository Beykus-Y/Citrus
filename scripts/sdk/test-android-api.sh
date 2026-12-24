#!/usr/bin/env bash
# Compile a real Java consumer against the built AAR's generated classes.
# Does not load the JNI library or simulate a VpnService.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
unzip -p dist/android/Citrus.aar classes.jar > "$work/classes.jar"
cat > "$work/CitrusApiSmoke.java" <<'JAVA'
import io.github.getmikan.citrus.sdk.Sdk;
import io.github.getmikan.citrus.sdk.ControlStream;
import io.github.getmikan.citrus.sdk.SocketProtector;
public final class CitrusApiSmoke {
    public static void smoke(String directory, String config, SocketProtector protector) throws Exception {
        Sdk.initialize(directory);
        Sdk.validateConfig(config);
        Sdk.setSocketProtector(protector);
        Sdk.start(config, -1);
        try {
            Sdk.version();
            Sdk.state();
            Sdk.proxies();
            Sdk.rules();
            Sdk.connections();
            Sdk.traffic();
            Sdk.logs();
            Sdk.control("GET", "/proxies", "");
            ControlStream stream = Sdk.openControlStream("/traffic");
            try {
                stream.next();
            } finally {
                stream.close();
            }
            Sdk.resetNetwork();
            Sdk.setMode("rule");
            Sdk.selectProxy("Example", "DIRECT");
            Sdk.updateConfig(config);
            Sdk.restart(config, -1);
        } finally {
            Sdk.stop();
        }
    }
}
JAVA
javac -classpath "$work/classes.jar:$ANDROID_HOME/platforms/android-36/android.jar" \
    -d "$work" "$work/CitrusApiSmoke.java"
echo "Verified generated Java API consumer compilation (not JNI/device execution)."
