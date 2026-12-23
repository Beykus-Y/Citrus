# Android embedding example / Пример Android-интеграции

This sample is a service fragment to add to your existing Android application.
It intentionally has no independent app UI. Requires the Android SDK 36,
NDK 28.2.13676358, JDK 17+, the pinned upstream Go 1.26 toolchain, and API 24+
on device.

Build: `bash scripts/sdk/build-android.sh`. Copy `dist/android/Citrus.aar`
into your consuming application's `libs/` and add:

```kotlin
dependencies {
    implementation(files("libs/Citrus.aar"))
}
```

Java can use `io.github.getmikan.citrus.sdk.Sdk` and
`io.github.getmikan.citrus.sdk.SocketProtector` directly; Kotlin uses the
same generated Java interfaces. For instance:

```java
Sdk.initialize(new File(context.getFilesDir(), "citrus-sdk").getAbsolutePath());
Sdk.validateConfig("mode: rule\nrules:\n  - MATCH,DIRECT");
// A YAML config without tun.enable runs the in-process client without a VPN.
Sdk.start("mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n", -1);
Sdk.stop();
```

Add the example `ExampleVpnService.kt` to an Android project, with these
manifest entries (adapt service class name to your app):

```xml
<uses-permission android:name="android.permission.INTERNET" />
<uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
<uses-permission android:name="android.permission.FOREGROUND_SERVICE_SPECIAL_USE" />
<application>
    <service android:name=".ExampleVpnService"
        android:permission="android.permission.BIND_VPN_SERVICE"
        android:exported="false"
        android:foregroundServiceType="specialUse">
        <intent-filter><action android:name="android.net.VpnService"/></intent-filter>
        <property android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"
            android:value="user-authorized VPN tunnel" />
    </service>
</application>
```

Use the platform consent flow (`VpnService.prepare(activity)`, then launch
the returned intent and start the service only on success). Start as a
foreground service on Android 8+. The notification channel and service
lifecycle in the snippet are intentionally minimal. Production apps must
manage foreground service permissions, user-visible stop controls, connectivity
callbacks and platform policy changes. Do not start a VPN silently.

The SDK duplicates a **nonblocking**, raw-IP descriptor without packet-info
headers; it never closes the original. The host owns routes, addresses, DNS
and all VpnService consent. Use `Sdk.setSocketProtector` before Start and
keep the callback alive until Stop. Always exclude the app package using
`addDisallowedApplication` where host-app traffic does not need the tunnel,
as the example does. Socket protection covers Citrus core dialer TCP/UDP
sockets; sockets independently created by the application are its responsibility.

Run a manual test on Android: grant consent, start the VPN, resolve a domain
and fetch a HTTPS page from another app, confirm a UDP DNS request succeeds,
move Wi-Fi to mobile data (call `Sdk.resetNetwork()` from serialized network
change handling), stop/restart twice, and confirm the original descriptor is
closed by Android and no VPN icon/notification remains at stop. The sample
uses IPv4 only; apps enabling IPv6 must install matching IPv6 addresses and
routes from their YAML setup. This has not been run on a physical Android
device in development; compile/artifact checks do not prove device behavior.

## Русский

Добавьте AAR в приложение, используйте обычный `VpnService.prepare` и
разрешение пользователя, а затем запустите VPN-службу. Пример использует
Mips-стек Citrus и внутренний DNS, не создавая новый сетевой стек.
Параметры адреса, MTU, маршрутов и DNS устанавливает Android, а не библиотека;
они должны совпадать с YAML. Дескриптор остаётся вашим: SDK дублирует его и
освобождает свою копию. Сохраняйте `SocketProtector` до завершения Stop.
По возможности исключите процесс приложения из VPN через VpnService.Builder.

На Android проверьте реальное соединение TCP/UDP, DNS, смену сети,
перезапуск и отзыв разрешения VPN. Проверка AAR и unit-тестов не заменяет
тест на устройстве. Не выдавайте это приложение за отдельный официальный
клиент. Укажите «Powered by Citrus» и соблюдайте GPLv3 при распространении.

## Reference comparison

For implementation research, the public
[oviron/libmihomo-android TUN code](https://github.com/oviron/libmihomo-android/blob/b292aad0bc6e499033204c0bc12106ef0340ee87/src/main/jni/core/tun/tun.go)
and
[MikanApp TUN code](https://github.com/getmikan/MikanApp/blob/7d3e8e53ad165d146148a9aab7c3c240fa926524/core/src/main/golang/native/tun/tun.go)
were inspected. Both delegate routing to Android and use the core's existing
sing-tun handler. The first uses explicit FD ownership and duplication, while
the second pairs host socket marking with route ownership. This SDK implements
its own binder-facing lifecycle and borrowed descriptor contract using the
shared raw packet device API, not code imported from either app.

Static address/route settings (including application inclusion/exclusion)
are host-owned; the SDK does not install Android routes. Dynamic route sets
are rejected for a borrowed TUN. Explicit `Stop` followed by
`setSocketProtector(null)` releases the service callback; the callback stays
installed between Stop and a potential Restart unless the host clears it.
Validation only runs while stopped, because the upstream parser temporarily
changes process-global defaults. Live `UpdateConfig` suspends new intake
while parsing; it follows the core's normal reload semantics, not an atomic
per-connection snapshot. An actual runtime bind/provider failure stops the
core, and the host must stop/reconfigure its VPN interface.
