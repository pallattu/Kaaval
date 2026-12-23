# Kaaval Android Companion App (`NK-1032`)

A thin, zero-third-party-dependency Kotlin companion app for pairing with your home Kaaval host over Wi-Fi.

## Zero-dependency QR pairing (no `CAMERA` permission)
Android does not ship a built-in QR decoder in the core SDK. Instead of pulling in a third-party QR library or requesting the `CAMERA` permission, this app registers an `intent-filter` for `kaaval://pair`:
- Point your phone's built-in Camera app at the QR code on `/status#mobile-pairing`.
- Tap the detected link to open Kaaval with the pairing host, SHA-256 TLS fingerprint, and single-use code ready to confirm.
- Manual URI paste stays available as a fallback.

## What it uses (platform Android SDK only)
- `android.app.Activity` + programmatic Views (no AndroidX/Compose/third-party packages)
- `android.security.keystore` AES-256-GCM encryption for paired-host metadata and bearer tokens
- `android.hardware.biometrics.BiometricPrompt` (API 28+, with device-credential fallback)
- `javax.net.ssl.HttpsURLConnection` with exact constant-time SHA-256 leaf DER certificate pinning
- Origin-locked `WebView` (`https://` + exact paired host and port; pins leaf certificate via `SslError.certificate.x509Certificate` on API 29+)

## Build in Android Studio / Gradle
1. Open `apps/android/` directly in Android Studio (uses the included `settings.gradle.kts`, `build.gradle.kts`, and `gradle.properties`, `minSdk = 29`, `compileSdk = 36`, zero third-party runtime dependencies).
2. Let Android Studio sync (no `gradle-wrapper.jar` binary is checked into git) and click **Run** on an emulator or physical device.
3. From the CLI (when `gradle` is installed):
   ```sh
   cd apps/android && gradle assembleDebug
   ```

## Home-screen quick-pause widget
- Registered in `AndroidManifest.xml` (`KaavalPauseWidget` + `res/layout/kaaval_widget.xml` + `res/xml/kaaval_widget_info.xml`).
- Uses pinned TLS requests via `KaavalApiClient` and reads credentials solely from `KeystoreStore`. Pausing affects family restrictions only; security blocking stays active.

## Test deep-link pairing via `adb`
```sh
adb shell am start -a android.intent.action.VIEW \
  -d "kaaval://pair?h=192.168.68.51:8443&f=<64-hex-sha256>&c=482-910"
```

See [docs/mobile-companion.md](../../docs/mobile-companion.md) for LAN HTTPS setup and away-from-home guidance.
