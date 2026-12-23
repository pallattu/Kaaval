# Kaaval iOS Companion App (`NK-1031`)

A thin, zero-third-party-dependency SwiftUI companion app for pairing with your home Kaaval host over Wi-Fi.

## What it does
- Scans the single-use `kaaval://pair?h=<host:port>&f=<sha256-hex>&c=<code>` QR code from `/status#mobile-pairing` using `AVFoundation` (with manual URI fallback for simulators).
- Pins the host's leaf TLS certificate SHA-256 fingerprint on both `URLSession` API calls and the embedded `WKWebView` (refuses mismatched certificates instead of trusting arbitrary self-signed certs).
- Stores paired host records and bearer tokens strictly in the iOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), protected by Face ID / Touch ID / device passcode via `LocalAuthentication`.
- Provides quick status, family-rule pause controls (`5m`, `15m`, `1h`, `Resume`), multi-home host switching, and an authenticated `WKWebView` opened via `POST /api/mobile/session`.

## Build & run in Xcode
1. Open `apps/ios/Kaaval.xcodeproj` in Xcode (minimum deployment iOS 16.0, bundle ID `dev.pallattu.kaaval.ios`).
2. For simulator testing, select any iPhone simulator and click **Run**.
3. For physical iPhone installation or TestFlight, choose your Apple Developer signing team under **Signing & Capabilities**.

Supports both in-app `AVFoundation` QR scanning and `kaaval://pair` deep links opened from the iPhone's built-in Camera app.

## Home-screen quick-pause widget (`WidgetExtension/`)
- Add a Widget Extension target in Xcode using `apps/ios/WidgetExtension/KaavalPauseWidget.swift` and `apps/ios/WidgetExtension/Info.plist`.
- Enable App Group `group.dev.pallattu.kaaval` on both the app and widget targets so the non-secret `WidgetSnapshot` stays in sync (bearer tokens stay in Keychain and are never written to `UserDefaults`).
- Widget buttons open `kaaval://pause?m=15` and `kaaval://pause?m=0`, respecting Face ID / passcode lock before applying changes.

## Build from the command line
```sh
xcodebuild -project apps/ios/Kaaval.xcodeproj -scheme Kaaval \
  -destination 'generic/platform=iOS Simulator' \
  CODE_SIGN_ALLOWED=NO build
```

See [docs/mobile-companion.md](../../docs/mobile-companion.md) for LAN HTTPS setup, away-from-home guidance, and store-review disclosures.
