# Kaaval iOS Companion App (`NK-1031`)

A thin, zero-third-party-dependency SwiftUI companion app for pairing with your home Kaaval host over Wi-Fi.

## What it does
- Scans the single-use `kaaval://pair?h=<host:port>&f=<sha256-hex>&c=<code>` QR code from `/status#mobile-pairing` using `AVFoundation` (with manual URI fallback for simulators).
- Pins the host's leaf TLS certificate SHA-256 fingerprint on both `URLSession` API calls and the embedded `WKWebView` (refuses mismatched certificates instead of trusting arbitrary self-signed certs).
- Stores paired host records and bearer tokens strictly in the iOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), protected by Face ID / Touch ID / device passcode via `LocalAuthentication`.
- Provides quick status, family-rule pause controls (`5m`, `15m`, `1h`, `Resume`), multi-home host switching, and an authenticated `WKWebView` opened via `POST /api/mobile/session`.

## Setup in Xcode
1. Open Xcode and create a new iOS App target (SwiftUI, minimum deployment iOS 16.0, bundle ID `dev.pallattu.kaaval.ios`).
2. Add all files in `apps/ios/Sources/` to the target and merge `apps/ios/Info.plist` usage descriptions (`NSCameraUsageDescription`, `NSFaceIDUsageDescription`, `NSLocalNetworkUsageDescription`).
3. Configure your Apple Developer signing team for device installation or TestFlight.

## Type-check without a project file
```sh
xcrun --sdk iphonesimulator swiftc -typecheck -parse-as-library \
  -target arm64-apple-ios16.0-simulator \
  apps/ios/Sources/*.swift
```

See [docs/mobile-companion.md](../../docs/mobile-companion.md) for LAN HTTPS setup, away-from-home guidance, and store-review disclosures.
