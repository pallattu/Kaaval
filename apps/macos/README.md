# NetKaaval macOS Menu Bar App

A thin SwiftUI menu-bar wrapper around the self-contained `netkaaval` Rust binary.

## Why this wrapper exists
- Starts and stops the local `netkaaval` service from the macOS menu bar with one click.
- Opens the browser dashboard (`http://127.0.0.1:8080`) without touching Terminal.
- Uses Apple's `CoreWLAN` API with the Location Services permission prompt to show real live Wi-Fi network names (which macOS redacts from plain command-line tools).

## Build and launch

From the repository root:

```sh
cargo build --release --locked --bin netkaaval
chmod +x apps/macos/build.sh
apps/macos/build.sh
open apps/macos/dist/NetKaaval.app
```

When you click **Refresh Wi-Fi Networks** the first time, macOS prompts for Location permission so the menu bar can show your current and nearby Wi-Fi names. No location data is stored or transmitted.

For public distribution, replace the ad-hoc `codesign --sign -` step in `build.sh` with your Developer ID certificate and notarize the `.app` / `.dmg` with `xcrun notarytool`.
