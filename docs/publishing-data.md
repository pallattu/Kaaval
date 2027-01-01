# Publish refreshed definitions, Threat Radar data and download links

`defs-refresh.yml` and `radar-refresh.yml` build new data every day. Their `publish` jobs commit it to `main`, and Cloudflare Pages deploys it. Publishing has been on since 2027-01-01. Repeat this setup to replace a key.

## Setup

1. Create the definition signing key. Keep an offline copy; clients trust its public half.

   ```bash
   openssl genpkey -algorithm ed25519 -out ~/kaaval-defs-signing.pem
   gh secret set KAAVAL_DEFS_SIGNING_KEY_PEM < ~/kaaval-defs-signing.pem
   ```

2. Create a deploy key that can write to this repository only. The organization must allow deploy keys.

   ```bash
   ssh-keygen -t ed25519 -N "" -C kaaval-publish -f ~/kaaval-publish
   gh repo deploy-key add ~/kaaval-publish.pub --allow-write --title kaaval-publish
   gh secret set KAAVAL_PUBLISH_DEPLOY_KEY < ~/kaaval-publish
   ```

3. In **Settings > Rules > Rulesets > Main - owner updates only**, add **Deploy keys** to the bypass list. This lets every write-enabled deploy key update `main`, so keep only this one. The rule against force pushes and deletion still applies.
4. Turn publishing on.

   ```bash
   gh variable set KAAVAL_PUBLISH_DATA --body true
   ```

5. Run both workflows once from the **Actions** tab, then delete `~/kaaval-publish` and move the signing key to offline storage.

## Website download links

After a release is published, `release.yml` runs `site-release.yml`. It takes the newest published release, including pre-releases, writes its version to `site/data/release.json`, rebuilds the site and commits it to `main` with the same deploy key. It stops if the version is older than the one shown, or if a file that the page links to is missing. The release itself is not affected.

To retry, run **Website download links** from the **Actions** tab.

## Checks before publishing

- Definitions need a valid Ed25519 signature from a key built into the app, a matching SHA-256 and revision, and a future expiry. Each manifest expires after seven days.
- The Threat Radar site must pass `tests/verify_site.py`.
- A failed job publishes nothing, so the last data stays live. GitHub emails the owner about failed scheduled runs.

To stop publishing, set `KAAVAL_PUBLISH_DATA` to `false`.

## The signing key in the app

The public key is built into the app as `DEFINITION_PUBLIC_KEYS` in `crates/updater/src/lib.rs`. Downloaded definitions without a valid signature from it, or without a future expiry, are rejected and the previous ones stay active. Releases before this change check only the checksum and expiry.

- **Replace the key:** add the new public key next to the old one and release the app. After most installs have updated, change the `KAAVAL_DEFS_SIGNING_KEY_PEM` secret, then remove the old key in a later release. The publish job refuses a key that is not in the list.
- **Lost key:** installs cannot accept new definitions until they update to a release with a new key.
- **Your own definitions server:** set `KAAVAL_DEFS_PUBKEY_HEX` to your public key. It replaces the built-in key, and several keys are separated by commas.
- **Local files:** installing a file by hand, in the dashboard or with the command line, checks only the checksum you enter.
