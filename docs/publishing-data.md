# Publish refreshed definitions and Threat Radar data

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

## Checks before publishing

- Definitions need a valid Ed25519 signature, a matching SHA-256 and revision, and a future expiry. Each manifest expires after seven days.
- The Threat Radar site must pass `tests/verify_site.py`.
- A failed job publishes nothing, so the last data stays live. GitHub emails the owner about failed scheduled runs.

To stop publishing, set `KAAVAL_PUBLISH_DATA` to `false`.

Clients verify signatures only when `KAAVAL_DEFS_PUBKEY_HEX` is set. Shipping the public key with the app is tracked in NK-1132.
