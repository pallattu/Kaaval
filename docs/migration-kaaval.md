# Migrating from NetKaaval to Kaaval

The GitHub repository has been renamed from `pallattu/netkaaval` to **`pallattu/Kaaval`**, and the user-facing product name is now **Kaaval: Open-source cybersecurity for your entire household.**

## What stays the same automatically

Existing installations keep working with zero manual reconfiguration:

- **Rules, profiles, devices, and schedules:** Stored in the existing `netkaaval.db` path (`~/Library/Application Support/NetKaaval` on macOS, `/etc/netkaaval` or `~/.config/netkaaval` on Linux).
- **Recent activity:** Stored separately in `activity.db` (never included in policy backups).
- **Background service:** LaunchDaemon `dev.pallattu.netkaaval` and systemd unit `netkaaval.service` stay the same so upgrading never starts a duplicate service.
- **Touch ID & Keychain trust (macOS):** Bundle identifier `dev.pallattu.netkaaval.menubar` and Keychain item `dev.pallattu.netkaaval.dashboard` remain unchanged.
- **CLI compatibility:** Both `netkaaval` and the new `kaaval` alias point to the same binary.

## For developers with an existing git checkout

GitHub redirects the old URL automatically, and you can update your remote cleanly with:

```sh
git remote set-url origin git@github.com:pallattu/Kaaval.git
git fetch origin
```

## Rollback

On macOS, upgrading the service saves a one-time copy of your policy database at:
`~/Library/Application Support/NetKaaval/netkaaval.db.pre-kaaval.bak`

You can restore it anytime using the Dashboard (**Settings > Backup and restore**) or `kaaval restore`.
