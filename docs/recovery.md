# Offline Recovery Guide

These steps restore household internet access without needing the Kaaval dashboard, SSH access to a failed node, or any cloud service.

**Emergency-calling note:** A DNS or gateway outage can interrupt Wi-Fi Calling and VoIP services, including emergency calls. Keep these offline instructions accessible on a device that does not rely solely on Kaaval.

## Warning about unfiltered fallback DNS

Setting a public resolver (such as an ISP resolver) as your router's Secondary DNS provides an always-on bypass: devices frequently query Secondary DNS even while Kaaval is healthy. Only configure an unfiltered fallback temporarily during an outage, and remove it once your Kaaval nodes are healthy again.

## 1. One DNS node down (redundant pair)

When running two synchronized DNS nodes (for example, a Mac and a Linux machine):

- Clients configured with both Kaaval addresses continue resolving through the healthy peer automatically, though some devices wait a few seconds before retrying.
- Do not change your router unless both nodes are down or unreachable.
- When the offline node returns, confirm its applied revision catches up to the controller before marking the incident resolved.

## 2. All DNS nodes down

1. Log in to the router that owns DHCP (your Deco in **Router Mode**, or your upstream ISP router if Deco runs in **Access Point Mode**).
2. Restore the saved original **IPv4 Primary/Secondary DNS** and **IPv6 DNS** values (or switch back to **Automatic** / ISP defaults).
3. Save and wait for clients to renew leases (toggle Wi-Fi off and on for immediate recovery on a phone or laptop).
4. Once home connectivity is restored, inspect the stopped Kaaval nodes using local access:
   ```sh
   kaaval check --config <path-to-config>
   kaaval status --config <path-to-config>
   ```
5. If a SQLite database is damaged, restore your latest verified backup before restarting.

Restoring a backup signs everyone out, clears the one-time recovery code and brings back the administrator password saved in the backup. Paired phones, enrolled computers and passkeys already recorded on the host are kept as they are, so a revoked device stays revoked. On a new or replacement host, those records come from the backup: open **Settings** afterwards and revoke any device you removed after the backup was made.

## 3. Lost administrator password

Three local-first recovery options are available. None expose an unauthenticated reset route over the network, and none send computer credentials to the dashboard.

### Option A: Verify with this computer (macOS & Ubuntu desktop apps)

1. Open the Kaaval desktop app on the computer running Kaaval.
2. On the sign-in screen, select **Forgot password?**, then **Verify with this computer**.
3. Complete the native operating system prompt (Touch ID or Mac login password on macOS, or polkit administrator prompt on Ubuntu). Canceling or failing this check leaves access unchanged.
4. Enter and confirm a new dashboard password (12+ characters). On macOS, if you previously saved a Touch ID password in Keychain, keep the update checkbox checked (or clear it to remove the old saved password).
5. You are returned to `/login?reset=ok` to sign in fresh with the new password.

If you are signing in from a remote browser on another device, open the Kaaval desktop app on the host computer and use this option there (or use Option B or Option C below).

### Option B: One-time recovery code

If you generated and saved a one-time recovery code during setup or in **Settings**, select **Forgot password?**, enter the code, enter and confirm a new dashboard password (12+ characters), and submit. Each recovery code can be used once and is cleared immediately after a successful reset.

### Option C: Command-line fallback

With local filesystem access on the host running Kaaval, reset the administrator password offline with hidden password entry:

```sh
read -rs -p "New Kaaval password: " KAAVAL_PW && echo
printf '%s\n' "$KAAVAL_PW" | kaaval reset-password --config <path-to-config> --password-stdin
unset KAAVAL_PW
```

What happens automatically across all three options:

- The local Argon2id password hash in SQLite is replaced.
- Every active dashboard session is ended immediately across both persisted storage and any running dashboard process (via the session epoch and local control socket).
- Existing devices, profiles, rules, blocklists, and schedules stay untouched, and DNS filtering continues running without interruption.

After resetting:

1. Sign in again with the new password.
2. On macOS, if you saved your previous dashboard password for Touch ID sign-in and did not update it during Option A, click the Kaaval menu bar icon, open **Dashboard**, and update the stored password when macOS prompts you (or remove the old `dev.pallattu.kaaval.dashboard` entry in Keychain Access before saving the new one).

## 4. Returning to filtered DNS after recovery

1. Confirm each Kaaval node starts cleanly and answers synthetic queries on its local address.
2. Confirm both peers report the same policy revision in redundant setups.
3. Re-enter the Kaaval address(es) in DHCP (removing any temporary unfiltered fallback resolver).
