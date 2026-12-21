# Offline Recovery Guide

These steps restore household internet access without needing the Kaaval dashboard, SSH access to a failed node, or any cloud service.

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

## 3. Lost administrator password

With local filesystem access on the host running Kaaval, reset the administrator password offline without exposing any unauthenticated reset route over the network:

```sh
read -rs -p "New Kaaval password: " KAAVAL_PW && echo
printf '%s\n' "$KAAVAL_PW" | kaaval reset-password --config <path-to-config> --password-stdin
unset KAAVAL_PW
```

What happens automatically:

- The local Argon2id password hash in SQLite is replaced.
- Every active dashboard session is ended immediately across both persisted storage and any running dashboard process (via the session epoch and local control socket).
- Existing devices, profiles, rules, blocklists, and schedules stay untouched, and DNS filtering continues running without interruption.

After resetting:

1. Sign in again with the new password.
2. On macOS, if you saved your previous dashboard password for Touch ID sign-in, click the Kaaval menu bar icon, open **Dashboard**, and update the stored password when macOS prompts you (or remove the old `dev.pallattu.kaaval.dashboard` entry in Keychain Access before saving the new one).

## 4. Returning to filtered DNS after recovery

1. Confirm each Kaaval node starts cleanly and answers synthetic queries on its local address.
2. Confirm both peers report the same policy revision in redundant setups.
3. Re-enter the Kaaval address(es) in DHCP (removing any temporary unfiltered fallback resolver).
