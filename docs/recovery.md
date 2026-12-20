# Offline Recovery Guide

These steps restore household internet access without needing the NetKaaval dashboard, SSH access to a failed node, or any cloud service.

## Warning about unfiltered fallback DNS

Setting a public resolver (such as an ISP resolver) as your router's Secondary DNS provides an always-on bypass: devices frequently query Secondary DNS even while NetKaaval is healthy. Only configure an unfiltered fallback temporarily during an outage, and remove it once your NetKaaval nodes are healthy again.

## 1. One DNS node down (redundant pair)

When running two synchronized DNS nodes (for example, a Mac and a Linux machine):

- Clients configured with both NetKaaval addresses continue resolving through the healthy peer automatically, though some devices wait a few seconds before retrying.
- Do not change your router unless both nodes are down or unreachable.
- When the offline node returns, confirm its applied revision catches up to the controller before marking the incident resolved.

## 2. All DNS nodes down

1. Log in to the router that owns DHCP (your Deco in **Router Mode**, or your upstream ISP router if Deco runs in **Access Point Mode**).
2. Restore the saved original **IPv4 Primary/Secondary DNS** and **IPv6 DNS** values (or switch back to **Automatic** / ISP defaults).
3. Save and wait for clients to renew leases (toggle Wi-Fi off and on for immediate recovery on a phone or laptop).
4. Once home connectivity is restored, inspect the stopped NetKaaval nodes using local access:
   ```sh
   netkaaval check --config <path-to-config>
   netkaaval status --config <path-to-config>
   ```
5. If a SQLite database is damaged, restore your latest verified backup before restarting.

## 3. Lost administrator password

With local filesystem access on the host running NetKaaval, password recovery can reset the local Argon2id password hash in SQLite and clear all active sessions (without exposing an unauthenticated reset route over the network).

## 4. Returning to filtered DNS after recovery

1. Confirm each NetKaaval node starts cleanly and answers synthetic queries on its local address.
2. Confirm both peers report the same policy revision in redundant setups.
3. Re-enter the NetKaaval address(es) in DHCP (removing any temporary unfiltered fallback resolver).
