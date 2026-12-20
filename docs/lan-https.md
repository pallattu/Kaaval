# Securing LAN Dashboard Access with HTTPS

By default, NetKaaval's admin dashboard binds only to `127.0.0.1:8080` so it cannot be reached from other devices on your Wi-Fi.

To open the dashboard safely from a phone or tablet on your home Wi-Fi, NetKaaval requires **both** an explicit opt-in (`web_allow_lan = true`) and a local TLS certificate/key pair (`web_tls_cert` and `web_tls_key`).

## Option 1: Using `mkcert` (recommended for home phones)

1. Install `mkcert` on the computer running NetKaaval and create a local certificate authority:
   ```sh
   mkcert -install
   ```
2. Generate a certificate for your computer's fixed LAN IP (replace `192.168.68.51` with yours):
   ```sh
   mkcert -cert-file cert.pem -key-file key.pem 127.0.0.1 192.168.68.51 netkaaval.local
   ```
3. Protect the private key:
   ```sh
   chmod 600 key.pem
   ```
4. Update `netkaaval.conf`:
   ```ini
   web_listen = 192.168.68.51:8443
   web_allow_lan = true
   web_tls_cert = cert.pem
   web_tls_key = key.pem
   ```
5. Restart NetKaaval and open `https://192.168.68.51:8443` from your phone.

## Option 2: Self-signed certificate with `openssl`

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout key.pem -out cert.pem -days 365 -nodes \
  -subj "/CN=netkaaval.local" \
  -addext "subjectAltName=IP:127.0.0.1,IP:192.168.68.51,DNS:netkaaval.local"
chmod 600 key.pem
```

Never expose the dashboard port directly to the public internet or configure router port forwarding for it. Keep `key.pem` out of git commits and shared backups.
