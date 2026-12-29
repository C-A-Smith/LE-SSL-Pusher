# Changelog

## 1.2 (2026-12-28)

First public version.

- Requests and renews Let's Encrypt certificates through Cloudflare DNS (`Request-LetsEncryptCert.ps1`).
- Installs them on Windows servers and checks what each one presents (`DeploySSLCert.ps1`). Can also install from CertKit storage.
- Daily run with email on a problem and every Monday (`Invoke-CertRenewal.ps1`).
- `-Force` renews one certificate before it is due.
- `DataPath`, `AlertFrom` and `AlertTo` are set in the config. New configs include them with example values.
- Directions for setup, daily use and moving from CertKit.
