# Changelog

## 1.3 (2026-12-29)

- **Limit who can change the script folder.** The directions for 1.2 left this out. If you set up 1.2, do number 2 in `USAGE.md`, Part 1, step 1.
- An install now adds the intermediate certificates from the PFX to each server.
- The check warns when a server does not send its intermediate certificate. The JSON report has it as `MissingIntermediate`.
- The log shows which certificate each port had before, and warns when an unrelated one was replaced.
- When a script stops before it can log why, the email has the end of its output.
- Directions for a PFX that did not come from Let's Encrypt.
- The tests remove every throwaway certificate they make. The 1.2 tests left copies named `CN=demo.test` in your own user's Intermediate store. They do no harm and can be deleted.

## 1.2 (2026-12-28)

First public version.

- Requests and renews Let's Encrypt certificates through Cloudflare DNS (`Request-LetsEncryptCert.ps1`).
- Installs them on Windows servers and checks what each one presents (`DeploySSLCert.ps1`). Can also install from CertKit storage.
- Daily run with email on a problem and every Monday (`Invoke-CertRenewal.ps1`).
- `-Force` renews one certificate before it is due.
- `DataPath`, `AlertFrom` and `AlertTo` are set in the config. New configs include them with example values.
- Directions for setup, daily use and moving from CertKit.
