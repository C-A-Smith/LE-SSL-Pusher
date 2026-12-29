# Moving from CertKit

How to replace CertKit with Let's Encrypt, one certificate at a time. Start with the least important one.

The certificate on your servers keeps working until it expires. Moving does not remove it. Plan to finish well before that date and before your CertKit account ends.

## Before you start

Write down, for each certificate:

- The names on it and the date it expires.
- Which servers use it, and what for (IIS, SSRS, Remote Desktop, other).
- How it gets there now: the CertKit agent, or `DeploySSLCert.ps1`.
- Where its `_acme-challenge` CNAME points now. You need this if you go back.

```powershell
Resolve-DnsName _acme-challenge.wcd.domain.tld -Type CNAME -Server 8.8.8.8
```

Then do these parts of [USAGE.md](USAGE.md), Part 1: step 1 (scripts), the Cloudflare token in step 2, and step 4 (remote access). The email and the daily task come later.

## Move one certificate

### 1. Change the CNAME

A name can have only one CNAME. Change `_acme-challenge.wcd.domain.tld` from the CertKit target to your own, such as `acme-wcd.spare-domain.tld`.

If CertKit was using that CNAME, it cannot renew this certificate from now on.

### 2. Change the config entry

Back up `CertDeploy.config.json`. If you already used `DeploySSLCert.ps1` with CertKit, the old entry looks like this:

```json
{
  "Name": "wcd-wildcard",
  "Enabled": true,
  "Bucket": "certkit-bckt",
  "StorageKey": "certificate-akey/wcd.domain.tld.wildcard.ec.pfx",
  "Servers": ["wcd.domain.tld", "sub1.wcd.domain.tld"]
}
```

Replace it with this. If you had no entry, add it:

```json
{
  "Name": "wcd-wildcard",
  "Enabled": true,
  "Source": "LocalPfx",
  "LocalPfx": "C:\\ProgramData\\CertDeploy\\wcd-wildcard.pfx",
  "PasswordFile": "C:\\ProgramData\\CertDeploy\\wcd-wildcard.password.xml",
  "Servers": ["wcd.domain.tld", "sub1.wcd.domain.tld"],
  "LetsEncrypt": {
    "Names": ["*.wcd.domain.tld", "wcd.domain.tld"],
    "DnsAlias": "acme-wcd.spare-domain.tld"
  }
}
```

Edit the file by hand. `-SetDeployment` works only on CertKit entries. Keep `Ports`, `UpdateRdp`, `UpdateIisPorts` and `ServiceAccounts` if the old entry had them.

An old config also has no alert settings. Add `DataPath`, `AlertFrom` and `AlertTo` to `Defaults`, as in [CertDeploy.config.sample.json](CertDeploy.config.sample.json).

### 3. Request it

```powershell
.\Request-LetsEncryptCert.ps1 -Setup
.\Request-LetsEncryptCert.ps1 -Deployment wcd-wildcard -Staging
.\Request-LetsEncryptCert.ps1 -Deployment wcd-wildcard
```

`-Setup` makes the password file for the new entry. Press Enter to keep a token you already saved. Both requests should say `Issued`. Nothing on your servers has changed yet.

### 4. Turn off the CertKit agent

Skip this if you never installed it. Otherwise do it on each server in the entry, just before the install. If the agent stays on, it can put the old certificate back.

```powershell
Get-Service certkit-agent
Stop-Service certkit-agent
Set-Service certkit-agent -StartupType Disabled
```

If the agent also looks after a certificate you have not moved yet, that one stops renewing too. Move it soon.

### 5. Install and check

Outside working hours:

```powershell
.\DeploySSLCert.ps1 -Deployment wcd-wildcard
```

Then do the checks in [USAGE.md](USAGE.md), Part 1, step 7. Read the note there about SSRS and other bindings if the new certificate has a different main name.

## After the last one

1. Run `.\DeploySSLCert.ps1 -AuditOnly`. Expected: exit code 0.
2. Set up the email, then the daily task ([USAGE.md](USAGE.md), Part 1, steps 8 and 9). **Nothing renews by itself until it exists.**
3. Wait for a few good nights and one Monday email before you close the CertKit account.
4. Remove the saved CertKit keys, once for each bucket:

   ```powershell
   .\DeploySSLCert.ps1 -RemoveSecret -Bucket certkit-bckt
   ```

5. Uninstall the CertKit agent.

## Going back

While the CertKit account is open:

1. Disable the daily task.
2. Put the old CNAME target and the old config entry back.
3. Turn the agent on again (startup type Automatic), or run `.\DeploySSLCert.ps1 -Deployment wcd-wildcard` to install the CertKit certificate.
