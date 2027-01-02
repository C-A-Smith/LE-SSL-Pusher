# LE-SSL-Pusher

Free PowerShell scripts that get Let's Encrypt certificates, install them on your Windows servers, check each server, and email you when something is wrong. A scripted alternative to CertKit.

- One computer does the work. No agent on the servers.
- Wildcard and single names, checked through DNS. Your servers do not need to be reachable from the internet.
- Updates IIS, SSRS, other HTTP.SYS bindings and Remote Desktop.
- Runs every night and renews by itself.

They were written for Epicor servers, where one wildcard certificate has to reach the app server, SSRS and Remote Desktop on several machines. Nothing in them is Epicor specific.

## How it works

```text
Daily task on one computer
  1. Request   Let's Encrypt checks a DNS record in Cloudflare and issues the certificate
  2. Install   PowerShell remoting copies it to each server and updates the bindings
  3. Check     Each server is asked which certificate it presents
  4. Email     Sent on a problem, and every Monday
```

## Documentation

| Document | Read it for |
|---|---|
| [USAGE.md](USAGE.md) | Setup, daily use, changes, errors and undo |
| [MOVING-FROM-CERTKIT.md](MOVING-FROM-CERTKIT.md) | Replacing CertKit, one certificate at a time |
| [Wiki](https://github.com/C-A-Smith/LE-SSL-Pusher/wiki) | Every parameter and setting, renewal timing, troubleshooting, lessons learned |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Reporting a problem or sending a change |

New here? Read the requirements below, then follow [USAGE.md](USAGE.md).

## What each script does

| Script | Job |
|---|---|
| `Request-LetsEncryptCert.ps1` | Requests and renews Let's Encrypt certificates and writes a PFX file. Never touches a server. |
| `DeploySSLCert.ps1` | Installs the PFX on each server, updates the bindings, then checks what each server presents. |
| `Invoke-CertRenewal.ps1` | The daily run. Calls the other two and sends the email. |

You can use `DeploySSLCert.ps1` alone. It takes a certificate from a PFX file you keep up to date, or straight from CertKit storage.

## What an install changes

On each server listed for the certificate:

- Imports the certificate into the computer's Personal store, and the intermediate certificates that come with it into the Intermediate store.
- Updates every HTTP.SYS binding (IIS, SSRS and others) that holds an older copy of the same certificate.
- Points `0.0.0.0:<port>` at it for every IIS https site. Set `UpdateIisPorts` to `false` to skip this.
- Points Remote Desktop at it, and restarts Remote Desktop Gateway if it is installed. Set `UpdateRdp` to `false` to skip this.

The log shows which certificate each port had before. If it was an unrelated one, that is a warning, and it is in the email.

If a binding check fails during the install, the script puts the old bindings back. If that fails too, the log and the email name each port to fix by hand.

It does **not**:

- Update a thumbprint stored in an application's own settings, such as a `web.config`. If your app server names its certificate that way, change it yourself.

## Requirements

- Windows PowerShell 5.1 on the computer that runs the scripts. Keep all three in one folder.
- English Windows on the servers. The install reads the output of `netsh`. In another language it stops before it changes anything.
- PowerShell remoting from that computer to each server, with an account that is a local admin there.
- For Let's Encrypt: the [Posh-ACME](https://github.com/rmbolger/Posh-ACME) module (built against 4.37.0) and a DNS zone in Cloudflare. Certificates have ECDSA P-256 keys. There is no setting for RSA, so check that old clients can use them.
- For email: Microsoft 365 and an Entra app.

## Compared with CertKit

CertKit is a hosted service. This is a set of scripts you run yourself. What that means for you:

| | LE-SSL-Pusher |
|---|---|
| Cost | Free. You need a DNS zone in Cloudflare, and Microsoft 365 for the email. |
| Where the keys are | On your own computer, in one locked folder |
| On the servers | Nothing to install. PowerShell remoting must be on. |
| Website or dashboard | None. You get an email, log files, and a JSON and CSV report. |
| Servers it can install on | Windows only |
| DNS hosts | Cloudflare only for the check record. Your main DNS can stay where it is. |
| Support | None. You look after it. |

You can also keep CertKit and use only `DeploySSLCert.ps1` to install and check its certificates. To replace it, follow [MOVING-FROM-CERTKIT.md](MOVING-FROM-CERTKIT.md).

## Config

See [CertDeploy.config.sample.json](CertDeploy.config.sample.json). It holds no secrets. For every setting, run `Get-Help .\DeploySSLCert.ps1 -Full`.

`Defaults`:

| Setting | Meaning |
|---|---|
| `DataPath` | Folder for saved secrets and logs. Default `C:\ProgramData\CertDeploy`. |
| `AlertFrom` | Mailbox the email comes from. |
| `AlertTo` | One or more addresses. |
| `ScriptLimitMinutes` | Optional. Minutes the daily run gives the request and the install, each. Default 25. |

A config that `DeploySSLCert.ps1` creates has example addresses in `AlertFrom` and `AlertTo`. Replace them.

Each entry in `Deployments`:

| Setting | Meaning |
|---|---|
| `Name` | Your name for it, used with `-Deployment`. |
| `Enabled` | `false` skips it. |
| `Source` | `LocalPfx` for a PFX file (Let's Encrypt uses this). `CertKit` is the default. |
| `LocalPfx`, `PasswordFile` | Full paths of the PFX and its saved password. `-Setup` makes the password file. For your own PFX, see `USAGE.md`, Part 2. |
| `LetsEncrypt` | `Names` on the certificate, and `DnsAlias`, the CNAME target. |
| `Servers` | Servers that get the certificate. |
| `Ports` | Ports to check. Without it, ports come from Active Directory, or 443 and 3389. |
| `CheckNames` | Optional. More host names to check, such as `["app.domain.tld"]`, for sites that have their own binding. Port 443, or `name:port`. Only checked, never installed to. |
| `UpdateRdp`, `UpdateIisPorts` | See "What an install changes". |

## Email

`Invoke-CertRenewal.ps1` sends an email when a request, install or check fails, and when a certificate has under 25% of its life left. It also sends one every Monday. If Monday's email does not arrive, the task has stopped.

It sends as one Microsoft 365 mailbox through an Entra app that can use no other mailbox. Setup is in `USAGE.md`, Part 1, step 8.

## Exit codes

| Script | Codes |
|---|---|
| `Request-LetsEncryptCert.ps1` | 0 issued or not due, 1 something failed |
| `DeploySSLCert.ps1` | 0 all good, 1 config or certificate could not be read, 2 a server does not present the certificate or did not answer, 3 the check did not finish |
| `Invoke-CertRenewal.ps1` | 0 all good, 1 needs attention or the email failed |

## Security

- Limit the script folder to administrators and the task account (`USAGE.md`, Part 1, step 1). Anyone who can change these scripts can run code as an admin on your servers.
- Secrets are encrypted with Windows DPAPI for one account on one computer.
- Posh-ACME keeps private keys in the `DataPath` folder. `-Setup` limits that folder to SYSTEM, Administrators and the account that ran it. Leave it that way.
- The account that runs this is a local admin on every server in the list. Treat it that way.
- Never share your `*.pfx`, `*.xml` or real config files. `.gitignore` leaves them out.

## Tests

The tests use Pester 3.4, which comes with Windows, and throwaway certificates. They do not contact any server or send email.

```powershell
Invoke-Pester .\tests
```

## Tested so far

Used for real on a small group of servers: Let's Encrypt requests through Cloudflare (one name and a wildcard), installs on IIS, SSRS and Remote Desktop, the email, the daily task, and an early renewal with `-Force` that the daily task then installed.

Not yet used in a real install: the changes to the install since 1.3 (adding the intermediate certificate, logging the replaced certificate, stopping when bindings cannot be read, and naming what was not put back). The tests run that code with pretend ports. The checks for a missing intermediate and for `CheckNames`, and reading the bindings, were tried on real servers.

Not yet seen for real: a renewal that came due by itself. It is covered by the tests only. Moving to another task account has not been tried.

Try it on one server you can afford to break before you use it on the rest.

## Credits

- [Posh-ACME](https://github.com/rmbolger/Posh-ACME) by Ryan Bolger does the Let's Encrypt work.
- [CertKit](https://www.certkit.io) is the optional other source.

This project is not connected with CertKit, Let's Encrypt, Cloudflare, Microsoft or Epicor.

## License

Apache License 2.0, copyright 2026 Clint Smith. You can use, change and share these scripts, also at work or in a product you sell. Keep the copyright notice and the `LICENSE` text with them, and mark files you changed. The license also grants a patent license. The scripts come with no warranty.
