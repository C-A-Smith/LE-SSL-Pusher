# Usage directions

How to set up, run and look after the scripts. [README.md](README.md) says what they do and lists every setting. Using CertKit now? Read [MOVING-FROM-CERTKIT.md](MOVING-FROM-CERTKIT.md) too.

The examples use `C:\Scripts` for the scripts and `wcd-wildcard` for the certificate. Use your own.

**Two rules for everything below**

- Work on the computer that will run the daily task, in Windows PowerShell opened with "Run as administrator".
- Sign in as the account that will run the task. The saved secrets only open for that account on that computer.

## Part 1: Set up

### 1. Copy the scripts

1. Download the files (on GitHub: Code, then Download ZIP) and put them in `C:\Scripts`. Keep the three `.ps1` files together, directly in that folder.
2. Limit the folder to SYSTEM, Administrators and the account that runs the task. Change `DOMAIN\account` first. **Do not skip this:** on a Windows PC, a new folder on `C:\` lets every signed-in user change its files, and these scripts run as an admin on your servers.

   ```powershell
   New-Item -ItemType Directory -Path C:\Scripts -Force | Out-Null
   icacls C:\Scripts /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 'DOMAIN\account:(OI)(CI)F'
   icacls 'C:\Scripts\*' /reset /T
   ```

   Run the last line again whenever you copy new files in.

3. Windows may block files from a downloaded zip. Unblock them:

   ```powershell
   cd C:\Scripts
   Get-ChildItem -Recurse | Unblock-File
   ```

4. If Windows says that running scripts is disabled, allow local scripts for your account:

   ```powershell
   Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
   ```

5. Install the Let's Encrypt module:

   ```powershell
   Install-Module Posh-ACME -RequiredVersion 4.37.0 -Scope AllUsers
   ```

   If an older server cannot reach the PowerShell Gallery, run these two lines first, in the same window:

   ```powershell
   [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
   Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force
   ```

### 2. DNS

Let's Encrypt checks a DNS record, so your servers do not need to be reachable from the internet. The scripts write that record to one Cloudflare zone. It can be a spare domain, so your main DNS stays where it is.

1. For each name, add one CNAME at your normal DNS host:

   | CNAME | Points to |
   |---|---|
   | `_acme-challenge.wcd.domain.tld` | `acme-wcd.spare-domain.tld` |

   One CNAME covers both `wcd.domain.tld` and `*.wcd.domain.tld`. You do not create the target. The script adds a temporary TXT record there and removes it.

2. Check it:

   ```powershell
   Resolve-DnsName _acme-challenge.wcd.domain.tld -Type CNAME -Server 8.8.8.8
   ```

3. In Cloudflare, make an API token with **DNS: Edit** for the spare zone only. If a request says the zone cannot be found, add **Zone: Read**.

### 3. Config

Copy `CertDeploy.config.sample.json` to `CertDeploy.config.json` in the same folder and edit it. The settings are explained in `README.md`. Keep double backslashes in paths.

### 4. Check remote access

Use the same server names as in the config:

```powershell
Invoke-Command -ComputerName wcd.domain.tld, sub1.wcd.domain.tld { hostname }
```

- "Cannot find the computer" usually means Active Directory does not know that name. Use the server's own domain name in `Servers`. The certificate name does not have to match.
- "Access is denied" for an admin can mean remoting was turned off. Run `Enable-PSRemoting -Force` on that server.

### 5. Save the secrets

```powershell
.\Request-LetsEncryptCert.ps1 -Setup
```

It asks for the Cloudflare token and for `yes` to the Let's Encrypt terms. It also makes a random password for each PFX file.

### 6. Test, then request

```powershell
.\Request-LetsEncryptCert.ps1 -Staging
```

Expected: `Issued`. This is a test certificate and is never installed. Fix any error here, because Let's Encrypt limits failed attempts on the real service.

```powershell
.\Request-LetsEncryptCert.ps1
```

Expected: `Issued` again, and a PFX file at the path in `LocalPfx`.

### 7. Install

This changes bindings on your servers. Do it outside working hours, on one server first if you can.

If the servers now use a certificate with a different name, write down their current bindings first with `netsh http show sslcert`. The scripts update IIS ports by themselves. Anything else on HTTP.SYS (such as SSRS) is only updated when it already holds an older certificate with the same subject or main name. Set those by hand the first time.

```powershell
.\DeploySSLCert.ps1 -Deployment wcd-wildcard; "Exit code: $LASTEXITCODE"
```

Expected: exit code 0. Then check:

- Each site from a PC.
- One site from a phone off your network. PCs often have the intermediate certificate already, so a phone is the better test.
- One Remote Desktop session.
- One sign-in to each application.

If another tool renews certificates on these servers, turn it off. Two tools will overwrite each other.

### 8. Email

1. In Entra, register an app with a client secret and **no** API permissions.
2. In Exchange Online PowerShell, let it send from one mailbox only. The object ID is the one under Enterprise applications, not App registrations.

   ```powershell
   New-ServicePrincipal -AppId <application id> -ObjectId <enterprise app object id> -DisplayName "Cert Alerts"
   New-ManagementScope -Name "Cert Alert Mailbox" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'alerts@domain.tld'"
   New-ManagementRoleAssignment -App <application id> -Role "Application Mail.Send" -CustomResourceScope "Cert Alert Mailbox"
   ```

3. Check the limit. The first should give InScope `True`, the second `False`:

   ```powershell
   Test-ServicePrincipalAuthorization -Identity <application id> -Resource alerts@domain.tld
   Test-ServicePrincipalAuthorization -Identity <application id> -Resource someone.else@domain.tld
   ```

4. Set `AlertFrom` and `AlertTo` in the config, then:

   ```powershell
   .\Invoke-CertRenewal.ps1 -SetupAlert
   .\Invoke-CertRenewal.ps1 -TestAlert
   ```

Client secrets expire. Put the date in your calendar.

### 9. Daily task

Change the account, then run this. It asks for that account's Windows password.

```powershell
$cred = Get-Credential -UserName 'DOMAIN\account' -Message 'Password for the certificate task'
$trigger = New-ScheduledTaskTrigger -Daily -At 3am
$trigger.StartBoundary = (Get-Date).Date.AddDays(1).AddHours(3).ToString('yyyy-MM-ddTHH:mm:ss')   # local time, so it stays at 3:00 in summer
$task = @{
    TaskName = 'Certificate Renewal'
    Action   = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\Scripts\Invoke-CertRenewal.ps1'
    Trigger  = $trigger
    Settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 1) -StartWhenAvailable -MultipleInstances IgnoreNew
    User     = $cred.UserName
    Password = $cred.GetNetworkCredential().Password
    RunLevel = 'Highest'
}
Register-ScheduledTask @task
Remove-Variable cred, task
```

Start it once by hand in Task Scheduler. Expected: last run result `0x0`. An email comes only on Mondays or when something is wrong.

Keep the 1-hour limit or make it longer. Each script gets 25 minutes, and the email goes out after both. If a normal run of yours takes longer, set `ScriptLimitMinutes` in `Defaults`, and the limit of the task to twice that plus 10 minutes.

## Part 2: Day to day

There is nothing to do while the Monday email arrives and says "Certificates OK". **No Monday email means the task has stopped.**

| I want to | Command |
|---|---|
| Check every server, change nothing | `.\DeploySSLCert.ps1 -AuditOnly` |
| Do the whole daily run now | `.\Invoke-CertRenewal.ps1` |
| Do the daily run without installing | `.\Invoke-CertRenewal.ps1 -NoDeploy` |
| Test a request | `.\Request-LetsEncryptCert.ps1 -Deployment wcd-wildcard -Staging -Force` |
| Renew one certificate early | `.\Request-LetsEncryptCert.ps1 -Deployment wcd-wildcard -Force` |
| Install one certificate | `.\DeploySSLCert.ps1 -Deployment wcd-wildcard` |
| Send a test email | `.\Invoke-CertRenewal.ps1 -TestAlert` |

`-NoDeploy` still requests a certificate that is due.

### When it renews

Let's Encrypt gives the date each night. Without an answer, it is about a third of the certificate's life before it expires. The days change with the length of the certificate:

| Certificate life | Renews after about | Days left for retries |
|---|---|---|
| 90 days | 60 days | 30 |
| 45 days | 30 days | 15 |

A failed renewal is tried again every night. You also get an email when under 25% of the life is left.

### Renew early

1. Test: `.\Request-LetsEncryptCert.ps1 -Deployment wcd-wildcard -Staging -Force`
2. Request: `.\Request-LetsEncryptCert.ps1 -Deployment wcd-wildcard -Force`
3. Install, outside working hours: `.\DeploySSLCert.ps1 -Deployment wcd-wildcard`. If you skip this, the next daily run installs it.

`-Force` works on one named certificate at a time. Let's Encrypt allows 5 certificates a week for the same names, so do not repeat step 2.

### Use a PFX you already have

You can install and check a certificate that did not come from Let's Encrypt. Save its password once, as the account that will run the scripts:

```powershell
Get-Credential -UserName pfx -Message 'Password of the PFX' | Export-Clixml 'C:\ProgramData\CertDeploy\mycert.password.xml'
```

Keep the PFX and this file in a folder only that account and administrators can open. In the config, add an entry with `"Source": "LocalPfx"`, the two paths in `LocalPfx` and `PasswordFile`, and your `Servers`. Leave out `LetsEncrypt`. Then `.\DeploySSLCert.ps1 -AuditOnly` shows which servers present it, and changes nothing.

## Part 3: Change something

| Change | Do this |
|---|---|
| Add a server | Add it to `Servers`, check remote access, run `.\DeploySSLCert.ps1 -Deployment <name>`. |
| Add a name to a certificate | Add its CNAME and add it to `Names`. The next run requests a new certificate. |
| Add a certificate | Add the CNAME and a config entry, run `-Setup` (Enter keeps the saved token), then Part 1 steps 6 and 7 with `-Deployment <name>`. |
| Pause a certificate | Set `Enabled` to `false`. It will not renew while paused. |
| New Cloudflare token | Run `.\Request-LetsEncryptCert.ps1 -Setup` and type it. Delete the old token only after a `-Staging -Force` request says `Issued`. `NotDue` proves nothing, because the token was not used. |
| New email secret | Run `.\Invoke-CertRenewal.ps1 -SetupAlert`, then `-TestAlert`. |
| Turn the email off | Take `AlertFrom` and `AlertTo` out of the config, and delete `CertDeploy.config.json.last-good` next to it. The daily run then ends with exit code 1 on Mondays, because it cannot send the status email. |
| New version of the scripts | Copy all three `.ps1` files in, then run `.\Invoke-CertRenewal.ps1 -NoDeploy; "Exit code: $LASTEXITCODE"`. Expected: exit code 0. Do not skip this: if `DeploySSLCert.ps1` is missing or damaged, the daily run cannot send an email. |
| Task account's Windows password | Type the new one in the task's properties, then start the task by hand. A task that cannot start sends no email. |
| Another task account or computer | Run `-Setup` and `-SetupAlert` again as that account, then `.\Request-LetsEncryptCert.ps1` so the PFX gets the new password. |

## Part 4: When something is wrong

Read the `[Error]` lines in the email first. The full logs are in the `logs` folder under `DataPath`.

| Message | Do this |
|---|---|
| Certificate request failed | Usually the CNAME or the Cloudflare token. Fix it, then test with `-Staging -Force`. The old certificate stays in use. |
| Unable to read ... Run -Setup as this account | It ran as another account or on another computer. If the account was right, run `-Setup` again. |
| Server does not present its certificate | Run `.\DeploySSLCert.ps1 -Deployment <name>` and read the log. |
| Not repaired by this run | A server does not answer, or a site in `CheckNames` has another certificate. Check that the server and the site run, then run `.\DeploySSLCert.ps1 -Deployment <name> -Force`. SSRS on a port with no certificate at all has to be set by hand. |
| ... were NOT put back, fix them by hand | An install failed and so did the undo. Each port in the message may have no certificate. Fix this first: run the install again with `-Force`, or set the old thumbprint back with `netsh`. |
| This script needs a server with English Windows | The bindings could not be read, so no binding was changed. Install on that server by hand. |
| The data folder belongs to another account | Look at what is in the folder. The message has the command to take it over if it is yours. |
| Should have been renewed by now | Renewals have failed for days. Fix this first. |
| The server does not send the intermediate certificate | Install the certificate again: `.\DeploySSLCert.ps1 -Deployment <name> -Force`. This is a warning, so the run still counts as good. |
| This replaced another certificate | A port had an unrelated certificate. The message has its thumbprint and name. Set `UpdateIisPorts` to `false` if that port should keep its own, then set the old one back with `netsh`. |
| ... stopped. The end of its output | The script failed before it could log why. Read the lines below it. |
| -Force needs one deployment | Add `-Deployment <name>`. |
| "stopped, it was not finished after 25 minutes" | The end of the log in the email shows where it hung. Check with `.\DeploySSLCert.ps1 -AuditOnly`. For each server that is wrong or does not answer, run `.\DeploySSLCert.ps1 -Deployment <name> -Force`. SSRS on a port with no certificate at all has to be set by hand. |
| This email uses the last good copy | The config could not be read, often a missing comma or quote. Fix it, then run `.\DeploySSLCert.ps1 -TestDeployment`. |
| No Monday email | Open the task's history. Usually the account's password changed or the email secret expired. |

Do not repeat a failing real request. Test with `-Deployment <name> -Staging -Force`. Without `-Force`, a second staging run can say `NotDue`, which tests nothing.

## Part 5: Undo

- **Failed install:** the script puts the old bindings back by itself when its check fails. If it cannot, the error names each port to fix.
- **Bad certificate:** disable the daily task first, or it installs the bad one again. The previous PFX is next to the current one as `<name>.pfx.bak`. Rename it back and run `.\DeploySSLCert.ps1 -Deployment <name>`. Turn the task on again after a good certificate is issued.
- **Stop using the scripts:** delete the scheduled task, the `_acme-challenge` CNAMEs, the Cloudflare token and the Entra app. Installed certificates keep working until they expire. The `DataPath` folder holds private keys, so delete it when nothing needs it.
