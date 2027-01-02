# Changelog

## 1.4.5 (2027-01-01)

- An unexpected error in the daily run itself now gives an email with the error text. Before, it only ended with exit code 1.
- The email is tried 3 times, one minute apart, so a short outage does not lose it. `-TestAlert` still tries once.
- `-RemoveLeftovers -WhatIf` changes nothing. In 1.4.4 it did remove a leftover file.
- Directions for turning the email off.

## 1.4.4 (2027-01-01)

- **Correction to 1.4.3: the repair step in the "stopped" email was wrong.** A port that lost its certificate is not repaired by a normal run. The email and the directions now say to install again with `-Force`, and to bind SSRS by hand.
- **A broken or missing config no longer means no email.** Each run with a config that works keeps a copy next to it, `CertDeploy.config.json.last-good`. When the config cannot be read, the email settings and the data folder come from that copy, and the email says so. The copy is made by the first good run with this version.
- After it stops an install, the daily run removes the copy of the PFX that can be left in `C:\Windows\Temp` on a server. By hand: `.\DeploySSLCert.ps1 -RemoveLeftovers`.
- New setting `ScriptLimitMinutes`, 25 by default.

## 1.4.3 (2027-01-01)

- **A request or install that hangs no longer ends the daily run without an email.** `Invoke-CertRenewal.ps1` gives each script 25 minutes, then stops it, and the email says so with the end of its log. Before, Task Scheduler ended the whole task after 1 hour and nothing was sent.
- A busy or blocked log file lock no longer stops a script. The line is written without the lock.
- `-DataPath` and `-ConfigPath` can have a space and end with a backslash.

## 1.4.2 (2026-12-31)

- **A server that connects but never answers no longer stops the run.** The check gives up after 15 seconds for each try and reports the server as unreachable. Before, it waited until Task Scheduler ended the task, and no email was sent.
- **`CheckNames` never starts an install.** Before, it did when the name was also in `Servers`, such as `srv1:8443` for `srv1`.
- When `netsh` fails, the log and the email have its own message, not only the exit code.
- Warnings and errors are one line in the log, so the email has all of the text.

## 1.4.1 (2026-12-31)

- **The email lists errors before warnings.** It has room for 15 problem lines. Before, many warnings could push out the error, also the one about a binding that was not put back. When there are more than 15, it says how many are left out and in which log they are.
- An install that stops before it changes a binding now says so. Before, the message said "rolled back".
- `-ListDeployments` shows `CheckNames`, and `-TestDeployment` tests them.
- License changed from MIT to the Apache License 2.0. Earlier versions stay under MIT.

## 1.4 (2026-12-29)

- **A failed undo is no longer reported as "rolled back".** When an install fails and an old binding cannot be put back, the log and the email name the port, the certificate it had and what it has now.
- **An install stops before it changes anything when it cannot read the server's bindings.** This happens on servers where Windows is not in English. Before, a working binding could be removed.
- New setting `CheckNames`: more host names to check, for sites that have their own binding.
- The log and the email say what was not repaired (a server that does not answer, or a wrong certificate on a `CheckNames` entry) and give the next step.
- The email has the end of the output whenever a script stops early, also when the log already had a warning. It also has warnings about installing the intermediate certificate.
- `-Setup` stops when another account owns the data folder.
- Setup directions for Windows that blocks scripts, and for older servers that cannot reach the PowerShell Gallery.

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
