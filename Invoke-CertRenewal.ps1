# Invoke-CertRenewal.ps1
# Copyright 2026 Clint Smith
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

<#
.SYNOPSIS
    Daily certificate run: requests or renews, installs, audits, and sends an email when something
    is wrong.

.DESCRIPTION
    Runs Request-LetsEncryptCert.ps1 and then DeploySSLCert.ps1. The second one always runs, so a
    failed request does not stop a good certificate from being checked and installed.

    An email goes out when a script fails, a server does not present its
    certificate, a certificate cannot be read, or one has under 25% of its life left. A status
    email also goes out every Monday. If Monday's email does not arrive, the task has stopped.

    Each script gets 25 minutes. One that takes longer is stopped and the email says so. Keep the
    time limit of the scheduled task at 1 hour or more, so the email can still go out. To change the
    25 minutes, set ScriptLimitMinutes, and the limit of the task to twice that plus 10 minutes.

    A run with a config that works keeps a copy of it, <config>.last-good. When the config cannot be
    read later, the email settings and the data folder come from that copy, so the email still goes out.

    Logs and reports are written to <DataPath>\logs.

    Settings in the "Defaults" block of the config. AlertFrom and AlertTo are required for the
    email. DataPath is optional, shown here with its default:
        "DataPath":  "C:\\ProgramData\\CertDeploy"
        "AlertFrom": "alerts@domain.tld"      (the Entra app must be allowed to send as it)
        "AlertTo":   [ "admin@domain.tld" ]   (one or more addresses)
        "ScriptLimitMinutes": 25              (optional, 1 to 1440)

.PARAMETER DataPath
    Data folder. Default: DataPath in the config, then C:\ProgramData\CertDeploy.

.PARAMETER SetupAlert
    Prompts for the tenant ID, client ID and secret of the Entra app that sends the alerts and saves
    them encrypted for this account on this computer.

.PARAMETER TestAlert
    Sends one test email and stops.

.PARAMETER NoDeploy
    Requests certificates and audits the servers, but installs nothing.

.EXAMPLE
    .\Invoke-CertRenewal.ps1

.NOTES
    Exit codes: 0 = all good. 1 = something needs attention, or the email could not be sent.
    Needs Windows PowerShell 5.1, with the two other scripts in the same folder.
#>

[CmdletBinding()]
param(
	[string]$ConfigPath,
	[string]$DataPath,
	[switch]$SetupAlert,
	[switch]$TestAlert,
	[switch]$NoDeploy
)

if (-not $ConfigPath) { $ConfigPath = Join-Path -Path $PSScriptRoot -ChildPath 'CertDeploy.config.json' }

# Config loader and log writer. ConfigPath is passed on because dot-sourcing sets it in this scope.
. (Join-Path -Path $PSScriptRoot -ChildPath 'DeploySSLCert.ps1') -ConfigPath $ConfigPath

function Test-AlertSetting {
	# True when the config can be read and has its own addresses, not the ones of a new config.
	param([Parameter(Mandatory)][string]$Path)
	$from = Get-CertDeployDefault -Path $Path -Name 'AlertFrom' -Default ''
	$to = Get-CertDeployDefault -Path $Path -Name 'AlertTo' -Default ''
	[bool]($from -and $to -and "$from" -ne $NEW_CONFIG_DEFAULTS.AlertFrom)
}

function Get-ScriptLimit {
	# Minutes for each script: 1 to 1440, or 25 when the value is missing or not usable.
	param($Value)
	$minutes = 0
	if ([int]::TryParse("$Value", [ref]$minutes) -and $minutes -ge 1 -and $minutes -le 1440) { $minutes } else { 25 }
}

# The settings come from the config, or from the last good copy when the config has none.
$SETTINGS_PATH = if (-not (Test-AlertSetting -Path $ConfigPath) -and (Test-AlertSetting -Path "$ConfigPath.last-good")) { "$ConfigPath.last-good" } else { $ConfigPath }
$DataPath = $(if ($DataPath) { $DataPath } else { [System.IO.Path]::Combine($PSScriptRoot, (Get-CertDeployDefault -Path $SETTINGS_PATH -Name 'DataPath' -Default 'C:\ProgramData\CertDeploy')) })
$ALERT_FROM = Get-CertDeployDefault -Path $SETTINGS_PATH -Name 'AlertFrom' -Default ''
$ALERT_TO = @(Get-CertDeployDefault -Path $SETTINGS_PATH -Name 'AlertTo' -Default @())
$ALERT_FILE = 'alert.secret.xml'
$LOW_LIFE_FRACTION = 0.25
# For each script. Two of them must fit in the time limit of the scheduled task.
$SCRIPT_LIMIT_MINUTES = Get-ScriptLimit -Value (Get-CertDeployDefault -Path $SETTINGS_PATH -Name 'ScriptLimitMinutes')
$STOPPED_EXIT = 124 # exit code for a script that was stopped at that limit

function Test-LowLife {
	# True when under 25% of the certificate's life is left. Works for 90, 64 and 45 day certificates.
	param([Parameter(Mandatory)][datetime]$NotBefore, [Parameter(Mandatory)][datetime]$NotAfter, [Parameter(Mandatory)][datetime]$Now)
	($NotAfter - $Now).TotalSeconds -lt ($LOW_LIFE_FRACTION * ($NotAfter - $NotBefore).TotalSeconds)
}

function Get-DeploymentCertificate {
	# Name, NotBefore, NotAfter and Problem for each enabled LocalPfx deployment. Never throws.
	param([Parameter(Mandatory)][string]$ConfigPath)
	try { $deployments = @(Get-CertDeployConfig -Path $ConfigPath | Where-Object { $_.Enabled -and $_.Source -eq 'LocalPfx' }) }
	catch { return [PSCustomObject]@{ Name = 'config'; NotBefore = $null; NotAfter = $null; Problem = "$_" } }

	foreach ($dep in $deployments) {
		$item = [PSCustomObject]@{ Name = $dep.Name; NotBefore = $null; NotAfter = $null; Problem = '' }
		try {
			$password = (Import-Clixml -Path $dep.PasswordFile -ErrorAction Stop).Password
			$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($dep.LocalPfx, $password)
			$item.NotBefore = $cert.NotBefore
			$item.NotAfter = $cert.NotAfter
			$cert.Reset()
		}
		catch { $item.Problem = "cannot be read ($_)" }
		$item
	}
}

function Get-RunSummary {
	<#
    .SYNOPSIS
        Decides whether the run failed and whether an email goes out, and writes its text.
    #>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)][int]$RequestExit,
		[Parameter(Mandatory)][int]$DeployExit,
		[AllowEmptyCollection()][object[]]$Certificates = @(),
		[Parameter(Mandatory)][datetime]$Now,
		[string[]]$Detail = @(),
		[string]$Problem # one more reason to call the run failed
	)

	$failed = $RequestExit -ne 0 -or $DeployExit -ne 0 -or $Problem
	$lines = New-Object System.Collections.Generic.List[string]
	if ($Problem) { $lines.Add($Problem) }

	if ($Certificates.Count -eq 0) {
		$failed = $true
		$lines.Add('No enabled LocalPfx certificates were found in the config.')
	}
	foreach ($cert in $Certificates) {
		if ($cert.Problem) {
			$failed = $true
			$lines.Add("$($cert.Name): $($cert.Problem)")
			continue
		}
		$days = [Math]::Floor(($cert.NotAfter - $Now).TotalDays)
		$line = "$($cert.Name): expires $($cert.NotAfter.ToString('yyyy-MM-dd')), $days days left"
		if (Test-LowLife -NotBefore $cert.NotBefore -NotAfter $cert.NotAfter -Now $Now) {
			$failed = $true
			$line += '. It should have been renewed by now.'
		}
		$lines.Add($line)
	}

	$stoppedText = "stopped, it was not finished after $SCRIPT_LIMIT_MINUTES minutes"
	$requestText = switch ($RequestExit) { 0 { 'OK' } $STOPPED_EXIT { $stoppedText } default { 'failed' } }
	$deployText = switch ($DeployExit) {
		0 { 'OK, every server presents its certificate' }
		1 { 'a certificate or setting could not be read' }
		2 { 'at least one server does not present its certificate or did not answer' }
		3 { 'the check of the servers did not finish' }
		$STOPPED_EXIT { $stoppedText }
		default { 'failed' }
	}
	$lines.Add('')
	$lines.Add("Request: $requestText (exit code $RequestExit)")
	$lines.Add("Install and check: $deployText (exit code $DeployExit)")
	if ($Detail.Count) { $lines.Add(''); $lines.AddRange([string[]]$Detail) }

	[PSCustomObject]@{
		Send    = $failed -or $Now.DayOfWeek -eq 'Monday'
		Failed  = $failed
		Subject = "$(if ($failed) { 'Certificate problem' } else { 'Certificates OK' }) on $env:COMPUTERNAME"
		Body    = $lines -join "`r`n"
	}
}

function Save-AlertSecret {
	param([Parameter(Mandatory)][string]$DataPath)
	$tenantId = (Read-Host -Prompt 'Tenant ID').Trim()
	$clientId = (Read-Host -Prompt 'Client ID of the Entra app').Trim()
	$secret = Read-Host -Prompt 'Client secret value' -AsSecureString
	if (-not $tenantId -or -not $clientId -or $secret.Length -eq 0) { throw 'Tenant ID, client ID and secret are all required.' }
	@{ TenantId = $tenantId; Client = (New-Object System.Management.Automation.PSCredential($clientId, $secret)) } |
		Export-Clixml -Path (Join-Path -Path $DataPath -ChildPath $ALERT_FILE) -Force
}

function Send-CertAlert {
	# Sends one plain text email through Microsoft Graph. Throws when it cannot after Attempts tries.
	param([Parameter(Mandatory)][string]$Subject, [Parameter(Mandatory)][string]$Body, [string]$DataPath = $script:DataPath, [int]$Attempts = 3)

	if (-not $ALERT_FROM -or -not $ALERT_TO) { throw "Set AlertFrom and AlertTo in the Defaults of $ConfigPath." }
	$file = Join-Path -Path $DataPath -ChildPath $ALERT_FILE
	try { $saved = Import-Clixml -Path $file -ErrorAction Stop }
	catch { throw "Unable to read '$file' as $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name). Run -SetupAlert as this account on this computer. ($_)" }

	[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
	$json = @{
		message         = @{
			subject      = $Subject
			body         = @{ contentType = 'Text'; content = $Body }
			toRecipients = @($ALERT_TO | ForEach-Object { @{ emailAddress = @{ address = $_ } } })
		}
		saveToSentItems = $false
	} | ConvertTo-Json -Depth 6
	# A short outage must not lose the email. 3 tries fit in the time limit of the task.
	for ($try = 1; ; $try++) {
		try {
			$token = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$($saved.TenantId)/oauth2/v2.0/token" -TimeoutSec 30 -ErrorAction Stop -Body @{
				grant_type    = 'client_credentials'
				scope         = 'https://graph.microsoft.com/.default'
				client_id     = $saved.Client.UserName
				client_secret = $saved.Client.GetNetworkCredential().Password
			}
			Invoke-RestMethod -Method Post -Uri "https://graph.microsoft.com/v1.0/users/$ALERT_FROM/sendMail" -TimeoutSec 30 -ErrorAction Stop `
				-Headers @{ Authorization = "Bearer $($token.access_token)" } -ContentType 'application/json; charset=utf-8' -Body ([System.Text.Encoding]::UTF8.GetBytes($json)) | Out-Null
			return
		}
		catch {
			if ($try -ge $Attempts) { throw }
			Write-Warning "Try $try to send the email failed, next one in a minute: $_"
			Start-Sleep -Seconds 60
		}
	}
}

function Invoke-ChildScript {
	# Runs a script in its own powershell.exe and returns its exit code. OutputPath gets all its output.
	# After TimeoutSec it stops the script and the programs it started, and returns $STOPPED_EXIT.
	param([Parameter(Mandatory)][string]$Script, [string[]]$Arguments = @(), [string]$OutputPath, [int]$TimeoutSec = ($SCRIPT_LIMIT_MINUTES * 60))

	# Quotes each argument. A backslash at the end is doubled, or it would escape the closing quote.
	$quoted = @($Script) + $Arguments | ForEach-Object { '"' + ($_ -replace '(\\+)$', '$1$1') + '"' }
	$start = New-Object System.Diagnostics.ProcessStartInfo
	$start.FileName = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
	$start.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $($quoted -join ' ')"
	$start.WorkingDirectory = (Get-Location -PSProvider FileSystem).ProviderPath
	$start.UseShellExecute = $false
	$start.RedirectStandardOutput = $true
	$start.RedirectStandardError = $true

	$process = [System.Diagnostics.Process]::Start($start)
	try {
		$streams = @($process.StandardOutput.ReadToEndAsync(), $process.StandardError.ReadToEndAsync())
		if ($process.WaitForExit($TimeoutSec * 1000)) { $exit = $process.ExitCode }
		else {
			$exit = $STOPPED_EXIT
			$null = & "$env:SystemRoot\System32\taskkill.exe" /PID $process.Id /T /F 2>&1
			if (-not $process.WaitForExit(10000)) { $process.Kill() }
		}
		# A program that is still running can hold the output open, so this wait has a limit too.
		$text = foreach ($stream in $streams) { if ($stream.Wait(10000)) { $stream.Result } }
		if ($OutputPath) { Set-Content -Path $OutputPath -Value (@($text) -join '') -Encoding UTF8 }
	}
	catch { Write-Warning "Could not stop $Script or read all of its output: $_" }
	finally { $process.Dispose() }
	$exit
}

function Get-RunDetail {
	# Lines for the email: up to 15 problems and warnings from the log, the worst first. When a script
	# stopped before its last log line ("run complete"), also the end of its output, or the end of its
	# log when it was stopped at the time limit. Removes the output file.
	param([Parameter(Mandatory)][string]$Script, [Parameter(Mandatory)][int]$ExitCode, [Parameter(Mandatory)][string]$LogFile, [Parameter(Mandatory)][string]$OutputPath)
	$log = @(if (Test-Path -Path $LogFile) { Get-Content -Path $LogFile })
	$found = @($log | Where-Object { $_ -match '\[Error\]|Mismatch|Unreachable|Not repaired|does not send the intermediate|Installing the intermediate|Could not read the intermediate|replaced another certificate' })
	$notPutBack, $rest = $found.Where({ $_ -match 'NOT put back' }, 'Split')
	$errorLines, $warningLines = $rest.Where({ $_ -match '\[Error\]' }, 'Split')
	$sorted = @($notPutBack) + @($errorLines) + @($warningLines)
	$lines = @($sorted | Select-Object -First 15)
	if ($sorted.Count -gt 15) { $lines += "$($sorted.Count - 15) more problem lines are in $LogFile" }
	$timedOut = $ExitCode -eq $STOPPED_EXIT
	if ($timedOut) {
		$lines += "$Script was stopped after $SCRIPT_LIMIT_MINUTES minutes."
		if ($Script -eq 'DeploySSLCert.ps1') { $lines += 'If it was installing, a server can be without its certificate. Run DeploySSLCert.ps1 -AuditOnly to check. For each one that is wrong or does not answer, run DeploySSLCert.ps1 -Deployment <name> -Force. If SSRS still does not answer, bind its certificate again by hand.' }
		if ($log) { $lines += @('The end of its log:') + @($log | Where-Object { $_.Trim() } | Select-Object -Last 10) }
	}
	if (Test-Path -Path $OutputPath) {
		if ($ExitCode -ne 0 -and -not ($timedOut -and $log) -and -not ($log -match 'run complete')) {
			$lines += @("$Script stopped. The end of its output:") + @(Get-Content -Path $OutputPath | Where-Object { $_.Trim() } | Select-Object -Last 10)
		}
		Remove-Item -Path $OutputPath -Force
	}
	$lines
}

function Save-LastGoodConfig {
	# Keeps a copy of a config that works, for the email settings. Never stops the run.
	param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$LogFilePath)
	if (-not (Test-AlertSetting -Path $Path)) { return }
	try { Get-CertDeployConfig -Path $Path | Out-Null } catch { return } # the run reports this itself
	try { Copy-Item -Path $Path -Destination "$Path.last-good" -Force -ErrorAction Stop }
	catch { Write-CertDeployLog -Level Warning -Message "Could not keep a copy of the config: $_" -LogFilePath $LogFilePath }
}

function Invoke-RenewalRun {
	# One full run. Returns the exit code.
	param(
		[Parameter(Mandatory)][string]$ConfigPath,
		[Parameter(Mandatory)][string]$DataPath,
		[switch]$NoDeploy,
		[datetime]$Now = (Get-Date)
	)

	$logFolder = Join-Path -Path $DataPath -ChildPath 'logs'
	if (-not (Test-Path -Path $logFolder)) { New-Item -ItemType Directory -Path $logFolder -Force | Out-Null }
	$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
	$runLog = Join-Path -Path $logFolder -ChildPath "CertRenewal_$stamp.log"
	$requestLog = Join-Path -Path $logFolder -ChildPath "CertRequest_$stamp.log"
	$deployLog = Join-Path -Path $logFolder -ChildPath "CertDeploy_$stamp.log"

	$requestExit = Invoke-ChildScript -Script (Join-Path -Path $PSScriptRoot -ChildPath 'Request-LetsEncryptCert.ps1') `
		-Arguments @('-ConfigPath', $ConfigPath, '-DataPath', $DataPath, '-LogPath', $requestLog) -OutputPath "$requestLog.out"
	$deployArguments = @('-ConfigPath', $ConfigPath, '-LogPath', $deployLog, '-ReportDirectory', $logFolder)
	if ($NoDeploy) { $deployArguments += '-AuditOnly' }
	$deployExit = Invoke-ChildScript -Script (Join-Path -Path $PSScriptRoot -ChildPath 'DeploySSLCert.ps1') -Arguments $deployArguments -OutputPath "$deployLog.out"

	$detail = @(
		Get-RunDetail -Script 'Request-LetsEncryptCert.ps1' -ExitCode $requestExit -LogFile $requestLog -OutputPath "$requestLog.out"
		Get-RunDetail -Script 'DeploySSLCert.ps1' -ExitCode $deployExit -LogFile $deployLog -OutputPath "$deployLog.out"
		if ($deployExit -eq $STOPPED_EXIT -and -not $NoDeploy) {
			$clean = Invoke-ChildScript -Script (Join-Path -Path $PSScriptRoot -ChildPath 'DeploySSLCert.ps1') -TimeoutSec 60 `
				-Arguments @('-ConfigPath', $ConfigPath, '-RemoveLeftovers', '-LogPath', (Join-Path -Path $logFolder -ChildPath "CertCleanup_$stamp.log"), '-ReportDirectory', $logFolder)
			if ($clean -eq 0) { 'No certificate file was left on a server.' }
			else { 'A copy of the PFX can be left on a server. Look for C:\Windows\Temp\CertDeploy_<server> and delete it.' }
		}
		"Logs: $logFolder on $env:COMPUTERNAME"
	)
	$problem = ''
	if ($SETTINGS_PATH -ne $ConfigPath -and $SETTINGS_PATH -eq "$ConfigPath.last-good") { $problem = "$ConfigPath could not be read, or has no AlertFrom and AlertTo. This email uses the last good copy, $SETTINGS_PATH. Fix the config." }
	else { Save-LastGoodConfig -Path $ConfigPath -LogFilePath $runLog }
	$summary = Get-RunSummary -RequestExit $requestExit -DeployExit $deployExit -Certificates @(Get-DeploymentCertificate -ConfigPath $ConfigPath) -Now $Now -Detail $detail -Problem $problem
	Write-CertDeployLog -Level Info -Message "$($summary.Subject)`r`n$($summary.Body)" -LogFilePath $runLog

	$emailFailed = $false
	if ($summary.Send) {
		try {
			Send-CertAlert -Subject $summary.Subject -Body $summary.Body -DataPath $DataPath
			Write-CertDeployLog -Level Info -Message "Email sent to $($ALERT_TO -join ', ')." -LogFilePath $runLog
		}
		catch {
			$emailFailed = $true
			Write-CertDeployLog -Level Error -Message "The email failed: $_" -LogFilePath $runLog
		}
	}
	if ($summary.Failed -or $emailFailed) { 1 } else { 0 }
}

function Invoke-GuardedRun {
	# Invoke-RenewalRun, and an email when it fails in a way it does not handle itself.
	param([Parameter(Mandatory)][string]$ConfigPath, [Parameter(Mandatory)][string]$DataPath, [switch]$NoDeploy)
	try { return Invoke-RenewalRun -ConfigPath $ConfigPath -DataPath $DataPath -NoDeploy:$NoDeploy }
	catch {
		$problem = "The daily run stopped with an unexpected error: $_"
		Write-Error "$problem ($($_.InvocationInfo.PositionMessage))" -ErrorAction Continue
		try { Send-CertAlert -Subject "Certificate problem on $env:COMPUTERNAME" -Body "$problem`r`n`r`nLogs: $(Join-Path -Path $DataPath -ChildPath 'logs') on $env:COMPUTERNAME" -DataPath $DataPath }
		catch { Write-Error "The email failed: $_" -ErrorAction Continue }
	}
	1
}


# ============================================================
# MAIN
# ============================================================

if ($MyInvocation.InvocationName -ne '.') {
	try {
		if ($SetupAlert) {
			if (-not (Test-Path -Path $DataPath)) { throw "Data folder '$DataPath' does not exist. Run Request-LetsEncryptCert.ps1 -Setup first." }
			Save-AlertSecret -DataPath $DataPath
			Write-Information "Saved. Run -TestAlert to check it."
			exit 0
		}
		if ($TestAlert) {
			Send-CertAlert -Subject "Certificate alert test from $env:COMPUTERNAME" -Body 'This is a test. The alert email works.' -DataPath $DataPath -Attempts 1
			Write-Information "Test email sent to $($ALERT_TO -join ', ')."
			exit 0
		}
		exit (Invoke-GuardedRun -ConfigPath $ConfigPath -DataPath $DataPath -NoDeploy:$NoDeploy)
	}
	catch {
		Write-Error "$_" -ErrorAction Continue
		exit 1
	}
}
