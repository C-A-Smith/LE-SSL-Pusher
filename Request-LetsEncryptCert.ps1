# Request-LetsEncryptCert.ps1
# Copyright 2026 Clint Smith
# Uses Posh-ACME by Ryan Bolger, installed separately: https://github.com/rmbolger/Posh-ACME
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
    Requests and renews Let's Encrypt certificates with Posh-ACME and Cloudflare DNS, and writes
    the PFX files that DeploySSLCert.ps1 installs.

.DESCRIPTION
    Reads the same CertDeploy.config.json as DeploySSLCert.ps1. Every enabled deployment with
    "Source": "LocalPfx" and a LetsEncrypt block is handled:

        "LetsEncrypt": {
          "Names":    [ "*.fqdn.domain.net", "fqdn.domain.net" ],
          "DnsAlias": "acme-fqdn.redirect.domain-at-cloudflare"
        }

    Each name needs a CNAME from _acme-challenge.<name> to DnsAlias. Posh-ACME writes the TXT
    record at DnsAlias in Cloudflare. Let's Encrypt (ARI) decides when a renewal is due, so run
    this every day. A run that is not due changes nothing.

    This script never touches a server. When a request fails, the current PFX stays in place.

    Data folder (-DataPath), readable by SYSTEM, Administrators and the account that ran -Setup:
      cloudflare.token.xml   Cloudflare API token, encrypted for that account on this computer.
      <name>.pfx             The certificate, at the deployment's LocalPfx path. Previous one: .bak
      <name>.staging.pfx     Test certificate from -Staging. Never installed.
      posh-acme\             Posh-ACME data. It holds private keys and the PFX password without
                             strong encryption, so the folder permissions are the protection.

    Checked against the Posh-ACME 4.37.0 source: Submit-Renewal writes a warning and returns
    nothing when a renewal is not due. Get-PACertificate returns Thumbprint, NotAfter and
    PfxFullChain. Get-PAOrder returns MainDomain, SANs and RenewAfter.

.PARAMETER Deployment
    Only these deployments, enabled or not. Default: every enabled one.

.PARAMETER Staging
    Use the Let's Encrypt staging service. Writes <name>.staging.pfx and leaves the real PFX alone.

.PARAMETER Force
    Renew now, even when it is not due. Needs exactly one -Deployment. Let's Encrypt allows 5
    certificates a week for the same names, so do not repeat it. Test with -Staging first.

.PARAMETER Setup
    Prompts for the Cloudflare token, makes the PFX passwords and creates the Let's Encrypt
    accounts. Run it as the account that will run the daily task. Run it again to replace the
    token.

.PARAMETER DataPath
    Data folder. Default: DataPath in the config's Defaults, then C:\ProgramData\CertDeploy.

.PARAMETER Contact
    Optional email address for the Let's Encrypt accounts (-Setup only).

.EXAMPLE
    .\Request-LetsEncryptCert.ps1 -Setup

.EXAMPLE
    .\Request-LetsEncryptCert.ps1 -Deployment host -Staging

.EXAMPLE
    .\Request-LetsEncryptCert.ps1 -Deployment host -Force

.NOTES
    Exit codes: 0 = every certificate was issued or is not due yet. 1 = something failed.
    Needs Windows PowerShell 5.1, the Posh-ACME module, and DeploySSLCert.ps1 in the same folder.
#>

[CmdletBinding()]
param(
	[string[]]$Deployment,
	[string]$ConfigPath,
	[string]$DataPath,
	[string]$LogPath,
	[switch]$Staging,
	[switch]$Force,
	[switch]$Setup,
	[string]$Contact
)

if (-not $ConfigPath) { $ConfigPath = Join-Path -Path $PSScriptRoot -ChildPath 'CertDeploy.config.json' }
if (-not $LogPath) { $LogPath = Join-Path -Path $PSScriptRoot -ChildPath "CertRequest_$(Get-Date -Format 'yyyyMMdd_HHmmss').log" }

# Config loader and log writer. The parameters are passed on because dot-sourcing sets variables
# with these names in this scope.
. (Join-Path -Path $PSScriptRoot -ChildPath 'DeploySSLCert.ps1') -Deployment $Deployment -ConfigPath $ConfigPath -LogPath $LogPath -Force:$Force

$DataPath = $(if ($DataPath) { $DataPath } else { [System.IO.Path]::Combine($PSScriptRoot, (Get-CertDeployDefault -Path $ConfigPath -Name 'DataPath' -Default 'C:\ProgramData\CertDeploy')) })
$TOKEN_FILE = 'cloudflare.token.xml'

function Import-SavedCredential {
	# Reads a PSCredential saved with Export-Clixml, with a clear error when it cannot be read.
	param([Parameter(Mandatory)][string]$Path)
	try {
		$credential = Import-Clixml -Path $Path -ErrorAction Stop
		if ($credential -isnot [System.Management.Automation.PSCredential]) { throw 'not a saved PSCredential' }
	}
	catch {
		throw "Unable to read '$Path' as $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name). Run -Setup as this account on this computer. ($_)"
	}
	$credential
}

function Import-PoshAcme {
	# Loads Posh-ACME with its data under DataPath. POSHACME_HOME must exist before the import.
	param([Parameter(Mandatory)][string]$DataPath)
	if (-not (Test-Path -Path $DataPath -PathType Container)) { throw "Data folder '$DataPath' does not exist. Run -Setup first." }
	$acmeHome = Join-Path -Path $DataPath -ChildPath 'posh-acme'
	if (-not (Test-Path -Path $acmeHome)) { New-Item -ItemType Directory -Path $acmeHome | Out-Null }
	$env:POSHACME_HOME = $acmeHome
	try { Import-Module -Name Posh-ACME -MinimumVersion '4.37.0' -Scope Global -ErrorAction Stop }
	catch { throw "The Posh-ACME module (4.37.0 or later) could not be loaded: $_" }
}

function Get-RequestAction {
	# New when there is no order or its names differ from the config, otherwise Renew.
	param([object]$Order, [Parameter(Mandatory)][string[]]$Names)
	if (-not $Order) { return 'New' }
	$have = @(@($Order.MainDomain) + @($Order.SANs) | Where-Object { $_ } | Sort-Object -Unique)
	$want = @($Names | Sort-Object -Unique)
	if (($have -join ',') -eq ($want -join ',')) { 'Renew' } else { 'New' }
}

function Get-PfxThumbprint {
	# Thumbprint of the certificate in a PFX, or $null when the file is missing or does not open.
	param([string]$Path, [securestring]$Password)
	if (-not (Test-Path -Path $Path -PathType Leaf)) { return $null }
	try {
		$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Path, $Password)
		$cert.Thumbprint.ToUpper()
		$cert.Reset()
	}
	catch { $null }
}

function Publish-Pfx {
	<#
    .SYNOPSIS
        Checks a PFX and puts it at Destination, keeping the previous file as .bak. Returns the
        thumbprint. A staging certificate is refused unless Destination ends in .staging.pfx.
    #>
	[CmdletBinding()]
	[OutputType([string])]
	param(
		[Parameter(Mandatory)][string]$SourcePfx,
		[Parameter(Mandatory)][securestring]$Password,
		[Parameter(Mandatory)][string]$Destination
	)

	$temp = "$Destination.new"
	try {
		Copy-Item -Path $SourcePfx -Destination $temp -Force -ErrorAction Stop
		$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($temp, $Password)
		try {
			if ($cert.Issuer -match '\(STAGING\)' -and $Destination -notmatch '\.staging\.pfx$') { throw "This is a staging certificate. It is not written to '$Destination'." }
			if (-not $cert.HasPrivateKey) { throw "The new certificate has no private key." }
			if ($cert.NotAfter -lt (Get-Date)) { throw "The new certificate is already expired ($($cert.NotAfter))." }
			$thumbprint = $cert.Thumbprint.ToUpper()
		}
		finally { $cert.Reset() }

		if (Test-Path -Path $Destination) { [System.IO.File]::Replace($temp, $Destination, "$Destination.bak") }
		else { Move-Item -Path $temp -Destination $Destination -ErrorAction Stop }
		$thumbprint
	}
	finally {
		if (Test-Path -Path $temp) { Remove-Item -Path $temp -Force }
	}
}

function Invoke-CertRequest {
	<#
    .SYNOPSIS
        Requests or renews the certificate of one deployment. Never throws: returns Name, Status
        (Issued, NotDue or Failed), Thumbprint, NotAfter and Message.
    #>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)][object]$Deployment,
		[Parameter(Mandatory)][string]$DataPath,
		[switch]$Staging,
		[switch]$Force
	)

	$name = $Deployment.Name
	$result = [PSCustomObject]@{ Name = $name; Status = 'Failed'; Thumbprint = $null; NotAfter = $null; Message = '' }
	try {
		$names = [string[]]@(Get-ConfigValue $Deployment.LetsEncrypt 'Names' @() | Where-Object { $_ })
		$alias = Get-ConfigValue $Deployment.LetsEncrypt 'DnsAlias' ''
		if ($names.Count -eq 0 -or -not $alias) { throw "LetsEncrypt needs both Names and DnsAlias in the config." }

		$password = (Import-SavedCredential -Path $Deployment.PasswordFile).Password
		$pluginArgs = @{ CFToken = (Import-SavedCredential -Path (Join-Path -Path $DataPath -ChildPath $TOKEN_FILE)).Password }
		$destination = if ($Staging) { $Deployment.LocalPfx -replace '\.pfx$', '.staging.pfx' } else { $Deployment.LocalPfx }

		Set-PAServer -DirectoryUrl $(if ($Staging) { 'LE_STAGE' } else { 'LE_PROD' }) -ErrorAction Stop
		if (-not (Get-PAAccount)) { throw "There is no Let's Encrypt account in '$DataPath'. Run -Setup first." }

		$order = Get-PAOrder -Name $name
		if ((Get-RequestAction -Order $order -Names $names) -eq 'New') {
			Write-CertDeployLog -Level Info -Message "[$name] Requesting a certificate for $($names -join ', ')..." -LogFilePath $LogPath
			$issued = New-PACertificate -Domain $names -Name $name -DnsAlias $alias -Plugin Cloudflare -PluginArgs $pluginArgs `
				-PfxPassSecure $password -CertKeyLength 'ec-256' -Force:([bool]$order) -ErrorAction Stop
		}
		else {
			# The order keeps the values it was made with, so give it the current ones first.
			Set-PAOrder -Name $name -Plugin Cloudflare -PluginArgs $pluginArgs -DnsAlias $alias -PfxPassSecure $password -ErrorAction Stop
			$issued = Submit-Renewal -Name $name -Force:$Force -ErrorAction Stop -WarningAction SilentlyContinue
			if (-not $issued) {
				if ($Force) { throw "The renewal was forced, but Posh-ACME returned no certificate." }
				$renewAfter = (Get-PAOrder -Name $name).RenewAfter
				if (-not $renewAfter -or [DateTimeOffset]::Parse($renewAfter) -le [DateTimeOffset]::Now) { throw "The renewal is due, but Posh-ACME returned no certificate." }
			}
		}

		$cert = Get-PACertificate -Name $name
		if (-not $cert) { throw "Posh-ACME has no certificate for this order." }

		if ($issued -or (Get-PfxThumbprint -Path $destination -Password $password) -ne $cert.Thumbprint) {
			$result.Thumbprint = Publish-Pfx -SourcePfx $cert.PfxFullChain -Password $password -Destination $destination
			$result.Message = "Certificate written to $destination (expires $($cert.NotAfter))."
		}
		else {
			$result.Thumbprint = $cert.Thumbprint
			$result.Message = "Not due yet (expires $($cert.NotAfter))."
		}
		$result.NotAfter = $cert.NotAfter
		$result.Status = if ($issued) { 'Issued' } else { 'NotDue' }
		Write-CertDeployLog -Level Info -Message "[$name] $($result.Status): $($result.Message)" -LogFilePath $LogPath
	}
	catch {
		$result.Status = 'Failed'
		$result.Message = "$_"
		Write-CertDeployLog -Level Error -Message "[$name] Certificate request failed: $_" -LogFilePath $LogPath
	}
	$result
}

function New-RandomPassword {
	# 32 random letters and digits as a SecureString.
	$chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
	$secure = New-Object System.Security.SecureString
	$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
	$byte = New-Object byte[] 1
	while ($secure.Length -lt 32) {
		$rng.GetBytes($byte)
		if ($byte[0] -lt 248) { $secure.AppendChar($chars[$byte[0] % 62]) }  # 248 = 4 x 62, keeps the odds even
	}
	$rng.Dispose()
	$secure
}

function Get-FolderOwner {
	# SID of the folder's owner.
	param([Parameter(Mandatory)][string]$Path)
	(Get-Acl -Path $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
}

function Initialize-DataFolder {
	# Creates the folder and limits it to SYSTEM, Administrators and the current account. Stops when
	# another account owns it: an owner can change the permissions back and read the keys.
	param([Parameter(Mandatory)][string]$Path)
	if (-not (Test-Path -Path $Path)) { New-Item -ItemType Directory -Path $Path | Out-Null }
	$owner = Get-FolderOwner -Path $Path
	if (@('S-1-5-18', 'S-1-5-32-544', [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value) -notcontains $owner) {
		throw "The data folder '$Path' belongs to another account ($owner). Look at what is in it. If you do not know it, rename the folder. If it is yours, run: icacls `"$Path`" /setowner *S-1-5-32-544 /T. Then run -Setup again."
	}
	$acl = New-Object System.Security.AccessControl.DirectorySecurity
	$acl.SetAccessRuleProtection($true, $false)
	foreach ($sid in 'S-1-5-18', 'S-1-5-32-544', [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
		$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
					(New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
	}
	(Get-Item -Path $Path).SetAccessControl($acl)
}

function Test-SavedCredential {
	# True when the file exists and this account can read it.
	param([Parameter(Mandatory)][string]$Path)
	if (-not (Test-Path -Path $Path)) { return $false }
	try { Import-SavedCredential -Path $Path | Out-Null; $true } catch { $false }
}

function Invoke-Setup {
	<#
    .SYNOPSIS
        Saves the Cloudflare token, makes missing PFX passwords and creates the Let's Encrypt
        accounts (staging and production). A password file this account cannot read is renamed to
        .bak_<timestamp> and replaced. The next request then writes the PFX with the new password.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][object[]]$Deployments,
		[Parameter(Mandatory)][string]$DataPath,
		[string]$Contact
	)

	Initialize-DataFolder -Path $DataPath
	Import-PoshAcme -DataPath $DataPath

	$tokenFile = Join-Path -Path $DataPath -ChildPath $TOKEN_FILE
	$keep = if (Test-SavedCredential -Path $tokenFile) { ' (Enter keeps the saved one)' } else { '' }
	$token = Read-Host -Prompt "Cloudflare API token$keep" -AsSecureString
	if ($token.Length -gt 0) { New-Object System.Management.Automation.PSCredential('cloudflare', $token) | Export-Clixml -Path $tokenFile -Force }
	elseif (-not $keep) { throw 'A Cloudflare API token is required.' }

	foreach ($dep in $Deployments) {
		if (Test-SavedCredential -Path $dep.PasswordFile) { Write-Information "[$($dep.Name)] Password file already exists: $($dep.PasswordFile)" }
		else {
			if (Test-Path -Path $dep.PasswordFile) {
				$old = "$($dep.PasswordFile).bak_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
				Move-Item -Path $dep.PasswordFile -Destination $old -ErrorAction Stop
				Write-Warning "[$($dep.Name)] This account cannot read the password file. It was renamed to $old and a new one is made."
			}
			New-Object System.Management.Automation.PSCredential('pfx', (New-RandomPassword)) | Export-Clixml -Path $dep.PasswordFile
			Write-Information "[$($dep.Name)] Password file made: $($dep.PasswordFile)"
		}
	}

	$accepted = $false
	foreach ($server in 'LE_STAGE', 'LE_PROD') {
		Set-PAServer -DirectoryUrl $server -ErrorAction Stop
		if (Get-PAAccount) { Write-Information "$server account already exists."; continue }
		if (-not $accepted) {
			$answer = Read-Host -Prompt "Do you accept the Let's Encrypt terms (https://letsencrypt.org/repository/)? Type yes"
			if ($answer -ne 'yes') { throw "The Let's Encrypt terms were not accepted, so no account was made." }
			$accepted = $true
		}
		$accountArgs = @{ AcceptTOS = $true; ErrorAction = 'Stop' }
		if ($Contact) { $accountArgs.Contact = $Contact }
		New-PAAccount @accountArgs | Out-Null
		Write-Information "$server account made."
	}
}


# ============================================================
# MAIN
# ============================================================

if ($MyInvocation.InvocationName -ne '.') {
	try {
		if ($Force -and @($Deployment | Where-Object { $_ }).Count -ne 1) { throw '-Force needs one deployment: add -Deployment <name>.' }
		$all = @(Get-CertDeployConfig -Path $ConfigPath)
		foreach ($unknown in @($Deployment | Where-Object { $_ -and @($all.Name) -notcontains $_ })) { throw "Deployment '$unknown' is not in $ConfigPath." }
		$selected = @($all | Where-Object { $_.Source -eq 'LocalPfx' -and $_.LetsEncrypt -and $(if ($Deployment) { $Deployment -contains $_.Name } else { $_.Enabled }) })
		if ($selected.Count -eq 0) { throw "No LetsEncrypt deployments selected in $ConfigPath." }

		if ($Setup) {
			Invoke-Setup -Deployments $selected -DataPath $DataPath -Contact $Contact
			Write-Information "Setup finished. Only $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) on $env:COMPUTERNAME can read the saved secrets."
			exit 0
		}
		Import-PoshAcme -DataPath $DataPath
	}
	catch {
		Write-CertDeployLog -Level Error -Message "$_" -LogFilePath $LogPath
		exit 1
	}

	$results = @(foreach ($dep in $selected) { Invoke-CertRequest -Deployment $dep -DataPath $DataPath -Staging:$Staging -Force:$Force })
	$failed = @($results | Where-Object Status -eq 'Failed').Count
	Write-CertDeployLog -Level Info -Message "Request run complete: $($results.Count) certificate(s), $failed failed." -LogFilePath $LogPath
	exit $(if ($failed) { 1 } else { 0 })
}
