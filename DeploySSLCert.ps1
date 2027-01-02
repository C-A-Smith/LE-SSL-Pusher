# DeploySSLCert.ps1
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
    Downloads SSL certificates from one or more CertKit collections (S3-compatible storage),
    deploys each certificate to its own list of servers (IIS/HTTP.SYS, SSRS and RDP), and audits
    certificate compliance across all of them.

.DESCRIPTION
    DeploySSLCert.ps1 is organized into advanced functions ("cmdlets") with CmdletBinding,
    structured logging (console + log file), retry logic on network operations, -WhatIf support,
    automatic rollback of binding changes if post-deployment verification fails, per-server
    timing, and strongly typed result objects throughout.

    CONFIGURATION is split into two files, both next to the script by default:

      * CertDeploy.config.json (-ConfigPath) - NOT secret. One entry per "deployment": which
        CertKit bucket and certificate to pull, and which servers receive it. Edit it with any
        text editor. If it does not exist, a template is written on the first run and the
        script exits so it can be reviewed.

      * CertKit.secrets.xml (-SecretsPath) - the CertKit access key / secret key for each bucket
        (one pair per CertKit collection), encrypted with Windows DPAPI for the account that
        creates it. Managed with -SetupSecrets, -ListSecrets and -RemoveSecret.

    Config file format:

        {
          "Defaults": {
            "Region":       "us-east-1",
            "EndpointHost": "storage.certkit.io",
            "HttpSysAppId": "{4dc3e181-e14b-4a21-b022-59fc669b0914}",
            "DataPath":     "C:\\ProgramData\\CertDeploy",
            "AlertFrom":    "alerts@domain.tld",
            "AlertTo":      [ "admin@domain.tld" ]
          },
          "Deployments": [
            {
              "Name":           "wcd-wildcard",
              "Enabled":        true,
              "Bucket":         "certkit-bckt",
              "StorageKey":     "certificate-akey/wcd.domain.tld.wildcard.ec.pfx",
              "Servers":        [ "wcd.domain.tld", "sub1.wcd.domain.tld" ],
              "UpdateRdp":      true,
              "UpdateIisPorts": true
            }
          ]
        }

      DataPath, AlertFrom and AlertTo are used by Request-LetsEncryptCert.ps1 and
      Invoke-CertRenewal.ps1. Replace the two example addresses before using the alert email.

      Required per deployment: Name, Bucket, StorageKey, Servers.
      With "Source": "LocalPfx", required: Name, LocalPfx, PasswordFile, Servers (no Bucket or
      StorageKey). The certificate is then read from a PFX that something else keeps up to date,
      such as Request-LetsEncryptCert.ps1, and CertKit is not contacted.
      Optional per deployment:
        Source             - CertKit (default) or LocalPfx.
        PasswordFile       - LocalPfx only: the PFX password, saved as a PSCredential with
                             Export-Clixml by the account that runs this script.
        LetsEncrypt        - LocalPfx only: settings used by Request-LetsEncryptCert.ps1.
        Enabled            - false skips the deployment (default true).
        AuditOnly          - true = never deploy this certificate; only check that its servers
                             present it (default false). Use this when something else installs
                             it, e.g. the CertKit agent on a Keystore collection, where the PFX
                             cannot be downloaded. The expected certificate is read from the
                             public PEM, which also proves the stored keys can read the bucket,
                             and the log reports whether the PFX/password are readable.
        PemStorageKey      - public certificate used by AuditOnly (default: StorageKey with .pfx
                             replaced by .pem).
        PasswordStorageKey - PFX password object (default: StorageKey + "password.txt", which is
                             CertKit's naming, e.g. x.pfx -> x.pfxpassword.txt).
        LocalPfx           - local copy of the PFX (default: the PFX file name, next to the script).
        Ports              - ports to audit, e.g. [443] (default: AD SPN discovery, else 443,3389).
        CheckNames         - more host names to check, e.g. ["app.domain.tld", "app.domain.tld:8443"]
                             (port 443 when none is given). For a site that has its own binding.
                             Only checked, never installed to.
        UpdateRdp          - bind this cert to RDP on its servers (default true). Set false for a
                             secondary certificate on a server whose RDP uses another cert.
        UpdateIisPorts     - bind this cert to 0.0.0.0:<port> for every IIS https site (default
                             true). Set false for a secondary certificate; bindings that already
                             hold an older copy of THIS certificate are always updated.
        ServiceAccounts    - accounts whose SPNs are checked for non-default ports.
        Region / EndpointHost / HttpSysAppId - override the Defaults.

    Every run, for every selected deployment:

      * Deployment mode (default) - downloads the certificate if it has changed, checks every server
        in that deployment, and deploys only to servers that are not already presenting it. This
        applies to a new certificate as well, so servers that something else (e.g. the CertKit
        agent) has already updated are left alone and the script acts as a backup. -Force deploys
        to every server regardless. Any binding changed is rolled back if verification fails.

      * Audit-only mode (-AuditOnly) - never deploys or modifies any server; only audits.

    A compliance audit always runs at the end and is written out as one JSON and one CSV report
    (with a Deployment column) plus a console summary.

.PARAMETER Deployment
    Only process the named deployment(s) from the config file. Default: all enabled deployments.

.PARAMETER Parallel
    Fan deployment out across servers concurrently. Requires PowerShell 7+ on the orchestrating
    machine; falls back to sequential with a warning otherwise. Targets can be any PS version.

.PARAMETER ThrottleLimit
    Maximum number of servers to deploy to concurrently when -Parallel is specified.
    Default: 5.

.PARAMETER LogPath
    Path to a centralized log file. Defaults to a timestamped file alongside the script.

.PARAMETER MaxRetries
    Maximum number of attempts for any network-dependent operation (storage requests, PSSession
    creation, file copies, TLS compliance checks) before that operation is treated as failed.
    Default: 3.

.PARAMETER RetryDelaySeconds
    Initial delay, in seconds, between retry attempts. Doubles after each failed attempt
    (exponential backoff). Default: 2.

.PARAMETER AuditOnly
    Run in audit-only mode. Certificates are still downloaded/validated from CertKit storage,
    but no server is deployed to or modified in any way.

.PARAMETER Force
    Deploy to every server of every selected deployment even if the certificate has not changed
    and the servers already appear compliant. Ignored when -AuditOnly is specified.

.PARAMETER ReportDirectory
    Directory where the JSON and CSV compliance reports are written. Defaults to the directory
    containing this script.

.PARAMETER DeployUser
    Optional account (DOMAIN\user) to connect to target servers with. When supplied, the script
    prompts once for that account's password. When omitted, the script connects as the identity
    it is running under, with no prompt - use this for scheduled tasks.

.PARAMETER ConfigPath
    Path to the deployment config file. Default: CertDeploy.config.json next to the script.

.PARAMETER SecretsPath
    Path to the encrypted CertKit secrets file. Default: CertKit.secrets.xml next to the script.

.PARAMETER SetupSecrets
    Prompt for the CertKit access key and secret key of one bucket (-Bucket, or picked from the
    config's buckets), test them against CertKit (bucket listing, or a known certificate when
    listing is refused), warn if the bucket name looks like a typo of a config bucket, then add or
    replace them in the encrypted secrets file and exit. Other buckets' keys are kept. The
    file can only be decrypted by the same user account on the same machine, so run this AS THE
    ACCOUNT THAT WILL RUN THE SCHEDULED TASK.

.PARAMETER Bucket
    The CertKit bucket (e.g. certkit-bckt) for -SetupSecrets or -RemoveSecret.

.PARAMETER ListSecrets
    List the buckets stored in the secrets file (access key only - never the secret key), flag
    any bucket used by the config that has no keys, and exit.

.PARAMETER RemoveSecret
    Remove the keys for -Bucket from the secrets file and exit.

.PARAMETER SetDeployment
    Create or update the deployment named by -Deployment in the config file, then exit.
    Wizard: runs when anything required is missing (new deployment without -Bucket, -StorageKey
    and -Servers; existing deployment with no field parameters). It offers the buckets that have
    stored keys, lists the certificates in the bucket to pick from, and asks for servers, ports
    and flags. Straight save: when the fields are given on the command line (or the session is
    non-interactive) nothing is prompted.
    Before saving it always validates: stored keys can read the certificate; whether the PFX
    password is readable (if not - a Keystore/agent collection - AuditOnly is recommended, and set
    automatically for a new deployment when -DeploymentAuditOnly is not given); each server
    resolves in DNS and which certificate each port presents today; and whether another
    deployment would fight over RDP/IIS on a shared server. Errors block the save unless -Force.
    The config is backed up to CertDeploy.config.json.bak_<timestamp> (last 10 kept) and the
    result is re-validated; the backup is restored if it does not validate.

.PARAMETER RemoveDeployment
    Remove the deployment named by -Deployment from the config file (with backup) and exit.

.PARAMETER ListDeployments
    Show the deployments in the config file and exit.

.PARAMETER RemoveLeftovers
    Removes the copy of the PFX that a stopped install can leave in C:\Windows\Temp on a server, and
    stops. Installs nothing. Exit code 1 when a server could not be checked. The daily run uses it.

.PARAMETER TestDeployment
    Health check: run the same validation as -SetDeployment (stored keys, certificate paths,
    Keystore/AuditOnly detection, DNS and presented certificate for each server port and each
    CheckNames entry, RDP/IIS overlap)
    on every deployment, or only those named with -Deployment, without changing anything.
    Exit code 0 if no errors were found, 1 otherwise.

.PARAMETER StorageKey
    -SetDeployment: certificate path in the bucket, e.g. certificate-akey/host.domain.tld.ec.pfx.

.PARAMETER Servers
    -SetDeployment: servers that should present the certificate.

.PARAMETER Ports
    -SetDeployment: ports to audit, e.g. 443 (omit for AD SPN discovery / 443,3389).

.PARAMETER DeploymentAuditOnly
    -SetDeployment: $true = only audit this certificate, never deploy it.

.PARAMETER DeploymentEnabled
    -SetDeployment: $false = keep the entry but skip it.

.PARAMETER UpdateRdp
    -SetDeployment: $false = do not bind this certificate to RDP.

.PARAMETER UpdateIisPorts
    -SetDeployment: $false = do not bind this certificate to 0.0.0.0:<port> for IIS https sites.

.EXAMPLE
    .\DeploySSLCert.ps1
    First run: writes a CertDeploy.config.json template and exits. Later runs: processes every
    enabled deployment in the config.

.EXAMPLE
    .\DeploySSLCert.ps1 -SetupSecrets -Bucket certkit-bckt
    Stores (or replaces) the CertKit keys for bucket certkit-bckt, encrypted for the current user.

.EXAMPLE
    .\DeploySSLCert.ps1 -ListSecrets
    Shows which buckets have keys stored and which configured buckets are missing keys.

.EXAMPLE
    .\DeploySSLCert.ps1 -RemoveSecret -Bucket certkit-oldbckt
    Deletes the stored keys for a retired collection.

.EXAMPLE
    Config entry for a certificate installed by the CertKit agent (audit only):
        { "Name": "host", "AuditOnly": true, "Bucket": "certkit-bckt",
          "StorageKey": "certificate-akey/host.domain.tld.ec.pfx", "Servers": [ "host.domain.tld" ],
          "Ports": [ 443 ] }

.EXAMPLE
    .\DeploySSLCert.ps1 -SetDeployment
    Wizard: asks for a name (existing name = edit), bucket, certificate, servers, ports and flags.

.EXAMPLE
    .\DeploySSLCert.ps1 -SetDeployment -Deployment host -Bucket certkit-bckt -StorageKey certificate-akey/host.domain.tld.ec.pfx -Servers host.domain.tld -Ports 443
    Creates/updates 'host' without prompts (AuditOnly detected from what the keys can read).

.EXAMPLE
    .\DeploySSLCert.ps1 -SetDeployment -Deployment host-wildcard -Servers fqdn1.domain.tld,fqdn2.domain.tld,fqdn3.domain.tld
    Changes only the server list of an existing deployment.

.EXAMPLE
    .\DeploySSLCert.ps1 -TestDeployment
    Re-validates every deployment (keys, paths, servers, ports) without changing anything.

.EXAMPLE
    .\DeploySSLCert.ps1 -SetDeployment -Deployment host -Bucket certkit-bckt
    Fixes only the bucket name of an existing deployment (e.g. after a typo).

.EXAMPLE
    .\DeploySSLCert.ps1 -RemoveDeployment -Deployment old-cert

.EXAMPLE
    .\DeploySSLCert.ps1 -Deployment host-wildcard -Force
    Redeploys only the host-wildcard certificate to all of its servers.

.EXAMPLE
    .\DeploySSLCert.ps1 -AuditOnly -ReportDirectory 'C:\Reports\CertKit'
    Audits every deployment and writes ComplianceReport_<timestamp>.json/.csv to C:\Reports\CertKit.

.EXAMPLE
    .\DeploySSLCert.ps1 -DeployUser 'DOMAIN\certadmin'
    Deploys using an alternate account (prompts once for its password).

.NOTES
    Exit codes (the most severe outcome across all deployments wins):
      0  Success - all deployments (if any) succeeded and every server is compliant.
      1  Pre-flight failure - config/secrets missing or invalid, or a certificate/PFX password
         could not be retrieved from CertKit for at least one deployment.
      2  Run completed but one or more servers are not compliant (mismatch or unreachable).
      3  A compliance audit itself failed to complete.
#>


[CmdletBinding(SupportsShouldProcess)]
param(
	[string[]]$Deployment,
	[switch]$Parallel,
	[int]$ThrottleLimit = 5,
	[string]$LogPath,
	[int]$MaxRetries = 3,
	[int]$RetryDelaySeconds = 2,
	[switch]$AuditOnly,
	[switch]$Force,
	[string]$ReportDirectory,
	[string]$DeployUser,
	[string]$ConfigPath,
	[string]$SecretsPath,
	[switch]$SetupSecrets,
	[string]$Bucket,
	[switch]$ListSecrets,
	[switch]$RemoveSecret,
	# --- Deployment builder (edits CertDeploy.config.json) ---
	[switch]$SetDeployment,
	[switch]$RemoveDeployment,
	[switch]$ListDeployments,
	[switch]$TestDeployment,
	[switch]$RemoveLeftovers,
	[string]$StorageKey,
	[string[]]$Servers,
	[int[]]$Ports,
	[Nullable[bool]]$DeploymentAuditOnly,
	[Nullable[bool]]$DeploymentEnabled,
	[Nullable[bool]]$UpdateRdp,
	[Nullable[bool]]$UpdateIisPorts
)

$InformationPreference = 'Continue'

# Initialize LogPath if the user didn't provide one
if ([string]::IsNullOrEmpty($LogPath)) {
	$LogPath = Join-Path -Path $PSScriptRoot -ChildPath "CertDeploy_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
}

# Initialize ReportDirectory if the user didn't provide one
if ([string]::IsNullOrEmpty($ReportDirectory)) {
	$ReportDirectory = $PSScriptRoot
}
if (-not (Test-Path -Path $ReportDirectory)) {
	New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null
}

# Initialize SecretsPath / ConfigPath if the user didn't provide them
if ([string]::IsNullOrEmpty($SecretsPath)) {
	$SecretsPath = Join-Path -Path $PSScriptRoot -ChildPath "CertKit.secrets.xml"
}
if ([string]::IsNullOrEmpty($ConfigPath)) {
	$ConfigPath = Join-Path -Path $PSScriptRoot -ChildPath "CertDeploy.config.json"
}

# ============================================================
# Built-in defaults - used for any setting not given in CertDeploy.config.json, and to write
# the config template on the first run. Deployments and servers live in the config file.
# ============================================================

$DEFAULT_CERTKIT_REGION = "us-east-1"
$DEFAULT_CERTKIT_ENDPOINT_HOST = "storage.certkit.io"
$DEFAULT_HTTP_SYS_APPID = "{4dc3e181-e14b-4a21-b022-59fc669b0914}"
# The Defaults block written to a new config. The two addresses are examples to replace.
$NEW_CONFIG_DEFAULTS = [ordered]@{
	Region       = $DEFAULT_CERTKIT_REGION
	EndpointHost = $DEFAULT_CERTKIT_ENDPOINT_HOST
	HttpSysAppId = $DEFAULT_HTTP_SYS_APPID
	DataPath     = 'C:\ProgramData\CertDeploy'
	AlertFrom    = 'alerts@domain.tld'
	AlertTo      = @('admin@domain.tld')
}


#region --- Strongly Typed Result Classes ---

class CertAcquisitionResult {
	# True if a usable, validated certificate is available at PfxPath (whether newly downloaded
	# or already present and unchanged).
	[bool] $Success
	# True if a new certificate was downloaded during this run.
	[bool] $Changed
	[string] $Thumbprint
	[string] $PfxPath
	[Nullable[datetime]] $NotAfter
}

class CertDeployResult {
	[string] $ComputerName
	[bool] $Success
	[string] $Thumbprint
	[int[]] $Ports
	[string] $Message
	[bool] $RolledBack
	[double] $ElapsedSeconds
}

class ComplianceCheckResult {
	[string] $Deployment
	[string] $ComputerName
	[int] $Port
	[string] $Protocol
	[string] $ExpectedThumbprint
	[string] $ActualThumbprint
	[bool] $Compliant
	# One of: Compliant, Mismatch, Unreachable
	[string] $Status
	[Nullable[datetime]] $CertificateExpiry
	[int] $DaysUntilExpiry
	[string] $Message
	# Issuer of the certificate when the server does not send it along, otherwise empty.
	[string] $MissingIntermediate
	# From CheckNames: reported, never a reason to install.
	[bool] $CheckOnly
	[datetime] $CheckedAt
}

#endregion


#region --- Centralized Logging ---

function Write-CertDeployLog {
	<#
    .SYNOPSIS
        Writes a structured log line to the appropriate console stream and appends it to the
        centralized log file. Safe to call from parallel runspaces (mutex-guarded file append).

    .PARAMETER Level
        Severity of the log entry: Info, Warning, Error, or Verbose.

    .PARAMETER Message
        The message text to log.

    .PARAMETER ComputerName
        Optional computer name to prefix the message with, for per-server log correlation.

    .PARAMETER LogFilePath
        Path of the centralized log file to append to.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][ValidateSet("Info", "Warning", "Error", "Verbose")][string]$Level,
		[Parameter(Mandatory)][string]$Message,
		[string]$ComputerName,
		[Parameter(Mandatory)][string]$LogFilePath
	)

	# The email is made from single log lines, so a problem has to fit on one.
	if ($Level -in 'Warning', 'Error') { $Message = $Message.Trim() -replace '\s*[\r\n]+\s*', ' ' }
	$timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss.fff")
	$prefix = if ($ComputerName) { "[$ComputerName] " } else { "" }
	$line = "$timestamp [$Level] $prefix$Message"

	switch ($Level) {
		"Info" { Write-Information $line }
		"Warning" { Write-Warning $line }
		"Error" { Write-Error $line -ErrorAction Continue }
		"Verbose" { Write-Verbose $line }
	}

	# The lock keeps lines from parallel runs apart. Without it the line is still written.
	$mutex = $null
	$owned = $false
	try {
		$mutex = New-Object System.Threading.Mutex($false, "Global\CertDeployLogMutex")
		$owned = $mutex.WaitOne(5000)
	}
	catch [System.Threading.AbandonedMutexException] { $owned = $true } # its last holder was stopped
	catch { Write-Verbose "No lock for the log file: $_" }
	try {
		Add-Content -Path $LogFilePath -Value $line -Encoding UTF8
	}
	catch {
		# Logging must never break deployment - swallow file-write failures after surfacing once.
		Write-Warning "Failed to write to log file '$LogFilePath': $_"
	}
	finally {
		if ($owned) { $mutex.ReleaseMutex() }
		if ($mutex) { $mutex.Dispose() }
	}
}

#endregion


#region --- Retry Helper ---

function Invoke-WithRetry {
	<#
    .SYNOPSIS
        Runs a scriptblock with exponential-backoff retry. Intended for network operations
        (storage requests, PSSession creation, file copies, TLS checks) that can fail transiently.

    .PARAMETER ScriptBlock
        The operation to run. Re-invoked on failure until MaxAttempts is reached.

    .PARAMETER OperationName
        Friendly name used in log/warning text.

    .PARAMETER MaxAttempts
        Maximum number of attempts before the final exception is re-thrown.

    .PARAMETER DelaySeconds
        Initial delay between attempts; doubles after each failure.

    .PARAMETER LogFilePath
        Optional centralized log file to record retry warnings/errors to.

    .PARAMETER ComputerName
        Optional computer name for log correlation.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][scriptblock]$ScriptBlock,
		[string]$OperationName = "operation",
		[int]$MaxAttempts = 3,
		[int]$DelaySeconds = 2,
		[string]$LogFilePath,
		[string]$ComputerName
	)

	$attempt = 0
	$delay = $DelaySeconds

	while ($true) {
		$attempt++
		try {
			return & $ScriptBlock
		}
		catch {
			if ($attempt -ge $MaxAttempts) {
				if ($LogFilePath) {
					Write-CertDeployLog -Level Error -Message "$OperationName failed after $attempt attempt(s): $_" -ComputerName $ComputerName -LogFilePath $LogFilePath
				}
				throw
			}
			if ($LogFilePath) {
				Write-CertDeployLog -Level Warning -Message "$OperationName failed (attempt $attempt/$MaxAttempts): $_. Retrying in ${delay}s..." -ComputerName $ComputerName -LogFilePath $LogFilePath
			}
			Start-Sleep -Seconds $delay
			$delay *= 2
		}
	}
}

#endregion


#region --- CertKit Storage Layer ---

function Get-CertKitSigV4Signature {
	<#
    .SYNOPSIS
        Computes an AWS SigV4 signature for a GET or HEAD request against CertKit's
        S3-compatible storage endpoint.
    #>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)][ValidateSet("GET", "HEAD")][string]$Method,
		[Parameter(Mandatory)][string]$HostName,
		[Parameter(Mandatory)][string]$CanonicalUri,
		[Parameter(Mandatory)][string]$AccessKey,
		[Parameter(Mandatory)][string]$SecretKey,
		[Parameter(Mandatory)][string]$Region,
		# Already-encoded, sorted query string (e.g. "list-type=2&prefix=certificate-akey%2F"), or empty.
		[string]$CanonicalQuery = ''
	)

	$service = "s3"
	$amzDate = [DateTime]::UtcNow.ToString("yyyyMMddTHHmmssZ")
	$dateStamp = [DateTime]::UtcNow.ToString("yyyyMMdd")
	$payloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" # SHA256("")

	$canonicalHeaders = "host:$HostName`nx-amz-content-sha256:$payloadHash`nx-amz-date:$amzDate`n"
	$signedHeaders = "host;x-amz-content-sha256;x-amz-date"
	$canonicalRequest = "$Method`n$CanonicalUri`n$CanonicalQuery`n$canonicalHeaders`n$signedHeaders`n$payloadHash"

	$sha256 = [System.Security.Cryptography.SHA256]::Create()
	try {
		$canonicalRequestHash = [BitConverter]::ToString(
			$sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonicalRequest))
		).Replace("-", "").ToLower()
	}
	finally {
		$sha256.Dispose()
	}

	$credentialScope = "$dateStamp/$Region/$service/aws4_request"
	$stringToSign = "AWS4-HMAC-SHA256`n$amzDate`n$credentialScope`n$canonicalRequestHash"

	function Get-HmacSHA256Bytes {
		<#
        .SYNOPSIS
            Computes an HMAC-SHA256 digest of Message using KeyBytes as the key.
        #>
		param([byte[]]$KeyBytes, [string]$Message)
		$hmac = New-Object System.Security.Cryptography.HMACSHA256
		try {
			$hmac.Key = $KeyBytes
			return $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($Message))
		}
		finally {
			$hmac.Dispose()
		}
	}

	$kDate = Get-HmacSHA256Bytes ([Text.Encoding]::UTF8.GetBytes("AWS4$SecretKey")) $dateStamp
	$kRegion = Get-HmacSHA256Bytes $kDate $Region
	$kService = Get-HmacSHA256Bytes $kRegion $service
	$kSigning = Get-HmacSHA256Bytes $kService "aws4_request"

	$signatureBytes = Get-HmacSHA256Bytes $kSigning $stringToSign
	$signature = [BitConverter]::ToString($signatureBytes).Replace("-", "").ToLower()

	[PSCustomObject]@{
		Authorization = "AWS4-HMAC-SHA256 Credential=$AccessKey/$credentialScope, SignedHeaders=$signedHeaders, Signature=$signature"
		AmzDate       = $amzDate
		PayloadHash   = $payloadHash
	}
}

function Invoke-CertKitS3Request {
	<#
    .SYNOPSIS
        Issues a SigV4-signed GET or HEAD request against CertKit's S3-compatible storage,
        with retry on transient network failures.
    #>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)][ValidateSet("GET", "HEAD")][string]$Method,
		[Parameter(Mandatory)][string]$BucketName,
		# Object key; empty for bucket-level requests such as a listing.
		[Parameter(Mandatory)][AllowEmptyString()][string]$Key,
		[Parameter(Mandatory)][string]$AccessKey,
		[Parameter(Mandatory)][string]$SecretKey,
		[Parameter(Mandatory)][string]$Region,
		[Parameter(Mandatory)][string]$EndpointHost,
		# Optional query parameters (e.g. @{ 'list-type' = '2'; prefix = 'certificate-akey/' }).
		[hashtable]$Query = @{},
		[string]$OutFile,
		[string]$LogFilePath,
		[int]$MaxAttempts = 3,
		[int]$RetryDelaySeconds = 2
	)

	$encodedKey = ($Key -split '/' | ForEach-Object { [System.Uri]::EscapeDataString($_) }) -join '/'
	$canonicalUri = "/$BucketName/$encodedKey"
	# SigV4 canonical query: parameters sorted by name, names and values RFC 3986-encoded.
	$canonicalQuery = ($Query.Keys | Sort-Object | ForEach-Object {
			"$([System.Uri]::EscapeDataString($_))=$([System.Uri]::EscapeDataString([string]$Query[$_]))"
		}) -join '&'
	$uri = "https://$EndpointHost$canonicalUri" + $(if ($canonicalQuery) { "?$canonicalQuery" } else { '' })

	try {
		$response = Invoke-WithRetry -OperationName "$Method $uri" -MaxAttempts $MaxAttempts -DelaySeconds $RetryDelaySeconds -LogFilePath $LogFilePath -ScriptBlock {
			$sig = Get-CertKitSigV4Signature -Method $Method -HostName $EndpointHost -CanonicalUri $canonicalUri `
				-AccessKey $AccessKey -SecretKey $SecretKey -Region $Region -CanonicalQuery $canonicalQuery

			$headers = @{
				"x-amz-date"           = $sig.AmzDate
				"x-amz-content-sha256" = $sig.PayloadHash
				"Authorization"        = $sig.Authorization
			}

			$request = @{ Uri = $uri; Method = $Method; Headers = $headers; UseBasicParsing = $true; ErrorAction = 'Stop' }
			# PowerShell 7 validates header formats and rejects the SigV4 Authorization value.
			if ($PSVersionTable.PSVersion.Major -ge 6) { $request.SkipHeaderValidation = $true }

			if ($Method -eq "GET" -and $OutFile) {
				Invoke-WebRequest @request -OutFile $OutFile -PassThru
			}
			else {
				Invoke-WebRequest @request
			}
		}

		[PSCustomObject]@{
			Success       = $true
			StatusCode    = [int]$response.StatusCode
			ContentLength = [int64]$response.Headers["Content-Length"]
			LastModified  = if ($response.Headers["Last-Modified"]) { [DateTime]::Parse($response.Headers["Last-Modified"]).ToUniversalTime() } else { $null }
			Content       = if ($Method -eq "GET" -and -not $OutFile) { $response.Content } else { $null }
			Error         = $null
		}
	}
	catch {
		$statusCode = $null
		if ($_.Exception.Response) { $statusCode = [int]$_.Exception.Response.StatusCode }
		[PSCustomObject]@{
			Success       = $false
			StatusCode    = $statusCode
			ContentLength = $null
			LastModified  = $null
			Content       = $null
			Error         = $_
		}
	}
}

#endregion


#region --- Certificate Acquisition ---

function Get-CertKitCertificate {
	<#
    .SYNOPSIS
        Ensures the local PFX is present and up to date with CertKit storage, validates it, and
        returns a strongly typed acquisition result.

    .DESCRIPTION
        On first run, downloads the certificate unconditionally. On subsequent runs, performs a
        cheap HEAD request to compare size/last-modified before downloading. The downloaded PFX
        is validated as importable, and its NotBefore/NotAfter window is checked, before it is
        committed over the previous local copy.
    #>
	[CmdletBinding()]
	[OutputType([CertAcquisitionResult])]
	param(
		[Parameter(Mandatory)][string]$BucketName,
		[Parameter(Mandatory)][string]$StorageKey,
		[Parameter(Mandatory)][string]$AccessKey,
		[Parameter(Mandatory)][string]$SecretKey,
		[Parameter(Mandatory)][string]$Region,
		[Parameter(Mandatory)][string]$EndpointHost,
		[Parameter(Mandatory)][string]$Destination,
		[Parameter(Mandatory)][System.Security.SecureString]$PfxPassword,
		[Parameter(Mandatory)][string]$LogFilePath,
		[int]$MaxAttempts = 3,
		[int]$RetryDelaySeconds = 2
	)

	$tempPfx = "$Destination.download"
	$changed = $false

	if ((Test-Path -Path $tempPfx) -and -not (Test-Path -Path $Destination)) {
		Write-CertDeployLog -Level Verbose -Message "Removing stale temp file: $tempPfx" -LogFilePath $LogFilePath
		Remove-Item -Path $tempPfx -Force -ErrorAction SilentlyContinue
	}

	$s3Params = @{
		BucketName        = $BucketName
		Key               = $StorageKey
		AccessKey         = $AccessKey
		SecretKey         = $SecretKey
		Region            = $Region
		EndpointHost      = $EndpointHost
		LogFilePath       = $LogFilePath
		MaxAttempts       = $MaxAttempts
		RetryDelaySeconds = $RetryDelaySeconds
	}

	if (-not (Test-Path -Path $Destination)) {
		Write-CertDeployLog -Level Info -Message "Downloading certificate for the first time..." -LogFilePath $LogFilePath
		$result = Invoke-CertKitS3Request -Method GET @s3Params -OutFile $tempPfx
		if (-not $result.Success) {
			Write-CertDeployLog -Level Error -Message "Certificate download failed (status: $($result.StatusCode))" -LogFilePath $LogFilePath
			return [CertAcquisitionResult]@{ Success = $false; Changed = $false }
		}
		$changed = $true
	}
	else {
		Write-CertDeployLog -Level Verbose -Message "Checking remote certificate metadata for changes..." -LogFilePath $LogFilePath
		$localFile = Get-Item -Path $Destination
		$remoteMeta = Invoke-CertKitS3Request -Method HEAD @s3Params

		if (-not $remoteMeta.Success -or $remoteMeta.StatusCode -ne 200) {
			Write-CertDeployLog -Level Error -Message "Certificate metadata check failed (status: $($remoteMeta.StatusCode))" -LogFilePath $LogFilePath
			return [CertAcquisitionResult]@{ Success = $false; Changed = $false }
		}

		if ($remoteMeta.ContentLength -ne $localFile.Length -or $remoteMeta.LastModified -gt $localFile.LastWriteTimeUtc) {
			Write-CertDeployLog -Level Info -Message "Remote certificate has changed - downloading update..." -LogFilePath $LogFilePath
			$result = Invoke-CertKitS3Request -Method GET @s3Params -OutFile $tempPfx
			if (-not $result.Success) {
				Write-CertDeployLog -Level Error -Message "Certificate download failed (status: $($result.StatusCode))" -LogFilePath $LogFilePath
				return [CertAcquisitionResult]@{ Success = $false; Changed = $false }
			}
			$changed = $true
		}
		else {
			Write-CertDeployLog -Level Info -Message "Certificate already up to date." -LogFilePath $LogFilePath
		}
	}

	if ($changed) {
		Write-CertDeployLog -Level Verbose -Message "Validating downloaded PFX is importable before committing it..." -LogFilePath $LogFilePath
		try {
			$testCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($tempPfx, $PfxPassword)
			$testCert.Reset()
			Move-Item -Path $tempPfx -Destination $Destination -Force
		}
		catch {
			Remove-Item -Path $tempPfx -Force -ErrorAction SilentlyContinue
			Write-CertDeployLog -Level Error -Message "Downloaded certificate is invalid: $_" -LogFilePath $LogFilePath
			return [CertAcquisitionResult]@{ Success = $false; Changed = $false }
		}
	}

	$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
		$Destination, $PfxPassword, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet
	)

	try {
		if ($cert.NotAfter -lt (Get-Date)) {
			Write-CertDeployLog -Level Error -Message "Certificate is already expired (NotAfter: $($cert.NotAfter))" -LogFilePath $LogFilePath
			return [CertAcquisitionResult]@{ Success = $false; Changed = $changed }
		}
		if ($cert.NotBefore -gt (Get-Date)) {
			Write-CertDeployLog -Level Error -Message "Certificate is not yet valid (NotBefore: $($cert.NotBefore))" -LogFilePath $LogFilePath
			return [CertAcquisitionResult]@{ Success = $false; Changed = $changed }
		}

		$thumbprint = $cert.Thumbprint.ToUpper()
		Write-CertDeployLog -Level Info -Message "Certificate thumbprint: $thumbprint (expires $($cert.NotAfter))" -LogFilePath $LogFilePath

		[CertAcquisitionResult]@{
			Success    = $true
			Changed    = $changed
			Thumbprint = $thumbprint
			PfxPath    = (Resolve-Path -Path $Destination).Path
			NotAfter   = $cert.NotAfter
		}
	}
	finally {
		$cert.Reset()
	}
}

function Get-LocalPfxCertificate {
	<#
    .SYNOPSIS
        Loads the PFX of a LocalPfx deployment and its password file. Returns Result (a
        CertAcquisitionResult) and Password (SecureString). Refuses a certificate that is
        expired, not yet valid, or issued by the Let's Encrypt staging service.
    #>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)][string]$Path,
		[Parameter(Mandatory)][string]$PasswordFile,
		[Parameter(Mandatory)][string]$LogFilePath
	)

	$failed = [PSCustomObject]@{ Result = [CertAcquisitionResult]@{ Success = $false; Changed = $false }; Password = $null }

	if (-not (Test-Path -Path $Path -PathType Leaf)) {
		Write-CertDeployLog -Level Error -Message "PFX file not found: $Path" -LogFilePath $LogFilePath
		return $failed
	}

	try {
		$credential = Import-Clixml -Path $PasswordFile -ErrorAction Stop
		if ($credential -isnot [System.Management.Automation.PSCredential]) { throw "not a saved PSCredential" }
	}
	catch {
		Write-CertDeployLog -Level Error -Message "Unable to read the PFX password file '$PasswordFile' as $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name). It can only be read by the account and machine that created it. ($_)" -LogFilePath $LogFilePath
		return $failed
	}

	try {
		$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
			$Path, $credential.Password, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet
		)
	}
	catch {
		Write-CertDeployLog -Level Error -Message "PFX file '$Path' could not be opened with its saved password: $_" -LogFilePath $LogFilePath
		return $failed
	}

	try {
		$problem = if ($cert.Issuer -match '\(STAGING\)') { "is a Let's Encrypt staging certificate and must never be installed" }
		elseif ($cert.NotAfter -lt (Get-Date)) { "is already expired (NotAfter: $($cert.NotAfter))" }
		elseif ($cert.NotBefore -gt (Get-Date)) { "is not yet valid (NotBefore: $($cert.NotBefore))" }
		elseif (-not $cert.HasPrivateKey) { "has no private key" }
		if ($problem) {
			Write-CertDeployLog -Level Error -Message "The certificate in '$Path' $problem." -LogFilePath $LogFilePath
			return $failed
		}

		$thumbprint = $cert.Thumbprint.ToUpper()
		Write-CertDeployLog -Level Info -Message "Certificate thumbprint: $thumbprint (expires $($cert.NotAfter))" -LogFilePath $LogFilePath
		[PSCustomObject]@{
			Result   = [CertAcquisitionResult]@{
				Success    = $true
				Changed    = $false
				Thumbprint = $thumbprint
				PfxPath    = (Resolve-Path -Path $Path).Path
				NotAfter   = $cert.NotAfter
			}
			Password = $credential.Password
		}
	}
	finally {
		$cert.Reset()
	}
}

function Get-PfxIntermediate {
	<#
    .SYNOPSIS
        Returns the intermediate certificates in a PFX as Base64 text, without any private key.
        The server certificate and self-signed roots are left out.
    #>
	[CmdletBinding()]
	[OutputType([string[]])]
	param(
		[Parameter(Mandatory)][string]$Path,
		[Parameter(Mandatory)][System.Security.SecureString]$Password
	)

	$all = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
	$plain = (New-Object System.Management.Automation.PSCredential('pfx', $Password)).GetNetworkCredential().Password
	try {
		$all.Import((Resolve-Path -LiteralPath $Path).ProviderPath, $plain, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet)
		foreach ($c in $all) {
			if (-not $c.HasPrivateKey -and $c.Subject -ne $c.Issuer) { [Convert]::ToBase64String($c.RawData) }
		}
	}
	finally {
		$plain = $null
		foreach ($c in $all) { $c.Reset() }
	}
}

function Get-MissingIntermediate {
	<#
    .SYNOPSIS
        Returns the issuer's name when a server does not send the certificate of its issuer, or ''
        when it does or does not need to (self-signed, or issued by a root this computer trusts).
        Phones and other systems that do not fetch it themselves then refuse the site.
    #>
	[CmdletBinding()]
	[OutputType([string])]
	param(
		[Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
		[AllowEmptyCollection()][object[]]$Sent = @()
	)

	if ($Certificate.Subject -eq $Certificate.Issuer) { return '' }
	if (@($Sent | Where-Object { $_.Subject -eq $Certificate.Issuer }).Count) { return '' }
	$roots = Get-ChildItem -Path Cert:\LocalMachine\Root, Cert:\CurrentUser\Root -ErrorAction SilentlyContinue
	if (@($roots | Where-Object { $_.Subject -eq $Certificate.Issuer }).Count) { return '' }
	$Certificate.Issuer
}

function Get-BindingLogEntry {
	<#
    .SYNOPSIS
        Level and Message for a binding that was changed, with the certificate it had before.
        Returns nothing when the binding was not changed.
    #>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory, Position = 0)][object]$Binding,
		[Parameter(Mandatory, Position = 1)][string]$Kind
	)

	if (-not $Binding.Changed) { return }
	$old = "$($Binding.PreviousThumbprint) ($(if ($Binding.PreviousName) { $Binding.PreviousName } else { 'not in the certificate store' }))"
	if (-not $Binding.PreviousThumbprint) { [PSCustomObject]@{ Level = 'Info'; Message = "$Kind $($Binding.Port) created. It had no certificate." } }
	elseif ($Binding.PreviousIsOurs) { [PSCustomObject]@{ Level = 'Info'; Message = "$Kind $($Binding.Port) updated. It had $old." } }
	else { [PSCustomObject]@{ Level = 'Warning'; Message = "$Kind $($Binding.Port) updated. This replaced another certificate, $old." } }
}

function Get-CertKitSecret {
	<#
    .SYNOPSIS
        Retrieves a secret (such as the PFX password) from CertKit storage as a SecureString.
    #>
	[CmdletBinding()]
	[OutputType([System.Security.SecureString])]
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
		'PSAvoidUsingConvertToSecureStringWithPlainText', '',
		Justification = 'Secret is fetched at runtime from authenticated CertKit storage, not hardcoded, and is immediately wrapped as a SecureString for downstream use.')]
	param(
		[Parameter(Mandatory)][string]$BucketName,
		[Parameter(Mandatory)][string]$StorageKey,
		[Parameter(Mandatory)][string]$AccessKey,
		[Parameter(Mandatory)][string]$SecretKey,
		[Parameter(Mandatory)][string]$Region,
		[Parameter(Mandatory)][string]$EndpointHost,
		[Parameter(Mandatory)][string]$LogFilePath,
		[int]$MaxAttempts = 3,
		[int]$RetryDelaySeconds = 2
	)

	$result = Invoke-CertKitS3Request -Method GET -BucketName $BucketName -Key $StorageKey `
		-AccessKey $AccessKey -SecretKey $SecretKey -Region $Region -EndpointHost $EndpointHost `
		-LogFilePath $LogFilePath -MaxAttempts $MaxAttempts -RetryDelaySeconds $RetryDelaySeconds

	if (-not $result.Success -or [string]::IsNullOrWhiteSpace($result.Content)) {
		Write-CertDeployLog -Level Error -Message "Failed to retrieve secret from CertKit storage: $StorageKey" -LogFilePath $LogFilePath
		return $null
	}

	$plain = $result.Content.Trim()
	$secure = ConvertTo-SecureString -String $plain -AsPlainText -Force
	$plain = $null
	$secure
}

function Get-S3ErrorCode {
	# Extracts the S3 error code (AccessDenied, InvalidAccessKeyId, NoSuchKey, ...) from a failed request.
	param($ErrorRecord)
	if ("$ErrorRecord" -match '(AccessDenied|InvalidAccessKeyId|SignatureDoesNotMatch|NoSuchKey|NoSuchBucket|RequestTimeTooSkewed)') { return $Matches[1] }
	return $null
}

function Get-CertKitPublicCertificate {
	<#
    .SYNOPSIS
        Downloads the public certificate (PEM - no private key) from CertKit storage and returns
        its thumbprint and validity. Used by audit-only deployments, where the PFX may not be
        available (e.g. the collection uses a CertKit Keystore / agents), to learn which
        certificate servers should be presenting - and to prove the stored keys can read the bucket.
    #>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)][string]$BucketName,
		[Parameter(Mandatory)][string]$StorageKey,
		[Parameter(Mandatory)][string]$AccessKey,
		[Parameter(Mandatory)][string]$SecretKey,
		[Parameter(Mandatory)][string]$Region,
		[Parameter(Mandatory)][string]$EndpointHost,
		[Parameter(Mandatory)][string]$LogFilePath,
		[int]$MaxAttempts = 3,
		[int]$RetryDelaySeconds = 2
	)

	$result = Invoke-CertKitS3Request -Method GET -BucketName $BucketName -Key $StorageKey `
		-AccessKey $AccessKey -SecretKey $SecretKey -Region $Region -EndpointHost $EndpointHost `
		-LogFilePath $LogFilePath -MaxAttempts $MaxAttempts -RetryDelaySeconds $RetryDelaySeconds

	$failed = [PSCustomObject]@{ Success = $false; StatusCode = $result.StatusCode; ErrorCode = (Get-S3ErrorCode $result.Error); Thumbprint = $null; NotBefore = $null; NotAfter = $null; Subject = $null }
	if (-not $result.Success) { return $failed }

	$pem = if ($result.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($result.Content) } else { [string]$result.Content }
	# CertKit's .pem holds the leaf certificate first, followed by intermediates and root.
	if ($pem -notmatch '(?s)-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----') {
		$failed.ErrorCode = 'NotAPemCertificate'
		return $failed
	}
	try {
		$leaf = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [Convert]::FromBase64String(($Matches[1] -replace '\s', '')))
	}
	catch {
		$failed.ErrorCode = "InvalidCertificate: $_"
		return $failed
	}

	[PSCustomObject]@{
		Success    = $true
		StatusCode = $result.StatusCode
		ErrorCode  = $null
		Thumbprint = $leaf.Thumbprint.ToUpper()
		NotBefore  = $leaf.NotBefore
		NotAfter   = $leaf.NotAfter
		Subject    = $leaf.Subject
	}
}

function Test-CertKitObjectAccess {
	<#
    .SYNOPSIS
        Read-only HEAD request to report whether an object in CertKit storage can be read with the
        given keys, and if not, why (S3 error code).
    #>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)][string]$BucketName,
		[Parameter(Mandatory)][string]$StorageKey,
		[Parameter(Mandatory)][string]$AccessKey,
		[Parameter(Mandatory)][string]$SecretKey,
		[Parameter(Mandatory)][string]$Region,
		[Parameter(Mandatory)][string]$EndpointHost
	)

	# Single attempt and no error logging: a denial is an expected answer here, not a failure.
	$result = Invoke-CertKitS3Request -Method HEAD -BucketName $BucketName -Key $StorageKey `
		-AccessKey $AccessKey -SecretKey $SecretKey -Region $Region -EndpointHost $EndpointHost -MaxAttempts 1

	$code = Get-S3ErrorCode $result.Error
	if (-not $code -and $result.StatusCode -eq 403) { $code = 'AccessDenied' }
	if (-not $code -and $result.StatusCode -eq 404) { $code = 'NoSuchKey' }

	[PSCustomObject]@{
		StorageKey = $StorageKey
		Accessible = [bool]$result.Success
		StatusCode = $result.StatusCode
		ErrorCode  = $code
	}
}

#endregion


#region --- Deployment ---

function Get-CertDeploymentPort {
	<#
    .SYNOPSIS
        Discovers the TCP ports a server's HTTP/RDP service principal names are registered
        against in Active Directory, falling back to a set of default ports when none are found.

    .PARAMETER ComputerName
        The target server (its computer-account SPNs are queried in addition to any service
        account SPNs supplied).

    .PARAMETER ServiceAccounts
        Optional service account names whose SPNs should also be inspected for non-default ports.

    .PARAMETER DefaultPorts
        Ports to fall back to if no port-bearing SPNs are discovered. Default: 443, 3389.
    #>
	[CmdletBinding()]
	[OutputType([int[]])]
	param(
		[Parameter(Mandatory)][string]$ComputerName,
		[string[]]$ServiceAccounts = @(),
		[int[]]$DefaultPorts = @(443, 3389),
		[string]$LogFilePath
	)

	$ports = New-Object System.Collections.Generic.List[int]
	$shortName = $ComputerName.Split('.')[0]
	$targets = @($shortName) + $ServiceAccounts

	foreach ($target in $targets) {
		if ([string]::IsNullOrWhiteSpace($target)) { continue }
		try {
			$filter = if ($target.EndsWith('$')) {
				"(&(objectCategory=computer)(name=$target))"
			}
			else {
				"(&(objectCategory=user)(samAccountName=$target))"
			}
			$searchResult = ([ADSISearcher]$filter).FindOne()
			if ($searchResult) {
				foreach ($spn in $searchResult.Properties.serviceprincipalname) {
					if ($spn -match "HTTP/$shortName.*:(\d+)" -or $spn -match "TERMSRV/$shortName.*:(\d+)") {
						$port = [int]$Matches[1]
						if (-not $ports.Contains($port)) { $ports.Add($port) }
					}
				}
			}
		}
		catch {
			if ($LogFilePath) {
				Write-CertDeployLog -Level Verbose -Message "AD SPN lookup failed for '$target': $_" -ComputerName $ComputerName -LogFilePath $LogFilePath
			}
		}
	}

	if ($ports.Count -eq 0) {
		foreach ($defaultPort in $DefaultPorts) { $ports.Add($defaultPort) }
	}

	, $ports.ToArray()
}

function Install-CertificateOnServer {
	<#
    .SYNOPSIS
        Deploys the given PFX to a single server, with rollback of binding changes if
        post-install validation fails. Designed as the unit of work for parallel fan-out.

    .DESCRIPTION
        Stages the certificate on the target (via admin share when possible, falling back to
        Copy-Item -ToSession), imports it into LocalMachine\My, validates the import before any
        binding is touched, then updates HTTP.SYS (IIS) and RDP/Terminal-Services bindings.
        Every binding changed during this call is tracked; if any subsequent step fails, all
        tracked bindings are reverted to their prior thumbprint before the error is surfaced.

    .NOTES
        The RDP binding is read/written via the Win32_TSGeneralSetting WMI class rather than its
        CIM equivalent because Put() semantics on this class are relied upon and have not been
        validated against Set-CimInstance/Invoke-CimMethod equivalents; this is an intentional,
        tested code path and is not migrated as part of this refactor.
    #>
	[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
	[OutputType([CertDeployResult])]
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
		'PSAvoidUsingWMICmdlet', '',
		Justification = 'Win32_TSGeneralSetting.Put() behavior for the RDP certificate hash is the proven code path; CIM equivalents are not migrated in this refactor to avoid behavioral risk.')]
	param(
		[Parameter(Mandatory)][string]$ComputerName,
		[Parameter(Mandatory)][string]$CertPath,
		[Parameter(Mandatory)][System.Security.SecureString]$CertPassword,
		[Parameter(Mandatory)][string]$ExpectedThumbprint,
		[Parameter(Mandatory)][string]$HttpSysAppId,
		# Optional - when omitted, the session uses the identity running the script.
		[System.Management.Automation.PSCredential]$Credential,
		[Parameter(Mandatory)][string]$LogFilePath,
		[int[]]$AdDiscoveredPorts = @(),
		# Bind this certificate to RDP (false for a secondary cert on a server whose RDP uses another).
		[bool]$UpdateRdp = $true,
		# Point 0.0.0.0:<port> at this certificate for every IIS https site port. Bindings that
		# already hold an older copy of this certificate are updated regardless.
		[bool]$UpdateIisPorts = $true,
		[int]$MaxAttempts = 3,
		[int]$RetryDelaySeconds = 2
	)

	$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
	$shortName = $ComputerName.Split('.')[0]
	$session = $null

	$result = [CertDeployResult]::new()
	$result.ComputerName = $ComputerName
	$result.Success = $false
	$result.Thumbprint = $null
	$result.Ports = @()
	$result.Message = $null
	$result.RolledBack = $false
	$result.ElapsedSeconds = 0

	if (-not $PSCmdlet.ShouldProcess($ComputerName, "Deploy certificate $ExpectedThumbprint and update IIS/RDP bindings")) {
		$result.Message = "Skipped (WhatIf)"
		$stopwatch.Stop()
		$result.ElapsedSeconds = [Math]::Round($stopwatch.Elapsed.TotalSeconds, 2)
		return $result
	}

	Write-CertDeployLog -Level Info -Message "Starting deployment..." -ComputerName $ComputerName -LogFilePath $LogFilePath

	try {
		$session = Invoke-WithRetry -OperationName "New-PSSession to $ComputerName" -MaxAttempts $MaxAttempts -DelaySeconds $RetryDelaySeconds `
			-LogFilePath $LogFilePath -ComputerName $ComputerName -ScriptBlock {
			$sessionParams = @{ ComputerName = $ComputerName; ErrorAction = 'Stop' }
			if ($Credential) { $sessionParams.Credential = $Credential }
			New-PSSession @sessionParams
		}

		$remoteStagingDir = "C:\Windows\Temp\CertDeploy_$shortName"

		$intermediates = @()
		try { $intermediates = @(Get-PfxIntermediate -Path $CertPath -Password $CertPassword) }
		catch { Write-CertDeployLog -Level Warning -Message "Could not read the intermediate certificates in the PFX: $_" -ComputerName $ComputerName -LogFilePath $LogFilePath }

		Invoke-Command -Session $session -ArgumentList $remoteStagingDir -ScriptBlock {
			param($StagingDir)
			if (-not (Test-Path -Path $StagingDir)) { New-Item -ItemType Directory -Path $StagingDir -Force | Out-Null }
		}

		$remoteCertPath = "$remoteStagingDir\new_cert.pfx"
		$adminShareTarget = "\\$ComputerName\C$\Windows\Temp\CertDeploy_$shortName"
		$copiedViaUNC = $false

		try {
			Invoke-WithRetry -OperationName "UNC copy to $ComputerName" -MaxAttempts $MaxAttempts -DelaySeconds $RetryDelaySeconds `
				-LogFilePath $LogFilePath -ComputerName $ComputerName -ScriptBlock {
				if (-not (Test-Path -Path $adminShareTarget)) {
					New-Item -ItemType Directory -Path $adminShareTarget -Force -ErrorAction Stop | Out-Null
				}
				Copy-Item -Path $CertPath -Destination "$adminShareTarget\new_cert.pfx" -Force -ErrorAction Stop
			}
			$copiedViaUNC = $true
		}
		catch {
			Write-CertDeployLog -Level Warning -Message "UNC copy failed after retries, trying session-based copy: $_" -ComputerName $ComputerName -LogFilePath $LogFilePath
		}

		if (-not $copiedViaUNC) {
			$supportsToSession = (Get-Command Copy-Item).Parameters.ContainsKey('ToSession')
			if ($supportsToSession) {
				Invoke-WithRetry -OperationName "Session-based copy to $ComputerName" -MaxAttempts $MaxAttempts -DelaySeconds $RetryDelaySeconds `
					-LogFilePath $LogFilePath -ComputerName $ComputerName -ScriptBlock {
					Copy-Item -Path $CertPath -Destination $remoteCertPath -ToSession $session -ErrorAction Stop
				}
			}
			else {
				throw "Unable to stage certificate file: no UNC access and Copy-Item -ToSession unsupported."
			}
		}

		# --- Remote work: import cert, validate BEFORE touching any binding, then bind with rollback tracking ---
		$remoteResult = Invoke-Command -Session $session -ArgumentList `
			$remoteCertPath, $CertPassword, @($AdDiscoveredPorts), $remoteStagingDir, $ExpectedThumbprint, $HttpSysAppId, $UpdateRdp, $UpdateIisPorts, $intermediates `
			-ScriptBlock {
			param($PfxPath, $SecurePfxPass, $DiscoveredPorts, $StagingDir, $ExpectedThumbprint, $httpSysAppId, $UpdateRdp, $UpdateIisPorts, $Intermediates)

			# Parses every HTTP.SYS SSL binding (ipport and hostnameport/SNI) into objects.
			function Get-HttpSysBinding {
				$output = netsh http show sslcert 2>$null
				$bindings = New-Object System.Collections.Generic.List[PSCustomObject]
				$current = $null
				foreach ($line in $output) {
					if ($line -match '^\s*(IP:port|Hostname:port|Central Certificate Store)\s*:\s*(.+)$') {
						if ($current) { $bindings.Add([PSCustomObject]$current) }
						$kind = switch ($Matches[1]) { 'IP:port' { 'ipport' } 'Hostname:port' { 'hostnameport' } default { 'ccs' } }
						$current = @{ Kind = $kind; Endpoint = $Matches[2].Trim(); Thumbprint = $null; AppId = $null; StoreName = 'MY' }
					}
					elseif ($current -and $line -match '^\s*Certificate Hash\s*:\s*(.+)$') { $current.Thumbprint = $Matches[1].Trim().ToUpper() }
					elseif ($current -and $line -match '^\s*Application ID\s*:\s*(.+)$') { $current.AppId = $Matches[1].Trim() }
					elseif ($current -and $line -match '^\s*Certificate Store Name\s*:\s*(.+)$') {
						$storeName = $Matches[1].Trim()
						if ($storeName -and $storeName -ne '(null)') { $current.StoreName = $storeName }
					}
				}
				if ($current) { $bindings.Add([PSCustomObject]$current) }
				, $bindings.ToArray()
			}

			# Replaces (or creates) a single HTTP.SYS SSL binding, preserving the caller-supplied AppId.
			function Set-HttpSysBinding {
				param([string]$Kind, [string]$Endpoint, [string]$Thumbprint, [string]$AppId, [string]$StoreName = 'MY', [bool]$Exists)
				if ($Exists) {
					$said = netsh http delete sslcert "$Kind=$Endpoint" 2>$null
					if ($LASTEXITCODE -ne 0) {
						throw "netsh delete sslcert failed on $Kind=$Endpoint (exit code $LASTEXITCODE): $("$said".Trim() -replace '\s+', ' ')"
					}
				}
				$netshArgs = @('http', 'add', 'sslcert', "$Kind=$Endpoint", "certhash=$Thumbprint", "appid=$AppId", "certstorename=$StoreName")
				$said = & netsh @netshArgs
				if ($LASTEXITCODE -ne 0) {
					throw "netsh add sslcert failed on $Kind=$Endpoint (exit code $LASTEXITCODE): $("$said".Trim() -replace '\s+', ' ')"
				}
			}

			# True if the given thumbprint belongs to an older copy of the certificate being deployed
			# (same subject or same primary DNS name), so its bindings are ours to replace. Bindings
			# for unrelated certificates (e.g. Web Deploy on 8172) are left untouched.
			function Test-IsPriorVersion {
				param([string]$Thumbprint, [System.Security.Cryptography.X509Certificates.X509Certificate2]$NewCert)
				if (-not $Thumbprint) { return $false }
				$old = Get-ChildItem -Path Cert:\LocalMachine\My, Cert:\LocalMachine\WebHosting -ErrorAction SilentlyContinue |
				Where-Object { $_.Thumbprint -eq $Thumbprint } | Select-Object -First 1
				if (-not $old) { return $false }
				$dnsType = [System.Security.Cryptography.X509Certificates.X509NameType]::DnsName
				return ($old.Subject -eq $NewCert.Subject) -or ($old.GetNameInfo($dnsType, $false) -eq $NewCert.GetNameInfo($dnsType, $false))
			}

			# Subject of a certificate on this server, or $null when it is not in a store.
			function Get-StoredName {
				param([string]$Thumbprint)
				if (-not $Thumbprint) { return $null }
				(Get-ChildItem -Path Cert:\LocalMachine\My, Cert:\LocalMachine\WebHosting -ErrorAction SilentlyContinue |
				Where-Object { $_.Thumbprint -eq $Thumbprint } | Select-Object -First 1).Subject
			}

			function Get-EndpointPort {
				param([string]$Endpoint)
				if ($Endpoint -match ':(\d+)$') { return [int]$Matches[1] }
				return $null
			}

			$localPorts = New-Object System.Collections.Generic.List[int]
			foreach ($p in $DiscoveredPorts) { $localPorts.Add($p) }
			$bindingValidation = @()
			$rdpValidation = $null
			$storeValidation = $false
			$installedCert = $null
			$cert = $null
			$changedBindings = New-Object System.Collections.Generic.List[PSCustomObject]  # for rollback: Kind, Endpoint, PreviousThumbprint, AppId, StoreName
			$rdpChanged = $false
			$rdpPreviousHash = $null
			$notRestored = @()
			$rolledBack = $false
			$intermediatesAdded = @()
			$intermediateProblem = $null
			$tsSettings = $null

			try {
				$protect =
				[System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable `
					-bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet `
					-bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet

				$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($PfxPath, $SecurePfxPass, $protect)

				# --- Validate the certificate BEFORE touching any binding ---
				if (-not $cert.HasPrivateKey) { throw "Imported certificate has no private key." }
				if ($cert.Thumbprint.ToUpper() -ne $ExpectedThumbprint) {
					throw "Imported certificate thumbprint ($($cert.Thumbprint)) does not match expected ($ExpectedThumbprint)."
				}
				if ($cert.NotAfter -lt (Get-Date)) { throw "Certificate is expired (NotAfter: $($cert.NotAfter))." }
				if ($cert.NotBefore -gt (Get-Date)) { throw "Certificate is not yet valid (NotBefore: $($cert.NotBefore))." }

				$thumb = $cert.Thumbprint

				# --- Import only if not already present, then re-validate from the store itself ---
				$store = New-Object System.Security.Cryptography.X509Certificates.X509Store("My", "LocalMachine")
				$store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
				try {
					$existing = $store.Certificates | Where-Object { $_.Thumbprint.ToUpper() -eq $ExpectedThumbprint } | Select-Object -First 1
					if (-not $existing) {
						$store.Add($cert)
					}
					$installedCert = $store.Certificates | Where-Object { $_.Thumbprint.ToUpper() -eq $ExpectedThumbprint } | Select-Object -First 1
					if ($installedCert) { $storeValidation = $installedCert.HasPrivateKey }
				}
				finally {
					$store.Close()
				}

				if (-not $storeValidation) {
					throw "Certificate failed post-import store validation - aborting before any binding changes."
				}

				# --- Intermediates from the PFX, so the server can send the full chain. A problem here
				# does not stop the install: the check afterwards warns when the server does not send it. ---
				$caStore = $null
				try {
					$caStore = New-Object System.Security.Cryptography.X509Certificates.X509Store("CA", "LocalMachine")
					$caStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
					foreach ($raw in @($Intermediates | Where-Object { $_ })) {
						$ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String($raw))
						if (@($caStore.Certificates | Where-Object { $_.Thumbprint -eq $ca.Thumbprint }).Count) { continue }
						$caStore.Add($ca)
						$intermediatesAdded += $ca.Subject
					}
				}
				catch { $intermediateProblem = "$_" }
				finally { if ($caStore) { $caStore.Close() } }

				# --- Now safe to update bindings; track previous state for rollback ---
				try {
					# --- Work out which HTTP.SYS bindings to point at the new certificate ---
					# 1. Any existing binding (ipport or SNI hostnameport, any AppId - IIS, SSRS, etc.)
					#    that currently holds an older copy of this certificate.
					# 2. The 0.0.0.0:<port> binding for every IIS https site port (created if missing).
					$existingBindings = Get-HttpSysBinding
					# netsh has no language-independent output. If it lists more certificates than were
					# read above, stop now: a change could then not be put back.
					$listed = @(netsh http show sslcert 2>$null | Where-Object { $_ -match ':\s*[0-9a-f]{40}\s*$' }).Count
					$read = @($existingBindings | Where-Object { $_.Thumbprint -match '^[0-9A-F]{40}$' }).Count
					if ($read -lt $listed) {
						throw "netsh lists $listed certificate bindings and only $read could be read. This script needs a server with English Windows."
					}
					$targets = New-Object System.Collections.Generic.List[PSCustomObject]

					foreach ($b in $existingBindings) {
						if ($b.Kind -eq 'ccs') { continue }
						if ($b.Thumbprint -eq $ExpectedThumbprint -or (Test-IsPriorVersion -Thumbprint $b.Thumbprint -NewCert $cert)) {
							$targets.Add([PSCustomObject]@{ Kind = $b.Kind; Endpoint = $b.Endpoint; Current = $b.Thumbprint; Ours = $true; AppId = $b.AppId; StoreName = $b.StoreName; Exists = $true })
						}
					}

					$appcmd = "$env:windir\system32\inetsrv\appcmd.exe"
					if ($UpdateIisPorts -and (Test-Path -Path $appcmd)) {
						$bindingsRaw = &$appcmd list site /text:bindings
						foreach ($bLine in $bindingsRaw -split ",") {
							if ($bLine -match "https/.*:(\d+):") {
								$endpoint = "0.0.0.0:$([int]$Matches[1])"
								if ($targets | Where-Object { $_.Kind -eq 'ipport' -and $_.Endpoint -eq $endpoint }) { continue }
								$existing = $existingBindings | Where-Object { $_.Kind -eq 'ipport' -and $_.Endpoint -eq $endpoint } | Select-Object -First 1
								$targets.Add([PSCustomObject]@{
										Kind      = 'ipport'
										Endpoint  = $endpoint
										Current   = if ($existing) { $existing.Thumbprint } else { $null }
										Ours      = $false
										AppId     = if ($existing -and $existing.AppId) { $existing.AppId } else { $httpSysAppId }
										StoreName = 'MY'
										Exists    = [bool]$existing
									})
							}
						}
					}

					foreach ($t in $targets) {
						$port = Get-EndpointPort $t.Endpoint
						if ($port) { $localPorts.Add($port) }

						if ($t.Current -eq $ExpectedThumbprint) {
							$bindingValidation += [PSCustomObject]@{ Port = "$($t.Kind)=$($t.Endpoint)"; Verified = $true; Changed = $false; ActualThumbprint = $t.Current }
							continue
						}

						# Record before changing so a failed add (after a successful delete) is still rolled back.
						$changedBindings.Add([PSCustomObject]@{ Kind = $t.Kind; Endpoint = $t.Endpoint; PreviousThumbprint = $t.Current; AppId = $t.AppId; StoreName = $t.StoreName })
						Set-HttpSysBinding -Kind $t.Kind -Endpoint $t.Endpoint -Thumbprint $thumb -AppId $t.AppId -StoreName 'MY' -Exists $t.Exists

						$newBinding = (Get-HttpSysBinding | Where-Object { $_.Kind -eq $t.Kind -and $_.Endpoint -eq $t.Endpoint } | Select-Object -First 1).Thumbprint
						$verified = ($newBinding -eq $ExpectedThumbprint)
						$bindingValidation += [PSCustomObject]@{
							Port = "$($t.Kind)=$($t.Endpoint)"; Verified = $verified; Changed = $true; ActualThumbprint = $newBinding
							PreviousThumbprint = $t.Current; PreviousName = (Get-StoredName $t.Current); PreviousIsOurs = $t.Ours
						}

						if (-not $verified) {
							throw "Binding verification failed on $($t.Kind)=$($t.Endpoint) after netsh add (got: $newBinding)."
						}
					}

					$tsSettings = if ($UpdateRdp) {
						Get-WmiObject -Namespace "root\cimv2\TerminalServices" -Class "Win32_TSGeneralSetting" -Filter "TerminalName='RDP-Tcp'" -ErrorAction SilentlyContinue
					}
					if ($tsSettings) {
						$currentHash = $tsSettings.SSLCertificateSHA1Hash
						if ($currentHash -ne $ExpectedThumbprint) {
							$rdpPreviousHash = $currentHash
							$rdpChanged = $true
							$tsSettings.SSLCertificateSHA1Hash = $thumb
							# Put() returns the instance path on success and throws on failure - it has no
							# ReturnValue. Success is confirmed by re-reading the setting below.
							try {
								[void]$tsSettings.Put()
							}
							catch {
								throw "WMI Put() failed setting RDP certificate hash: $_"
							}
							$tsSettings = Get-WmiObject -Namespace "root\cimv2\TerminalServices" -Class "Win32_TSGeneralSetting" -Filter "TerminalName='RDP-Tcp'"
						}
						$rdpPort = (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp").PortNumber
						$localPorts.Add([int]$rdpPort)
						$verified = ($tsSettings.SSLCertificateSHA1Hash.ToUpper() -eq $ExpectedThumbprint)
						# Remote Desktop's own self-signed certificate is not in the Personal store and is no loss.
						$rdpPreviousName = Get-StoredName $rdpPreviousHash
						$rdpValidation = [PSCustomObject]@{
							Port = $rdpPort; Verified = $verified; ActualThumbprint = $tsSettings.SSLCertificateSHA1Hash; Changed = $rdpChanged
							PreviousThumbprint = $rdpPreviousHash; PreviousName = $rdpPreviousName
							PreviousIsOurs = (-not $rdpPreviousName) -or (Test-IsPriorVersion -Thumbprint $rdpPreviousHash -NewCert $cert)
						}

						if (-not $verified) {
							throw "RDP binding verification failed after WMI update (got: $($tsSettings.SSLCertificateSHA1Hash))."
						}
					}

					if ($UpdateRdp -and (Get-Service -Name "TSGateway" -ErrorAction SilentlyContinue)) {
						try { Restart-Service -Name "TSGateway" -Force }
						catch { Write-Warning "TS Gateway failed to restart: $_" }
					}
				}
				catch {
					if (-not $changedBindings.Count -and -not $rdpChanged) {
						throw [System.Exception]::new("Deployment stopped before any binding was changed: $_", $_.Exception)
					}
					# --- ROLLBACK: revert any bindings we changed back to their previous thumbprint ---
					Write-Warning "Binding update failed, rolling back changed bindings: $_"
					foreach ($changed in $changedBindings) {
						try {
							netsh http delete sslcert "$($changed.Kind)=$($changed.Endpoint)" 2>$null | Out-Null
							if ($changed.PreviousThumbprint) {
								Set-HttpSysBinding -Kind $changed.Kind -Endpoint $changed.Endpoint -Thumbprint $changed.PreviousThumbprint `
									-AppId $changed.AppId -StoreName $changed.StoreName -Exists $false
							}
						}
						catch {
							Write-Warning "Rollback failed for $($changed.Kind)=$($changed.Endpoint): $_"
						}
					}
					if ($rdpChanged -and $rdpPreviousHash -and $tsSettings) {
						try {
							$tsSettings.SSLCertificateSHA1Hash = $rdpPreviousHash
							$tsSettings.Put() | Out-Null
						}
						catch {
							Write-Warning "RDP rollback failed: $_"
						}
					}

					# --- Read everything again: a rollback can fail too, and then a port has no certificate ---
					$after = Get-HttpSysBinding
					foreach ($changed in $changedBindings) {
						$now = "$(($after | Where-Object { $_.Kind -eq $changed.Kind -and $_.Endpoint -eq $changed.Endpoint } | Select-Object -First 1).Thumbprint)".Trim()
						$before = "$($changed.PreviousThumbprint)".Trim()
						if ($now -ne $before) { $notRestored += "$($changed.Kind)=$($changed.Endpoint) (had $(if ($before) { $before } else { 'none' }), now $(if ($now) { $now } else { 'none' }))" }
					}
					if ($rdpChanged -and $rdpPreviousHash) {
						$now = "$((Get-WmiObject -Namespace "root\cimv2\TerminalServices" -Class "Win32_TSGeneralSetting" -Filter "TerminalName='RDP-Tcp'" -ErrorAction SilentlyContinue).SSLCertificateSHA1Hash)".Trim()
						if ($now -ne $rdpPreviousHash) { $notRestored += "Remote Desktop (had $rdpPreviousHash, now $(if ($now) { $now } else { 'unknown' }))" }
					}
					if ($notRestored.Count) {
						throw [System.Exception]::new("Deployment failed and these were NOT put back, fix them by hand: $($notRestored -join '; '). Cause: $_", $_.Exception)
					}
					$rolledBack = $true
					throw [System.Exception]::new("Deployment failed and was rolled back: $_", $_.Exception)
				}

				[PSCustomObject]@{
					Thumbprint               = $thumb
					Ports                    = $localPorts | Select-Object -Unique
					CertificateInstalled     = $storeValidation
					CertificateHasPrivateKey = if ($installedCert) { $installedCert.HasPrivateKey } else { $false }
					HttpBindings             = $bindingValidation
					RdpBinding               = $rdpValidation
					IntermediatesAdded       = $intermediatesAdded
					IntermediateProblem      = $intermediateProblem
					RolledBack               = $false
					Error                    = $null
				}
			}
			catch {
				[PSCustomObject]@{
					Thumbprint               = $null
					Ports                    = @()
					CertificateInstalled     = $false
					CertificateHasPrivateKey = $false
					HttpBindings             = @()
					RdpBinding               = $null
					RolledBack               = $rolledBack
					Error                    = "$_"
				}
			}
			finally {
				if ($cert) { $cert.Reset() }
				if (Test-Path -Path $StagingDir) { Remove-Item -Path $StagingDir -Recurse -Force -ErrorAction SilentlyContinue }
			}
		}

		if ($copiedViaUNC -and (Test-Path -Path $adminShareTarget)) {
			Remove-Item -Path $adminShareTarget -Recurse -Force -ErrorAction SilentlyContinue
		}

		if (-not $remoteResult) { throw "No result returned from remote deployment." }

		if ($remoteResult.Error) {
			$result.RolledBack = $remoteResult.RolledBack
			throw "$($remoteResult.Error)"
		}

		$result.Success = $true
		$result.Thumbprint = $remoteResult.Thumbprint
		$result.Ports = $remoteResult.Ports
		$result.Message = "Deployed OK"

		foreach ($binding in $remoteResult.HttpBindings) {
			if (-not $binding.Verified) {
				Write-CertDeployLog -Level Warning -Message "HTTP.SYS binding $($binding.Port) is using $($binding.ActualThumbprint)" -ComputerName $ComputerName -LogFilePath $LogFilePath
			}
			else {
				$entry = Get-BindingLogEntry $binding 'HTTP.SYS binding'
				if ($entry) { Write-CertDeployLog -Level $entry.Level -Message $entry.Message -ComputerName $ComputerName -LogFilePath $LogFilePath }
			}
		}
		if ($remoteResult.RdpBinding -and $remoteResult.RdpBinding.Verified) {
			$entry = Get-BindingLogEntry $remoteResult.RdpBinding 'Remote Desktop port'
			if ($entry) { Write-CertDeployLog -Level $entry.Level -Message $entry.Message -ComputerName $ComputerName -LogFilePath $LogFilePath }
		}
		foreach ($name in $remoteResult.IntermediatesAdded) {
			Write-CertDeployLog -Level Info -Message "Intermediate certificate installed: $name" -ComputerName $ComputerName -LogFilePath $LogFilePath
		}
		if ($remoteResult.IntermediateProblem) {
			Write-CertDeployLog -Level Warning -Message "Installing the intermediate certificate failed: $($remoteResult.IntermediateProblem)" -ComputerName $ComputerName -LogFilePath $LogFilePath
		}
		if ($remoteResult.RdpBinding -and -not $remoteResult.RdpBinding.Verified) {
			Write-CertDeployLog -Level Warning -Message "RDP binding verification failed (expected $ExpectedThumbprint, got $($remoteResult.RdpBinding.ActualThumbprint))" -ComputerName $ComputerName -LogFilePath $LogFilePath
		}

		Write-CertDeployLog -Level Info -Message "Certificate installed successfully." -ComputerName $ComputerName -LogFilePath $LogFilePath
	}
	catch {
		$result.Message = "$_"
		Write-CertDeployLog -Level Error -Message "Deployment failed: $_" -ComputerName $ComputerName -LogFilePath $LogFilePath
	}
	finally {
		if ($session) { Remove-PSSession -Session $session -ErrorAction SilentlyContinue }
		$stopwatch.Stop()
		$result.ElapsedSeconds = [Math]::Round($stopwatch.Elapsed.TotalSeconds, 2)
		Write-CertDeployLog -Level Info -Message "Deployment took $($result.ElapsedSeconds)s" -ComputerName $ComputerName -LogFilePath $LogFilePath
	}

	$result
}

# Runs on a server. Removes only the PFX copy and its then empty folder, so a link to another folder is safe.
$REMOVE_STAGING_BLOCK = {
	param([string]$Root, [string[]]$Names)
	foreach ($name in $Names) {
		$folder = Join-Path -Path $Root -ChildPath $name
		if (-not (Test-Path -Path $folder)) { continue }
		if (Test-Path -Path "$folder\new_cert.pfx") { Remove-Item -Path "$folder\new_cert.pfx" -Force -ErrorAction Stop }
		[System.IO.Directory]::Delete($folder, $false)
		$folder
	}
}

function Remove-StagingFolder {
	# Removes what a stopped install left behind. True when every server could be checked.
	param([Parameter(Mandatory)][string[]]$ServerList, [Parameter(Mandatory)][string]$LogFilePath)
	$names = [string[]]@($ServerList | ForEach-Object { "CertDeploy_$($_.Split('.')[0])" } | Sort-Object -Unique)
	# -WhatIf does not reach the servers, so stop here.
	if ($WhatIfPreference) { Write-Information "What if: look for and remove C:\Windows\Temp\CertDeploy_<server> on $($ServerList -join ', ')."; return $true }
	$problems = @()
	try {
		Invoke-Command -ComputerName $ServerList -ScriptBlock $REMOVE_STAGING_BLOCK -ArgumentList 'C:\Windows\Temp', $names -ErrorAction SilentlyContinue -ErrorVariable problems |
			ForEach-Object { Write-CertDeployLog -Level Info -Message "Removed $_, left by an install that was stopped." -ComputerName $_.PSComputerName -LogFilePath $LogFilePath }
	}
	catch { $problems = @($_) }
	foreach ($p in $problems) { Write-CertDeployLog -Level Warning -Message "Could not look for a leftover certificate file: $p" -LogFilePath $LogFilePath }
	-not @($problems).Count
}

function Get-DeployCredential {
	<#
    .SYNOPSIS
        Returns the credential used to connect to target servers. With no -DeployUser the
        identity running the script is used (no prompt, suitable for scheduled tasks). With
        -DeployUser the password is prompted for once per run and cached.

    .OUTPUTS
        PSCustomObject with Ok (false if a prompt was cancelled) and Credential ($null = current identity).
    #>
	[CmdletBinding()]
	param(
		[string]$DeployUser,
		[Parameter(Mandatory)][string]$LogFilePath
	)

	if ([string]::IsNullOrWhiteSpace($DeployUser)) {
		if (-not $script:DeployIdentityLogged) {
			Write-CertDeployLog -Level Info -Message "Deploying as current user: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)" -LogFilePath $LogFilePath
			$script:DeployIdentityLogged = $true
		}
		return [PSCustomObject]@{ Ok = $true; Credential = $null }
	}

	if (-not $script:DeployCredentialPrompted) {
		$script:DeployCredentialPrompted = $true
		Write-CertDeployLog -Level Info -Message "Prompting for password for deployment account '$DeployUser'..." -LogFilePath $LogFilePath
		try {
			$script:DeployCredential = Get-Credential -UserName $DeployUser -Message "Password for certificate deployment account $DeployUser" -ErrorAction Stop
		}
		catch {
			Write-CertDeployLog -Level Verbose -Message "Get-Credential failed: $_" -LogFilePath $LogFilePath
		}
	}

	[PSCustomObject]@{ Ok = [bool]$script:DeployCredential; Credential = $script:DeployCredential }
}

function Invoke-CertificateDeployment {
	<#
    .SYNOPSIS
        Orchestrates deployment of a certificate to every server in ServerList, sequentially or
        in parallel, followed by a live TLS verification pass against each deployed port.
    #>
	[CmdletBinding(SupportsShouldProcess)]
	[OutputType([CertDeployResult[]])]
	param(
		[Parameter(Mandatory)][string]$CertPath,
		[Parameter(Mandatory)][System.Security.SecureString]$CertPassword,
		[Parameter(Mandatory)][string[]]$ServerList,
		[string[]]$ServiceAccounts = @(),
		[Parameter(Mandatory)][string]$ExpectedThumbprint,
		[Parameter(Mandatory)][string]$HttpSysAppId,
		[Parameter(Mandatory)][string]$LogFilePath,
		# Optional - when omitted, sessions use the identity running the script.
		[System.Management.Automation.PSCredential]$Credential,
		[int[]]$Ports = @(),
		[bool]$UpdateRdp = $true,
		[bool]$UpdateIisPorts = $true,
		[switch]$Parallel,
		[int]$ThrottleLimit = 5,
		[int]$MaxRetries = 3,
		[int]$RetryDelaySeconds = 2
	)

	$overallStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

	$serverPlans = foreach ($computerName in $ServerList) {
		[PSCustomObject]@{
			ComputerName = $computerName
			Ports        = if ($Ports.Count -gt 0) { $Ports } else { Get-CertDeploymentPort -ComputerName $computerName -ServiceAccounts $ServiceAccounts -LogFilePath $LogFilePath }
		}
	}

	if ($Parallel -and $PSVersionTable.PSVersion.Major -ge 7) {
		Write-CertDeployLog -Level Info -Message "Deploying to $($ServerList.Count) servers in parallel (throttle: $ThrottleLimit)..." -LogFilePath $LogFilePath

		$results = $serverPlans | ForEach-Object -ThrottleLimit $ThrottleLimit -Parallel {
			. $using:PSCommandPath

			Install-CertificateOnServer `
				-ComputerName $_.ComputerName `
				-CertPath $using:CertPath `
				-CertPassword $using:CertPassword `
				-ExpectedThumbprint $using:ExpectedThumbprint `
				-HttpSysAppId $using:HttpSysAppId `
				-Credential $using:Credential `
				-AdDiscoveredPorts $_.Ports `
				-UpdateRdp $using:UpdateRdp `
				-UpdateIisPorts $using:UpdateIisPorts `
				-LogFilePath $using:LogFilePath `
				-MaxAttempts $using:MaxRetries `
				-RetryDelaySeconds $using:RetryDelaySeconds `
				-Confirm:$false
		}
	}
	else {
		if ($Parallel) {
			Write-CertDeployLog -Level Warning -Message "Parallel deployment requires PowerShell 7+; falling back to sequential." -LogFilePath $LogFilePath
		}
		Write-CertDeployLog -Level Info -Message "Deploying to $($ServerList.Count) servers sequentially..." -LogFilePath $LogFilePath

		$results = foreach ($plan in $serverPlans) {
			Install-CertificateOnServer `
				-ComputerName $plan.ComputerName `
				-CertPath $CertPath `
				-CertPassword $CertPassword `
				-ExpectedThumbprint $ExpectedThumbprint `
				-HttpSysAppId $HttpSysAppId `
				-Credential $Credential `
				-AdDiscoveredPorts $plan.Ports `
				-UpdateRdp $UpdateRdp `
				-UpdateIisPorts $UpdateIisPorts `
				-LogFilePath $LogFilePath `
				-MaxAttempts $MaxRetries `
				-RetryDelaySeconds $RetryDelaySeconds `
				-Confirm:$false
		}
	}

	Write-CertDeployLog -Level Info -Message "Verifying deployed certificates over the network..." -LogFilePath $LogFilePath
	foreach ($deployResult in $results) {
		if (-not $deployResult.Success -or $deployResult.Ports.Count -eq 0) { continue }
		$verifyPorts = if ($Ports.Count -gt 0) { $Ports } else { $deployResult.Ports }
		foreach ($port in $verifyPorts) {
			$protocol = if ($port -eq 3389) { 'RDP' } else { 'HTTPS' }
			$check = Test-CertificateCompliance -ComputerName $deployResult.ComputerName -Port $port -ExpectedThumbprint $deployResult.Thumbprint `
				-Protocol $protocol -MaxAttempts $MaxRetries -RetryDelaySeconds $RetryDelaySeconds -LogFilePath $LogFilePath
			if ($check.Compliant) {
				Write-CertDeployLog -Level Info -Message "Port $port verified OK." -ComputerName $deployResult.ComputerName -LogFilePath $LogFilePath
			}
			else {
				Write-CertDeployLog -Level Warning -Message "Port $port failed post-deployment verification: $($check.Message)" -ComputerName $deployResult.ComputerName -LogFilePath $LogFilePath
			}
		}
	}

	$overallStopwatch.Stop()
	Write-CertDeployLog -Level Info -Message "Total deployment run took $([Math]::Round($overallStopwatch.Elapsed.TotalSeconds, 2))s across $($ServerList.Count) servers." -LogFilePath $LogFilePath

	, $results
}

#endregion


#region --- Compliance Audit ---

function Test-CertificateCompliance {
	<#
    .SYNOPSIS
        Connects to ComputerName:Port over TLS, retrieves the certificate actually presented,
        and compares it to ExpectedThumbprint, returning a strongly typed compliance record.

    .DESCRIPTION
        This is a read-only check: it does not require administrative credentials, only network
        reachability to the target port. It is used both as the post-deployment verification
        step and as the basis of the always-on, audit-only-capable compliance sweep.
    #>
	[CmdletBinding()]
	[OutputType([ComplianceCheckResult])]
	param(
		[Parameter(Mandatory)][string]$ComputerName,
		[Parameter(Mandatory)][int]$Port,
		[Parameter(Mandatory)][string]$ExpectedThumbprint,
		[string]$Protocol = 'TLS',
		[string]$Deployment,
		[int]$MaxAttempts = 3,
		[int]$RetryDelaySeconds = 2,
		# How long to wait for an answer after connecting. Without a limit, one stuck server stops the run.
		[int]$TimeoutSeconds = 15,
		[string]$LogFilePath
	)

	$record = [ComplianceCheckResult]::new()
	$record.Deployment = $Deployment
	$record.ComputerName = $ComputerName
	$record.Port = $Port
	$record.Protocol = $Protocol
	$record.ExpectedThumbprint = $ExpectedThumbprint.ToUpper()
	$record.CheckedAt = Get-Date

	try {
		$certInfo = Invoke-WithRetry -OperationName "TLS compliance check $ComputerName`:$Port" -MaxAttempts $MaxAttempts -DelaySeconds $RetryDelaySeconds `
			-LogFilePath $LogFilePath -ComputerName $ComputerName -ScriptBlock {

			$tcpClient = New-Object System.Net.Sockets.TcpClient
			$tcpClient.ReceiveTimeout = $TimeoutSeconds * 1000
			$tcpClient.SendTimeout = $TimeoutSeconds * 1000
			$sslStream = $null
			try {
				$tcpClient.Connect($ComputerName, $Port)
				# NOTE: callback accepts any certificate - thumbprint is compared explicitly below;
				# this is not a substitute for full chain trust validation. ExtraStore holds what the
				# server sent, which shows whether the intermediate certificate came along.
				$received = New-Object System.Collections.Generic.List[object]
				$sslStream = New-Object System.Net.Security.SslStream($tcpClient.GetStream(), $false, {
						param($validationSender, $validationCert, $validationChain, $validationErrors)
						if ($validationChain) { foreach ($c in $validationChain.ChainPolicy.ExtraStore) { $received.Add([PSCustomObject]@{ Subject = $c.Subject }) } }
						$true
					})
				$sslStream.AuthenticateAsClient($ComputerName)

				if (-not $sslStream.RemoteCertificate) {
					throw "No TLS certificate presented by $ComputerName`:$Port"
				}

				$remoteCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]$sslStream.RemoteCertificate
				[PSCustomObject]@{
					Thumbprint = $remoteCert.GetCertHashString().ToUpper()
					NotAfter   = $remoteCert.NotAfter
					Missing    = Get-MissingIntermediate -Certificate $remoteCert -Sent $received.ToArray()
				}
			}
			finally {
				if ($sslStream) { $sslStream.Close() }
				$tcpClient.Close()
			}
		}

		$record.ActualThumbprint = $certInfo.Thumbprint
		$record.CertificateExpiry = $certInfo.NotAfter
		$record.DaysUntilExpiry = [Math]::Floor(($certInfo.NotAfter - (Get-Date)).TotalDays)
		$record.Compliant = ($certInfo.Thumbprint -eq $record.ExpectedThumbprint)
		$record.Status = if ($record.Compliant) { "Compliant" } else { "Mismatch" }
		$record.Message = if ($record.Compliant) {
			"Bound certificate matches the expected thumbprint."
		}
		else {
			"Bound certificate ($($record.ActualThumbprint)) does not match expected ($($record.ExpectedThumbprint))."
		}
		$record.MissingIntermediate = $certInfo.Missing
		if ($record.MissingIntermediate) { $record.Message += " The server does not send the intermediate certificate ($($record.MissingIntermediate)), so phones may refuse it." }
	}
	catch {
		$record.Compliant = $false
		$record.Status = "Unreachable"
		$record.Message = "$_"
	}

	$record
}

function Invoke-ComplianceAudit {
	<#
    .SYNOPSIS
        Performs the compliance sweep for one deployment: for every server (and every configured,
        discovered or default HTTPS/RDP port on that server), checks the live bound certificate
        against the expected thumbprint and returns strongly typed compliance records.

    .DESCRIPTION
        This function is read-only with respect to the target servers - it never modifies a
        binding - and is therefore safe to run unconditionally on every invocation of the
        script, including audit-only mode and runs where deployment was skipped because the
        certificate had not changed.
    #>
	[CmdletBinding()]
	[OutputType([ComplianceCheckResult[]])]
	param(
		[Parameter(Mandatory)][string[]]$ServerList,
		[string[]]$ServiceAccounts = @(),
		[Parameter(Mandatory)][string]$ExpectedThumbprint,
		[string]$Deployment,
		[int[]]$Ports = @(),
		[int[]]$DefaultPorts = @(443, 3389),
		# More host names to check, each with an optional :port (default 443).
		[string[]]$CheckNames = @(),
		[int]$MaxAttempts = 3,
		[int]$RetryDelaySeconds = 2,
		[Parameter(Mandatory)][string]$LogFilePath
	)

	Write-CertDeployLog -Level Info -Message "[$Deployment] Starting compliance audit across $($ServerList.Count) server(s)..." -LogFilePath $LogFilePath

	$plans = @(
		foreach ($computerName in $ServerList) {
			$serverPorts = if ($Ports.Count -gt 0) { $Ports } else {
				Get-CertDeploymentPort -ComputerName $computerName -ServiceAccounts $ServiceAccounts -DefaultPorts $DefaultPorts -LogFilePath $LogFilePath
			}
			[PSCustomObject]@{ ComputerName = $computerName; Ports = $serverPorts; CheckOnly = $false }
		}
		foreach ($entry in $CheckNames) {
			$hostName, $hostPort = $entry -split ':'
			[PSCustomObject]@{ ComputerName = $hostName; Ports = @($(if ($hostPort) { [int]$hostPort } else { 443 })); CheckOnly = $true }
		}
	)

	$records = foreach ($plan in $plans) {
		$computerName = $plan.ComputerName
		$serverPorts = $plan.Ports

		foreach ($port in $serverPorts) {
			$protocol = if ($port -eq 3389) { 'RDP' } else { 'HTTPS' }
			$checkResult = Test-CertificateCompliance -ComputerName $computerName -Port $port -ExpectedThumbprint $ExpectedThumbprint `
				-Protocol $protocol -Deployment $Deployment -MaxAttempts $MaxAttempts -RetryDelaySeconds $RetryDelaySeconds -LogFilePath $LogFilePath
			$checkResult.CheckOnly = $plan.CheckOnly

			$logLevel = if ($checkResult.Compliant -and -not $checkResult.MissingIntermediate) { "Info" } else { "Warning" }
			Write-CertDeployLog -Level $logLevel -Message "[$Deployment] Compliance check on port $port [$protocol]: $($checkResult.Status) - $($checkResult.Message)" -ComputerName $computerName -LogFilePath $LogFilePath

			$checkResult
		}
	}

	$nonCompliantCount = ($records | Where-Object { -not $_.Compliant }).Count
	Write-CertDeployLog -Level Info -Message "[$Deployment] Compliance audit complete: $(@($records).Count) check(s), $nonCompliantCount non-compliant." -LogFilePath $LogFilePath

	, @($records)
}

#endregion


#region --- Reporting ---

function Export-ComplianceReportJson {
	<#
    .SYNOPSIS
        Writes the given compliance records to a JSON file.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][ComplianceCheckResult[]]$Record,
		[Parameter(Mandatory)][string]$Path
	)

	$Record | ConvertTo-Json -Depth 5 | Set-Content -Path $Path -Encoding UTF8
}

function Export-ComplianceReportCsv {
	<#
    .SYNOPSIS
        Writes the given compliance records to a CSV file.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][ComplianceCheckResult[]]$Record,
		[Parameter(Mandatory)][string]$Path
	)

	$Record |
		Select-Object Deployment, ComputerName, Port, Protocol, ExpectedThumbprint, ActualThumbprint, Compliant, Status, CertificateExpiry, DaysUntilExpiry, Message, CheckedAt |
		Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
}

function Write-ComplianceConsoleSummary {
	<#
    .SYNOPSIS
        Displays a console summary (totals plus a per-check table) of a compliance audit.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][ComplianceCheckResult[]]$Record
	)

	$total = $Record.Count
	$compliantCount = ($Record | Where-Object Compliant).Count
	$nonCompliantCount = $total - $compliantCount

	Write-Information ""
	Write-Information "==================== Compliance Summary ===================="
	Write-Information ("Deployments       : {0}" -f (@($Record.Deployment | Select-Object -Unique).Count))
	Write-Information ("Total checks      : {0}" -f $total)
	Write-Information ("Compliant         : {0}" -f $compliantCount)
	Write-Information ("Non-compliant     : {0}" -f $nonCompliantCount)
	Write-Information "==============================================================="

	$summaryTable = $Record |
		Sort-Object -Property Deployment, ComputerName, Port |
		Format-Table -Property Deployment, ComputerName, Port, Protocol, Status, DaysUntilExpiry, Message -AutoSize |
		Out-String

	Write-Information $summaryTable
}

#endregion


#region --- Encrypted Secrets (one CertKit key pair per bucket) ---

function Read-CertKitSecretStore {
	<#
    .SYNOPSIS
        Loads the encrypted secrets file and returns a hashtable of bucket name -> PSCredential
        (UserName = access key, Password = secret key). Returns an empty hashtable if the file
        does not exist. A file from the earlier single-bucket version (one PSCredential) is
        returned under the key '*', which applies to any bucket without its own entry.
    #>
	[CmdletBinding()]
	[OutputType([hashtable])]
	param(
		[Parameter(Mandatory)][string]$Path
	)

	if (-not (Test-Path -Path $Path)) { return @{} }

	try {
		$data = Import-Clixml -Path $Path -ErrorAction Stop
	}
	catch {
		throw "Unable to read CertKit secrets file '$Path' as $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name). It can only be read by the user and machine that created it - re-run -SetupSecrets as this account. ($_)"
	}

	if ($data -is [System.Management.Automation.PSCredential]) {
		return @{ '*' = $data }
	}
	if ($data -is [hashtable]) {
		$store = @{}
		foreach ($key in $data.Keys) {
			if ($data[$key] -is [System.Management.Automation.PSCredential]) { $store[$key] = $data[$key] }
		}
		return $store
	}
	throw "CertKit secrets file '$Path' is not in a recognised format - delete it and re-run -SetupSecrets."
}

function Save-CertKitSecretStore {
	<#
    .SYNOPSIS
        Writes the bucket -> PSCredential hashtable to the secrets file (DPAPI-encrypted via
        Export-Clixml, current user on this machine) and restricts the file ACL to the current user.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][string]$Path,
		[Parameter(Mandatory)][hashtable]$Store
	)

	$Store | Export-Clixml -Path $Path -Force

	# DPAPI already prevents other users decrypting it; this also stops them reading or replacing it.
	$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
	& icacls.exe $Path /inheritance:r /grant:r "${currentUser}:(F)" | Out-Null
	if ($LASTEXITCODE -ne 0) {
		Write-Warning "Secrets file written, but restricting its permissions failed (icacls exit code $LASTEXITCODE)."
	}
}

function Set-CertKitBucketSecret {
	<#
    .SYNOPSIS
        Prompts for the access key and secret key of one CertKit bucket and adds or replaces
        them in the secrets file, keeping every other bucket's keys.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][string]$Path,
		[Parameter(Mandatory)][string]$BucketName,
		# Buckets used in the config - a name that is not among them but looks like one is flagged.
		[string[]]$KnownBuckets = @(),
		# Certificate paths known for this bucket (from the config) - used to confirm the keys
		# work when listing is refused (Keystore collections).
		[string[]]$KnownStorageKeys = @(),
		[string]$Region = $DEFAULT_CERTKIT_REGION,
		[string]$EndpointHost = $DEFAULT_CERTKIT_ENDPOINT_HOST
	)

	# S3 bucket names are lower case.
	if ($BucketName -cne $BucketName.ToLowerInvariant()) {
		Write-Warning "Bucket names are lower case - using '$($BucketName.ToLowerInvariant())'."
		$BucketName = $BucketName.ToLowerInvariant()
	}
	if ($KnownBuckets.Count -and $KnownBuckets -notcontains $BucketName) {
		$similar = @(Find-SimilarName -Name $BucketName -Candidates $KnownBuckets)
		if ($similar) { Write-Warning "The config does not use bucket '$BucketName' but does use $(($similar | ForEach-Object { "'$_'" }) -join ', ') - check for a typo (0/O, 1/l/I look alike)." }
	}

	$store = Read-CertKitSecretStore -Path $Path
	if ($store.ContainsKey('*')) {
		Write-Warning "Existing secrets file is from the single-bucket version; its keys are kept as the fallback for buckets without their own entry. Run -SetupSecrets for each bucket, then -RemoveSecret -Bucket '*'."
	}

	$accessKey = Read-Host -Prompt "CertKit access key for bucket '$BucketName'"
	$secretKey = Read-Host -Prompt "CertKit secret key for bucket '$BucketName'" -AsSecureString
	if ([string]::IsNullOrWhiteSpace($accessKey) -or $secretKey.Length -eq 0) {
		throw "Access key and secret key are both required."
	}
	$credential = New-Object System.Management.Automation.PSCredential($accessKey.Trim(), $secretKey)

	# --- Test the keys against the bucket before saving ---
	Write-Information "Testing the keys against bucket '$BucketName'..."
	$test = Test-CertKitBucketAccess -BucketName $BucketName -AccessKey $credential.UserName -SecretKey $credential.GetNetworkCredential().Password `
		-Region $Region -EndpointHost $EndpointHost -KnownStorageKeys $KnownStorageKeys
	if ($test.Ok) {
		Write-Information "  OK - $($test.Message)"
	}
	else {
		Write-Warning $test.Message
		$saveAnyway = if ($test.Definite) { $false } else { $true }
		if (-not (Read-YesNo -Prompt "Save these keys for '$BucketName' anyway?" -Default $saveAnyway)) { throw "Keys not saved." }
	}

	$store[$BucketName] = $credential
	Save-CertKitSecretStore -Path $Path -Store $store
	$BucketName
}

function Test-CertKitBucketAccess {
	<#
    .SYNOPSIS
        Checks a bucket name + key pair against CertKit before they are saved: lists the bucket,
        and if listing is refused, tries to read a known certificate's public PEM. Returns Ok,
        Definite (true when the failure is certain - unknown key, wrong secret, missing bucket)
        and a Message.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][string]$BucketName,
		[Parameter(Mandatory)][string]$AccessKey,
		[Parameter(Mandatory)][string]$SecretKey,
		[string]$Region = $DEFAULT_CERTKIT_REGION,
		[string]$EndpointHost = $DEFAULT_CERTKIT_ENDPOINT_HOST,
		[string[]]$KnownStorageKeys = @()
	)

	$code = $null
	try {
		$certs = @(Get-CertKitBucketCertificate -BucketName $BucketName -AccessKey $AccessKey -SecretKey $SecretKey -Region $Region -EndpointHost $EndpointHost)
		return [PSCustomObject]@{ Ok = $true; Definite = $false; Message = "the keys can list '$BucketName' ($($certs.Count) certificate(s)$(if ($certs.Count) { ': ' + (($certs.Base | Select-Object -First 5) -join ', ') }))." }
	}
	catch {
		$code = Get-S3ErrorCode "$_"
	}

	switch ($code) {
		'InvalidAccessKeyId' { return [PSCustomObject]@{ Ok = $false; Definite = $true; Message = "CertKit does not recognise access key '$AccessKey' - check it against the Certificate Explorer." } }
		'SignatureDoesNotMatch' { return [PSCustomObject]@{ Ok = $false; Definite = $true; Message = "The secret key does not match access key '$AccessKey' - re-copy it from the Certificate Explorer." } }
		'NoSuchBucket' { return [PSCustomObject]@{ Ok = $false; Definite = $true; Message = "Bucket '$BucketName' does not exist - check the name in the Certificate Explorer (0/O, 1/l/I look alike)." } }
	}

	# Listing refused: fine for Keystore collections, as long as a known certificate can be read.
	$probe = @{ BucketName = $BucketName; AccessKey = $AccessKey; SecretKey = $SecretKey; Region = $Region; EndpointHost = $EndpointHost }
	foreach ($storageKey in $KnownStorageKeys | Where-Object { $_ }) {
		$pem = Get-CertKitPublicCertificate @probe -StorageKey ($storageKey -replace '\.pfx$', '.pem') -LogFilePath $LogPath -MaxAttempts 1
		if ($pem.Success) {
			return [PSCustomObject]@{ Ok = $true; Definite = $false; Message = "listing '$BucketName' is refused (normal for Keystore collections), but the keys can read $($storageKey -replace '\.pfx$', '.pem')." }
		}
	}

	[PSCustomObject]@{
		Ok       = $false
		Definite = $false
		Message  = "CertKit refused to list '$BucketName' with these keys ($(if ($code) { $code } else { 'no error code' })). Either the keys belong to a different collection/bucket, or listing is disabled because the collection uses a Keystore - check the bucket name and keys in that collection's Certificate Explorer."
	}
}

function Get-CertKitBucketSecret {
	<#
    .SYNOPSIS
        Returns AccessKey/SecretKey (plain text, for SigV4 signing) for a bucket from the loaded
        secret store, falling back to a legacy '*' entry. Returns $null if none is stored.
        Source is 'Bucket' when the bucket has its own entry, 'Fallback' when the '*' entry was used.
    #>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param(
		[Parameter(Mandatory)][hashtable]$Store,
		[Parameter(Mandatory)][string]$BucketName
	)

	$source = if ($Store.ContainsKey($BucketName)) { 'Bucket' } elseif ($Store.ContainsKey('*')) { 'Fallback' } else { $null }
	if (-not $source) { return $null }
	$cred = if ($source -eq 'Bucket') { $Store[$BucketName] } else { $Store['*'] }

	$secretKey = $cred.GetNetworkCredential().Password
	if ([string]::IsNullOrWhiteSpace($cred.UserName) -or [string]::IsNullOrWhiteSpace($secretKey)) { return $null }

	[PSCustomObject]@{
		AccessKey = $cred.UserName
		SecretKey = $secretKey
		Source    = $source
	}
}

#endregion


#region --- Deployment Config ---

function Get-ConfigValue {
	# Returns $Object.$Name if present and non-null, otherwise $Default.
	param($Object, [string]$Name, $Default)
	if ($null -ne $Object -and $Object.PSObject.Properties[$Name] -and $null -ne $Object.$Name) { return $Object.$Name }
	return $Default
}

function Get-CertDeployDefault {
	# One value from the config's Defaults block. Returns $Default when the value is missing or
	# blank, or the file cannot be read (Get-CertDeployConfig reports a broken file).
	param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name, $Default)
	$defaults = $null
	try { $defaults = Get-ConfigValue (Get-Content -Path $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop) 'Defaults' $null } catch { }
	$value = @(Get-ConfigValue $defaults $Name @() | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
	if ($value.Count) { $value } else { $Default }
}

function New-CertDeployConfigTemplate {
	<#
    .SYNOPSIS
        Writes a starter CertDeploy.config.json containing an example wildcard
        deployment, for the user to review and extend.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][string]$Path
	)

	$template = [ordered]@{
		Defaults    = $NEW_CONFIG_DEFAULTS
		Deployments = @(
			[ordered]@{
				Name           = "wcd-wildcard"
				Enabled        = $true
				Bucket         = "certkit-bckt"
				StorageKey     = "certificate-akey/wcd.domain.tld.wildcard.ec.pfx"
				Servers        = @(
					"wcd.domain.tld",
					"sub1.wcd.domain.tld",
					"sub2.wcd.domain.tld",
					"ssrs.wcd.domain.tld"
				)
				UpdateRdp      = $true
				UpdateIisPorts = $true
			}
		)
	}

	$template | ConvertTo-Json -Depth 5 | Set-Content -Path $Path -Encoding UTF8
}

function Get-CertDeployConfig {
	<#
    .SYNOPSIS
        Loads and validates CertDeploy.config.json and returns one normalized object per
        deployment, with defaults applied and LocalPfx resolved to an absolute path.
    #>
	[CmdletBinding()]
	[OutputType([PSCustomObject[]])]
	param(
		[Parameter(Mandatory)][string]$Path
	)

	try {
		$raw = Get-Content -Path $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
	}
	catch {
		throw "Config file '$Path' could not be read as JSON: $_"
	}

	$defaults = Get-ConfigValue $raw 'Defaults' $null
	$defRegion = Get-ConfigValue $defaults 'Region' $DEFAULT_CERTKIT_REGION
	$defEndpoint = Get-ConfigValue $defaults 'EndpointHost' $DEFAULT_CERTKIT_ENDPOINT_HOST
	$defAppId = Get-ConfigValue $defaults 'HttpSysAppId' $DEFAULT_HTTP_SYS_APPID

	$entries = @(Get-ConfigValue $raw 'Deployments' @())
	if ($entries.Count -eq 0) { throw "Config file '$Path' has no Deployments." }

	$problems = New-Object System.Collections.Generic.List[string]
	$deployments = foreach ($entry in $entries) {
		$name = Get-ConfigValue $entry 'Name' $null
		$label = if ($name) { "'$name'" } else { "#$([array]::IndexOf($entries, $entry) + 1)" }
		$source = Get-ConfigValue $entry 'Source' 'CertKit'
		if (@('CertKit', 'LocalPfx') -notcontains $source) { $problems.Add("Deployment $label has an invalid Source '$source' (use CertKit or LocalPfx).") }
		$isLocal = $source -eq 'LocalPfx'
		foreach ($required in $(if ($isLocal) { 'Name', 'LocalPfx', 'PasswordFile' } else { 'Name', 'Bucket', 'StorageKey' })) {
			if ([string]::IsNullOrWhiteSpace((Get-ConfigValue $entry $required ''))) { $problems.Add("Deployment $label is missing '$required'.") }
		}
		$servers = @(Get-ConfigValue $entry 'Servers' @() | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
		if ($servers.Count -eq 0) { $problems.Add("Deployment $label has no Servers.") }

		$bucketName = Get-ConfigValue $entry 'Bucket' ''
		if ($bucketName -and $bucketName -cnotmatch '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$') {
			$problems.Add("Deployment $label has an invalid Bucket '$bucketName' (S3 bucket names are lower-case letters, digits, '-' and '.').")
		}
		$ports = @(Get-ConfigValue $entry 'Ports' @())
		foreach ($p in $ports) {
			if (-not ("$p" -match '^\d+$' -and [int]$p -ge 1 -and [int]$p -le 65535)) { $problems.Add("Deployment $label has an invalid port '$p'.") }
		}

		$checkNames = @(Get-ConfigValue $entry 'CheckNames' @())
		foreach ($n in $checkNames) {
			if ("$n" -notmatch '^[a-z0-9_-]+(\.[a-z0-9_-]+)*(:(?<port>\d{1,5}))?$' -or ($Matches['port'] -and ([int]$Matches['port'] -lt 1 -or [int]$Matches['port'] -gt 65535))) {
				$problems.Add("Deployment $label has an invalid entry '$n' in CheckNames (use a host name, or host name:port).")
			}
		}

		$storageKey = Get-ConfigValue $entry 'StorageKey' ''
		$auditOnly = [bool](Get-ConfigValue $entry 'AuditOnly' $false)
		if ($storageKey -and -not $auditOnly -and $storageKey -notmatch '\.pfx$') {
			$problems.Add("Deployment $label StorageKey '$storageKey' must be the .pfx file (or set AuditOnly).")
		}
		$pemStorageKey = Get-ConfigValue $entry 'PemStorageKey' ($storageKey -replace '\.pfx$', '.pem')
		if ($auditOnly -and -not $isLocal -and $pemStorageKey -notmatch '\.pem$') {
			$problems.Add("Deployment $label is AuditOnly but PemStorageKey '$pemStorageKey' is not a .pem file.")
		}

		$localPfx = if ($auditOnly -and -not $isLocal) { '' } else { Get-ConfigValue $entry 'LocalPfx' $(if ($storageKey) { Split-Path -Path $storageKey -Leaf } else { '' }) }
		# Anchor a relative PFX path to the script folder. PowerShell cmdlets resolve relative paths
		# against $PWD, but .NET (X509Certificate2) resolves them against the process working
		# directory - these differ, so a relative path breaks depending on where the script is run from.
		if ($localPfx -and -not [System.IO.Path]::IsPathRooted($localPfx)) {
			$localPfx = Join-Path -Path $PSScriptRoot -ChildPath $localPfx
		}
		$passwordFile = if ($isLocal) { Get-ConfigValue $entry 'PasswordFile' '' } else { '' }
		if ($passwordFile -and -not [System.IO.Path]::IsPathRooted($passwordFile)) {
			$passwordFile = Join-Path -Path $PSScriptRoot -ChildPath $passwordFile
		}

		[PSCustomObject]@{
			Name               = $name
			Enabled            = [bool](Get-ConfigValue $entry 'Enabled' $true)
			AuditOnly          = $auditOnly
			Source             = $source
			Bucket             = $bucketName
			StorageKey         = $storageKey
			PasswordStorageKey = Get-ConfigValue $entry 'PasswordStorageKey' "${storageKey}password.txt"
			PemStorageKey      = $pemStorageKey
			LocalPfx           = $localPfx
			PasswordFile       = $passwordFile
			LetsEncrypt        = Get-ConfigValue $entry 'LetsEncrypt' $null
			Servers            = [string[]]$servers
			Ports              = [int[]]@($ports | Where-Object { "$_" -match '^\d+$' })
			CheckNames         = [string[]]$checkNames
			UpdateRdp          = [bool](Get-ConfigValue $entry 'UpdateRdp' $true)
			UpdateIisPorts     = [bool](Get-ConfigValue $entry 'UpdateIisPorts' $true)
			ServiceAccounts    = [string[]]@(Get-ConfigValue $entry 'ServiceAccounts' @())
			Region             = Get-ConfigValue $entry 'Region' $defRegion
			EndpointHost       = Get-ConfigValue $entry 'EndpointHost' $defEndpoint
			HttpSysAppId       = Get-ConfigValue $entry 'HttpSysAppId' $defAppId
		}
	}

	$deployments = @($deployments)
	foreach ($dup in ($deployments | Group-Object -Property Name | Where-Object { $_.Name -and $_.Count -gt 1 })) {
		$problems.Add("Deployment name '$($dup.Name)' is used more than once.")
	}
	foreach ($dup in ($deployments | Where-Object LocalPfx | Group-Object -Property LocalPfx | Where-Object { $_.Count -gt 1 })) {
		$problems.Add("Deployments $(($dup.Group.Name | ForEach-Object { "'$_'" }) -join ', ') would share the local file '$($dup.Name)' - give each a different LocalPfx.")
	}

	if ($problems.Count -gt 0) {
		throw "Config file '$Path' is invalid:`n  - $($problems -join "`n  - ")"
	}

	# Emit one object per deployment; callers wrap in @() when they need an array.
	$deployments
}

#endregion


#region --- Deployment Builder (-SetDeployment / -RemoveDeployment / -ListDeployments) ---

function Read-DefaultValue {
	# Prompts with a default shown in [brackets]; Enter keeps the default.
	param([string]$Prompt, [string]$Default)
	$shown = if ($Default) { " [$Default]" } else { '' }
	$answer = Read-Host -Prompt "$Prompt$shown"
	if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
	return $answer.Trim()
}

function Read-YesNo {
	param([string]$Prompt, [bool]$Default)
	$shown = if ($Default) { 'Y/n' } else { 'y/N' }
	while ($true) {
		$answer = Read-Host -Prompt "$Prompt [$shown]"
		if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
		if ($answer -match '^(y|yes)$') { return $true }
		if ($answer -match '^(n|no)$') { return $false }
	}
}

function Get-LookalikeForm {
	# Folds characters that are easy to confuse (O/0, l/I/1) so 'certkit-010z' ~ 'certkit-0l0z'.
	param([string]$Text)
	($Text.ToLowerInvariant() -replace 'o', '0') -replace '[il|]', '1'
}

function Get-EditDistance {
	# Levenshtein distance between two strings.
	param([string]$A, [string]$B)
	# Two-row dynamic programming (plain 1-D arrays - Windows PowerShell 5.1 mis-parses some
	# multi-dimensional index expressions).
	$previous = [int[]](0..$B.Length)
	for ($i = 1; $i -le $A.Length; $i++) {
		$current = New-Object 'int[]' ($B.Length + 1)
		$current[0] = $i
		for ($j = 1; $j -le $B.Length; $j++) {
			$cost = if ($A[$i - 1] -eq $B[$j - 1]) { 0 } else { 1 }
			$deletion = $previous[$j] + 1
			$insertion = $current[$j - 1] + 1
			$substitution = $previous[$j - 1] + $cost
			$current[$j] = [Math]::Min([Math]::Min($deletion, $insertion), $substitution)
		}
		$previous = $current
	}
	$previous[$B.Length]
}

function Find-SimilarName {
	# Candidates that look like Name (same after folding look-alike characters, or 1-2 edits away).
	param([string]$Name, [string[]]$Candidates = @())
	if (-not $Name) { return }
	$folded = Get-LookalikeForm $Name
	$Candidates | Where-Object { $_ -and $_ -ne '*' -and $_ -ne $Name } | Select-Object -Unique | Where-Object {
		(Get-LookalikeForm $_) -eq $folded -or (Get-EditDistance $_.ToLowerInvariant() $Name.ToLowerInvariant()) -le 2
	}
}

function Format-DidYouMean {
	# " Did you mean 'x'?" when a similar name exists, else ''.
	param([string]$Name, [string[]]$Candidates = @())
	$similar = @(Find-SimilarName -Name $Name -Candidates $Candidates)
	if ($similar.Count) { " Did you mean $(($similar | ForEach-Object { "'$_'" }) -join ' or ')? (0/O and 1/l/I look alike)" } else { '' }
}

function Split-ListValue {
	# "a, b;c" -> @('a','b','c')
	param([string]$Text)
	@($Text -split '[,;\s]+' | Where-Object { $_ })
}

function Get-CertKitBucketCertificate {
	<#
    .SYNOPSIS
        Lists the certificates in a CertKit bucket (S3 ListObjectsV2) using the stored keys.
        Returns one object per certificate (folder/name without extension) with the files present,
        or throws with the S3 error code if the listing is refused (e.g. listing is disabled when
        the collection uses a Keystore).
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][string]$BucketName,
		[Parameter(Mandatory)][string]$AccessKey,
		[Parameter(Mandatory)][string]$SecretKey,
		[Parameter(Mandatory)][string]$Region,
		[Parameter(Mandatory)][string]$EndpointHost
	)

	$keys = New-Object System.Collections.Generic.List[string]
	$token = $null
	do {
		$query = @{ 'list-type' = '2' }
		if ($token) { $query['continuation-token'] = $token }
		$result = Invoke-CertKitS3Request -Method GET -BucketName $BucketName -Key '' -Query $query `
			-AccessKey $AccessKey -SecretKey $SecretKey -Region $Region -EndpointHost $EndpointHost -MaxAttempts 1
		if (-not $result.Success) {
			$code = Get-S3ErrorCode $result.Error
			throw "listing bucket '$BucketName' failed: HTTP $($result.StatusCode) $code"
		}
		$text = if ($result.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($result.Content) } else { [string]$result.Content }
		[xml]$xml = $text
		foreach ($node in $xml.GetElementsByTagName('Key')) { $keys.Add($node.InnerText) }
		$truncated = ($xml.GetElementsByTagName('IsTruncated') | Select-Object -First 1).InnerText -eq 'true'
		$token = ($xml.GetElementsByTagName('NextContinuationToken') | Select-Object -First 1).InnerText
	} while ($truncated -and $token)

	$keys |
		Where-Object { $_ -match '\.(pfx|pem|key)$' } |
		Group-Object -Property { $_ -replace '\.(pfx|pem|key)$', '' } |
		Sort-Object -Property Name |
		ForEach-Object {
			$files = @($_.Group | ForEach-Object { [System.IO.Path]::GetExtension($_).TrimStart('.') } | Sort-Object)
			[PSCustomObject]@{
				Base       = $_.Name
				StorageKey = "$($_.Name).pfx"
				Files      = $files
				HasPfx     = $files -contains 'pfx'
			}
		}
}

function Test-DeploymentCandidate {
	<#
    .SYNOPSIS
        Validates a proposed deployment entry before it is saved: stored keys, certificate paths,
        Keystore/agent detection (AuditOnly suggestion), server DNS + live TLS certificate per
        port, and overlap with other deployments. Returns errors, warnings and the detected
        AuditOnly recommendation.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][PSCustomObject]$Entry,
		# Not used for LocalPfx deployments.
		[hashtable]$SecretStore = @{},
		[PSCustomObject[]]$OtherDeployments = @(),
		[string]$DefaultRegion = $DEFAULT_CERTKIT_REGION,
		[string]$DefaultEndpointHost = $DEFAULT_CERTKIT_ENDPOINT_HOST
	)

	$errors = New-Object System.Collections.Generic.List[string]
	$warnings = New-Object System.Collections.Generic.List[string]
	$recommendAuditOnly = $null
	$expected = $null

	# --- LocalPfx: the file and its password ---
	if ($Entry.Source -eq 'LocalPfx') {
		if (-not (Test-Path -Path $Entry.LocalPfx -PathType Leaf)) { $errors.Add("PFX file not found: $($Entry.LocalPfx)") }
		else {
			$local = Get-LocalPfxCertificate -Path $Entry.LocalPfx -PasswordFile $Entry.PasswordFile -LogFilePath $LogPath
			if ($local.Result.Success) {
				$expected = $local.Result
				Write-Information "  Certificate in $($Entry.LocalPfx): thumbprint $($expected.Thumbprint), expires $($expected.NotAfter)"
			}
			else { $errors.Add("The PFX file '$($Entry.LocalPfx)' cannot be used (reason above and in $LogPath).") }
		}
	}

	# --- Stored keys ---
	$keys = if ($Entry.Source -ne 'LocalPfx' -and $SecretStore.ContainsKey($Entry.Bucket)) { Get-CertKitBucketSecret -Store $SecretStore -BucketName $Entry.Bucket } else { $null }
	if ($Entry.Source -eq 'LocalPfx') { }
	elseif (-not $keys) {
		$didYouMean = Format-DidYouMean -Name $Entry.Bucket -Candidates @($SecretStore.Keys)
		$errors.Add("No CertKit keys are stored for bucket '$($Entry.Bucket)'.$didYouMean Otherwise run: -SetupSecrets -Bucket $($Entry.Bucket)")
	}
	else {
		$probe = @{ BucketName = $Entry.Bucket; AccessKey = $keys.AccessKey; SecretKey = $keys.SecretKey; Region = $DefaultRegion; EndpointHost = $DefaultEndpointHost }
		$base = $Entry.StorageKey -replace '\.(pfx|pem)$', ''
		$pem = Test-CertKitObjectAccess @probe -StorageKey "$base.pem"
		$pfx = Test-CertKitObjectAccess @probe -StorageKey "$base.pfx"
		$pwdFile = Test-CertKitObjectAccess @probe -StorageKey "$base.pfxpassword.txt"

		Write-Information ("  Certificate files with the stored keys: .pem {0}, .pfx {1}, .pfxpassword.txt {2}" -f `
			$(if ($pem.Accessible) { 'readable' } else { $pem.ErrorCode }), $(if ($pfx.Accessible) { 'readable' } else { $pfx.ErrorCode }), $(if ($pwdFile.Accessible) { 'readable' } else { $pwdFile.ErrorCode }))

		if (-not $pem.Accessible -and -not $pfx.Accessible) {
			# HEAD responses carry no error body, so ask again with GET for the exact S3 error code.
			$detail = Get-CertKitPublicCertificate @probe -StorageKey "$base.pem" -LogFilePath $LogPath -MaxAttempts 1
			$reason = if ($detail.ErrorCode) { $detail.ErrorCode } else { $pem.ErrorCode }
			switch ($reason) {
				'NoSuchKey' { $errors.Add("'$base.pem/.pfx' does not exist in bucket '$($Entry.Bucket)' - check the certificate path.") }
				'InvalidAccessKeyId' { $errors.Add("CertKit does not recognise the stored access key for '$($Entry.Bucket)' - re-run -SetupSecrets -Bucket $($Entry.Bucket).") }
				default { $errors.Add("The stored keys cannot read '$base' in bucket '$($Entry.Bucket)' ($reason) - they may belong to another collection.") }
			}
		}
		elseif ($pem.Accessible -and -not $pwdFile.Accessible) {
			$recommendAuditOnly = $true
		}
		elseif ($pwdFile.Accessible -and $pfx.Accessible) {
			$recommendAuditOnly = $false
		}

		if ($pem.Accessible) {
			$pub = Get-CertKitPublicCertificate @probe -StorageKey "$base.pem" -LogFilePath $LogPath -MaxAttempts 1
			if ($pub.Success) {
				$expected = $pub
				Write-Information "  Certificate in CertKit: $($pub.Subject), thumbprint $($pub.Thumbprint), expires $($pub.NotAfter)"
				if ($pub.NotAfter -lt (Get-Date)) { $warnings.Add("The certificate in CertKit is expired ($($pub.NotAfter)).") }
			}
		}
	}

	if ($null -ne $recommendAuditOnly -and $Entry.AuditOnly -ne $recommendAuditOnly) {
		if ($recommendAuditOnly) {
			$warnings.Add("The PFX password is not readable with these keys (Keystore/agent collection) - the script cannot deploy this certificate; AuditOnly should be true.")
		}
		else {
			$warnings.Add("The PFX and password are readable, so the script could deploy this certificate - AuditOnly is only needed if something else (e.g. the CertKit agent) installs it.")
		}
	}

	# --- Servers and CheckNames: DNS and the certificate each port presents today ---
	$ports = if (@($Entry.Ports).Count -gt 0) { @($Entry.Ports) } else { @(443, 3389) }
	$places = @(
		foreach ($server in $Entry.Servers) { [PSCustomObject]@{ Name = $server; Ports = $ports; Label = 'Server' } }
		foreach ($item in @($Entry.CheckNames | Where-Object { $_ })) {
			$hostName, $hostPort = $item -split ':'
			[PSCustomObject]@{ Name = $hostName; Ports = @($(if ($hostPort) { [int]$hostPort } else { 443 })); Label = 'CheckNames entry' }
		}
	)
	$rows = foreach ($place in $places) {
		$server = $place.Name
		try {
			$addresses = [System.Net.Dns]::GetHostAddresses($server) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 2
		}
		catch {
			$errors.Add("$($place.Label) '$server' does not resolve in DNS - check the name.")
			[PSCustomObject]@{ Server = $server; Port = ''; Address = 'DNS lookup failed'; Status = 'Unresolved'; Presented = '' }
			continue
		}
		foreach ($port in $place.Ports) {
			$check = Test-CertificateCompliance -ComputerName $server -Port $port -ExpectedThumbprint $(if ($expected) { $expected.Thumbprint } else { '-' }) -MaxAttempts 1
			$status = if ($check.Status -eq 'Unreachable') { 'Unreachable' } elseif (-not $expected) { 'Presents cert' } else { $check.Status }
			if ($check.Status -eq 'Unreachable') { $warnings.Add("$server`:$port is not reachable over TLS ($($check.Message)).") }
			[PSCustomObject]@{
				Server    = $server
				Port      = $port
				Address   = ($addresses.IPAddressToString -join ', ')
				Status    = $status
				Presented = if ($check.ActualThumbprint) { "$($check.ActualThumbprint) (expires $($check.CertificateExpiry))" } else { '' }
			}
		}
	}
	Write-Information ($rows | Format-Table -AutoSize | Out-String).TrimEnd()

	# --- Overlap with other deployments that also bind RDP/IIS on the same server ---
	foreach ($w in @(Test-DeploymentOverlap -Entry $Entry -OtherDeployments $OtherDeployments)) { $warnings.Add($w) }

	[PSCustomObject]@{
		Errors             = $errors.ToArray()
		Warnings           = $warnings.ToArray()
		RecommendAuditOnly = $recommendAuditOnly
	}
}

function Backup-CertDeployConfig {
	# Copies the config to <name>.bak_<timestamp> and keeps the 10 most recent backups.
	param([Parameter(Mandatory)][string]$Path)
	if (-not (Test-Path -Path $Path)) { return $null }
	$backup = "$Path.bak_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
	Copy-Item -Path $Path -Destination $backup -Force
	Get-ChildItem -Path "$Path.bak_*" | Sort-Object -Property Name -Descending | Select-Object -Skip 10 | Remove-Item -Force -ErrorAction SilentlyContinue
	$backup
}

function Save-CertDeployConfigEntry {
	<#
    .SYNOPSIS
        Adds/replaces (or removes) one deployment in the config file, keeping Defaults, every other
        deployment and any extra fields. Backs up the file first, then re-validates the result with
        Get-CertDeployConfig and restores the backup if validation fails.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][string]$Path,
		[Parameter(Mandatory)][string]$Name,
		# Ordered dictionary of the entry's fields; $null removes the deployment.
		[System.Collections.IDictionary]$Entry
	)

	$raw = if (Test-Path -Path $Path) { Get-Content -Path $Path -Raw | ConvertFrom-Json } else { $null }
	$defaults = Get-ConfigValue $raw 'Defaults' $NEW_CONFIG_DEFAULTS
	$list = New-Object System.Collections.Generic.List[object]
	$replaced = $false
	foreach ($existing in @(Get-ConfigValue $raw 'Deployments' @())) {
		if ((Get-ConfigValue $existing 'Name' '') -eq $Name) {
			if ($Entry) { $list.Add($Entry) }
			$replaced = $true
		}
		else {
			$list.Add($existing)
		}
	}
	if (-not $replaced -and $Entry) { $list.Add($Entry) }

	$backup = Backup-CertDeployConfig -Path $Path
	[ordered]@{ Defaults = $defaults; Deployments = $list.ToArray() } | ConvertTo-Json -Depth 6 | Set-Content -Path $Path -Encoding UTF8

	try {
		Get-CertDeployConfig -Path $Path | Out-Null
	}
	catch {
		if ($backup) { Copy-Item -Path $backup -Destination $Path -Force } else { Remove-Item -Path $Path -Force }
		throw "The updated config did not validate, so it was not saved: $_"
	}
	$backup
}

function Invoke-DeploymentBuilder {
	<#
    .SYNOPSIS
        Creates or updates one deployment in the config. Prompts (wizard) for anything not
        supplied; saves without prompting when everything needed was given on the command line.
    #>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)][string]$ConfigPath,
		[Parameter(Mandatory)][string]$SecretsPath,
		[string]$Name,
		[hashtable]$Given = @{},
		[switch]$ForceSave
	)

	$interactive = [Environment]::UserInteractive
	$existingAll = if (Test-Path -Path $ConfigPath) { @(Get-CertDeployConfig -Path $ConfigPath) } else { @() }

	if ([string]::IsNullOrWhiteSpace($Name)) {
		if (-not $interactive) { throw "-SetDeployment needs -Deployment <name> when run non-interactively." }
		if ($existingAll.Count) { Write-Information "Existing deployments: $(($existingAll.Name) -join ', ')" }
		$Name = Read-DefaultValue -Prompt "Deployment name (existing name = edit)" -Default ''
		if ([string]::IsNullOrWhiteSpace($Name)) { throw "A deployment name is required." }
	}

	$current = $existingAll | Where-Object Name -eq $Name | Select-Object -First 1
	if ($current -and $current.Source -eq 'LocalPfx') { throw "Deployment '$Name' has Source LocalPfx. -SetDeployment only handles CertKit: edit LocalPfx deployments in the config file." }
	$store = Read-CertKitSecretStore -Path $SecretsPath
	$isNew = -not $current
	$fieldsGiven = $Given.Count -gt 0
	$requiredGiven = $Given.ContainsKey('Bucket') -and $Given.ContainsKey('StorageKey') -and $Given.ContainsKey('Servers')
	$useWizard = $interactive -and (($isNew -and -not $requiredGiven) -or (-not $isNew -and -not $fieldsGiven))

	# Start from the existing entry (keeping unknown fields), then apply what was given.
	$rawCurrent = $null
	if (-not $isNew) {
		$rawCurrent = (Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json).Deployments | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
	}
	$entry = [PSCustomObject]@{
		Name           = $Name
		Enabled        = if ($Given.ContainsKey('Enabled')) { $Given.Enabled } elseif ($current) { $current.Enabled } else { $true }
		AuditOnly      = if ($Given.ContainsKey('AuditOnly')) { $Given.AuditOnly } elseif ($current) { $current.AuditOnly } else { $false }
		Bucket         = if ($Given.ContainsKey('Bucket')) { $Given.Bucket } elseif ($current) { $current.Bucket } else { '' }
		StorageKey     = if ($Given.ContainsKey('StorageKey')) { $Given.StorageKey } elseif ($current) { $current.StorageKey } else { '' }
		Servers        = if ($Given.ContainsKey('Servers')) { @($Given.Servers) } elseif ($current) { @($current.Servers) } else { @() }
		Ports          = if ($Given.ContainsKey('Ports')) { @($Given.Ports) } elseif ($current) { @($current.Ports) } else { @() }
		UpdateRdp      = if ($Given.ContainsKey('UpdateRdp')) { $Given.UpdateRdp } elseif ($current) { $current.UpdateRdp } else { $true }
		UpdateIisPorts = if ($Given.ContainsKey('UpdateIisPorts')) { $Given.UpdateIisPorts } elseif ($current) { $current.UpdateIisPorts } else { $true }
	}

	if (-not $useWizard) {
		$missing = @('Bucket', 'StorageKey') | Where-Object { [string]::IsNullOrWhiteSpace($entry.$_) }
		if (@($entry.Servers).Count -eq 0) { $missing += 'Servers' }
		if ($missing) { throw "Missing $($missing -join ', ') for deployment '$Name' (supply -$($missing -join ', -') or run interactively for the wizard)." }
	}
	else {
		Write-Information ""
		Write-Information "=== $(if ($isNew) { 'New' } else { 'Edit' }) deployment '$Name' - press Enter to keep the value in [brackets] ==="

		# Bucket
		$stored = @($store.Keys | Where-Object { $_ -ne '*' } | Sort-Object)
		if ($stored.Count) { for ($i = 0; $i -lt $stored.Count; $i++) { Write-Information "  $($i + 1)) $($stored[$i])" } }
		$answer = Read-DefaultValue -Prompt "CertKit bucket (number or name)" -Default $entry.Bucket
		$entry.Bucket = if ($answer -match '^\d+$' -and [int]$answer -ge 1 -and [int]$answer -le $stored.Count) { $stored[[int]$answer - 1] } else { $answer }
		if (-not $store.ContainsKey($entry.Bucket)) {
			if (Read-YesNo -Prompt "No keys are stored for '$($entry.Bucket)'. Enter them now?" -Default $true) {
				$entry.Bucket = Set-CertKitBucketSecret -Path $SecretsPath -BucketName $entry.Bucket -KnownBuckets @($existingAll.Bucket | Where-Object { $_ })
				$store = Read-CertKitSecretStore -Path $SecretsPath
			}
		}

		# Certificate - pick from the bucket listing when possible
		$keys = if ($store.ContainsKey($entry.Bucket)) { Get-CertKitBucketSecret -Store $store -BucketName $entry.Bucket } else { $null }
		$certs = @()
		if ($keys) {
			try {
				$certs = @(Get-CertKitBucketCertificate -BucketName $entry.Bucket -AccessKey $keys.AccessKey -SecretKey $keys.SecretKey -Region $DEFAULT_CERTKIT_REGION -EndpointHost $DEFAULT_CERTKIT_ENDPOINT_HOST)
				Write-Information "Certificates in '$($entry.Bucket)':"
				for ($i = 0; $i -lt $certs.Count; $i++) { Write-Information "  $($i + 1)) $($certs[$i].Base)  [$($certs[$i].Files -join ', ')]" }
				if ($certs.Count -eq 0) { Write-Information "  (none found)" }
			}
			catch {
				Write-Warning "Could not list the bucket ($_). Listing is disabled on Keystore collections - type the certificate path instead (see the Certificate Explorer)."
			}
		}
		$answer = Read-DefaultValue -Prompt "Certificate (number, or path like certificate-abcd/name.ec.pfx)" -Default $entry.StorageKey
		$entry.StorageKey = if ($answer -match '^\d+$' -and [int]$answer -ge 1 -and [int]$answer -le $certs.Count) { $certs[[int]$answer - 1].StorageKey } else { $answer }
		if ($entry.StorageKey -and $entry.StorageKey -notmatch '\.(pfx|pem)$') { $entry.StorageKey = "$($entry.StorageKey).pfx" }
		$entry.StorageKey = $entry.StorageKey -replace '\.pem$', '.pfx'

		# Servers / ports
		$entry.Servers = Split-ListValue (Read-DefaultValue -Prompt "Servers (comma-separated)" -Default (@($entry.Servers) -join ', '))
		$portText = Read-DefaultValue -Prompt "Ports to check (comma-separated; blank = AD SPN / 443,3389)" -Default (@($entry.Ports) -join ', ')
		$entry.Ports = @(Split-ListValue $portText | ForEach-Object { [int]$_ })
	}

	# --- Validate (also detects whether AuditOnly is needed) ---
	Write-Information ""
	Write-Information "Validating deployment '$Name'..."
	$others = @($existingAll | Where-Object Name -ne $Name)
	$check = Test-DeploymentCandidate -Entry $entry -SecretStore $store -OtherDeployments $others

	if ($useWizard) {
		$auditDefault = if ($null -ne $check.RecommendAuditOnly -and $isNew) { $check.RecommendAuditOnly } else { [bool]$entry.AuditOnly }
		if ($check.RecommendAuditOnly) { Write-Information "Detected: the PFX password is not readable (Keystore/agent collection) - AuditOnly recommended." }
		$entry.AuditOnly = Read-YesNo -Prompt "AuditOnly (only check servers, never deploy)?" -Default $auditDefault
		if (-not $entry.AuditOnly) {
			$entry.UpdateRdp = Read-YesNo -Prompt "Bind this certificate to RDP on these servers?" -Default ([bool]$entry.UpdateRdp)
			$entry.UpdateIisPorts = Read-YesNo -Prompt "Bind this certificate to every IIS https port (0.0.0.0:<port>)?" -Default ([bool]$entry.UpdateIisPorts)
		}
		$entry.Enabled = Read-YesNo -Prompt "Enabled?" -Default ([bool]$entry.Enabled)
		# Re-check overlap with the final flags.
		$check = [PSCustomObject]@{
			Errors             = $check.Errors
			Warnings           = @($check.Warnings | Where-Object { $_ -notmatch 'UpdateRdp|UpdateIisPorts|AuditOnly' }) + @((Test-DeploymentOverlap -Entry $entry -OtherDeployments $others))
			RecommendAuditOnly = $check.RecommendAuditOnly
		}
	}
	elseif (-not $Given.ContainsKey('AuditOnly') -and $isNew -and $null -ne $check.RecommendAuditOnly) {
		$entry.AuditOnly = $check.RecommendAuditOnly
		Write-Information "AuditOnly not specified - set to $($entry.AuditOnly) based on what the stored keys can read."
		$check = [PSCustomObject]@{ Errors = $check.Errors; Warnings = @($check.Warnings | Where-Object { $_ -notmatch 'AuditOnly' }); RecommendAuditOnly = $check.RecommendAuditOnly }
	}

	foreach ($w in $check.Warnings) { Write-Warning $w }
	foreach ($e in $check.Errors) { Write-Warning "ERROR: $e" }

	# --- Build the JSON entry (keep any extra fields from the existing entry) ---
	$json = [ordered]@{
		Name       = $entry.Name
		Enabled    = [bool]$entry.Enabled
		AuditOnly  = [bool]$entry.AuditOnly
		Bucket     = $entry.Bucket
		StorageKey = $entry.StorageKey
		Servers    = [string[]]@($entry.Servers)
	}
	if (@($entry.Ports).Count) { $json.Ports = [int[]]@($entry.Ports) }
	if (-not $entry.AuditOnly) {
		$json.UpdateRdp = [bool]$entry.UpdateRdp
		$json.UpdateIisPorts = [bool]$entry.UpdateIisPorts
	}
	if ($rawCurrent) {
		foreach ($prop in $rawCurrent.PSObject.Properties) {
			if (-not $json.Contains($prop.Name) -and $prop.Name -notin 'Ports', 'UpdateRdp', 'UpdateIisPorts') { $json[$prop.Name] = $prop.Value }
		}
	}

	Write-Information ""
	Write-Information "Deployment entry:"
	Write-Information ($json | ConvertTo-Json -Depth 4)

	if ($check.Errors.Count -gt 0 -and -not $ForceSave) {
		if ($useWizard) {
			if (-not (Read-YesNo -Prompt "There are errors above. Save anyway?" -Default $false)) { throw "Not saved." }
		}
		else {
			throw "Not saved because of the errors above (use -Force to save anyway)."
		}
	}
	elseif ($useWizard -and -not (Read-YesNo -Prompt "Save to $ConfigPath?" -Default $true)) {
		throw "Not saved."
	}

	$backup = Save-CertDeployConfigEntry -Path $ConfigPath -Name $Name -Entry $json
	Write-Information "Saved deployment '$Name' to $ConfigPath$(if ($backup) { " (previous version: $backup)" })."
}

function Test-DeploymentOverlap {
	# Warnings for servers shared with other deployments where both would bind RDP / IIS.
	param([PSCustomObject]$Entry, [PSCustomObject[]]$OtherDeployments = @())
	if ($Entry.AuditOnly) { return }
	foreach ($other in $OtherDeployments | Where-Object { -not $_.AuditOnly -and $_.Enabled }) {
		foreach ($shared in @($Entry.Servers | Where-Object { @($other.Servers) -contains $_ })) {
			if ($Entry.UpdateRdp -and $other.UpdateRdp) { "'$shared' is also in deployment '$($other.Name)' and both set UpdateRdp - they would keep replacing each other's RDP certificate. Set UpdateRdp false on one." }
			if ($Entry.UpdateIisPorts -and $other.UpdateIisPorts) { "'$shared' is also in deployment '$($other.Name)' and both set UpdateIisPorts - they would keep replacing each other's IIS binding. Set UpdateIisPorts false on one." }
		}
	}
}

#endregion


# ============================================================
# MAIN
# ============================================================

if ($MyInvocation.InvocationName -ne '.') {

	# --- Deployment builder modes (edit CertDeploy.config.json, no deployment) ---
	if ($ListDeployments) {
		try {
			if (-not (Test-Path -Path $ConfigPath)) { throw "Config file not found: $ConfigPath (create one with -SetDeployment)." }
			$configured = @(Get-CertDeployConfig -Path $ConfigPath)
			$listing = $configured |
				Select-Object Name, Enabled, AuditOnly, Source, Bucket, StorageKey, LocalPfx,
				@{ n = 'Servers'; e = { $_.Servers -join ', ' } }, @{ n = 'Ports'; e = { if ($_.Ports.Count) { $_.Ports -join ',' } else { 'auto' } } },
				@{ n = 'CheckNames'; e = { $_.CheckNames -join ', ' } }, UpdateRdp, UpdateIisPorts |
				Format-List | Out-String
			Write-Information $listing.TrimEnd()
			exit 0
		}
		catch {
			Write-Error "$_" -ErrorAction Continue
			exit 1
		}
	}

	if ($RemoveDeployment) {
		try {
			if (@($Deployment).Count -ne 1) { throw "-RemoveDeployment needs exactly one -Deployment <name>." }
			$name = @($Deployment)[0]
			if (-not (Test-Path -Path $ConfigPath) -or -not (@(Get-CertDeployConfig -Path $ConfigPath).Name -contains $name)) { throw "Deployment '$name' is not in $ConfigPath." }
			$backup = Save-CertDeployConfigEntry -Path $ConfigPath -Name $name -Entry $null
			Write-Information "Removed deployment '$name' from $ConfigPath (previous version: $backup)."
			exit 0
		}
		catch {
			Write-Error "$_" -ErrorAction Continue
			exit 1
		}
	}

	if ($SetDeployment) {
		try {
			if (@($Deployment).Count -gt 1) { throw "-SetDeployment works on one deployment at a time." }
			$given = @{}
			if ($PSBoundParameters.ContainsKey('Bucket')) { $given.Bucket = $Bucket }
			if ($PSBoundParameters.ContainsKey('StorageKey')) { $given.StorageKey = $StorageKey }
			if ($PSBoundParameters.ContainsKey('Servers')) { $given.Servers = @($Servers | ForEach-Object { Split-ListValue $_ }) }
			if ($PSBoundParameters.ContainsKey('Ports')) { $given.Ports = $Ports }
			if ($null -ne $DeploymentAuditOnly) { $given.AuditOnly = [bool]$DeploymentAuditOnly }
			if ($null -ne $DeploymentEnabled) { $given.Enabled = [bool]$DeploymentEnabled }
			if ($null -ne $UpdateRdp) { $given.UpdateRdp = [bool]$UpdateRdp }
			if ($null -ne $UpdateIisPorts) { $given.UpdateIisPorts = [bool]$UpdateIisPorts }
			Invoke-DeploymentBuilder -ConfigPath $ConfigPath -SecretsPath $SecretsPath -Name (@($Deployment)[0]) -Given $given -ForceSave:$Force
			exit 0
		}
		catch {
			Write-Error "$_" -ErrorAction Continue
			exit 1
		}
	}

	if ($RemoveLeftovers) {
		try {
			$targets = @(Get-CertDeployConfig -Path $ConfigPath | Where-Object { $_.Enabled -and -not $_.AuditOnly -and (-not $Deployment -or $Deployment -contains $_.Name) })
			if ($targets.Count -eq 0) { throw "No enabled deployments selected in $ConfigPath." }
			exit $(if (Remove-StagingFolder -ServerList @($targets.Servers | Sort-Object -Unique) -LogFilePath $LogPath) { 0 } else { 1 })
		}
		catch {
			Write-CertDeployLog -Level Error -Message "$_" -LogFilePath $LogPath
			exit 1
		}
	}

	if ($TestDeployment) {
		# Health check of existing entries: same checks as -SetDeployment, nothing is changed.
		try {
			if (-not (Test-Path -Path $ConfigPath)) { throw "Config file not found: $ConfigPath (create one with -SetDeployment)." }
			$all = @(Get-CertDeployConfig -Path $ConfigPath)
			Write-Information "Config file $ConfigPath is valid ($($all.Count) deployment(s))."
			$targets = if ($Deployment) { @($all | Where-Object { $Deployment -contains $_.Name }) } else { $all }
			$store = if (@($targets | Where-Object Source -eq 'CertKit').Count) { Read-CertKitSecretStore -Path $SecretsPath } else { @{} }
			foreach ($unknown in ($Deployment | Where-Object { @($all.Name) -notcontains $_ })) {
				Write-Warning "Deployment '$unknown' is not in the config.$(Format-DidYouMean -Name $unknown -Candidates @($all.Name))"
			}
			$summary = foreach ($dep in $targets) {
				Write-Information ""
				Write-Information "=== Testing deployment '$($dep.Name)'$(if (-not $dep.Enabled) { ' (disabled)' }) - $(if ($dep.Source -eq 'LocalPfx') { $dep.LocalPfx } else { "$($dep.Bucket)/$($dep.StorageKey)" }) ==="
				$result = Test-DeploymentCandidate -Entry $dep -SecretStore $store -OtherDeployments @($all | Where-Object Name -ne $dep.Name) -DefaultRegion $dep.Region -DefaultEndpointHost $dep.EndpointHost
				foreach ($w in $result.Warnings) { Write-Warning $w }
				foreach ($e in $result.Errors) { Write-Warning "ERROR: $e" }
				[PSCustomObject]@{
					Deployment = $dep.Name
					Enabled    = $dep.Enabled
					AuditOnly  = $dep.AuditOnly
					Errors     = @($result.Errors).Count
					Warnings   = @($result.Warnings).Count
					Result     = if (@($result.Errors).Count) { 'FAIL' } elseif (@($result.Warnings).Count) { 'OK with warnings' } else { 'OK' }
				}
			}
			Write-Information ""
			Write-Information ((@($summary) | Format-Table -AutoSize | Out-String).TrimEnd())
			exit $(if (@($summary | Where-Object Errors -gt 0).Count) { 1 } else { 0 })
		}
		catch {
			Write-Error "$_" -ErrorAction Continue
			exit 1
		}
	}

	# --- Secrets management modes (no deployment) ---
	if ($ListSecrets) {
		try {
			$store = Read-CertKitSecretStore -Path $SecretsPath
			if ($store.Count -eq 0) {
				Write-Information "No CertKit keys stored in $SecretsPath."
			}
			else {
				Write-Information "CertKit keys stored in $SecretsPath :"
				$store.Keys | Sort-Object | ForEach-Object {
					$label = if ($_ -eq '*') { '* (legacy fallback for any bucket)' } else { $_ }
					Write-Information ("  {0,-40} access key {1}" -f $label, $store[$_].UserName)
				}
				# Each CertKit collection has its own keys - the same access key under two buckets
				# almost always means one bucket was set up with another collection's keys.
				foreach ($shared in ($store.Keys | Group-Object -Property { $store[$_].UserName } | Where-Object Count -gt 1)) {
					Write-Warning "Buckets $(($shared.Group | Sort-Object) -join ', ') share access key $($shared.Name) - each CertKit collection has its own keys, so one of these is probably wrong."
				}
			}
			if (Test-Path -Path $ConfigPath) {
				$configured = @(Get-CertDeployConfig -Path $ConfigPath | Where-Object Source -eq 'CertKit')
				foreach ($dep in $configured) {
					if ($store.ContainsKey($dep.Bucket)) { continue }
					$didYouMean = Format-DidYouMean -Name $dep.Bucket -Candidates @($store.Keys)
					if ($store.ContainsKey('*')) {
						Write-Warning "Deployment '$($dep.Name)' uses bucket '$($dep.Bucket)', which has no keys of its own - the legacy fallback keys would be used.$didYouMean"
					}
					else {
						Write-Warning "Deployment '$($dep.Name)' uses bucket '$($dep.Bucket)', which has no stored keys.$didYouMean"
					}
				}
				$usedBuckets = @($configured.Bucket)
				foreach ($unused in ($store.Keys | Where-Object { $_ -ne '*' -and $usedBuckets -notcontains $_ })) {
					$similar = @(Find-SimilarName -Name $unused -Candidates $usedBuckets)
					if ($similar.Count) {
						Write-Warning "Stored bucket '$unused' is not used by any deployment, but the config uses $(($similar | ForEach-Object { "'$_'" }) -join ', ') - one of the two names is probably a typo (0/O, 1/l/I look alike)."
					}
					else {
						Write-Information "  (bucket '$unused' is not used by any deployment in the config)"
					}
				}
			}
			exit 0
		}
		catch {
			Write-Error "$_" -ErrorAction Continue
			exit 1
		}
	}

	if ($RemoveSecret) {
		try {
			if ([string]::IsNullOrWhiteSpace($Bucket)) { throw "-RemoveSecret requires -Bucket <name>." }
			$store = Read-CertKitSecretStore -Path $SecretsPath
			if (-not $store.ContainsKey($Bucket)) { throw "No keys stored for bucket '$Bucket'." }
			$store.Remove($Bucket)
			Save-CertKitSecretStore -Path $SecretsPath -Store $store
			Write-Information "Removed CertKit keys for bucket '$Bucket' from $SecretsPath."
			exit 0
		}
		catch {
			Write-Error "Failed to remove CertKit secret: $_" -ErrorAction Continue
			exit 1
		}
	}

	if ($SetupSecrets) {
		try {
			$configured = if (Test-Path -Path $ConfigPath) { @(Get-CertDeployConfig -Path $ConfigPath | Where-Object Source -eq 'CertKit') } else { @() }
			$buckets = @($configured.Bucket | Select-Object -Unique)
			$targetBucket = $Bucket
			if ([string]::IsNullOrWhiteSpace($targetBucket)) {
				for ($i = 0; $i -lt $buckets.Count; $i++) { Write-Information "  $($i + 1)) $($buckets[$i])" }
				$targetBucket = Read-Host -Prompt "CertKit bucket (number from the config list, or a name like certkit-bckt)"
				if ($targetBucket -match '^\d+$' -and [int]$targetBucket -ge 1 -and [int]$targetBucket -le $buckets.Count) { $targetBucket = $buckets[[int]$targetBucket - 1] }
			}
			if ([string]::IsNullOrWhiteSpace($targetBucket)) { throw "A bucket name is required." }
			$targetBucket = $targetBucket.Trim()
			$sameBucket = @($configured | Where-Object Bucket -eq $targetBucket.ToLowerInvariant())
			$first = $sameBucket | Select-Object -First 1
			$savedAs = Set-CertKitBucketSecret -Path $SecretsPath -BucketName $targetBucket -KnownBuckets $buckets -KnownStorageKeys @($sameBucket.StorageKey) `
				-Region $(if ($first) { $first.Region } else { $DEFAULT_CERTKIT_REGION }) -EndpointHost $(if ($first) { $first.EndpointHost } else { $DEFAULT_CERTKIT_ENDPOINT_HOST })
			Write-Information "CertKit keys for bucket '$savedAs' saved to $SecretsPath (encrypted for $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) on $env:COMPUTERNAME)."
			exit 0
		}
		catch {
			Write-Error "Failed to save CertKit secrets: $_" -ErrorAction Continue
			exit 1
		}
	}

	# --- Deployment / audit run ---
	Write-CertDeployLog -Level Info -Message "Log file: $LogPath" -LogFilePath $LogPath
	Write-CertDeployLog -Level Info -Message "Run mode: $(if ($AuditOnly) { 'Audit-Only' } elseif ($Force) { 'Deployment (Forced)' } else { 'Deployment' })" -LogFilePath $LogPath

	if (-not (Test-Path -Path $ConfigPath)) {
		New-CertDeployConfigTemplate -Path $ConfigPath
		Write-CertDeployLog -Level Warning -Message "Config file not found - a template was written to $ConfigPath. Review it, run -SetupSecrets -Bucket <bucket> for each bucket, then run the script again." -LogFilePath $LogPath
		exit 1
	}

	try {
		$allDeployments = Get-CertDeployConfig -Path $ConfigPath
	}
	catch {
		Write-CertDeployLog -Level Error -Message "$_" -LogFilePath $LogPath
		exit 1
	}

	$selected = @($allDeployments | Where-Object Enabled)
	if ($Deployment) {
		foreach ($unknown in ($Deployment | Where-Object { @($allDeployments.Name) -notcontains $_ })) {
			Write-CertDeployLog -Level Warning -Message "Deployment '$unknown' is not in $ConfigPath - ignored." -LogFilePath $LogPath
		}
		$selected = @($allDeployments | Where-Object { $Deployment -contains $_.Name })
	}
	if ($selected.Count -eq 0) {
		Write-CertDeployLog -Level Error -Message "No deployments selected (check -Deployment and the Enabled flags in $ConfigPath)." -LogFilePath $LogPath
		exit 1
	}

	# The key file is only opened when a CertKit deployment runs: an account that only handles
	# LocalPfx deployments cannot decrypt it and does not need it. When it cannot be read, the CertKit
	# deployments fail below ("No CertKit keys stored") and the LocalPfx ones still run.
	$preflightFailed = $false
	$secretStore = @{}
	if (@($selected | Where-Object Source -eq 'CertKit').Count) {
		try { $secretStore = Read-CertKitSecretStore -Path $SecretsPath }
		catch {
			Write-CertDeployLog -Level Error -Message "$_" -LogFilePath $LogPath
			$preflightFailed = $true
		}
	}

	$allRecords = [System.Collections.Generic.List[object]]::new()
	$auditFailed = $false

	foreach ($dep in $selected) {
		Write-CertDeployLog -Level Info -Message "==================== Deployment '$($dep.Name)' ($(if ($dep.Source -eq 'LocalPfx') { $dep.LocalPfx } else { "$($dep.Bucket)/$($dep.StorageKey)" })) ====================" -LogFilePath $LogPath

		if ($dep.Source -eq 'LocalPfx') {
			$local = Get-LocalPfxCertificate -Path $dep.LocalPfx -PasswordFile $dep.PasswordFile -LogFilePath $LogPath
			if (-not $local.Result.Success) {
				$preflightFailed = $true
				continue
			}
			$certResult = $local.Result
			$pfxPassword = $local.Password
			$local = $null
		}
		else {
			$keys = Get-CertKitBucketSecret -Store $secretStore -BucketName $dep.Bucket
			if (-not $keys) {
				$didYouMean = Format-DidYouMean -Name $dep.Bucket -Candidates @($secretStore.Keys)
				Write-CertDeployLog -Level Error -Message "[$($dep.Name)] No CertKit keys stored for bucket '$($dep.Bucket)'.$didYouMean Otherwise run: -SetupSecrets -Bucket $($dep.Bucket)" -LogFilePath $LogPath
				$preflightFailed = $true
				continue
			}
			if ($keys.Source -eq 'Fallback') {
				Write-CertDeployLog -Level Warning -Message "[$($dep.Name)] Bucket '$($dep.Bucket)' has no keys of its own - using the legacy fallback keys (access key $($keys.AccessKey)). If these belong to another collection, CertKit will return AccessDenied. Run: -SetupSecrets -Bucket $($dep.Bucket)" -LogFilePath $LogPath
			}
			else {
				Write-CertDeployLog -Level Verbose -Message "[$($dep.Name)] Using stored keys for bucket '$($dep.Bucket)' (access key $($keys.AccessKey))." -LogFilePath $LogPath
			}

			$storage = @{
				BucketName        = $dep.Bucket
				AccessKey         = $keys.AccessKey
				SecretKey         = $keys.SecretKey
				Region            = $dep.Region
				EndpointHost      = $dep.EndpointHost
				LogFilePath       = $LogPath
				MaxAttempts       = $MaxRetries
				RetryDelaySeconds = $RetryDelaySeconds
			}

			$probe = @{ BucketName = $dep.Bucket; AccessKey = $keys.AccessKey; SecretKey = $keys.SecretKey; Region = $dep.Region; EndpointHost = $dep.EndpointHost }
			$pfxPassword = $null

			if ($dep.AuditOnly) {
				# --- Audit-only deployment: the certificate is installed by something else (e.g. the
				# CertKit agent). Validate the settings and stored keys, learn the expected certificate
				# from the public PEM, and audit - never deploy. ---
				Write-CertDeployLog -Level Info -Message "[$($dep.Name)] Audit-only deployment: $($dep.Servers.Count) server(s) [$($dep.Servers -join ', ')], ports $(if ($dep.Ports.Count) { $dep.Ports -join ',' } else { 'AD SPN / default 443,3389' }), certificate $($dep.PemStorageKey)." -LogFilePath $LogPath

				$pub = Get-CertKitPublicCertificate @storage -StorageKey $dep.PemStorageKey
				if (-not $pub.Success) {
					$hint = switch -Wildcard ($pub.ErrorCode) {
						'InvalidAccessKeyId' { "CertKit does not recognise access key $($keys.AccessKey) - the keys were revoked or mistyped. Re-run -SetupSecrets -Bucket $($dep.Bucket)." }
						'SignatureDoesNotMatch' { "the secret key does not match access key $($keys.AccessKey) - re-run -SetupSecrets -Bucket $($dep.Bucket)." }
						'AccessDenied' { "the stored keys are valid but may not read this bucket - they probably belong to a different CertKit collection. Copy the keys from this collection's Certificate Explorer and re-run -SetupSecrets -Bucket $($dep.Bucket)." }
						'NoSuchKey' { "'$($dep.PemStorageKey)' does not exist - check the certificate folder/name in the Certificate Explorer and set StorageKey or PemStorageKey." }
						'NoSuchBucket' { "bucket '$($dep.Bucket)' does not exist - check the Bucket name in the config." }
						'NotAPemCertificate' { "'$($dep.PemStorageKey)' is not a PEM certificate - set PemStorageKey to the .pem file." }
						default { "HTTP $($pub.StatusCode) $($pub.ErrorCode)" }
					}
					Write-CertDeployLog -Level Error -Message "[$($dep.Name)] Could not retrieve the public certificate with the stored keys: $hint" -LogFilePath $LogPath
					$preflightFailed = $true
					continue
				}
				Write-CertDeployLog -Level Info -Message "[$($dep.Name)] Stored keys can read bucket '$($dep.Bucket)'. Expected certificate: $($pub.Subject), thumbprint $($pub.Thumbprint), expires $($pub.NotAfter)." -LogFilePath $LogPath
				if ($pub.NotAfter -lt (Get-Date)) {
					Write-CertDeployLog -Level Error -Message "[$($dep.Name)] The certificate in CertKit is already expired ($($pub.NotAfter)) - renew it in CertKit." -LogFilePath $LogPath
					$preflightFailed = $true
				}

				# Informational: can these keys read the private-key material? (Normally not when the
				# collection uses a CertKit Keystore / agent delivery.)
				foreach ($objectKey in @($dep.StorageKey, $dep.PasswordStorageKey) | Where-Object { $_ -and $_ -ne $dep.PemStorageKey } | Select-Object -Unique) {
					$access = Test-CertKitObjectAccess @probe -StorageKey $objectKey
					$state = if ($access.Accessible) { "readable" } else { "not readable ($($access.ErrorCode))" }
					Write-CertDeployLog -Level Info -Message "[$($dep.Name)] $objectKey is $state with the stored keys." -LogFilePath $LogPath
				}

				if ($Force) {
					Write-CertDeployLog -Level Info -Message "[$($dep.Name)] -Force ignored - this deployment is AuditOnly in the config." -LogFilePath $LogPath
				}
				$certResult = [PSCustomObject]@{ Thumbprint = $pub.Thumbprint }
			}
			else {
				$pfxPassword = Get-CertKitSecret @storage -StorageKey $dep.PasswordStorageKey
				if (-not $pfxPassword) {
					# Explain the most common cause: the collection keeps private keys out of the bucket.
					$pemAccess = Test-CertKitObjectAccess @probe -StorageKey ($dep.StorageKey -replace '\.pfx$', '.pem')
					if ($pemAccess.Accessible) {
						Write-CertDeployLog -Level Error -Message "[$($dep.Name)] The stored keys can read the public certificate but not the PFX password - this collection probably uses a CertKit Keystore or agent delivery. If the CertKit agent installs this certificate, set `"AuditOnly`": true for '$($dep.Name)' in $ConfigPath." -LogFilePath $LogPath
					}
					$preflightFailed = $true
					continue
				}

				$certResult = Get-CertKitCertificate @storage -StorageKey $dep.StorageKey -Destination $dep.LocalPfx -PfxPassword $pfxPassword
				if (-not $certResult.Success) {
					$pfxPassword = $null
					$preflightFailed = $true
					continue
				}
			}
		}

		$deployTargets = @()
		$preAudit = $null
		if ($dep.AuditOnly) {
			Write-CertDeployLog -Level Info -Message "[$($dep.Name)] AuditOnly deployment - checking servers only, no changes made." -LogFilePath $LogPath
		}
		elseif ($AuditOnly) {
			Write-CertDeployLog -Level Info -Message "[$($dep.Name)] Audit-only mode requested - skipping deployment." -LogFilePath $LogPath
		}
		elseif ($Force) {
			Write-CertDeployLog -Level Info -Message "[$($dep.Name)] Deploying to all servers (-Force specified)." -LogFilePath $LogPath
			$deployTargets = $dep.Servers
		}
		else {
			# --- Check first, then deploy only where needed. This applies to a newly downloaded
			# certificate too: servers already presenting it (e.g. installed by the CertKit agent)
			# are left alone, so the script acts as a backup rather than redeploying everywhere. ---
			$checkReason = if ($certResult.Changed) { "New certificate downloaded" } else { "No certificate change detected" }
			Write-CertDeployLog -Level Info -Message "[$($dep.Name)] $checkReason - checking which servers still need it..." -LogFilePath $LogPath
			$preAudit = Invoke-ComplianceAudit -ServerList $dep.Servers -ServiceAccounts $dep.ServiceAccounts -Ports $dep.Ports -CheckNames $dep.CheckNames -Deployment $dep.Name `
				-ExpectedThumbprint $certResult.Thumbprint -MaxAttempts $MaxRetries -RetryDelaySeconds $RetryDelaySeconds -LogFilePath $LogPath

			$deployTargets = @($preAudit | Where-Object { $_.Status -eq 'Mismatch' -and -not $_.CheckOnly -and $dep.Servers -contains $_.ComputerName } | Select-Object -ExpandProperty ComputerName -Unique)
			$alreadyDone = @($dep.Servers | Where-Object {
					$server = $_
					$serverChecks = @($preAudit | Where-Object { $_.ComputerName -eq $server -and -not $_.CheckOnly })
					$serverChecks.Count -gt 0 -and -not ($serverChecks | Where-Object { -not $_.Compliant })
				})

			if ($deployTargets.Count -eq 0) {
				Write-CertDeployLog -Level Info -Message "[$($dep.Name)] All reachable servers already present the certificate - skipping deployment." -LogFilePath $LogPath
			}
			else {
				$verb = if ($certResult.Changed) { "Deploying new certificate to" } else { "Drift detected - redeploying to" }
				Write-CertDeployLog -Level Warning -Message "[$($dep.Name)] $verb`: $($deployTargets -join ', ')" -LogFilePath $LogPath
			}
			if ($certResult.Changed -and $alreadyDone.Count -gt 0) {
				Write-CertDeployLog -Level Info -Message "[$($dep.Name)] Already presenting the new certificate (left alone): $($alreadyDone -join ', ')" -LogFilePath $LogPath
			}
		}

		if ($deployTargets.Count -gt 0) {
			$deployCred = Get-DeployCredential -DeployUser $DeployUser -LogFilePath $LogPath
			if (-not $deployCred.Ok) {
				Write-CertDeployLog -Level Error -Message "[$($dep.Name)] No credentials supplied for '$DeployUser' - deployment skipped." -LogFilePath $LogPath
			}
			else {
				$deployResults = Invoke-CertificateDeployment `
					-CertPath $certResult.PfxPath `
					-CertPassword $pfxPassword `
					-ServerList $deployTargets `
					-ServiceAccounts $dep.ServiceAccounts `
					-ExpectedThumbprint $certResult.Thumbprint `
					-HttpSysAppId $dep.HttpSysAppId `
					-LogFilePath $LogPath `
					-Credential $deployCred.Credential `
					-Ports $dep.Ports `
					-UpdateRdp $dep.UpdateRdp `
					-UpdateIisPorts $dep.UpdateIisPorts `
					-Parallel:$Parallel `
					-ThrottleLimit $ThrottleLimit `
					-MaxRetries $MaxRetries `
					-RetryDelaySeconds $RetryDelaySeconds `
					-WhatIf:$WhatIfPreference

				$deployResults | Format-Table -Property ComputerName, Success, RolledBack, ElapsedSeconds, Thumbprint, Message -AutoSize
			}
		}

		$pfxPassword = $null

		# --- Always-on compliance audit for this deployment ---
		try {
			# Reuse the pre-deployment audit when nothing was deployed; re-audit only to verify a deployment.
			if ($null -ne $preAudit -and $deployTargets.Count -eq 0) { $records = $preAudit }
			else {
				$records = Invoke-ComplianceAudit -ServerList $dep.Servers -ServiceAccounts $dep.ServiceAccounts -Ports $dep.Ports -CheckNames $dep.CheckNames -Deployment $dep.Name `
					-ExpectedThumbprint $certResult.Thumbprint -MaxAttempts $MaxRetries -RetryDelaySeconds $RetryDelaySeconds -LogFilePath $LogPath
			}
			foreach ($r in $records) { $allRecords.Add($r) }

			# A server that does not answer, or a wrong certificate on a CheckNames entry, is reported
			# and not repaired. Say so, with the next step.
			$left = @($records | Where-Object { $null -ne $preAudit -and -not $_.Compliant -and ($_.CheckOnly -or $deployTargets -notcontains $_.ComputerName) })
			if ($left.Count) {
				Write-CertDeployLog -Level Warning -Message "[$($dep.Name)] Not repaired by this run: $(($left | ForEach-Object { "$($_.ComputerName):$($_.Port) ($($_.Status))" }) -join ', '). Check that the server and the site are running. To install again on every server: .\DeploySSLCert.ps1 -Deployment $($dep.Name) -Force" -LogFilePath $LogPath
			}
		}
		catch {
			Write-CertDeployLog -Level Error -Message "[$($dep.Name)] Compliance audit failed: $_" -LogFilePath $LogPath
			$auditFailed = $true
		}
	}

	# --- Combined reports across all deployments ---
	$nonCompliantCount = 0
	if ($allRecords.Count -gt 0) {
		try {
			$reportTimestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
			$jsonReportPath = Join-Path -Path $ReportDirectory -ChildPath "ComplianceReport_$reportTimestamp.json"
			$csvReportPath = Join-Path -Path $ReportDirectory -ChildPath "ComplianceReport_$reportTimestamp.csv"

			Export-ComplianceReportJson -Record $allRecords.ToArray() -Path $jsonReportPath
			Export-ComplianceReportCsv -Record $allRecords.ToArray() -Path $csvReportPath

			Write-CertDeployLog -Level Info -Message "JSON compliance report written to: $jsonReportPath" -LogFilePath $LogPath
			Write-CertDeployLog -Level Info -Message "CSV compliance report written to: $csvReportPath" -LogFilePath $LogPath

			Write-ComplianceConsoleSummary -Record $allRecords.ToArray()
		}
		catch {
			Write-CertDeployLog -Level Error -Message "Writing compliance reports failed: $_" -LogFilePath $LogPath
			$auditFailed = $true
		}
		$nonCompliantCount = ($allRecords | Where-Object { -not $_.Compliant }).Count
	}

	$exitCode = if ($auditFailed) { 3 } elseif ($preflightFailed) { 1 } elseif ($nonCompliantCount -gt 0) { 2 } else { 0 }
	Write-CertDeployLog -Level Info -Message "Run complete - exit code $exitCode." -LogFilePath $LogPath
	exit $exitCode
}
