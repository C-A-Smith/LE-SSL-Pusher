# TestHelpers.ps1
# Copyright (c) 2026 Clint Smith
# MIT License. See the LICENSE file. Keep this notice when you share or change this file.

# Shared by the test files. Expects $workDir.

function New-TestPassword { ConvertTo-SecureString ([guid]::NewGuid().ToString('N')) -AsPlainText -Force }

function New-TestPfx {
	param([string]$Path, [securestring]$Password, [string]$Subject = 'CN=demo.test', [datetime]$NotBefore = (Get-Date).AddDays(-10), [datetime]$NotAfter = (Get-Date).AddDays(60))
	$c = New-SelfSignedCertificate -Subject $Subject -CertStoreLocation Cert:\CurrentUser\My -NotBefore $NotBefore -NotAfter $NotAfter -KeyExportPolicy Exportable
	Export-PfxCertificate -Cert $c -FilePath $Path -Password $Password | Out-Null
	Remove-Item -Path "Cert:\CurrentUser\My\$($c.Thumbprint)" -DeleteKey
	$c.Thumbprint
}

function Save-TestPassword { param([string]$Path, [securestring]$Password) New-Object pscredential 'pfx', $Password | Export-Clixml -Path $Path }

function Save-TestConfig {
	param([string]$Name, [object[]]$Entries, [hashtable]$Defaults = @{})
	$p = Join-Path $workDir $Name
	@{ Defaults = $Defaults; Deployments = $Entries } | ConvertTo-Json -Depth 6 | Set-Content -Path $p -Encoding UTF8
	$p
}
