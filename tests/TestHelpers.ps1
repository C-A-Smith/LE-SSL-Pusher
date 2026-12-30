# TestHelpers.ps1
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

# Shared by the test files. Expects $workDir.

function New-TestPassword { ConvertTo-SecureString ([guid]::NewGuid().ToString('N')) -AsPlainText -Force }

function Remove-TestCertificate {
	# New-SelfSignedCertificate also leaves a copy in the Intermediate store. Removes both.
	param([string[]]$Thumbprint)
	foreach ($t in $Thumbprint) {
		if (Test-Path "Cert:\CurrentUser\My\$t") { Remove-Item -Path "Cert:\CurrentUser\My\$t" -DeleteKey }
		if (Test-Path "Cert:\CurrentUser\CA\$t") { Remove-Item -Path "Cert:\CurrentUser\CA\$t" }
	}
}

function New-TestPfx {
	param([string]$Path, [securestring]$Password, [string]$Subject = 'CN=demo.test', [datetime]$NotBefore = (Get-Date).AddDays(-10), [datetime]$NotAfter = (Get-Date).AddDays(60))
	$c = New-SelfSignedCertificate -Subject $Subject -CertStoreLocation Cert:\CurrentUser\My -NotBefore $NotBefore -NotAfter $NotAfter -KeyExportPolicy Exportable
	Export-PfxCertificate -Cert $c -FilePath $Path -Password $Password | Out-Null
	Remove-TestCertificate $c.Thumbprint
	$c.Thumbprint
}

function New-TestChain {
	# Root, intermediate and server certificate (with key), removed from the stores again.
	param([string]$Name = 'chain')
	$id = [guid]::NewGuid().ToString('N').Substring(0, 8)
	$ca = @{ CertStoreLocation = 'Cert:\CurrentUser\My'; KeyExportPolicy = 'Exportable'; KeyUsage = 'CertSign', 'CRLSign' }
	$root = New-SelfSignedCertificate @ca -Subject "CN=Root $Name $id" -TextExtension '2.5.29.19={text}CA=true'
	$mid = New-SelfSignedCertificate @ca -Subject "CN=Intermediate $Name $id" -TextExtension '2.5.29.19={text}CA=true' -Signer $root
	$leaf = New-SelfSignedCertificate -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy Exportable -Subject "CN=$Name.test" -Signer $mid
	$copy = { param($c) New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $c.RawData) }
	$all = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
	$all.Add($leaf) | Out-Null; $all.Add((& $copy $mid)) | Out-Null; $all.Add((& $copy $root)) | Out-Null
	$plain = [guid]::NewGuid().ToString('N')
	$pfxBytes = $all.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $plain)
	$leafBytes = $leaf.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $plain)
	$result = [pscustomobject]@{ Root = (& $copy $root); Intermediate = (& $copy $mid); Leaf = (& $copy $leaf); Pfx = $pfxBytes; LeafPfx = $leafBytes; Password = (ConvertTo-SecureString $plain -AsPlainText -Force) }
	Remove-TestCertificate $leaf.Thumbprint, $mid.Thumbprint, $root.Thumbprint
	$result
}

function Save-TestPassword { param([string]$Path, [securestring]$Password) New-Object pscredential 'pfx', $Password | Export-Clixml -Path $Path }

function Save-TestConfig {
	param([string]$Name, [object[]]$Entries, [hashtable]$Defaults = @{})
	$p = Join-Path $workDir $Name
	@{ Defaults = $Defaults; Deployments = $Entries } | ConvertTo-Json -Depth 6 | Set-Content -Path $p -Encoding UTF8
	$p
}
