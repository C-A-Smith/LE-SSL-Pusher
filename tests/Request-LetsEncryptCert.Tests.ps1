# Request-LetsEncryptCert.Tests.ps1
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

# Pester 3.4, Windows PowerShell 5.1. Posh-ACME is replaced by stubs; no request leaves this PC.
$scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'Request-LetsEncryptCert.ps1'
$workDir = Join-Path $env:TEMP "certdeploy_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $workDir | Out-Null
. (Join-Path $PSScriptRoot 'TestHelpers.ps1')
$log = Join-Path $workDir 'request.log'
. $scriptPath -LogPath $log -DataPath $workDir -ConfigPath (Join-Path $workDir 'none.json')
$InformationPreference = 'SilentlyContinue'

# Stubs with the Posh-ACME 4.37.0 parameters the script uses. An unknown parameter is an error.
function Set-PAServer { [CmdletBinding()]param([string]$DirectoryUrl) }
function Get-PAAccount { [CmdletBinding()]param() }
function New-PAAccount { [CmdletBinding()]param([string[]]$Contact, [switch]$AcceptTOS) }
function Get-PAOrder { [CmdletBinding()]param([string]$Name) }
function Set-PAOrder { [CmdletBinding()]param([string]$Name, [string[]]$Plugin, [hashtable]$PluginArgs, [string[]]$DnsAlias, [securestring]$PfxPassSecure) }
function Get-PACertificate { [CmdletBinding()]param([string]$Name) }
function Submit-Renewal { [CmdletBinding()]param([string]$Name, [switch]$Force) }
function New-PACertificate { [CmdletBinding()]param([string[]]$Domain, [string]$Name, [string[]]$DnsAlias, [string[]]$Plugin, [hashtable]$PluginArgs, [securestring]$PfxPassSecure, [string]$CertKeyLength, [switch]$Force) }

$names = @('*.demo.test', 'demo.test')
$token = 'test-token-value'
$pw = New-TestPassword
$pwFile = Join-Path $workDir 'demo.password.xml'
Save-TestPassword -Path $pwFile -Password $pw
Save-TestPassword -Path (Join-Path $workDir 'cloudflare.token.xml') -Password (ConvertTo-SecureString $token -AsPlainText -Force)

$sourcePfx = Join-Path $workDir 'source.pfx'
$sourceThumb = New-TestPfx -Path $sourcePfx -Password $pw
$oldPfx = Join-Path $workDir 'old.pfx'
$oldThumb = New-TestPfx -Path $oldPfx -Password $pw
$stagingPfx = Join-Path $workDir 'stagingsource.pfx'
$stagingThumb = New-TestPfx -Path $stagingPfx -Password $pw -Subject 'CN=(STAGING) Test'

$pfx = Join-Path $workDir 'demo.pfx'
$stagingOut = Join-Path $workDir 'demo.staging.pfx'
$dep = [pscustomobject]@{
	Name = 'demo'; Source = 'LocalPfx'; Enabled = $true; LocalPfx = $pfx; PasswordFile = $pwFile
	LetsEncrypt = [pscustomobject]@{ Names = $names; DnsAlias = 'acme-demo.example.test' }
}

function New-Order {
	param([string]$MainDomain = '*.demo.test', [string[]]$SANs = @('demo.test'), [int]$RenewInDays = 30)
	[pscustomobject]@{ Name = 'demo'; MainDomain = $MainDomain; SANs = $SANs; RenewAfter = (Get-Date).ToUniversalTime().AddDays($RenewInDays).ToString('yyyy-MM-ddTHH:mm:ssZ') }
}
function New-Cert {
	param([string]$Path = $sourcePfx, [string]$Thumbprint = $sourceThumb)
	[pscustomobject]@{ Thumbprint = $Thumbprint; NotAfter = (Get-Date).AddDays(60); PfxFullChain = $Path }
}
function Reset-Output { Remove-Item -Path $pfx, "$pfx.bak", $stagingOut -Force -ErrorAction SilentlyContinue }

try {
	Describe 'Get-RequestAction' {
		It 'requests when there is no order' { Get-RequestAction -Order $null -Names $names | Should Be 'New' }
		It 'renews when names match in any order' { Get-RequestAction -Order (New-Order -MainDomain 'demo.test' -SANs '*.demo.test') -Names $names | Should Be 'Renew' }
		It 'requests again when a name was added' { Get-RequestAction -Order (New-Order -SANs @()) -Names $names | Should Be 'New' }
		It 'requests again when a name was removed' { Get-RequestAction -Order (New-Order) -Names @('demo.test') | Should Be 'New' }
	}

	Describe 'Publish-Pfx' {
		BeforeEach { Reset-Output }
		It 'writes a new PFX and returns its thumbprint' {
			Publish-Pfx -SourcePfx $sourcePfx -Password $pw -Destination $pfx | Should Be $sourceThumb
			(Get-FileHash $pfx).Hash | Should Be (Get-FileHash $sourcePfx).Hash
		}
		It 'keeps the previous PFX as .bak' {
			Copy-Item $oldPfx $pfx
			Publish-Pfx -SourcePfx $sourcePfx -Password $pw -Destination $pfx | Out-Null
			(Get-FileHash "$pfx.bak").Hash | Should Be (Get-FileHash $oldPfx).Hash
			(Get-FileHash $pfx).Hash | Should Be (Get-FileHash $sourcePfx).Hash
		}
		It 'replaces an older .bak' {
			Copy-Item $sourcePfx "$pfx.bak"; Copy-Item $oldPfx $pfx
			Publish-Pfx -SourcePfx $sourcePfx -Password $pw -Destination $pfx | Out-Null
			(Get-FileHash "$pfx.bak").Hash | Should Be (Get-FileHash $oldPfx).Hash
		}
		It 'refuses to publish a staging certificate' {
			{ Publish-Pfx -SourcePfx $stagingPfx -Password $pw -Destination $pfx } | Should Throw 'staging'
			Test-Path $pfx | Should Be $false
		}
		It 'leaves the old PFX and no temp file when the new one does not open' {
			Copy-Item $oldPfx $pfx
			{ Publish-Pfx -SourcePfx $sourcePfx -Password (New-TestPassword) -Destination $pfx } | Should Throw
			(Get-FileHash $pfx).Hash | Should Be (Get-FileHash $oldPfx).Hash
			Test-Path "$pfx.new" | Should Be $false
		}
	}

	Describe 'Invoke-CertRequest' {
		BeforeEach { Reset-Output }
		Mock Set-PAServer { }
		Mock Set-PAOrder { }
		Mock Get-PAAccount { [pscustomobject]@{ id = '1' } }

		Context 'first request' {
			Mock Get-PAOrder { }
			Mock New-PACertificate { New-Cert }
			Mock Get-PACertificate { New-Cert }
			It 'asks production for the names through the alias and publishes the PFX' {
				$r = Invoke-CertRequest -Deployment $dep -DataPath $workDir
				$r.Status | Should Be 'Issued'
				$r.Thumbprint | Should Be $sourceThumb
				Test-Path $pfx | Should Be $true
				Assert-MockCalled Set-PAServer -Times 1 -Exactly -Scope It -ParameterFilter { $DirectoryUrl -eq 'LE_PROD' }
				Assert-MockCalled New-PACertificate -Times 1 -Exactly -Scope It -ParameterFilter {
					($Domain -join ',') -eq '*.demo.test,demo.test' -and $DnsAlias -eq 'acme-demo.example.test' -and $Plugin -eq 'Cloudflare' -and
					$PluginArgs.CFToken -is [securestring] -and $CertKeyLength -eq 'ec-256' -and -not $Force
				}
			}
			It 'fails clearly when there is no account' {
				Mock Get-PAAccount { }
				$r = Invoke-CertRequest -Deployment $dep -DataPath $workDir
				$r.Status | Should Be 'Failed'
				$r.Message | Should Match '-Setup'
			}
		}
		Context 'staging' {
			Mock Get-PAOrder { }
			Mock New-PACertificate { New-Cert $stagingPfx $stagingThumb }
			Mock Get-PACertificate { New-Cert $stagingPfx $stagingThumb }
			It 'writes staging to its own file' {
				(Invoke-CertRequest -Deployment $dep -DataPath $workDir -Staging).Status | Should Be 'Issued'
				Test-Path $stagingOut | Should Be $true
				Test-Path $pfx | Should Be $false
				Assert-MockCalled Set-PAServer -Times 1 -Exactly -Scope It -ParameterFilter { $DirectoryUrl -eq 'LE_STAGE' }
			}
			It 'never publishes a staging certificate in a production run' {
				(Invoke-CertRequest -Deployment $dep -DataPath $workDir).Status | Should Be 'Failed'
				Test-Path $pfx | Should Be $false
			}
		}
		Context 'names changed' {
			Mock Get-PAOrder { New-Order -SANs @() }
			Mock New-PACertificate { New-Cert }
			Mock Get-PACertificate { New-Cert }
			It 'forces a new order' {
				(Invoke-CertRequest -Deployment $dep -DataPath $workDir).Status | Should Be 'Issued'
				Assert-MockCalled New-PACertificate -Times 1 -Exactly -Scope It -ParameterFilter { $Force }
			}
		}
		Context 'renewal' {
			Mock Get-PAOrder { New-Order -RenewInDays -1 }
			Mock Submit-Renewal { New-Cert }
			Mock Get-PACertificate { New-Cert }
			It 'renews with the current token, alias and password' {
				Copy-Item $oldPfx $pfx
				$r = Invoke-CertRequest -Deployment $dep -DataPath $workDir
				$r.Status | Should Be 'Issued'
				(Get-FileHash $pfx).Hash | Should Be (Get-FileHash $sourcePfx).Hash
				Assert-MockCalled Set-PAOrder -Times 1 -Exactly -Scope It -ParameterFilter { $Name -eq 'demo' -and $DnsAlias -eq 'acme-demo.example.test' -and $PluginArgs.CFToken -and $PfxPassSecure }
			}
			It 'fails when a due renewal returns nothing' {
				Mock Submit-Renewal { }
				(Invoke-CertRequest -Deployment $dep -DataPath $workDir).Status | Should Be 'Failed'
			}
		}
		Context 'not due' {
			Mock Get-PAOrder { New-Order }
			Mock Submit-Renewal { }
			Mock Get-PACertificate { New-Cert }
			It 'reports NotDue and leaves the PFX alone' {
				Copy-Item $sourcePfx $pfx
				$before = (Get-Item $pfx).LastWriteTimeUtc
				$r = Invoke-CertRequest -Deployment $dep -DataPath $workDir
				$r.Status | Should Be 'NotDue'
				(Get-Item $pfx).LastWriteTimeUtc | Should Be $before
				Test-Path "$pfx.bak" | Should Be $false
			}
			It 'publishes when the PFX is missing' {
				(Invoke-CertRequest -Deployment $dep -DataPath $workDir).Status | Should Be 'NotDue'
				Test-Path $pfx | Should Be $true
			}
			It 'publishes when the PFX holds another certificate' {
				Copy-Item $oldPfx $pfx
				Invoke-CertRequest -Deployment $dep -DataPath $workDir | Out-Null
				(Get-FileHash $pfx).Hash | Should Be (Get-FileHash $sourcePfx).Hash
			}
		}
		Context 'forced renewal' {
			Mock Get-PAOrder { New-Order }
			Mock Submit-Renewal { if ($Force) { New-Cert } }
			Mock Get-PACertificate { New-Cert }
			It 'renews a certificate that is not due' {
				Copy-Item $oldPfx $pfx
				(Invoke-CertRequest -Deployment $dep -DataPath $workDir -Force).Status | Should Be 'Issued'
				(Get-FileHash $pfx).Hash | Should Be (Get-FileHash $sourcePfx).Hash
				(Get-FileHash "$pfx.bak").Hash | Should Be (Get-FileHash $oldPfx).Hash
			}
			It 'does not force without the switch' {
				Copy-Item $sourcePfx $pfx
				(Invoke-CertRequest -Deployment $dep -DataPath $workDir).Status | Should Be 'NotDue'
				Assert-MockCalled Submit-Renewal -Times 1 -Exactly -Scope It -ParameterFilter { -not $Force }
			}
			It 'fails when a forced renewal returns nothing' {
				Mock Submit-Renewal { }
				Copy-Item $sourcePfx $pfx
				$r = Invoke-CertRequest -Deployment $dep -DataPath $workDir -Force
				$r.Status | Should Be 'Failed'
				$r.Message | Should Match 'returned no certificate'
			}
		}
		Context 'failure' {
			Mock Get-PAOrder { New-Order -RenewInDays -1 }
			Mock Submit-Renewal { throw 'DNS problem: demo' }
			It 'keeps the old PFX and logs the reason but not the token' {
				Copy-Item $oldPfx $pfx
				$r = Invoke-CertRequest -Deployment $dep -DataPath $workDir -ErrorAction SilentlyContinue
				$r.Status | Should Be 'Failed'
				$r.Message | Should Match 'DNS problem'
				(Get-FileHash $pfx).Hash | Should Be (Get-FileHash $oldPfx).Hash
				(Get-Content $log -Raw) | Should Match 'DNS problem'
				(Get-Content $log -Raw) | Should Not Match $token
			}
			It 'fails on missing names or alias' {
				$bad = [pscustomobject]@{ Name = 'bad'; LocalPfx = $pfx; PasswordFile = $pwFile; LetsEncrypt = [pscustomobject]@{ Names = @() } }
				$r = Invoke-CertRequest -Deployment $bad -DataPath $workDir
				$r.Status | Should Be 'Failed'
				$r.Message | Should Match 'Names and DnsAlias'
			}
		}
	}

	Describe 'Invoke-Setup' {
		$setupPath = Join-Path $workDir 'setup'
		$setupDep = [pscustomobject]@{ Name = 'demo'; PasswordFile = (Join-Path $setupPath 'demo.password.xml'); LetsEncrypt = $dep.LetsEncrypt }
		$script:answer = 'yes'
		Mock Import-PoshAcme { }
		Mock Set-PAServer { }
		Mock Get-PAAccount { }
		Mock New-PAAccount { }
		Mock Read-Host { $script:answer }
		Mock Read-Host { ConvertTo-SecureString $token -AsPlainText -Force } -ParameterFilter { $AsSecureString }

		It 'makes no account unless the terms are accepted' {
			$script:answer = 'no'
			{ Invoke-Setup -Deployments $setupDep -DataPath $setupPath } | Should Throw 'terms'
			Assert-MockCalled New-PAAccount -Times 0 -Exactly -Scope It
			$script:answer = 'yes'
		}
		It 'saves the token and a 32 character password and makes both accounts' {
			Invoke-Setup -Deployments $setupDep -DataPath $setupPath
			(Import-Clixml (Join-Path $setupPath 'cloudflare.token.xml')).GetNetworkCredential().Password | Should Be $token
			(Import-Clixml $setupDep.PasswordFile).GetNetworkCredential().Password | Should Match '^[A-Za-z0-9]{32}$'
			Assert-MockCalled New-PAAccount -Times 2 -Exactly -Scope It -ParameterFilter { $AcceptTOS }
		}
		It 'keeps an existing password file' {
			$before = (Get-FileHash $setupDep.PasswordFile).Hash
			Invoke-Setup -Deployments $setupDep -DataPath $setupPath
			(Get-FileHash $setupDep.PasswordFile).Hash | Should Be $before
		}
		It 'replaces a password file this account cannot read, keeping the old one' {
			Set-Content -Path $setupDep.PasswordFile -Value 'made by another account'
			Invoke-Setup -Deployments $setupDep -DataPath $setupPath
			(Import-Clixml $setupDep.PasswordFile).GetNetworkCredential().Password | Should Match '^[A-Za-z0-9]{32}$'
			@(Get-ChildItem $setupPath -Filter 'demo.password.xml.bak_*').Count | Should Be 1
		}
		It 'does not keep a saved token this account cannot read' {
			$tokenFile = Join-Path $setupPath 'cloudflare.token.xml'
			Set-Content -Path $tokenFile -Value 'made by another account'
			Mock Read-Host { New-Object securestring } -ParameterFilter { $AsSecureString }
			{ Invoke-Setup -Deployments $setupDep -DataPath $setupPath } | Should Throw 'token is required'
		}
		It 'closes the folder to everyone but SYSTEM, Administrators and this account' {
			$acl = Get-Acl $setupPath
			$acl.AreAccessRulesProtected | Should Be $true
			$sids = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
			$want = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value | Sort-Object -Unique)
			($sids -join ',') | Should Be ($want -join ',')
		}
	}

	Describe 'Initialize-DataFolder' {
		It 'stops when another account owns the folder' {
			$p = Join-Path $workDir 'foreign'
			New-Item -ItemType Directory -Path $p | Out-Null
			$before = (Get-Acl $p).Sddl
			Mock Get-FolderOwner { 'S-1-5-21-1-2-3-1001' }
			{ Initialize-DataFolder -Path $p } | Should Throw 'S-1-5-21-1-2-3-1001'
			(Get-Acl $p).Sddl | Should Be $before
		}
		foreach ($sid in 'S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
			It "accepts a folder owned by $(if ($sid -like 'S-1-5-21*') { 'this account' } else { $sid })" {
				$p = Join-Path $workDir "own$($sid.Length)"
				New-Item -ItemType Directory -Path $p | Out-Null
				Mock Get-FolderOwner { $sid }
				Initialize-DataFolder -Path $p
				(Get-Acl $p).AreAccessRulesProtected | Should Be $true
			}
		}
	}

	Describe 'Get-FolderOwner' {
		It 'returns the SID of the owner' {
			Get-FolderOwner -Path $workDir | Should Be (Get-Acl $workDir).GetOwner([Security.Principal.SecurityIdentifier]).Value
		}
	}

	Describe 'Request script run' {
		function Invoke-Child {
			param([string[]]$Arguments)
			$out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath -LogPath (Join-Path $workDir 'child.log') -DataPath $workDir @Arguments 2>&1 | Out-String
			[pscustomobject]@{ Exit = $LASTEXITCODE; Output = ($out -replace '\s+', ' ') }
		}
		It 'exits 1 when no deployment uses LetsEncrypt' {
			$c = Save-TestConfig 'ck.json' @(@{ Name = 'old'; Bucket = 'certkit-test'; StorageKey = 'certificate-x/old.pfx'; Servers = @('localhost') })
			$r = Invoke-Child @('-ConfigPath', $c)
			$r.Exit | Should Be 1
			$r.Output | Should Match 'No LetsEncrypt deployments selected'
		}
		It 'refuses -Force unless exactly one deployment is named' {
			$c = Save-TestConfig 'force.json' @(@{ Name = 'one'; Bucket = 'certkit-test'; StorageKey = 'certificate-x/one.pfx'; Servers = @('localhost') }, @{ Name = 'two'; Bucket = 'certkit-test'; StorageKey = 'certificate-x/two.pfx'; Servers = @('localhost') })
			$r = Invoke-Child @('-ConfigPath', $c, '-Force')
			$r.Exit | Should Be 1
			$r.Output | Should Match '-Force needs one deployment'
			$out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& '$scriptPath' -LogPath '$workDir\child.log' -DataPath '$workDir' -ConfigPath '$c' -Force -Deployment one,two; exit `$LASTEXITCODE" 2>&1 | Out-String
			$LASTEXITCODE | Should Be 1
			($out -replace '\s+', ' ') | Should Match '-Force needs one deployment'
		}
		It 'accepts -Force with one deployment' {
			# Gets past the -Force check and stops at the next one, because this entry has no LetsEncrypt block.
			$c = Save-TestConfig 'force1.json' @(@{ Name = 'one'; Bucket = 'certkit-test'; StorageKey = 'certificate-x/one.pfx'; Servers = @('localhost') })
			$r = Invoke-Child @('-ConfigPath', $c, '-Force', '-Deployment', 'one')
			$r.Exit | Should Be 1
			$r.Output | Should Match 'No LetsEncrypt deployments selected'
		}
		It 'exits 1 when Posh-ACME is not installed' -Skip:([bool](Get-Module -ListAvailable Posh-ACME)) {
			$c = Save-TestConfig 'le.json' @(@{ Name = 'demo'; Source = 'LocalPfx'; LocalPfx = $pfx; PasswordFile = $pwFile; Servers = @('localhost'); LetsEncrypt = @{ Names = $names; DnsAlias = 'a.example.test' } })
			$r = Invoke-Child @('-ConfigPath', $c)
			$r.Exit | Should Be 1
			$r.Output | Should Match 'Posh-ACME'
		}
	}
}
finally {
	Remove-Item -Path $workDir -Recurse -Force
}
