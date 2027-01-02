# DeploySSLCert.LocalPfx.Tests.ps1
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

# Pester 3.4, Windows PowerShell 5.1. Uses throwaway self-signed certificates; touches no server.
$scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'DeploySSLCert.ps1'
$workDir = Join-Path $env:TEMP "certdeploy_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $workDir | Out-Null
. $scriptPath -LogPath (Join-Path $workDir 'dot.log') -ReportDirectory $workDir
$InformationPreference = 'SilentlyContinue'

. (Join-Path $PSScriptRoot 'TestHelpers.ps1')

function Invoke-Child {
	param([string[]]$Arguments)
	$out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath -LogPath $childLog -ReportDirectory $workDir @Arguments 2>&1 | Out-String
	[pscustomobject]@{ Exit = $LASTEXITCODE; Output = $out }
}

$pw = New-TestPassword
$pfx = Join-Path $workDir 'demo.pfx'
$pwFile = Join-Path $workDir 'demo.password.xml'
$thumb = New-TestPfx -Path $pfx -Password $pw
Save-TestPassword -Path $pwFile -Password $pw
$childLog = Join-Path $workDir 'child.log'
$log = Join-Path $workDir 'load.log'

$certKitEntry = @{ Name = 'old'; Bucket = 'certkit-test'; StorageKey = 'certificate-x/old.pfx'; Servers = @('localhost') }
$localEntry = @{
	Name = 'new'; Source = 'LocalPfx'; LocalPfx = $pfx; PasswordFile = $pwFile; Servers = @('localhost'); Ports = @(1)
	LetsEncrypt = @{ Names = @('demo.test'); DnsAlias = 'acme-demo.example.test' }
}
$badSecrets = Join-Path $workDir 'CertKit.secrets.xml'
Set-Content -Path $badSecrets -Value 'not readable by this account'

try {
	Describe 'Alert settings in the config' {
		It 'writes them to a new template' {
			$p = Join-Path $workDir 'template.json'
			New-CertDeployConfigTemplate -Path $p
			$d = (Get-Content -Path $p -Raw | ConvertFrom-Json).Defaults
			$d.DataPath | Should Be 'C:\ProgramData\CertDeploy'
			$d.AlertFrom | Should Be 'alerts@domain.tld'
			($d.AlertTo -is [array]) | Should Be $true
			$d.AlertTo[0] | Should Be 'admin@domain.tld'
			$d.Region | Should Be 'us-east-1'
		}
		It 'writes them when the first deployment is added to a config without Defaults' {
			$p = Join-Path $workDir 'nodefaults.json'
			@{ Deployments = @($localEntry) } | ConvertTo-Json -Depth 6 | Set-Content -Path $p -Encoding UTF8
			Save-CertDeployConfigEntry -Path $p -Name 'new' -Entry $localEntry
			$d = (Get-Content -Path $p -Raw | ConvertFrom-Json).Defaults
			$d.AlertFrom | Should Be 'alerts@domain.tld'
			$d.DataPath | Should Be 'C:\ProgramData\CertDeploy'
		}
		It 'keeps the values already in Defaults when an entry is saved' {
			$p = Save-TestConfig 'keep.json' @($localEntry) @{ DataPath = 'C:\Mine'; AlertFrom = 'a@example.test'; AlertTo = @('b@example.test') }
			Save-CertDeployConfigEntry -Path $p -Name 'new' -Entry $localEntry
			$d = (Get-Content -Path $p -Raw | ConvertFrom-Json).Defaults
			$d.DataPath | Should Be 'C:\Mine'
			$d.AlertFrom | Should Be 'a@example.test'
			($d.AlertTo -is [array]) | Should Be $true
			$d.AlertTo[0] | Should Be 'b@example.test'
		}
	}

	Describe 'Get-CertDeployConfig Source' {
		$both = @(Get-CertDeployConfig -Path (Save-TestConfig 'both.json' @($certKitEntry, $localEntry)))
		$old = $both | Where-Object Name -eq 'old'
		$new = $both | Where-Object Name -eq 'new'

		It 'defaults Source to CertKit' { $old.Source | Should Be 'CertKit' }
		It 'accepts LocalPfx without Bucket or StorageKey' { $new.Source | Should Be 'LocalPfx' }
		It 'returns the password file and the LetsEncrypt block' {
			$new.PasswordFile | Should Be $pwFile
			$new.LetsEncrypt.DnsAlias | Should Be 'acme-demo.example.test'
		}
		It 'makes a relative password file absolute' {
			$e = $localEntry.Clone(); $e.PasswordFile = 'x.password.xml'
			(Get-CertDeployConfig -Path (Save-TestConfig 'rel.json' @($e))).PasswordFile | Should Be (Join-Path (Split-Path -Parent $scriptPath) 'x.password.xml')
		}
		It 'keeps LocalPfx on an AuditOnly entry' {
			$e = $localEntry.Clone(); $e.AuditOnly = $true
			(Get-CertDeployConfig -Path (Save-TestConfig 'audit.json' @($e))).LocalPfx | Should Be $pfx
		}
		It 'rejects LocalPfx without PasswordFile' {
			$e = $localEntry.Clone(); $e.Remove('PasswordFile')
			$p = Save-TestConfig 'nopwd.json' @($e)
			{ Get-CertDeployConfig -Path $p } | Should Throw "missing 'PasswordFile'"
		}
		It 'rejects LocalPfx without a LocalPfx path' {
			$e = $localEntry.Clone(); $e.Remove('LocalPfx')
			$p = Save-TestConfig 'nopfx.json' @($e)
			{ Get-CertDeployConfig -Path $p } | Should Throw "missing 'LocalPfx'"
		}
		It 'still rejects CertKit without Bucket' {
			$e = $certKitEntry.Clone(); $e.Remove('Bucket')
			$p = Save-TestConfig 'nobucket.json' @($e)
			{ Get-CertDeployConfig -Path $p } | Should Throw "missing 'Bucket'"
		}
		It 'rejects an unknown Source' {
			$e = $localEntry.Clone(); $e.Source = 'Typo'
			$p = Save-TestConfig 'badsource.json' @($e)
			{ Get-CertDeployConfig -Path $p } | Should Throw 'invalid Source'
		}
	}

	Describe 'Get-CertDeployDefault' {
		$withDefaults = Save-TestConfig 'defaults.json' @($localEntry) @{ DataPath = 'D:\Certs'; AlertTo = @('a@demo.test', 'b@demo.test'); AlertFrom = ' ' }
		It 'reads a value' { Get-CertDeployDefault -Path $withDefaults -Name 'DataPath' -Default 'C:\x' | Should Be 'D:\Certs' }
		It 'reads a list' { @(Get-CertDeployDefault -Path $withDefaults -Name 'AlertTo' -Default 'x') -join ',' | Should Be 'a@demo.test,b@demo.test' }
		It 'uses the default when the value is missing or blank' {
			Get-CertDeployDefault -Path $withDefaults -Name 'Other' -Default 'x' | Should Be 'x'
			Get-CertDeployDefault -Path $withDefaults -Name 'AlertFrom' -Default 'x' | Should Be 'x'
		}
		It 'uses the default when the config is missing or broken' {
			Get-CertDeployDefault -Path (Join-Path $workDir 'none.json') -Name 'DataPath' -Default 'x' | Should Be 'x'
			$broken = Join-Path $workDir 'broken.json'
			Set-Content -Path $broken -Value '{ "Defaults": '
			Get-CertDeployDefault -Path $broken -Name 'DataPath' -Default 'x' | Should Be 'x'
		}
	}

	Describe 'Get-LocalPfxCertificate' {
		It 'loads a good PFX' {
			$r = Get-LocalPfxCertificate -Path $pfx -PasswordFile $pwFile -LogFilePath $log
			$r.Result.Success | Should Be $true
			$r.Result.Changed | Should Be $false
			$r.Result.Thumbprint | Should Be $thumb
			$r.Result.PfxPath | Should Be $pfx
			($r.Password -is [securestring]) | Should Be $true
		}
		It 'refuses an expired PFX' {
			$p = Join-Path $workDir 'expired.pfx'
			New-TestPfx -Path $p -Password $pw -NotBefore (Get-Date).AddDays(-20) -NotAfter (Get-Date).AddDays(-1) | Out-Null
			(Get-LocalPfxCertificate -Path $p -PasswordFile $pwFile -LogFilePath $log).Result.Success | Should Be $false
			Get-Content $log -Raw | Should Match 'already expired'
		}
		It 'refuses a staging issuer' {
			$p = Join-Path $workDir 'staging.pfx'
			New-TestPfx -Path $p -Password $pw -Subject 'CN=(STAGING) Test' | Out-Null
			(Get-LocalPfxCertificate -Path $p -PasswordFile $pwFile -LogFilePath $log).Result.Success | Should Be $false
			Get-Content $log -Raw | Should Match 'staging certificate'
		}
		It 'reports a missing PFX' {
			(Get-LocalPfxCertificate -Path (Join-Path $workDir 'none.pfx') -PasswordFile $pwFile -LogFilePath $log).Result.Success | Should Be $false
			Get-Content $log -Raw | Should Match 'none.pfx'
		}
		It 'reports a wrong password' {
			$f = Join-Path $workDir 'wrong.password.xml'
			Save-TestPassword -Path $f -Password (New-TestPassword)
			(Get-LocalPfxCertificate -Path $pfx -PasswordFile $f -LogFilePath $log).Result.Success | Should Be $false
		}
		It 'names the account when the password file cannot be decrypted' {
			$f = Join-Path $workDir 'other.password.xml'
			(Get-Content $pwFile -Raw) -replace '(<SS N="Password">)[0-9a-f]{80}', ('${1}' + ('0' * 80)) | Set-Content $f
			$l = Join-Path $workDir 'other.log'
			(Get-LocalPfxCertificate -Path $pfx -PasswordFile $f -LogFilePath $l).Result.Success | Should Be $false
			Get-Content $l -Raw | Should Match ([regex]::Escape([Security.Principal.WindowsIdentity]::GetCurrent().Name))
		}
	}

	Describe 'Intermediate certificates' {
		$chain = New-TestChain
		$chainPfx = Join-Path $workDir 'chain.pfx'
		[IO.File]::WriteAllBytes($chainPfx, $chain.Pfx)

		It 'finds only the intermediate in a PFX' {
			$found = @(Get-PfxIntermediate -Path $chainPfx -Password $chain.Password)
			$found.Count | Should Be 1
			(New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String($found[0]))).Thumbprint | Should Be $chain.Intermediate.Thumbprint
		}
		It 'finds none in a PFX without a chain' { @(Get-PfxIntermediate -Path $pfx -Password $pw).Count | Should Be 0 }
		It 'names the issuer a server does not send' { Get-MissingIntermediate -Certificate $chain.Leaf -Sent @($chain.Leaf) | Should Be $chain.Intermediate.Subject }
		It 'is quiet when the server sends it' { Get-MissingIntermediate -Certificate $chain.Leaf -Sent @($chain.Leaf, $chain.Intermediate) | Should Be '' }
		It 'is quiet for a self-signed certificate' { Get-MissingIntermediate -Certificate $chain.Root -Sent @($chain.Root) | Should Be '' }
		# Checks a small TLS server on this computer that uses the given PFX.
		function Test-OneServer {
			param([string]$PfxPath, [string]$LogFile)
			$listener = New-Object System.Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
			$listener.Start()
			$server = [powershell]::Create().AddScript({
					param($Listener, $PfxPath, $Password)
					$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($PfxPath, $Password)
					$client = $Listener.AcceptTcpClient()
					$tls = New-Object System.Net.Security.SslStream($client.GetStream(), $false)
					try { $tls.AuthenticateAsServer($c, $false, [System.Security.Authentication.SslProtocols]::Tls12, $false); $tls.ReadByte() } catch { "$_" } finally { $tls.Close(); $client.Close(); $c.Reset() }
				}).AddArgument($listener).AddArgument($PfxPath).AddArgument($chain.Password)
			$running = $server.BeginInvoke()
			try { @(Invoke-ComplianceAudit -ServerList 'localhost' -Ports $listener.LocalEndpoint.Port -ExpectedThumbprint $chain.Leaf.Thumbprint -Deployment 'demo' -MaxAttempts 1 -LogFilePath $LogFile)[0] }
			finally { $listener.Stop(); $running.AsyncWaitHandle.WaitOne(5000) | Out-Null; $server.Dispose() }
		}
		It 'warns when a server leaves it out, which still counts as compliant' {
			$leafPfx = Join-Path $workDir 'leaf.pfx'
			[IO.File]::WriteAllBytes($leafPfx, $chain.LeafPfx)
			$l = Join-Path $workDir 'leaf.log'
			$r = Test-OneServer -PfxPath $leafPfx -LogFile $l
			$r.Compliant | Should Be $true
			$r.MissingIntermediate | Should Be $chain.Intermediate.Subject
			Get-Content $l -Raw | Should Match '\[Warning\].*does not send the intermediate certificate'
		}
		# Last in this block: in Pester 3 a mock stays until the end of the Describe.
		It 'is quiet when a trusted root issued it directly' {
			Mock Get-ChildItem { $chain.Intermediate } -ParameterFilter { "$Path" -match 'Root' }
			Get-MissingIntermediate -Certificate $chain.Leaf -Sent @($chain.Leaf) | Should Be ''
		}
	}

	Describe 'Get-BindingLogEntry' {
		$b = @{ Port = 'ipport=0.0.0.0:443'; Verified = $true; Changed = $true; ActualThumbprint = 'NEW'; PreviousThumbprint = 'OLD1'; PreviousName = 'CN=a.test'; PreviousIsOurs = $true }
		It 'names the older copy it replaced' {
			$e = Get-BindingLogEntry ([pscustomobject]$b) 'HTTP.SYS binding'
			$e.Level | Should Be 'Info'
			$e.Message | Should Match 'OLD1 \(CN=a\.test\)'
		}
		It 'warns when it replaced another certificate' {
			$x = $b.Clone(); $x.PreviousIsOurs = $false
			$e = Get-BindingLogEntry ([pscustomobject]$x) 'HTTP.SYS binding'
			$e.Level | Should Be 'Warning'
			$e.Message | Should Match 'replaced another certificate, OLD1 \(CN=a\.test\)'
		}
		It 'says when there was none' {
			$x = $b.Clone(); $x.PreviousThumbprint = $null; $x.PreviousName = $null; $x.PreviousIsOurs = $false
			$e = Get-BindingLogEntry ([pscustomobject]$x) 'HTTP.SYS binding'
			$e.Level | Should Be 'Info'
			$e.Message | Should Match 'created'
		}
		It 'says nothing when nothing changed' {
			$x = $b.Clone(); $x.Changed = $false
			Get-BindingLogEntry ([pscustomobject]$x) 'HTTP.SYS binding' | Should BeNullOrEmpty
		}
	}

	Describe 'Work done on a server' {
		# Runs the script block that Install-CertificateOnServer sends to a server, here, with the current
		# user's stores and pretend netsh and appcmd. No binding of this computer is read or changed.
		$tree = (Get-Command Install-CertificateOnServer).ScriptBlock.Ast
		$block = @($tree.FindAll({ param($a) $a -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -and $a.Extent.Text -match 'function Get-HttpSysBinding' }, $true) | Sort-Object { $_.Extent.Text.Length })[0]
		$text = $block.ScriptBlock.Extent.Text -replace 'LocalMachine', 'CurrentUser' -replace '::MachineKeySet', '::UserKeySet'
		$work = [scriptblock]::Create($text.Substring(1, $text.Length - 2))

		$fakeWin = Join-Path $workDir 'win'
		New-Item -ItemType Directory -Path (Join-Path $fakeWin 'system32\inetsrv') -Force | Out-Null
		Add-Type -OutputType ConsoleApplication -OutputAssembly (Join-Path $fakeWin 'system32\inetsrv\appcmd.exe') -TypeDefinition 'class P { static void Main() { System.Console.WriteLine("https/*:443:,http/*:80:,https/*:9443:"); } }'

		$script:bound = @{}
		$script:failAdd = ''
		$script:failUndo = $false
		$script:labels = $english = 'IP:port', 'Certificate Hash', 'Application ID', 'Certificate Store Name'
		function netsh {
			$global:LASTEXITCODE = 0
			$ep = ($args | Where-Object { $_ -match '^(ipport|hostnameport)=' }) -replace '^\w+=', ''
			switch ($args[1]) {
				'show' { foreach ($k in @($script:bound.Keys)) { $l = $script:labels; "    $($l[0])                      : $k"; "    $($l[1])             : $($script:bound[$k])"; "    $($l[2])               : {4dc3e181-e14b-4a21-b022-59fc669b0914}"; "    $($l[3])       : MY" } }
				'delete' { $script:bound.Remove($ep) }
				'add' {
					$h = ($args | Where-Object { $_ -match '^certhash=' }) -replace '^certhash=', ''
					$isNew = $h -eq $chain.Leaf.Thumbprint
					if ($script:bound.ContainsKey($ep) -or ($isNew -and $ep -eq $script:failAdd) -or (-not $isNew -and $script:failUndo)) { $global:LASTEXITCODE = 1; ''; 'SSL Certificate add failed, Error: 1312'; '    A specified logon session does not exist.'; '' }
					else { $script:bound[$ep] = $h.ToLower() }
				}
			}
		}
		function Invoke-Work {
			param([bool]$Rdp = $false)
			$stage = Join-Path $workDir 'stage'
			New-Item -ItemType Directory -Path $stage -Force | Out-Null
			$p = Join-Path $stage 'new_cert.pfx'
			[IO.File]::WriteAllBytes($p, $chain.Pfx)
			$realWin = $env:windir
			$env:windir = $fakeWin
			try { & $work $p $chain.Password @() $stage $chain.Leaf.Thumbprint '{4dc3e181-e14b-4a21-b022-59fc669b0914}' $Rdp $true @(Get-PfxIntermediate -Path $p -Password $chain.Password) 3>$null }
			finally { $env:windir = $realWin }
		}

		$chain = New-TestChain -Name 'work'
		$older = New-SelfSignedCertificate -Subject 'CN=work.test' -CertStoreLocation Cert:\CurrentUser\My
		$other = New-SelfSignedCertificate -Subject 'CN=other.test' -CertStoreLocation Cert:\CurrentUser\My
		try {
			It 'installs the intermediate and reports what each binding had' {
				$script:bound = @{ '0.0.0.0:443' = $older.Thumbprint; '0.0.0.0:9443' = $other.Thumbprint; '0.0.0.0:8172' = $other.Thumbprint }
				$r = Invoke-Work
				$r.Error | Should BeNullOrEmpty
				@(Get-ChildItem Cert:\CurrentUser\CA | Where-Object Thumbprint -eq $chain.Intermediate.Thumbprint).Count | Should Be 1
				@(Get-ChildItem Cert:\CurrentUser\CA, Cert:\CurrentUser\Root | Where-Object Thumbprint -eq $chain.Root.Thumbprint).Count | Should Be 0
				@($r.IntermediatesAdded).Count | Should Be 1
				$own = $r.HttpBindings | Where-Object Port -eq 'ipport=0.0.0.0:443'
				$own.PreviousThumbprint | Should Be $older.Thumbprint
				$own.PreviousIsOurs | Should Be $true
				$foreign = $r.HttpBindings | Where-Object Port -eq 'ipport=0.0.0.0:9443'
				$foreign.PreviousThumbprint | Should Be $other.Thumbprint
				$foreign.PreviousName | Should Be 'CN=other.test'
				$foreign.PreviousIsOurs | Should Be $false
				$script:bound['0.0.0.0:443'] | Should Be $chain.Leaf.Thumbprint
				$script:bound['0.0.0.0:8172'] | Should Be $other.Thumbprint
			}
			It 'adds nothing the second time' {
				$r = Invoke-Work
				$r.Error | Should BeNullOrEmpty
				@($r.IntermediatesAdded).Count | Should Be 0
				@($r.HttpBindings | Where-Object Changed).Count | Should Be 0
			}
			It 'still puts the old bindings back when one fails' {
				$script:bound = @{ '0.0.0.0:443' = $older.Thumbprint; '0.0.0.0:9443' = $other.Thumbprint }
				$script:failAdd = '0.0.0.0:9443'
				$r = Invoke-Work
				$r.RolledBack | Should Be $true
				$script:bound['0.0.0.0:443'] | Should Be $older.Thumbprint
				$script:bound['0.0.0.0:9443'] | Should Be $other.Thumbprint
				$r.Error | Should Match 'was rolled back'
			}
			It 'gives the reason from netsh on one line' {
				$script:bound = @{ '0.0.0.0:443' = $older.Thumbprint; '0.0.0.0:9443' = $other.Thumbprint }
				$script:failAdd = '0.0.0.0:9443'
				(Invoke-Work).Error | Should Match 'ipport=0\.0\.0\.0:9443 \(exit code 1\): SSL Certificate add failed, Error: 1312 A specified logon session does not exist\.$'
			}
			It 'names every binding it could not put back' {
				$script:bound = @{ '0.0.0.0:443' = $older.Thumbprint; '0.0.0.0:9443' = $other.Thumbprint }
				$script:failAdd = '0.0.0.0:9443'
				$script:failUndo = $true
				$r = Invoke-Work
				$script:failUndo = $false
				$r.RolledBack | Should Be $false
				$r.Error | Should Match 'NOT put back'
				$r.Error | Should Not Match 'was rolled back'
				$r.Error | Should Match "ipport=0\.0\.0\.0:443 \(had $($older.Thumbprint), now none\)"
				$r.Error | Should Match "ipport=0\.0\.0\.0:9443 \(had $($other.Thumbprint), now none\)"
			}
			It 'says when Remote Desktop could not be put back' {
				$script:failAdd = ''
				$script:bound = @{ '0.0.0.0:443' = $older.Thumbprint; '0.0.0.0:9443' = $other.Thumbprint }
				$script:rdp = $older.Thumbprint
				$script:puts = 0
				function Get-Service { }
				function Get-WmiObject {
					$o = [pscustomobject]@{ SSLCertificateSHA1Hash = $script:rdp }
					# The first change is stored wrong, so the check fails. The undo fails too.
					$o | Add-Member -MemberType ScriptMethod -Name Put -Value { $script:puts++; if ($script:puts -gt 1) { throw 'no access' }; $script:rdp = 'F' * 40 } -PassThru
				}
				$r = Invoke-Work -Rdp $true
				$r.RolledBack | Should Be $false
				$r.Error | Should Match "Remote Desktop \(had $($older.Thumbprint), now F{40}\)"
				$r.Error | Should Not Match 'ipport=0'
				$script:bound['0.0.0.0:443'] | Should Be $older.Thumbprint
			}
			foreach ($german in @('IP:Port', 'Zertifikathash', 'Anwendungs-ID', 'Zertifikatspeichername'), @('IP-Adresse:Port', 'Zertifikathash', 'Anwendungs-ID', 'Zertifikatspeichername')) {
				It "changes nothing when netsh answers in another language ($($german[0]))" {
					$script:failAdd = ''
					$script:bound = @{ '0.0.0.0:443' = $older.Thumbprint; '0.0.0.0:9443' = $other.Thumbprint }
					$script:labels = $german
					$r = Invoke-Work
					$script:labels = $english
					$r.Error | Should Match 'English'
					$r.Error | Should Match 'before any binding was changed'
					$r.Error | Should Not Match 'rolled back'
					$r.RolledBack | Should Be $false
					$script:bound.Count | Should Be 2
					$script:bound['0.0.0.0:443'] | Should Be $older.Thumbprint
					$script:bound['0.0.0.0:9443'] | Should Be $other.Thumbprint
				}
			}
		}
		finally {
			Remove-TestCertificate $chain.Leaf.Thumbprint, $chain.Intermediate.Thumbprint, $older.Thumbprint, $other.Thumbprint
		}
	}

	Describe 'What the log says about a failed install' {
		# Pretend remoting: the second call to the server returns $script:answer. Nothing is copied.
		function Install-Pretend {
			param([bool]$RolledBack, [string]$ErrorText, [string]$LogFile)
			function New-PSSession { 'session' }
			function Remove-PSSession { }
			function Copy-Item { }
			function Test-Path { $true }
			function Remove-Item { }
			function Invoke-Command { param($Session, $ArgumentList, $ScriptBlock) if (@($ArgumentList).Count -gt 1) { [pscustomobject]@{ RolledBack = $RolledBack; Error = $ErrorText } } }
			Install-CertificateOnServer -ComputerName 'srv.demo.test' -CertPath $pfx -CertPassword $pw -ExpectedThumbprint $thumb -HttpSysAppId '{4dc3e181-e14b-4a21-b022-59fc669b0914}' -LogFilePath $LogFile -MaxAttempts 1 -Confirm:$false
		}
		It 'does not say rolled back when the undo failed' {
			$l = Join-Path $workDir 'undo.log'
			$r = Install-Pretend -RolledBack $false -ErrorText 'these were NOT put back' -LogFile $l
			$r.Success | Should Be $false
			$r.RolledBack | Should Be $false
			Get-Content $l -Raw | Should Match '\[Error\].*NOT put back'
			Get-Content $l -Raw | Should Not Match 'rolled back'
		}
		It 'says rolled back when it was' {
			$l = Join-Path $workDir 'undone.log'
			$r = Install-Pretend -RolledBack $true -ErrorText 'Deployment failed and was rolled back: x' -LogFile $l
			$r.Success | Should Be $false
			$r.RolledBack | Should Be $true
			Get-Content $l -Raw | Should Match '\[Error\].*was rolled back'
		}
	}

	Describe 'Write-CertDeployLog' {
		It 'writes a warning or error on one line' {
			$l = Join-Path $workDir 'lines.log'
			Write-CertDeployLog -Level Warning -Message "first`r`n  second`n`nthird`r`n" -LogFilePath $l 3>$null
			$got = @(Get-Content $l)
			$got.Count | Should Be 1
			$got[0] | Should Match '\[Warning\] first second third$'
		}
		It 'keeps the lines of an info entry' {
			$l = Join-Path $workDir 'info.log'
			Write-CertDeployLog -Level Info -Message "first`r`nsecond" -LogFilePath $l
			@(Get-Content $l).Count | Should Be 2
		}
		It 'writes the line when another process holds the lock' {
			$l = Join-Path $workDir 'held.log'
			$holder = [powershell]::Create()
			$holder.AddScript('$m = New-Object System.Threading.Mutex($false, "Global\CertDeployLogMutex"); [void]$m.WaitOne(); Start-Sleep -Seconds 9; $m.ReleaseMutex(); $m.Dispose()') | Out-Null
			$wait = $holder.BeginInvoke()
			Start-Sleep -Seconds 1
			try { { Write-CertDeployLog -Level Info -Message 'kept' -LogFilePath $l } | Should Not Throw }
			finally { $holder.EndInvoke($wait); $holder.Dispose() }
			@(Get-Content $l).Count | Should Be 1
		}
		It 'writes the line when the last holder of the lock was stopped' {
			$l = Join-Path $workDir 'left.log'
			$keep = New-Object System.Threading.Mutex($false, 'Global\CertDeployLogMutex')
			& powershell.exe -NoProfile -Command '$m = New-Object System.Threading.Mutex($false, ''Global\CertDeployLogMutex''); [void]$m.WaitOne(); [Diagnostics.Process]::GetCurrentProcess().Kill()'
			try { Write-CertDeployLog -Level Info -Message 'kept' -LogFilePath $l 3>$null } finally { $keep.Dispose() }
			@(Get-Content $l -ErrorAction SilentlyContinue).Count | Should Be 1
		}
		It 'writes the line when the lock cannot be opened' {
			$l = Join-Path $workDir 'denied.log'
			Mock New-Object { throw 'Access to the path is denied.' } -ParameterFilter { $TypeName -eq 'System.Threading.Mutex' }
			{ Write-CertDeployLog -Level Info -Message 'kept' -LogFilePath $l } | Should Not Throw
			@(Get-Content $l).Count | Should Be 1
		}
	}

	Describe 'Test-CertificateCompliance' {
		It 'gives up on a server that connects but never answers' {
			# Nobody accepts the connection. Windows completes it, and then nothing is ever sent.
			$silent = New-Object System.Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
			$silent.Start()
			try {
				$watch = [System.Diagnostics.Stopwatch]::StartNew()
				$r = Test-CertificateCompliance -ComputerName '127.0.0.1' -Port $silent.LocalEndpoint.Port -ExpectedThumbprint $thumb -MaxAttempts 1 -TimeoutSeconds 2 -LogFilePath $log 2>$null
			}
			finally { $silent.Stop() }
			$r.Status | Should Be 'Unreachable'
			$watch.Elapsed.TotalSeconds | Should BeLessThan 10
		}
	}

	Describe 'CheckNames' {
		function Get-Name { param($Value) $e = $localEntry.Clone(); $e.CheckNames = $Value; Get-CertDeployConfig -Path (Save-TestConfig 'names.json' @($e)) }
		It 'is read from the config' { (Get-Name @('app.demo.test', 'web.demo.test:8443')).CheckNames -join ',' | Should Be 'app.demo.test,web.demo.test:8443' }
		It 'is empty without the setting' { @((Get-CertDeployConfig -Path (Save-TestConfig 'nonames.json' @($localEntry))).CheckNames).Count | Should Be 0 }
		foreach ($bad in 'https://app.demo.test', 'app.demo.test:0', 'app.demo.test:70000', 'two words') {
			It "refuses '$bad'" { { Get-Name @($bad) } | Should Throw 'CheckNames' }
		}
		It 'checks each name on its port, 443 without one' {
			Mock Test-CertificateCompliance { [ComplianceCheckResult]@{ ComputerName = $ComputerName; Port = $Port; Protocol = $Protocol; Compliant = $true; Status = 'Compliant' } }
			$r = @(Invoke-ComplianceAudit -ServerList 'srv' -Ports 3389 -CheckNames 'app.demo.test', 'web.demo.test:8443' -ExpectedThumbprint $thumb -LogFilePath $log)
			$r = @($r | ForEach-Object { $_ })
			($r | ForEach-Object { "$($_.ComputerName):$($_.Port)/$($_.Protocol)" }) -join ' ' | Should Be 'srv:3389/RDP app.demo.test:443/HTTPS web.demo.test:8443/HTTPS'
			($r | ForEach-Object { $_.CheckOnly }) -join ' ' | Should Be 'False True True'
		}
	}

	Describe 'Remove-StagingFolder' {
		$root = Join-Path $workDir 'wintemp'
		New-Item -ItemType Directory -Path $root | Out-Null
		It 'removes the certificate file and its folder, and leaves the rest' {
			foreach ($d in 'CertDeploy_srv1', 'CertDeploy_other') { New-Item -ItemType Directory -Path "$root\$d" | Out-Null; Set-Content "$root\$d\new_cert.pfx" 'x' }
			& $REMOVE_STAGING_BLOCK $root @('CertDeploy_srv1', 'CertDeploy_none') | Should Be "$root\CertDeploy_srv1"
			Test-Path "$root\CertDeploy_srv1" | Should Be $false
			Test-Path "$root\CertDeploy_other\new_cert.pfx" | Should Be $true
		}
		It 'does not touch other files behind a link' {
			$keep = Join-Path $workDir 'keep'
			New-Item -ItemType Directory -Path $keep | Out-Null; Set-Content "$keep\file.txt" 'x'
			New-Item -ItemType Junction -Path "$root\CertDeploy_link" -Value $keep | Out-Null
			& $REMOVE_STAGING_BLOCK $root @('CertDeploy_link') | Out-Null
			Test-Path "$keep\file.txt" | Should Be $true
			Test-Path "$root\CertDeploy_link" | Should Be $false
		}
		It 'asks every server for its folder and logs what was removed' {
			$l = Join-Path $workDir 'staging.log'
			Mock Invoke-Command { [pscustomobject]@{ PSComputerName = 'srv1.demo.test' } | Add-Member -MemberType ScriptMethod -Name ToString -Value { 'C:\Windows\Temp\CertDeploy_srv1' } -Force -PassThru }
			Remove-StagingFolder -ServerList 'srv1.demo.test', 'srv2.demo.test' -LogFilePath $l | Should Be $true
			Assert-MockCalled Invoke-Command -Times 1 -Exactly -Scope It -ParameterFilter { ($ComputerName -join ',') -eq 'srv1.demo.test,srv2.demo.test' -and ($ArgumentList[1] -join ',') -eq 'CertDeploy_srv1,CertDeploy_srv2' }
			Get-Content $l -Raw | Should Match 'srv1\.demo\.test.*CertDeploy_srv1'
		}
		It 'changes nothing with -WhatIf' {
			Mock Invoke-Command { }
			$WhatIfPreference = $true
			Remove-StagingFolder -ServerList 'srv1' -LogFilePath (Join-Path $workDir 'whatif.log') | Should Be $true
			$WhatIfPreference = $false
			Assert-MockCalled Invoke-Command -Times 0 -Exactly -Scope It
		}
		It 'says so when a server cannot be checked' {
			$l = Join-Path $workDir 'staging2.log'
			Mock Invoke-Command { throw 'srv1 does not answer' }
			Remove-StagingFolder -ServerList 'srv1' -LogFilePath $l 3>$null | Should Be $false
			Get-Content $l -Raw | Should Match 'does not answer'
		}
	}

	Describe 'CheckNames in -TestDeployment' {
		function Test-Name {
			param([string[]]$Names)
			$e = $localEntry.Clone(); $e.CheckNames = $Names
			Test-DeploymentCandidate -Entry (Get-CertDeployConfig -Path (Save-TestConfig 'testnames.json' @($e)))
		}
		$script:asked = @()
		Mock Test-CertificateCompliance { $script:asked += "${ComputerName}:$Port"; [ComplianceCheckResult]@{ ComputerName = $ComputerName; Port = $Port; Status = 'Unreachable'; Message = 'closed' } }
		It 'tries each name on its own port, 443 without one' {
			$r = Test-Name '127.0.0.1', '127.0.0.1:8443'
			$script:asked -join ' ' | Should Be 'localhost:1 127.0.0.1:443 127.0.0.1:8443'
			$r.Warnings -join '|' | Should Match '127\.0\.0\.1:8443 is not reachable'
			$r.Errors.Count | Should Be 0
		}
		It 'has an error for a name that is not in DNS' {
			(Test-Name 'nosuchname.invalid').Errors -join '|' | Should Match "CheckNames entry 'nosuchname\.invalid' does not resolve"
		}
	}

	Describe 'Script run with LocalPfx' {
		$cfg = Save-TestConfig 'run.json' @($localEntry)
		$mixed = Save-TestConfig 'mixed.json' @($certKitEntry, $localEntry)
		$noSecrets = Join-Path $workDir 'none.secrets.xml'

		It 'does not need the CertKit key file' {
			# Port 1 is closed, so the audit finishes and reports a non-compliant server (2), not a pre-flight failure (1).
			(Invoke-Child @('-AuditOnly', '-MaxRetries', '1', '-ConfigPath', $cfg, '-SecretsPath', $badSecrets)).Exit | Should Be 2
		}
		It 'still stops on an unreadable key file for a CertKit deployment' {
			$r = Invoke-Child @('-AuditOnly', '-MaxRetries', '1', '-Deployment', 'old', '-ConfigPath', $mixed, '-SecretsPath', $badSecrets)
			$r.Exit | Should Be 1
			($r.Output -replace '\s+', ' ') | Should Match 'Unable to read CertKit secrets file'
		}
		It 'still handles a LocalPfx deployment when the key file of a CertKit one is unreadable' {
			$r = Invoke-Child @('-AuditOnly', '-MaxRetries', '1', '-ConfigPath', $mixed, '-SecretsPath', $badSecrets)
			$r.Exit | Should Be 1
			($r.Output -replace '\s+', ' ') | Should Match "\[new\] Compliance check on port 1"
		}
		It 'fails before touching a server when the password file is unreadable' {
			$e = $localEntry.Clone(); $e.PasswordFile = $badSecrets
			$r = Invoke-Child @('-MaxRetries', '1', '-ConfigPath', (Save-TestConfig 'badpw.json' @($e)), '-SecretsPath', $badSecrets)
			$r.Exit | Should Be 1
			($r.Output -replace '\s+', ' ') | Should Match 'PFX password file'
			$r.Output | Should Not Match 'Compliance check on port'
		}
		It 'says what to do about a server that does not answer' {
			$r = Invoke-Child @('-MaxRetries', '1', '-ConfigPath', $cfg, '-SecretsPath', $badSecrets)
			$r.Exit | Should Be 2
			($r.Output -replace '\s+', ' ') | Should Match 'Not repaired by this run: localhost:1 \(Unreachable\).*-Deployment new -Force'
		}
		function Invoke-WithOtherSite {
			# Runs the script while 127.0.0.1 presents another certificate on a port from CheckNames.
			param([hashtable]$Change = @{}, [string[]]$Arguments = @())
			$otherPfx = Join-Path $workDir 'site.pfx'
			New-TestPfx -Path $otherPfx -Password $pw -Subject 'CN=site.test' | Out-Null
			$listener = New-Object System.Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
			$listener.Start()
			$server = [powershell]::Create().AddScript({
					param($Listener, $PfxPath, $Password)
					$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($PfxPath, $Password)
					$client = $Listener.AcceptTcpClient()
					$tls = New-Object System.Net.Security.SslStream($client.GetStream(), $false)
					try { $tls.AuthenticateAsServer($c, $false, [System.Security.Authentication.SslProtocols]::Tls12, $false); $tls.ReadByte() } catch { "$_" } finally { $tls.Close(); $client.Close(); $c.Reset() }
				}).AddArgument($listener).AddArgument($otherPfx).AddArgument($pw)
			$running = $server.BeginInvoke()
			try {
				$name = "127.0.0.1:$($listener.LocalEndpoint.Port)"
				$e = $localEntry.Clone(); $e.CheckNames = @($name)
				foreach ($k in $Change.Keys) { $e[$k] = $Change[$k] }
				$r = Invoke-Child (@('-MaxRetries', '1', '-ConfigPath', (Save-TestConfig 'site.json' @($e)), '-SecretsPath', $badSecrets) + $Arguments)
			}
			finally { $listener.Stop(); $running.AsyncWaitHandle.WaitOne(5000) | Out-Null; $server.Dispose() }
			[pscustomobject]@{ Name = $name; Exit = $r.Exit; Text = $r.Output -replace '\s+', ' ' }
		}
		It 'reports a wrong certificate on a CheckNames entry and does not install there' {
			$r = Invoke-WithOtherSite
			$r.Exit | Should Be 2
			$r.Text | Should Match "Not repaired by this run:.*$([regex]::Escape($r.Name)) \(Mismatch\)"
			$r.Text | Should Not Match 'Starting deployment'
		}
		It 'does not install either when the CheckNames entry is on one of the Servers' {
			# -WhatIf, so that nothing is installed on this computer if this ever breaks.
			$r = Invoke-WithOtherSite -Change @{ Servers = @('127.0.0.1') } -Arguments '-WhatIf'
			$r.Text | Should Match "Not repaired by this run:.*$([regex]::Escape($r.Name)) \(Mismatch\)"
			$r.Text | Should Not Match 'Drift detected'
		}
		It '-TestDeployment checks the PFX without CertKit keys' {
			$r = Invoke-Child @('-TestDeployment', '-ConfigPath', $cfg, '-SecretsPath', $badSecrets)
			$r.Output | Should Match $thumb
			$r.Exit | Should Be 0
		}
		It '-TestDeployment fails when the PFX is missing' {
			$e = $localEntry.Clone(); $e.LocalPfx = (Join-Path $workDir 'gone.pfx')
			$r = Invoke-Child @('-TestDeployment', '-ConfigPath', (Save-TestConfig 'gone.json' @($e)), '-SecretsPath', $badSecrets)
			$r.Exit | Should Be 1
			$r.Output | Should Match 'ERROR: PFX file not found'
		}
		It '-SetDeployment refuses and leaves the config alone' {
			$before = (Get-FileHash $cfg).Hash
			$r = Invoke-Child @('-SetDeployment', '-Deployment', 'new', '-Bucket', 'certkit-test', '-Force', '-ConfigPath', $cfg, '-SecretsPath', $noSecrets)
			($r.Output -replace '\s+', ' ') | Should Match 'edit LocalPfx deployments in the config file'
			$r.Exit | Should Be 1
			(Get-FileHash $cfg).Hash | Should Be $before
		}
		It '-ListSecrets does not warn about a LocalPfx deployment' {
			(Invoke-Child @('-ListSecrets', '-ConfigPath', $mixed, '-SecretsPath', $noSecrets)).Output | Should Not Match "Deployment 'new'"
		}
		It '-ListDeployments shows Source' {
			(Invoke-Child @('-ListDeployments', '-ConfigPath', $mixed)).Output | Should Match 'Source\s+: LocalPfx'
		}
		It '-ListDeployments shows CheckNames' {
			$e = $localEntry.Clone(); $e.CheckNames = @('app.demo.test', 'web.demo.test:8443')
			(Invoke-Child @('-ListDeployments', '-ConfigPath', (Save-TestConfig 'list.json' @($e)))).Output | Should Match 'CheckNames\s+: app\.demo\.test, web\.demo\.test:8443'
		}
	}
}
finally {
	Remove-Item -Path $workDir -Recurse -Force
}
