# Invoke-CertRenewal.Tests.ps1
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

# Pester 3.4, Windows PowerShell 5.1. Child scripts and Microsoft Graph are mocked; no email is sent.
$scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'Invoke-CertRenewal.ps1'
$workDir = Join-Path $env:TEMP "certdeploy_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $workDir | Out-Null
. (Join-Path $PSScriptRoot 'TestHelpers.ps1')
$pfx = Join-Path $workDir 'demo.pfx'
$pwFile = Join-Path $workDir 'demo.password.xml'
$config = Save-TestConfig 'run.json' @(@{ Name = 'demo'; Source = 'LocalPfx'; LocalPfx = $pfx; PasswordFile = $pwFile; Servers = @('localhost') }) @{ AlertFrom = 'alerts@demo.test'; AlertTo = @('admin@demo.test') }
. $scriptPath -DataPath $workDir -ConfigPath $config
$InformationPreference = 'SilentlyContinue'

$n = Get-Date
$monday = [datetime]'2027-01-04T03:00:00'
$tuesday = [datetime]'2027-01-05T03:00:00'
$good = @([pscustomobject]@{ Name = 'demo'; NotBefore = $tuesday.AddDays(-10); NotAfter = $tuesday.AddDays(80); Problem = '' })
$low = @([pscustomobject]@{ Name = 'demo'; NotBefore = $tuesday.AddDays(-80); NotAfter = $tuesday.AddDays(10); Problem = '' })
$unreadable = @([pscustomobject]@{ Name = 'demo'; NotBefore = $null; NotAfter = $null; Problem = 'PFX file not found' })

try {
	Describe 'Test-LowLife' {
		It '90-day cert, 23 days left' { Test-LowLife -NotBefore $n.AddDays(-67) -NotAfter $n.AddDays(23) -Now $n | Should Be $false }
		It '90-day cert, 22 days left' { Test-LowLife -NotBefore $n.AddDays(-68) -NotAfter $n.AddDays(22) -Now $n | Should Be $true }
		It '45-day cert at its renewal point' { Test-LowLife -NotBefore $n.AddDays(-30) -NotAfter $n.AddDays(15) -Now $n | Should Be $false }
		It 'expired cert' { Test-LowLife -NotBefore $n.AddDays(-90) -NotAfter $n.AddDays(-1) -Now $n | Should Be $true }
	}

	Describe 'Get-RunSummary' {
		It 'is quiet on a good Tuesday' {
			$s = Get-RunSummary -RequestExit 0 -DeployExit 0 -Certificates $good -Now $tuesday
			$s.Send | Should Be $false
			$s.Failed | Should Be $false
		}
		It 'sends status on Monday' {
			$s = Get-RunSummary -RequestExit 0 -DeployExit 0 -Certificates $good -Now $monday
			$s.Send | Should Be $true
			$s.Subject | Should Match '^Certificates OK'
			$s.Body | Should Match 'demo'
			$s.Body | Should Match '2027-03-26'
		}
		It 'sends on a failed request' {
			$s = Get-RunSummary -RequestExit 1 -DeployExit 0 -Certificates $good -Now $tuesday -Detail 'DNS problem'
			$s.Send | Should Be $true
			$s.Subject | Should Match '^Certificate problem'
			$s.Body | Should Match 'DNS problem'
		}
		It 'sends on a server that does not present the certificate' { (Get-RunSummary -RequestExit 0 -DeployExit 2 -Certificates $good -Now $tuesday).Subject | Should Match '^Certificate problem' }
		It 'sends on a low certificate' { (Get-RunSummary -RequestExit 0 -DeployExit 0 -Certificates $low -Now $tuesday).Subject | Should Match '^Certificate problem' }
		It 'sends on an unreadable certificate' {
			$s = Get-RunSummary -RequestExit 0 -DeployExit 0 -Certificates $unreadable -Now $tuesday
			$s.Subject | Should Match '^Certificate problem'
			$s.Body | Should Match 'PFX file not found'
		}
		It 'treats no certificates as a problem' { (Get-RunSummary -RequestExit 0 -DeployExit 0 -Certificates @() -Now $tuesday).Failed | Should Be $true }
	}

	Describe 'Invoke-RenewalRun' {
		$script:requestExit = 0
		Mock Invoke-ChildScript { $script:requestExit } -ParameterFilter { $Script -like '*Request-LetsEncryptCert.ps1' }
		Mock Invoke-ChildScript { 0 } -ParameterFilter { $Script -like '*DeploySSLCert.ps1' }
		Mock Get-DeploymentCertificate { $good }
		Mock Send-CertAlert { }
		$run = @{ ConfigPath = $config; DataPath = $workDir }

		It 'is quiet and returns 0 on a good day' {
			Invoke-RenewalRun @run -Now $tuesday | Should Be 0
			Assert-MockCalled Send-CertAlert -Times 0 -Exactly -Scope It
		}
		It 'passes -AuditOnly with -NoDeploy only' {
			Invoke-RenewalRun @run -Now $tuesday | Out-Null
			Assert-MockCalled Invoke-ChildScript -Times 0 -Exactly -Scope It -ParameterFilter { $Arguments -contains '-AuditOnly' }
			Invoke-RenewalRun @run -Now $tuesday -NoDeploy | Out-Null
			Assert-MockCalled Invoke-ChildScript -Times 1 -Exactly -Scope It -ParameterFilter { $Script -like '*DeploySSLCert.ps1' -and $Arguments -contains '-AuditOnly' }
		}
		It 'still deploys when the request failed, and sends one email' {
			$script:requestExit = 1
			Invoke-RenewalRun @run -Now $tuesday | Should Be 1
			$script:requestExit = 0
			Assert-MockCalled Invoke-ChildScript -Times 1 -Exactly -Scope It -ParameterFilter { $Script -like '*DeploySSLCert.ps1' }
			Assert-MockCalled Send-CertAlert -Times 1 -Exactly -Scope It
		}
		It 'puts the last output in the email when a script stops without a log' {
			$script:mail = ''
			Mock Send-CertAlert { $script:mail = $Body }
			Mock Invoke-ChildScript { Set-Content -Path $OutputPath -Value 'first line', '', 'the real reason'; 1 } -ParameterFilter { $Script -like '*DeploySSLCert.ps1' }
			Invoke-RenewalRun @run -Now $tuesday | Should Be 1
			Mock Invoke-ChildScript { 0 } -ParameterFilter { $Script -like '*DeploySSLCert.ps1' }
			$script:mail | Should Match 'DeploySSLCert.ps1 stopped'
			$script:mail | Should Match 'the real reason'
			@(Get-ChildItem (Join-Path $workDir 'logs') -Filter '*.out').Count | Should Be 0
		}
		It 'adds the last output when a script stops after it logged a mismatch' {
			$l = Join-Path $workDir 'mid.log'; $o = Join-Path $workDir 'mid.out'
			Set-Content $l '[Warning] port 443 Mismatch'; Set-Content $o 'the real reason'
			$d = (Get-RunDetail -Script 'X.ps1' -ExitCode 1 -LogFile $l -OutputPath $o) -join '|'
			$d | Should Match 'Mismatch'
			$d | Should Match 'X.ps1 stopped.*the real reason'
		}
		foreach ($end in 'Run complete - exit code 2.', 'Request run complete: 1 certificate(s), 1 failed.') {
			It "leaves the output out when the log ends with '$end'" {
				$l = Join-Path $workDir 'end.log'; $o = Join-Path $workDir 'end.out'
				Set-Content $l '[Warning] port 443 Mismatch', "[Info] $end"; Set-Content $o 'long output'
				(Get-RunDetail -Script 'X.ps1' -ExitCode 2 -LogFile $l -OutputPath $o) -join '|' | Should Be '[Warning] port 443 Mismatch'
			}
		}
		It 'says that a script was stopped and shows its last log lines' {
			$script:mail = ''
			Mock Send-CertAlert { $script:mail = $Body }
			Mock Invoke-ChildScript {
				Set-Content -Path $Arguments[[array]::IndexOf($Arguments, '-LogPath') + 1] -Value '[Info] asking srv9 for its bindings'
				$STOPPED_EXIT
			} -ParameterFilter { $Script -like '*DeploySSLCert.ps1' }
			Invoke-RenewalRun @run -Now $tuesday | Should Be 1
			Mock Invoke-ChildScript { 0 } -ParameterFilter { $Script -like '*DeploySSLCert.ps1' }
			$script:mail | Should Match 'Install and check: stopped, it was not finished after 25 minutes'
			$script:mail | Should Match 'asking srv9 for its bindings'
			$script:mail | Should Match '-AuditOnly'
			$script:mail | Should Match '-Deployment <name> -Force'
			$script:mail | Should Match 'SSRS'
		}
		It 'looks for leftover certificate files only when an install was stopped' {
			Invoke-RenewalRun @run -Now $tuesday | Out-Null
			Assert-MockCalled Invoke-ChildScript -Times 0 -Exactly -Scope It -ParameterFilter { $Arguments -contains '-RemoveLeftovers' }
			$script:mail = ''; $script:clean = 0
			Mock Send-CertAlert { $script:mail = $Body }
			Mock Invoke-ChildScript { if ($Arguments -contains '-RemoveLeftovers') { $script:clean } else { $STOPPED_EXIT } } -ParameterFilter { $Script -like '*DeploySSLCert.ps1' }
			Invoke-RenewalRun @run -Now $tuesday | Should Be 1
			$script:mail | Should Match 'No certificate file was left on a server'
			$script:clean = 1
			Invoke-RenewalRun @run -Now $tuesday | Should Be 1
			$script:mail | Should Match 'CertDeploy_<server>'
			Assert-MockCalled Invoke-ChildScript -Times 2 -Exactly -Scope It -ParameterFilter { $Arguments -contains '-RemoveLeftovers' -and $TimeoutSec -eq 60 }
			Invoke-RenewalRun @run -Now $tuesday -NoDeploy | Out-Null
			Assert-MockCalled Invoke-ChildScript -Times 2 -Exactly -Scope It -ParameterFilter { $Arguments -contains '-RemoveLeftovers' }
			Mock Invoke-ChildScript { 0 } -ParameterFilter { $Script -like '*DeploySSLCert.ps1' }
		}
		It 'keeps a copy of a config that works' {
			Remove-Item "$config.last-good" -ErrorAction SilentlyContinue
			Invoke-RenewalRun @run -Now $tuesday | Out-Null
			Get-Content "$config.last-good" -Raw | Should Be (Get-Content $config -Raw)
		}
		It 'does not keep a copy of a config with a mistake in it' {
			$p = Save-TestConfig 'noservers.json' @(@{ Name = 'demo'; Source = 'LocalPfx'; LocalPfx = $pfx; PasswordFile = $pwFile }) @{ AlertFrom = 'alerts@demo.test'; AlertTo = @('admin@demo.test') }
			Invoke-RenewalRun -ConfigPath $p -DataPath $workDir -Now $tuesday | Out-Null
			Test-Path "$p.last-good" | Should Be $false
		}
		It 'reports a problem when the settings came from the copy' {
			$script:mail = ''
			Mock Send-CertAlert { $script:mail = $Body }
			$SETTINGS_PATH = "$config.last-good"
			Set-Content "$config.last-good" 'old copy'
			Invoke-RenewalRun @run -Now $tuesday | Should Be 1
			$script:mail | Should Match 'run\.json could not be read, or has no AlertFrom and AlertTo'
			Get-Content "$config.last-good" -Raw | Should Match 'old copy'
		}
		It 'shows the output of a stopped script that has no log' {
			$o = Join-Path $workDir 'nolog.out'
			Set-Content $o 'the last output'
			$d = (Get-RunDetail -Script 'Request-LetsEncryptCert.ps1' -ExitCode $STOPPED_EXIT -LogFile (Join-Path $workDir 'nolog.log') -OutputPath $o) -join '|'
			$d | Should Match 'the last output'
			$d | Should Not Match '-AuditOnly'
			Test-Path $o | Should Be $false
		}
		It 'gives both scripts together less than the 1 hour of the scheduled task' {
			$SCRIPT_LIMIT_MINUTES | Should BeGreaterThan 0
			2 * $SCRIPT_LIMIT_MINUTES | Should BeLessThan 55
		}
		It 'keeps warnings about installing the intermediate and about what was not repaired' {
			$l = Join-Path $workDir 'warn.log'
			$want = '[Warning] Installing the intermediate certificate failed: denied', '[Warning] Could not read the intermediate certificates in the PFX: x', '[Warning] Not repaired by this run: a:443'
			Set-Content $l ($want + '[Info] Intermediate certificate installed: CN=x')
			(Get-RunDetail -Script 'X.ps1' -ExitCode 0 -LogFile $l -OutputPath (Join-Path $workDir 'no.out')) -join '|' | Should Be ($want -join '|')
		}
		It 'puts errors before warnings and says how many lines were left out' {
			$l = Join-Path $workDir 'many.log'
			Set-Content $l (@(1..16 | ForEach-Object { "[Warning] srv$_ Mismatch" }) + '[Error] srv the install failed')
			$d = @(Get-RunDetail -Script 'X.ps1' -ExitCode 0 -LogFile $l -OutputPath (Join-Path $workDir 'no.out'))
			$d[0] | Should Be '[Error] srv the install failed'
			$d[1] | Should Be '[Warning] srv1 Mismatch'
			$d.Count | Should Be 16
			$d[15] | Should Match '^2 more problem lines.*many\.log'
		}
		It 'puts a binding that was not put back above all other errors' {
			$l = Join-Path $workDir 'undo.log'
			Set-Content $l (@(1..20 | ForEach-Object { "[Error] srv$_ failed" }) + '[Error] srv these were NOT put back, fix them by hand: ipport=x')
			@(Get-RunDetail -Script 'X.ps1' -ExitCode 0 -LogFile $l -OutputPath (Join-Path $workDir 'no.out'))[0] | Should Match 'NOT put back'
		}
		It 'says nothing about left out lines when all 15 fit' {
			$l = Join-Path $workDir 'fit.log'
			Set-Content $l @(1..15 | ForEach-Object { "[Warning] srv$_ Mismatch" })
			$d = @(Get-RunDetail -Script 'X.ps1' -ExitCode 0 -LogFile $l -OutputPath (Join-Path $workDir 'no.out'))
			$d.Count | Should Be 15
			$d -join '|' | Should Not Match 'more problem'
		}
		It 'puts warnings about the certificate chain and replaced certificates in the email' {
			$script:mail = ''
			Mock Send-CertAlert { $script:mail = $Body }
			Mock Invoke-ChildScript {
				Set-Content -Path $Arguments[[array]::IndexOf($Arguments, '-LogPath') + 1] -Value '[Warning] srv does not send the intermediate certificate', '[Warning] replaced another certificate, OLD1', '[Info] nothing to see'
				0
			} -ParameterFilter { $Script -like '*DeploySSLCert.ps1' }
			Invoke-RenewalRun @run -Now $monday | Should Be 0
			Mock Invoke-ChildScript { 0 } -ParameterFilter { $Script -like '*DeploySSLCert.ps1' }
			$script:mail | Should Match 'does not send the intermediate'
			$script:mail | Should Match 'replaced another certificate'
			$script:mail | Should Not Match 'nothing to see'
		}
		It 'ends with an error when the email fails' {
			Mock Send-CertAlert { throw 'no route to Graph' }
			Invoke-RenewalRun @run -Now $monday | Should Be 1
			(Get-ChildItem (Join-Path $workDir 'logs') -Filter 'CertRenewal_*.log' | Get-Content -Raw) -join '' | Should Match 'email failed'
		}
	}

	Describe 'Invoke-GuardedRun' {
		$script:mail = ''
		Mock Send-CertAlert { $script:mail = "$Subject|$Body" }
		$run = @{ ConfigPath = $config; DataPath = $workDir }
		It 'passes the exit code on and sends nothing itself' {
			Mock Invoke-RenewalRun { 0 }
			Invoke-GuardedRun @run -NoDeploy | Should Be 0
			Assert-MockCalled Invoke-RenewalRun -Times 1 -Exactly -Scope It -ParameterFilter { $NoDeploy -and $ConfigPath -eq $config -and $DataPath -eq $workDir }
			Assert-MockCalled Send-CertAlert -Times 0 -Exactly -Scope It
		}
		It 'sends the error text when the run fails in an unexpected way' {
			Mock Invoke-RenewalRun { throw 'something new' }
			Invoke-GuardedRun @run 2>$null | Should Be 1
			$script:mail | Should Match '^Certificate problem on .*something new'
		}
		It 'ends with an error when that email fails too' {
			Mock Invoke-RenewalRun { throw 'something new' }
			Mock Send-CertAlert { throw 'no route' }
			Invoke-GuardedRun @run 2>$null | Should Be 1
		}
	}

	Describe 'Get-DeploymentCertificate' {
		$pw = New-TestPassword
		New-TestPfx -Path $pfx -Password $pw | Out-Null
		Save-TestPassword -Path $pwFile -Password $pw
		It 'reads the dates of each enabled LocalPfx deployment' {
			$c = @(Get-DeploymentCertificate -ConfigPath $config)
			$c.Count | Should Be 1
			$c[0].Name | Should Be 'demo'
			[Math]::Round(($c[0].NotAfter - $c[0].NotBefore).TotalDays) | Should Be 70
			$c[0].Problem | Should Be ''
		}
		It 'reports a file it cannot read' {
			$bad = Save-TestConfig 'bad.json' @(@{ Name = 'demo'; Source = 'LocalPfx'; LocalPfx = "$pfx.none"; PasswordFile = $pwFile; Servers = @('localhost') })
			@(Get-DeploymentCertificate -ConfigPath $bad)[0].Problem | Should Not Be ''
		}
		It 'reports a config it cannot read' { @(Get-DeploymentCertificate -ConfigPath (Join-Path $workDir 'none.json'))[0].Problem | Should Match 'none.json' }
	}

	Describe 'Alert email' {
		$secret = 'test-secret-value'
		Mock Read-Host { 'test-id' }
		Mock Read-Host { ConvertTo-SecureString $secret -AsPlainText -Force } -ParameterFilter { $AsSecureString }
		Mock Invoke-RestMethod { [pscustomobject]@{ access_token = 'test-access' } } -ParameterFilter { $Uri -like 'https://login.microsoftonline.com/*' }
		Mock Invoke-RestMethod { } -ParameterFilter { $Uri -like 'https://graph.microsoft.com/*' }

		It 'fails clearly before -SetupAlert' { { Send-CertAlert -Subject 's' -Body 'b' -DataPath $workDir } | Should Throw '-SetupAlert' }
		It 'saves the secret encrypted' {
			Save-AlertSecret -DataPath $workDir
			Get-Content (Join-Path $workDir 'alert.secret.xml') -Raw | Should Not Match $secret
		}
		It 'sends from AlertFrom to AlertTo' {
			Send-CertAlert -Subject 'Certificates OK' -Body 'line 1' -DataPath $workDir
			Assert-MockCalled Invoke-RestMethod -Times 1 -Exactly -Scope It -ParameterFilter { $Uri -eq 'https://login.microsoftonline.com/test-id/oauth2/v2.0/token' -and $Body.client_id -eq 'test-id' -and $Body.client_secret -eq $secret }
			Assert-MockCalled Invoke-RestMethod -Times 1 -Exactly -Scope It -ParameterFilter {
				if ($Uri -ne 'https://graph.microsoft.com/v1.0/users/alerts@demo.test/sendMail') { return $false }
				$m = ([Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json).message
				$m.subject -eq 'Certificates OK' -and $m.toRecipients[0].emailAddress.address -eq 'admin@demo.test' -and $m.body.content -eq 'line 1' -and $Headers.Authorization -eq 'Bearer test-access'
			}
		}
		It 'tries again when Microsoft 365 does not answer' {
			Mock Start-Sleep { }
			Mock Import-Clixml { @{ TenantId = 't'; Client = (New-Object pscredential 'c', (New-TestPassword)) } }
			$script:tries = 0
			Mock Invoke-RestMethod { $script:tries++; if ($script:tries -lt 3) { throw 'no answer' } } -ParameterFilter { $Uri -like 'https://graph.microsoft.com/*' }
			Send-CertAlert -Subject 's' -Body 'b' -DataPath $workDir 3>$null
			$script:tries | Should Be 3
			Assert-MockCalled Start-Sleep -Times 2 -Exactly -Scope It -ParameterFilter { $Seconds -eq 60 }
			$script:tries = -10
			{ Send-CertAlert -Subject 's' -Body 'b' -DataPath $workDir 3>$null } | Should Throw 'no answer'
			$script:tries | Should Be -7
			{ Send-CertAlert -Subject 's' -Body 'b' -DataPath $workDir -Attempts 1 } | Should Throw 'no answer'
			$script:tries | Should Be -6
		}
	}

	Describe 'Settings from the config' {
		$entry = @{ Name = 'demo'; Source = 'LocalPfx'; LocalPfx = $pfx; PasswordFile = $pwFile; Servers = @('localhost') }
		$custom = Save-TestConfig 'custom.json' @($entry) @{ DataPath = 'D:\Certs'; AlertFrom = 'from@demo.test'; AlertTo = @('a@demo.test', 'b@demo.test') }
		$relative = Save-TestConfig 'relative.json' @($entry) @{ DataPath = 'certdata' }
		# Loads a script in its own function scope and returns the settings it ends up with.
		function Get-Setting {
			param([string]$Script, [hashtable]$With)
			$f = Join-Path (Split-Path -Parent $scriptPath) $Script
			. $f @With
			[pscustomobject]@{ DataPath = $DataPath; From = $ALERT_FROM; To = @($ALERT_TO) -join ','; Limit = $SCRIPT_LIMIT_MINUTES }
		}
		foreach ($s in 'Invoke-CertRenewal.ps1', 'Request-LetsEncryptCert.ps1') {
			It "$s takes DataPath from the config" { (Get-Setting $s @{ ConfigPath = $custom }).DataPath | Should Be 'D:\Certs' }
			It "$s lets -DataPath win" { (Get-Setting $s @{ ConfigPath = $custom; DataPath = 'E:\Mine' }).DataPath | Should Be 'E:\Mine' }
			It "$s uses the default folder when the config has none" { (Get-Setting $s @{ ConfigPath = $config }).DataPath | Should Be 'C:\ProgramData\CertDeploy' }
			It "$s reads a relative folder from the script folder" { (Get-Setting $s @{ ConfigPath = $relative }).DataPath | Should Be (Join-Path (Split-Path -Parent $scriptPath) 'certdata') }
		}
		It 'takes the addresses from the config' {
			$x = Get-Setting 'Invoke-CertRenewal.ps1' @{ ConfigPath = $custom }
			$x.From | Should Be 'from@demo.test'
			$x.To | Should Be 'a@demo.test,b@demo.test'
		}
		It 'fails clearly when the config has no addresses' {
			$x = Get-Setting 'Invoke-CertRenewal.ps1' @{ ConfigPath = (Save-TestConfig 'plain.json' @($entry)) }
			"$($x.From)$($x.To)" | Should Be ''
			$ALERT_FROM = ''
			{ Send-CertAlert -Subject 's' -Body 'b' -DataPath $workDir } | Should Throw 'Set AlertFrom and AlertTo'
		}
		foreach ($case in @{ N = 'is broken'; T = '{ "Defaults": {,' }, @{ N = 'is missing'; T = $null }, @{ N = 'has the example addresses'; T = '{"Defaults":{"AlertFrom":"alerts@domain.tld","AlertTo":["admin@domain.tld"],"DataPath":"C:\\Other"}}' }) {
			It "uses the last good copy when the config $($case.N)" {
				$p = Join-Path $workDir 'night.json'
				Copy-Item $custom "$p.last-good" -Force
				Remove-Item $p -ErrorAction SilentlyContinue
				if ($case.T) { Set-Content $p $case.T }
				$x = Get-Setting 'Invoke-CertRenewal.ps1' @{ ConfigPath = $p }
				"$($x.DataPath) $($x.From) $($x.To)" | Should Be 'D:\Certs from@demo.test a@demo.test,b@demo.test'
			}
		}
		It 'uses the config and not the copy when the config works' {
			$p = Save-TestConfig 'both.json' @($entry) @{ AlertFrom = 'new@demo.test'; AlertTo = @('n@demo.test') }
			Copy-Item $custom "$p.last-good"
			(Get-Setting 'Invoke-CertRenewal.ps1' @{ ConfigPath = $p }).From | Should Be 'new@demo.test'
		}
		foreach ($case in @(40, 40), @('50', 50), @(0, 25), @('soon', 25), @(5000, 25), @($null, 25)) {
			It "gives each script $($case[1]) minutes when ScriptLimitMinutes is '$($case[0])'" {
				$p = Save-TestConfig 'limit.json' @($entry) @{ ScriptLimitMinutes = $case[0] }
				(Get-Setting 'Invoke-CertRenewal.ps1' @{ ConfigPath = $p }).Limit | Should Be $case[1]
			}
		}
		It 'sends to every address' {
			Mock Import-Clixml { @{ TenantId = 't'; Client = (New-Object pscredential 'c', (New-TestPassword)) } }
			Mock Invoke-RestMethod { [pscustomobject]@{ access_token = 'x' } }
			$ALERT_TO = @('a@demo.test', 'b@demo.test')
			Send-CertAlert -Subject 's' -Body 'b' -DataPath $workDir
			Assert-MockCalled Invoke-RestMethod -Times 1 -Exactly -Scope It -ParameterFilter {
				if ($Uri -notlike 'https://graph.microsoft.com/*') { return $false }
				$r = @(([Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json).message.toRecipients)
				$r.Count -eq 2 -and $r[0].emailAddress.address -eq 'a@demo.test' -and $r[1].emailAddress.address -eq 'b@demo.test'
			}
		}
	}

	Describe 'Invoke-ChildScript' {
		It 'returns the exit code of the script' {
			$child = Join-Path $workDir 'child test.ps1'
			Set-Content $child 'param([string]$A) if ($A -eq "x y") { exit 3 } else { exit 4 }'
			Invoke-ChildScript -Script $child -Arguments @('-A', 'x y') | Should Be 3
		}
		It 'keeps the output, errors included' {
			$child = Join-Path $workDir 'broken.ps1'
			$out = Join-Path $workDir 'broken.out'
			Set-Content $child 'Write-Output "started"; throw "the real reason"'
			Invoke-ChildScript -Script $child -OutputPath $out | Should Be 1
			Get-Content $out -Raw | Should Match 'started'
			Get-Content $out -Raw | Should Match 'the real reason'
		}
		It 'passes a folder that has a space and ends with a backslash' {
			$child = Join-Path $workDir 'folder.ps1'
			Set-Content $child 'param([string]$A, [string]$B) if ($A -eq "C:\a b\" -and $B -eq "next") { exit 5 } else { exit 6 }'
			Invoke-ChildScript -Script $child -Arguments @('-A', 'C:\a b\', '-B', 'next') | Should Be 5
		}
		It 'stops a script that hangs, with the programs it started, and keeps its output' {
			$child = Join-Path $workDir 'hang.ps1'
			$out = Join-Path $workDir 'hang.out'
			$id = Join-Path $workDir 'hang.pid'
			Set-Content $child "Write-Output 'before the hang'; `$p = Start-Process ping.exe -ArgumentList '-n 90 127.0.0.1' -NoNewWindow -PassThru; Set-Content '$id' `$p.Id; `$p.WaitForExit()"
			$watch = [Diagnostics.Stopwatch]::StartNew()
			Invoke-ChildScript -Script $child -OutputPath $out -TimeoutSec 15 | Should Be $STOPPED_EXIT
			$watch.Elapsed.TotalSeconds | Should BeLessThan 45
			Get-Content $out -Raw | Should Match 'before the hang'
			Get-Process -Id (Get-Content $id) -ErrorAction SilentlyContinue | Should BeNullOrEmpty
		}
	}
}
finally {
	Remove-Item -Path $workDir -Recurse -Force
}
