# Join a fresh server to the domain, then restart it. It also gets a local
# administrator with the same name as the domain user but another password, so a
# login that loses its domain ends up at the wrong account.
param([string] $Domain, [string] $NetBIOS, [string] $Password, [string] $User, [string] $LocalPassword)
$ErrorActionPreference = "Stop"
$secure = ConvertTo-SecureString $Password -AsPlainText -Force
Set-NetFirewallProfile -All -Enabled False
New-LocalUser -Name $User -Password (ConvertTo-SecureString $LocalPassword -AsPlainText -Force) | Out-Null
Add-LocalGroupMember -Group Administrators -Member $User
Set-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System LocalAccountTokenFilterPolicy 1 -Type DWord
$install = Start-Process msiexec -ArgumentList "/i C:\openssh.msi /qn" -Wait -PassThru
if ($install.ExitCode) { throw "OpenSSH setup failed with $($install.ExitCode)" }
Set-Service sshd -StartupType Automatic
$administrator = [pscredential]::new("$NetBIOS\Administrator", $secure)
Add-Computer -DomainName $Domain -NewName MEMBER -Credential $administrator -Force
shutdown /r /t 5
