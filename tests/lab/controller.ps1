# Turn a fresh server into the domain controller of a new domain, then restart it.
param([string] $Domain, [string] $NetBIOS, [string] $Password)
$ErrorActionPreference = "Stop"
$secure = ConvertTo-SecureString $Password -AsPlainText -Force
Set-NetFirewallProfile -All -Enabled False
Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null
Install-ADDSForest -DomainName $Domain -DomainNetbiosName $NetBIOS -SafeModeAdministratorPassword $secure `
  -InstallDns -NoRebootOnCompletion -Force | Out-Null
shutdown /r /t 5
