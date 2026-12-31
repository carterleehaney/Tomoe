# Add a WinRM HTTPS listener with a self-signed certificate, and print that certificate as PEM.
param([Parameter(Mandatory)] [string] $Address)
$ErrorActionPreference = "Stop"
$certificate = New-SelfSignedCertificate -Subject "CN=tomoe-it" -CertStoreLocation Cert:\LocalMachine\My `
  -KeyUsage CertSign, DigitalSignature, KeyEncipherment `
  -TextExtension "2.5.29.17={text}IPAddress=$Address", "2.5.29.19={critical}{text}CA=true"
Get-ChildItem WSMan:\localhost\Listener | Where-Object Keys -Contains "Transport=HTTPS" | Remove-Item -Recurse
New-Item WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $certificate.Thumbprint -Force | Out-Null
"-----BEGIN CERTIFICATE-----"
[Convert]::ToBase64String($certificate.RawData, "InsertLineBreaks") -split "`r`n"
"-----END CERTIFICATE-----"
