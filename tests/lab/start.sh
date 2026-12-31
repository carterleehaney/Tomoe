#!/usr/bin/env bash
# Start a throwaway Active Directory domain for the integration tests: a domain
# controller and a member server, as KVM virtual machines on a private network.
# Needs root, KVM, about 30 GB of disk and 8 GB of memory. Usage: start.sh DIR
#
# Everything after the first boot is done with Tomoe itself, from this machine.
set -euo pipefail

work=$1
here=$(cd "$(dirname "$0")" && pwd)
domain=corp.test
netbios=CORP
user=tomoeit
password='Tomoe-Domain-Pw9!'
local_password='Tomoe-Local-Pw7!'
controller=10.77.0.10
member=10.77.0.11
disk='https://go.microsoft.com/fwlink/p/?linkid=2195166&clcid=0x409&culture=en-us&country=us' # Windows Server 2022 evaluation
openssh=https://github.com/PowerShell/Win32-OpenSSH/releases/download/10.4.0.0p1-Preview/OpenSSH-Win64-v10.4.0.0.msi
openssh_sha256=788d8643464a01eb63640a2fd746f9ed23d106b5a901a35f88dc8cd40e446ac9

log() { echo "[$(date +%T)] $*"; }

# Retry a Tomoe call until it works, for up to 15 minutes.
until_works() {
  local deadline=$((SECONDS + 900)) output
  until output=$(tomoe "$@" 2>&1); do
    if ((SECONDS > deadline)); then
      echo "$output"
      return 1
    fi
    sleep 5
  done
}

mkdir -p "$work"
cd "$work"
log "Downloading"
aria2c --quiet --split=16 --max-connection-per-server=16 --min-split-size=16M --file-allocation=none -o base.vhd "$disk" &
download=$!
curl -fsSL --retry 3 -o openssh.msi "$openssh"
echo "$openssh_sha256  openssh.msi" | sha256sum --check --quiet
wait "$download"
log "Downloaded $(du -h base.vhd | cut -f1)"

log "Starting the network"
ip link add lab0 type bridge
ip address add 10.77.0.1/24 dev lab0
ip link set lab0 up
iptables -I FORWARD -i lab0 -j ACCEPT # Docker drops forwarded traffic by default
dnsmasq --port=0 --interface=lab0 --bind-interfaces --dhcp-range=10.77.0.10,10.77.0.11 \
  --dhcp-host=52:54:00:77:00:10,$controller --dhcp-host=52:54:00:77:00:11,$member \
  --dhcp-option=option:router --dhcp-option=option:dns-server,$controller --pid-file="$work/dnsmasq.pid"

log "Starting the servers"
mkdir -p answer
sed "s/@ADMIN_PASSWORD@/$password/" "$here/Unattend.xml" >answer/Unattend.xml
genisoimage -quiet -J -r -o answer.iso answer
for number in 10 11; do
  qemu-img create -q -f qcow2 -b base.vhd -F vpc "vm$number.qcow2"
  ip tuntap add "lab0-$number" mode tap
  ip link set "lab0-$number" master lab0 up
  qemu-system-x86_64 -enable-kvm -machine pc -smp 2 -m 3584 \
    -cpu host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time \
    -drive "file=vm$number.qcow2,if=ide,cache=unsafe" -drive file=answer.iso,if=ide,media=cdrom,readonly=on \
    -netdev "tap,id=net,ifname=lab0-$number,script=no,downscript=no" \
    -device "e1000e,netdev=net,mac=52:54:00:77:00:$number" \
    -display none -vga std -monitor "unix:vm$number.monitor,server,nowait" -pidfile "vm$number.pid" -daemonize
done
for host in $controller $member; do
  until_works winrm "$host" -u Administrator -p "$password" -c hostname
  log "$host is up"
done

log "Creating the domain"
admin=(-u Administrator -p "$password")
common="-Domain $domain -NetBIOS $netbios -Password $password"
tomoe winrm $controller "${admin[@]}" -s "$here/controller.ps1" -a="$common"
until_works winrm $controller -d $netbios "${admin[@]}" -c "Get-ADUser Administrator | Out-Null"
tomoe winrm $controller -d $netbios "${admin[@]}" -c "
  \$password = ConvertTo-SecureString '$password' -AsPlainText -Force
  New-ADUser $user -AccountPassword \$password -UserPrincipalName $user@$domain -Enabled \$true
  Add-ADGroupMember 'Domain Admins' $user"

log "Joining the member server"
tomoe winrm $member "${admin[@]}" --upload openssh.msi 'C:\openssh.msi'
tomoe winrm $member "${admin[@]}" -s "$here/member.ps1" -a="$common -User $user -LocalPassword $local_password"
until_works winrm $member -d $netbios -u $user -p "$password" -c hostname
until_works ssh $member -d $netbios -u $user -p "$password" -c hostname
tomoe winrm $member -d $netbios -u $user -p "$password" -s "$here/https.ps1" -a="-Address $member" --json |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["hosts"][0]["output"])' >ca.pem
grep -q "END CERTIFICATE" ca.pem

{
  echo "TOMOE_IT_HOST=$member"
  echo "TOMOE_IT_DOMAIN=$netbios"
  echo "TOMOE_IT_DNS_DOMAIN=$domain"
  echo "TOMOE_IT_LOCAL_PASSWORD=$local_password"
  echo "TOMOE_IT_WINRM_CA=$work/ca.pem"
  for protocol in SSH WINRM SMB; do
    echo "TOMOE_IT_${protocol}_USER=$user"
    echo "TOMOE_IT_${protocol}_PASSWORD=$password"
  done
} >lab.env
log "Ready"
