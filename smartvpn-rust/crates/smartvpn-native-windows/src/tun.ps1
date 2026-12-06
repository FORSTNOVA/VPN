$uplink=(Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object DestinationPrefix | Select-Object -First 1).InterfaceIndex
$adapter=Get-NetAdapter -Name SmartVPN
$index=$adapter.ifIndex
New-NetIPAddress -InterfaceIndex $index -IPAddress 198.18.0.1 -PrefixLength 16 -PolicyStore ActiveStore | Out-Null
Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -NlMtuBytes 1500 -InterfaceMetric 1 -PolicyStore ActiveStore
Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses 198.18.0.2
$deadline=(Get-Date).AddSeconds(10)
while ((Get-NetIPAddress -InterfaceIndex $index -IPAddress 198.18.0.1).AddressState -ne 'Preferred'){
 if ((Get-Date) -gt $deadline){throw 'SmartVPN IPv4 address did not become ready'}
 Start-Sleep -Milliseconds 100
}
foreach($cidr in '0.0.0.0/1','128.0.0.0/1'){
 New-NetRoute -InterfaceIndex $index -DestinationPrefix $cidr -NextHop 0.0.0.0 -PolicyStore ActiveStore | Out-Null
}
"$uplink,$index"
