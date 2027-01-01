$all = Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True
$ports = @{}; Get-NetFirewallPortFilter -PolicyStore ActiveStore | ForEach-Object { $ports[$_.InstanceID] = $_ }
"--- targets"
$all | ForEach-Object { "$($ports[$_.InstanceID].DynamicTarget) | $($ports[$_.InstanceID].DynamicTransport)" } | Group-Object | ForEach-Object { "$($_.Count) $($_.Name)" }
"--- the rules with Wi-Fi in the name"
$all | Where-Object Name -match 'WiFi|WFD|Direct' | ForEach-Object { $_ | Format-List * | Out-String; $ports[$_.InstanceID] | Format-List * | Out-String }
"--- registry"
$key = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
$key.PSObject.Properties | Where-Object { "$($_.Value)" -match 'TTK' } | ForEach-Object { "$($_.Name) = $($_.Value)" }
