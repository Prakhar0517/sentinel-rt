# DDoS, Front Door and WAF readiness

This is a review of configuration and logs. It sends no test traffic.

## Real simulations

Microsoft allows DDoS simulations against Azure only through its approved partners. As of
December 2026 those were MazeBolt, Red Button and RedWolf. The targets must be Azure public IP
addresses in a subscription the user owns, with Azure DDoS Protection turned on. Check the
current list and rules first, because they change:
<https://learn.microsoft.com/azure/ddos-protection/test-through-simulations>

Help the user prepare for one: which address, which quiet window, who watches, who can stop
it, what counts as passing. Don't build or run a substitute.

## Read the configuration

Ask before using the user's Azure sign-in. Without a shell, give them the commands for their own
terminal or Azure Cloud Shell, and work from the output they paste. These only read:

```
az network public-ip list --query "[].{name:name, ip:ipAddress, protection:ddosSettings.protectionMode}" -o table
az network vnet list --query "[].{name:name, group:resourceGroup, ddos:enableDdosProtection}" -o table
az network ddos-protection list -o table
az monitor diagnostic-settings list --resource <public IP or Front Door resource ID>
az network front-door waf-policy list -g <resource group> --query "[].{name:name, state:policySettings.enabledState, mode:policySettings.mode}" -o table
```

Check that:

1. Every public IP address that matters is protected, by its own setting or its virtual network's plan.
2. The WAF is in Prevention mode. Detection mode logs attacks and lets them through.
3. Rate-limit rules exist for expensive pages such as sign-in and search.
4. The origin accepts traffic only from Front Door. Otherwise an attacker can go straight to it.
5. Diagnostic logs reach a workspace, and someone is alerted when mitigation starts
   (the `IfUnderDDoSAttack` metric).
6. A named person knows what to do at 3 a.m., including whom to call.

## Read the logs

```kusto
AzureDiagnostics
| where Category in ("DDoSProtectionNotifications", "DDoSMitigationFlowLogs")
| summarize count() by Category, bin(TimeGenerated, 1d)
```

```kusto
AzureDiagnostics
| where Category =~ "FrontDoorWebApplicationFirewallLog"
| summarize count() by action_s, bin(TimeGenerated, 1d)
```

No DDoS rows can simply mean no attack. Confirm the diagnostic setting before calling it a gap.
Microsoft said that the separate `DDoSMitigationReports` category would stop around August 2026,
so check any runbook that depends on it.

## Say what this proves

A clean review shows the protection is configured. It doesn't show how it behaves under attack.
Only an approved simulation shows that, so don't write that the service "withstands" DDoS.
