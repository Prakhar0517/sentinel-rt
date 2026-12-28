# Did monitoring notice the test?

Use this after a scan, to compare what should have been logged and alerted with what was.

## Before querying

Write down from the audit log: when the scan started and ended (UTC), the target, and the address
the scan came from as the target's network saw it. NAT or a VPN can make that different from the
computer's own address, so ask or check.

Agree what the user expects to happen. "Logged but no alert" can be the right design for a
slow internal scan and a gap for an internet-facing one.

Logs arrive late. Allow at least 15 minutes, and longer for Traffic Analytics, which processes
flows in batches. Calling something a gap before the data arrives is the most common mistake here.

## Queries

Replace the four values at the top. Run them in the Log Analytics workspace, or give them to the
user to run. A table exists only if that log is being collected, so an error naming the table is
itself a finding.

```kusto
let source = "203.0.113.5";
let targets = "10.20.0.0/24";
let started = datetime(2027-01-10T11:00:00Z);
let ended = datetime(2027-01-10T11:10:00Z);
```

Azure Firewall, network rules (resource-specific logs):

```kusto
AZFWNetworkRule
| where TimeGenerated between (started .. ended + 15m)
| where SourceIp == source and ipv4_is_in_range(DestinationIp, targets)
| summarize Attempts = count(), Ports = dcount(DestinationPort) by Action, DestinationIp
```

Virtual network flow logs, through Traffic Analytics:

```kusto
NTANetAnalytics
| where FlowStartTime between (started .. ended)
| where SrcIp == source and ipv4_is_in_range(DestIp, targets)
| summarize Flows = count(), Ports = dcount(DestPort) by FlowStatus, DestIp
```

Alerts from Microsoft Sentinel, Defender and connected products:

```kusto
SecurityAlert
| where TimeGenerated between (started .. ended + 1d)
| where Entities has source or CompromisedEntity has source
| project TimeGenerated, StartTime, AlertName, AlertSeverity, ProductName, Tactics, Techniques
```

An alert may name the target or a host name and not the source address. If this returns nothing,
look at every alert in the period before calling it a gap.

## Result

| Expected | Logged? | Alerted? | Delay | Verdict |
| --- | --- | --- | --- | --- |
| Firewall sees the scan | | | | Works, gap, or not collected |

Keep these apart: the log isn't collected; it is collected but no rule looks at it; a rule exists
but didn't fire; it alerted but nobody was told. Each has a different fix.

In MITRE ATT&CK terms a port scan is T1046, Network Service Discovery, from inside, and T1595.001,
Active Scanning: Scanning IP Blocks, from the internet.
