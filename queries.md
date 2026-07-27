# Dashboard Queries

Raw KQL/query logic behind each panel in `dashboard_export.ndjson`, kept here separately so
they're easy to read/copy without opening Kibana.

## 1. Brute Force Detection

**Failed logins per source IP (line chart, 5-min buckets)**
```
event.action:"logon-failed" or winlog.event_id:4625
```
Bucketed by `source.ip`, aggregated as count over a rolling 5-minute window.

**Top offending IPs (data table)**
```
event.action:"logon-failed" and event.outcome:"failure"
| stats count by source.ip, user.name
| sort count desc
| limit 20
```

**Threshold alert logic**: flag any `source.ip` with more than 10 failed logons against more than
3 distinct usernames within a 5-minute window (classic credential-stuffing / brute-force pattern).

---

## 2. Privilege Escalation Tracker

**New admin group membership (table)**
```
winlog.event_id:4728 or winlog.event_id:4732
```
(4728 = member added to global group, 4732 = member added to local group — filtered to
Administrators / Domain Admins group names)

**Elevated token use anomaly**
```
winlog.event_data.TokenElevationType:"%%1937" and user.name != "SYSTEM"
```
Cross-referenced against a 30-day baseline of each account's normal elevation frequency —
panel highlights accounts elevating for the first time or far above their baseline.

---

## 3. Exfiltration Watch

**Outbound data volume per host/destination (area chart)**
```
network.direction:"outbound"
| stats sum(network.bytes) by source.ip, destination.ip
```

**DNS tunnelling indicator (bar chart)**
```
dns.qtype_name:("TXT" or "NULL") and dns.query.length > 50
| stats count by dns.query.registered_domain, source.ip
```
Same logic used in the Sigma rule from the APT simulation task — kept consistent across
both projects so the dashboard and the detection rule agree on what "abnormal" looks like.

---

## 4. Overview / Alert Summary

Combines the three panels above into one rollup, colour-coded:
- 🔴 Red — brute-force threshold breached
- 🟠 Orange — privilege escalation anomaly
- 🟡 Yellow — exfiltration volume/DNS anomaly

Sorted by most recent event first, so it reads like an alert queue rather than a static report.
