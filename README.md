# Blue Team Detection Dashboards for Kibana

A single importable bundle (`blue-team-detection-dashboards.ndjson`) containing **52 saved objects**: 2 data views, 39 visualizations, 7 saved searches, and 4 dashboards. Everything is prefixed `[Blue Team]` so it's easy to find (and delete) in the saved-objects library.

## The four dashboards

**1. SOC Overview — Detections & Alerts** (`.alerts-security.alerts-*`)
Total / open / critical+high alert counts, alerts over time stacked by severity, top firing detection rules, rule tags (MITRE ATT&CK tactics on prebuilt rules), top hosts and users, workflow status, and a critical/high triage table. Auto-refreshes every 60 seconds — this is the wall-screen dashboard.

**2. Authentication & Identity** (logs data view)
Failed vs. successful logon trends, unique users and source IPs with failures (brute-force / password-spray indicators), auth actions, Windows logon types, and a raw failed-auth triage table.

**3. Endpoint & Process Activity** (logs data view)
Process-start volume by host, top process names, suspicious PowerShell command lines (encoding, download cradles, bypass/hidden flags), LOLBin executions (certutil, mshta, regsvr32, rundll32, wmic, etc.), registry Run-key modifications, and scheduled-task/service-creation events (4698 / 4697 / 7045).

**4. Network & DNS Detections** (logs data view)
Traffic direction and byte volume over time, top destination ports, top destinations by bytes sent (exfil watch), top DNS registered domains, DNS TXT-query hunting, IDS signatures (Suricata/Zeek), and an uncommon-outbound-ports triage search.

Extra saved searches not embedded in a dashboard (find them in Discover): `[Blue Team] LOLBin executions (hunt)`.

## Importing

Kibana UI: **Stack Management → Saved Objects → Import**, select the `.ndjson` file, keep "Check for existing objects" enabled, and resolve any conflicts (typically only the data views if you already have similar ones — you can remap panels to your existing data views during import).

Or via API:

```bash
curl -X POST "https://YOUR-KIBANA:5601/api/saved_objects/_import?overwrite=true" \
  -H "kbn-xsrf: true" -u elastic:PASSWORD \
  --form file=@blue-team-detection-dashboards.ndjson
```

If you use Kibana spaces, add the space prefix: `/s/<space-id>/api/saved_objects/_import`.

The objects are authored in the classic saved-object format that Kibana migrates automatically on import, so they work on 7.10+ and 8.x. Each panel is a standard aggregation-based visualization — open any panel and choose **Convert to Lens** if you prefer the modern editor.

## Data prerequisites

Everything assumes **ECS-normalized data**, which you get for free from Elastic Agent integrations or Beats:

| Dashboard | Index pattern | Typical sources |
|---|---|---|
| SOC Overview | `.alerts-security.alerts-*` | Elastic Security **detection rules enabled** (Security → Rules) |
| Authentication | `logs-*,winlogbeat-*,filebeat-*,packetbeat-*,auditbeat-*` | System integration, Windows integration, auditbeat, SSH/auth logs via filebeat |
| Endpoint & Process | same logs data view | Elastic Defend, Sysmon via the Windows integration, winlogbeat, auditbeat |
| Network & DNS | same logs data view | packetbeat / Network Packet Capture, Elastic Defend network events, Suricata or Zeek via filebeat |

If your indices are named differently (e.g., Wazuh, Logstash pipelines, custom index names), edit the two data views after import — **Stack Management → Data Views** — and change the index patterns. All panels reference the data views by ID, so nothing else needs to change as long as your fields follow ECS.

## Known caveats & tuning

- **Empty SOC Overview?** The alert indices are hidden system indices. On newer 8.x versions, recreate the data view with the pattern `.alerts-security.alerts-*` and tick **Allow hidden and system indices** under advanced options, then re-point the panels (or just re-import and remap during conflict resolution). Also confirm detection rules are actually enabled and firing.
- **KQL wildcards are case-sensitive** on keyword/wildcard fields. The suspicious-PowerShell query covers common casings (`*EncodedCommand*`, `*-enc*`, `*bypass*`, `*Bypass*`, ...) but you should extend it with variants seen in your telemetry.
- **Windows logon types** panel uses `winlog.logon.type`, populated by the Windows Security integration/winlogbeat security module. It will be empty for non-Windows-only environments — safe to delete.
- **IDS signatures** panel aggregates on `rule.name`. Filebeat's Suricata/Zeek modules populate it; if yours lands in `suricata.eve.alert.signature`, edit the panel's field.
- **Registry Run-key** panel matches `registry.path` containing both `CurrentVersion` and `Run` (covers Run and RunOnce). Requires Sysmon event 13 or Elastic Defend registry events.
- The hunt queries (uncommon ports, DNS TXT, suspicious PowerShell, LOLBins) are deliberately broad **starting points**, not tuned detections. Expect benign hits; filter out your known-good software and admin tooling, then consider promoting the refined queries to actual detection rules (Security → Rules → Create rule) so they alert instead of just visualize.

## Suggested next steps

Enable the Elastic prebuilt detection rules relevant to your OS mix so the SOC Overview has alert data to summarize; add threshold rules for the brute-force patterns this bundle surfaces (e.g., N failed logons per user/IP per 5 minutes); and set the SOC Overview as your team's default landing dashboard.
