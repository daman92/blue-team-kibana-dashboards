# Blue Team Detection Dashboards for Kibana

Two importable bundles. The core bundle (`blue-team-detection-dashboards.ndjson`) contains **52 saved objects**: 2 data views, 39 visualizations, 7 saved searches, and 4 dashboards. The add-on bundle (`blue-team-ot-ics-dashboard.ndjson`, 15 objects) is a standalone OT/ICS network-visibility dashboard, tuned for Security Onion and identical to the OT dashboard inside the Security Onion build below — see its section. Everything is prefixed `[Blue Team]` so it's easy to find (and delete) in the saved-objects library.

## The four core dashboards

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

## 5. OT/ICS Network Visibility (standalone, Security Onion–tuned)

`blue-team-ot-ics-dashboard.ndjson` — a standalone OT/ICS dashboard you can import on its own. It's tuned for Security Onion and is byte-identical to the OT dashboard inside `blue-team-security-onion.ndjson` (same object IDs), so importing both is idempotent — no duplicate dashboard, no data-view conflict. It ships its own `so-*,logs-*` data view, so it has no dependency on the generic core bundle.

**What it shows:** passive discovery of industrial protocols anywhere on the monitored network — event volume, distinct ICS talkers and probable PLC/RTU endpoints, traffic over time by protocol port, top client-to-device conversations, Modbus and DNP3 function-code breakdowns, a count of write/control operations, ICS-related IDS signatures, plus two triage searches: **ICS protocols crossing the IT/OT or internet boundary** (any ICS-port flow with a non-RFC1918 endpoint) and **ICS write & control commands** (Modbus `WRITE_*`, DNP3 `OPERATE`/`RESTART`/`STOP`/etc.).

**Detection logic:** panels match on well-known ICS ports — 102 (S7comm), 502 (Modbus), 789 (Red Lion), 1740/2455 (CODESYS), 1911/4911 (Niagara Fox), 1962 (PCWorx), 2222/44818 (EtherNet/IP), 2404 (IEC 60870-5-104), 4840 (OPC UA), 5006/5007 (MELSEC), 5094 (HART-IP), 9600 (Omron FINS), 18245/18246 (GE SRTP), 20000 (DNP3), 20547 (ProConOS), 34962-34964 (PROFINET), 47808 (BACnet) — plus Security Onion's Zeek ICS datasets (`event.dataset` of `modbus`, `dnp3`, `bacnet`, `enip`, `cip`, `opcua`, `profinet`, `ecat`, `cotp`, `bsap`, `s7comm` — all enabled by default in SO's Zeek). Port matching works with any flow source; the function-code and write-command panels use SO's real Zeek fields `modbus.function` (values `READ_*`/`WRITE_*`) and `dnp3.fc_request` (values `OPERATE`/`WRITE`/`RESTART`/…), taken directly from SO's `zeek.modbus` / `zeek.dnp3` ingest parsers.

**Field convention:** these are Security Onion's parser field names. On a plain Elastic stack ingesting Zeek via the Filebeat/Elastic Zeek integration, the equivalent fields are namespaced differently — `event.dataset:"zeek.modbus"` with `zeek.modbus.function`, etc. Ask if you want a generic-Elastic variant of this dashboard.

**Tuning notes:** port-based matching will false-positive if unrelated software happens to use these ports (9600 and 2222 are the usual offenders) — filter by your OT subnets to tighten it. The boundary-violation search treats non-RFC1918 as "external"; add your own IT ranges to the exclusion list to also catch IT-to-OT crossings, and add IPv6 ranges if you route it. If any ICS protocol shows up where you didn't expect OT to exist at all, treat that as a finding in itself — shadow OT and internet-exposed PLCs are exactly what this dashboard is for.

---

# Security Onion build

`blue-team-security-onion.ndjson` is a Security Onion–tuned build of all five dashboards in a single import (64 saved objects: 1 data view, 50 visualizations, 8 saved searches, 5 dashboards). Object IDs are prefixed `bt-so-` and titles tagged `[SO]`, so it coexists with the generic bundles above in the same Kibana without ID collisions — you can import both and delete whichever you don't want.

Everything below was verified against the Security Onion 2.4 documentation and SO's own Elasticsearch ingest parsers, not assumed.

## Import

Same as the others — Kibana → Stack Management → Saved Objects → Import (Kibana is reachable from SO's menu). On a **distributed** deployment with search nodes, if panels come up empty, edit the data view and switch the pattern to the cross-cluster form `*:so-*,*:logs-*`.

## One data view

`Blue Team (Security Onion) - Logs` → **`so-*,logs-*`**. SO stores Zeek/Suricata metadata in `so-*` data streams; Elastic Agent endpoint/integration data lands in `logs-*` data streams. Every panel references this one data view by ID, so if your naming differs, one edit fixes all five dashboards.

## What lights up, and from where

| Dashboard | Data source | Works out of the box? |
|---|---|---|
| **SOC Overview – Suricata NIDS** | Suricata alerts (`so-*`) | **Yes** — this is SO's core |
| **Network & DNS** | Zeek/Suricata metadata (`so-*`) | **Yes** — SO's core |
| **OT/ICS** | Zeek ICS analyzers (`so-*`) | **Yes** if you have ICS traffic — analyzers are on by default |
| **Authentication & Identity** | Elastic Agent host logs (`logs-*`) | Only if you've deployed the Elastic Agent on endpoints |
| **Endpoint & Process** | Elastic Agent / Defend (`logs-*`) | Only if you've deployed the Elastic Agent on endpoints |

SO's strength is network monitoring, so the NIDS, Network, and OT dashboards are the ones that populate on a stock install. Auth and Endpoint need host agents — deploy the Elastic Agent from SO's Downloads page to feed them.

## What changed versus the generic build, and why

**SOC Overview was rebuilt on Suricata NIDS alerts.** SO doesn't populate Elastic's `.alerts-security.alerts-*` detection index by default — it runs its own detection pipeline. So every panel now filters on `event.module:"suricata" and event.dataset:"alert"` and uses SO's alert fields:

| Generic (Elastic detection engine) | Security Onion |
|---|---|
| `.alerts-security.alerts-*` index | `so-*` with `event.module:"suricata" and event.dataset:"alert"` |
| `kibana.alert.rule.name` | `rule.name` (the signature) |
| `kibana.alert.severity` | `event.severity_label` — 4=critical, 3=high, 2=medium, 1=low (plus numeric `event.severity`) |
| `kibana.alert.workflow_status` | *(no raw-event equivalent — SO tracks acknowledge/escalate in the SOC console; panel removed)* |
| `kibana.alert.rule.tags` (MITRE) | *(removed — Suricata alerts don't carry ATT&CK tags; `rule.category`/classtype exists but wasn't in SO's documented alert field set, so it's left out to avoid an empty panel)* |

**OT/ICS uses SO's real Zeek field names** (pulled from `salt/elasticsearch/files/ingest/zeek.modbus` and `zeek.dnp3`):

| Generic | Security Onion |
|---|---|
| `event.dataset:"zeek.modbus"` | `event.dataset:"modbus"` |
| `zeek.modbus.function` | `modbus.function` (values `READ_*` / `WRITE_*`) |
| `event.dataset:"zeek.dnp3"` | `event.dataset:"dnp3"` |
| `zeek.dnp3.function.request` | `dnp3.fc_request` (values `OPERATE` / `WRITE` / `RESTART` / …) |

The cross-protocol overview also matches SO's other default ICS analyzers by dataset (`bacnet`, `enip`, `cip`, `opcua`, `profinet`, `ecat`, `cotp`, `bsap`, `s7comm`) alongside the port list. Note SO ships its own per-protocol ICS dashboards — this one adds the cross-protocol view, IT/OT boundary-crossing search, and write/control-command auditing that those don't emphasize.

**Network dashboard was decoupled from `network.direction`.** That field isn't reliably populated on Zeek conn data, so the direction-based panels were re-based on `network.transport`, `network.bytes`, and `destination.port` (all reliably present). One consequence: the uncommon-ports hunt now spans both directions — filter by your `HOME_NET` to focus on egress.

**Auth and Endpoint** were repointed to the SO data view but otherwise unchanged — their ECS fields (`event.category:authentication`, `process.*`, `event.code`, `winlog.logon.type`) are exactly what the Elastic Agent produces, and SO adheres to ECS.

## A couple of things to confirm in your instance

- Run `event.dataset:modbus` (and `dnp3`) in Hunt and glance at the field list to confirm `modbus.function` / `dnp3.fc_request` match your version — these came from the 2.4 parsers and are stable, but a quick look costs nothing.
- If you later enable host-based detections in SO and want them on the SOC Overview, add panels on whatever index/fields they produce; the NIDS overview here won't include them automatically.
- These live in the **Kibana** app, not SO's own **SOC** Dashboards/Hunt pages, which are a separate system.

To add the SO build to your repo:

```bash
git add blue-team-security-onion.ndjson README-blue-team-dashboards.md
git commit -m "Add Security Onion-tuned dashboard build"
git push
```
