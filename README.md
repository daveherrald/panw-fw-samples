# panw-fw-samples

Synthetic Palo Alto Networks (PAN-OS) firewall log samples in four wire formats, across
every major log type, for building and testing log pipelines, SIEM and data-lake ingestion,
schema normalization (OCSF, ECS), detection engineering, and demos.

The same event is emitted in all four formats and aligned line for line, so you can build a
parser against one format and check it against the others on identical data.

## What is in here

- **9 log types**, 100,000 events each (900,000 events total).
- **4 formats** per event: native syslog CSV, JSON, CEF, and LEEF.
- **Every field** in each type's schema is populated (the `FUTURE_USE` placeholder fields are intentionally left empty, which matches real PAN-OS output).
- Timestamps are spread across a recent 30-day window, so "last N hours" and time-range queries work.
- Fully **synthetic**: no real IP addresses, users, hostnames, URLs, or PII. Safe to publish and share.

## Formats

| Format | File | Notes |
|---|---|---|
| Syslog CSV | `pan_<type>.syslog.csv` | Native PAN-OS positional CSV with a syslog header. This is what most "PAN syslog" presets target, using column-number references. |
| JSON | `pan_<type>.json` | One JSON object per line (NDJSON), named fields, numeric fields typed as integers. Mirrors PAN HTTP log forwarding / Strata Logging Service output. |
| CEF | `pan_<type>.cef` | ArcSight Common Event Format. Standard CEF keys for common fields plus the remaining fields under their PAN field names. |
| LEEF | `pan_<type>.leef` | QRadar LEEF 2.0, tab-delimited attributes. |

Example (one TRAFFIC event, truncated):

```
# syslog CSV
Jun 01 17:41:27 panfw-01 1,2026/06/01 17:41:27,001606001116,TRAFFIC,end,2049-2513,2026/06/01 17:41:27,10.17.92.157,8.34.245.59,...

# JSON
{"receive_time":"2026/06/01 17:41:27","serial_number":"001606001116","type":"TRAFFIC","log_subtype":"end","src_ip":"10.17.92.157","dest_ip":"8.34.245.59","dest_port":443,"action":"allow","app":"ssl", ...}

# CEF
Jun 01 17:41:27 panfw-01 CEF:0|Palo Alto Networks|PAN-OS|10.2.0|end|end|1|rt=1780335687704 src=10.17.92.157 dst=8.34.245.59 dpt=443 act=allow app=ssl ...

# LEEF
Jun 01 17:41:27 panfw-01 LEEF:2.0|Palo Alto Networks|PAN-OS|10.2.0|end|cat=TRAFFIC	src=10.17.92.157	dst=8.34.245.59	dstPort=443	action=allow	app=ssl ...
```

## Log types

PAN-OS organizes logs by **type** and **subtype**. Note that URL filtering, WildFire,
antivirus, anti-spyware, vulnerability, file, and data logs are all **subtypes of THREAT**,
not separate top-level types.

| Type | Directory | Fields | Common subtypes | What it is |
|---|---|---|---|---|
| TRAFFIC | `traffic/` | 105 | start, end, drop, deny | Session/connection logs. Highest volume. |
| THREAT | `threat/` | 114 | url, virus, spyware, vulnerability, wildfire, file, data, flood, scan | Security events, including URL filtering and WildFire. |
| SYSTEM | `system/` | 21 | general, ha, vpn, routing, ntpd, dhcp | Device system events. |
| CONFIG | `config/` | 25 | (config) | Configuration-change audit logs. |
| DECRYPTION | `decryption/` | 104 | decryption | SSL/TLS decryption logs (PAN-OS 10+). |
| USERID | `userid/` | 32 | login, logout | User-to-IP mapping events. |
| GLOBALPROTECT | `globalprotect/` | 47 | (event stages) | GlobalProtect VPN events. |
| HIPMATCH | `hipmatch/` | 28 | hip-report | GlobalProtect host posture (HIP) matches. |
| CORRELATION | `correlation/` | 20 | (correlated) | Correlation-engine output. |

## Repository layout

```
panw-fw-samples/
  generate.py                      # the generator (Python 3, stdlib only)
  README.md
  LICENSE
  samples/                         # small, uncompressed, browse without unzipping
    traffic/  pan_traffic.{syslog.csv,json,cef,leef}   # 200 events each
    ...                            # one dir per type
  data/                            # full 100k-per-type set, gzipped
    traffic/  pan_traffic.{syslog.csv,json,cef,leef}.gz
    ...                            # one dir per type
```

## Quick start

Browse the small samples directly (no unzip needed):

```
head samples/threat/pan_threat.json
```

Use the full 100k-per-type set:

```
gunzip -k data/traffic/pan_traffic.json.gz        # -k keeps the .gz
# or stream without unpacking to disk:
zcat data/threat/pan_threat.cef.gz | head
```

## Regenerating or scaling

The generator is self-contained (Python 3 standard library only). Generate any size:

```
# 100k per type, all types, last 30 days (what ships in data/)
python3 generate.py --out data --count 100000 --days 30

# 1,000,000 per type
python3 generate.py --out data --count 1000000

# only certain types, 14-day window
python3 generate.py --out data --count 50000 --days 14 --types TRAFFIC,THREAT,DECRYPTION
```

Flags: `--out` output dir, `--count` events per type, `--days` time-window span, `--types`
comma-separated list or `ALL`. Output is uncompressed; gzip it yourself if you plan to commit it.

## Field schemas

The positional field order and field names for each type follow the PAN-OS **Syslog Field
Descriptions** in the Palo Alto Networks documentation. Field names differ by format on
purpose, since each format has its own convention (for example `dest_port` in JSON, `dpt`
in CEF, `dstPort` in LEEF).

- [Syslog Field Descriptions (PAN-OS 10.2)](https://docs.paloaltonetworks.com/pan-os/10-2/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions) — landing page with per-type field tables
- [Traffic Log Fields](https://docs.paloaltonetworks.com/pan-os/10-2/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/traffic-log-fields)
- [Threat Log Fields](https://docs.paloaltonetworks.com/pan-os/10-2/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/threat-log-fields)
- [Configure Syslog Monitoring](https://docs.paloaltonetworks.com/pan-os/10-2/pan-os-admin/monitoring/use-syslog-for-monitoring/configure-syslog-monitoring)

## Alignment

Within a type directory, line N is the same event in all four files. The formats carry the
same values under format-appropriate keys, so CSV/JSON hold the full field set and CEF/LEEF
carry standard keys for common fields plus the rest under their PAN field names.

## Caveats

- Values are **synthetic and realistic-by-pattern**, not captured from real traffic. They are
  suitable for parser and pipeline development, schema mapping, and volume testing, not for
  threat-intelligence or content-realism use.
- A small number of genuinely optional fields (some VM, device-identity, and tunnel fields)
  are occasionally empty by design, as they are in real PAN-OS logs.
- The version string and `PAN-OS 10.2.0` markers are representative; regenerate if you need a
  specific PAN-OS release's exact field depth.

## License

MIT. See [LICENSE](LICENSE).
