# SpoofSentry — Security Control Mapping

> Mapping the detection capabilities implemented in SpoofSentry to the
> **NIST Cybersecurity Framework (CSF) 2.0** and **ISO/IEC 27001:2022 (Annex A)**,
> to express hands-on detection engineering in governance language.
>
> **Scope & honesty note:** this is a *learning and portfolio* exercise mapping
> controls actually built in the tool to framework language. It is **not** a
> certified ISMS audit — no formal risk assessment or management system is implied.

---

## Control summary

| # | Capability in SpoofSentry | What it does | NIST CSF 2.0 | ISO/IEC 27001:2022 |
|---|---|---|---|---|
| 1 | **Real-time packet capture + detectors** (ARP, DNS, ICMP, TCP) | Continuously monitors LAN traffic for intrusion patterns | **DETECT** — DE.CM (Continuous Monitoring) | **A.8.16** Monitoring activities · **A.8.20** Networks security |
| 2 | **MITM detection** (ARP spoofing, ICMP redirect) | Detects Layer-2/3 attacks used to intercept traffic | **DETECT** — DE.AE (Adverse Event Analysis) | **A.8.20** Networks security |
| 3 | **DNS spoofing / cache-poisoning detection** (stateful) | Detects forged DNS answers against network name services | **DETECT** — DE.AE | **A.8.21** Security of network services |
| 4 | **MITRE ATT&CK mapping** (T1557, T1046, T1498/T1499) | Enriches detections with adversary technique context | **DETECT** — DE.AE | **A.5.7** Threat intelligence |
| 5 | **Severity levels + alert deduplication** | Ranks events (Critical/High/Medium) and suppresses noise for triage | **RESPOND** — RS.AN (Incident Analysis) | **A.5.25** Assessment and decision on information security events |
| 6 | **Real-time Telegram alerting** | Notifies responders immediately of high-severity events | **RESPOND** — RS.MA (Incident Management) | **A.5.26** Response to incidents · **A.5.24** Incident management planning |
| 7 | **SIEM-ready JSON-lines logging** | Produces structured events for storage/ingestion (Wazuh/ELK/Splunk) | **PROTECT / DETECT** — PR.PS (log records generated) | **A.8.15** Logging |
| 8 | **Configurable thresholds + secrets in `.env`** | Tunable detection; secrets kept out of source, version-controlled | **PROTECT** — PR.PS (Platform Security) | **A.8.9** Configuration management |
| 9 | **Unit tests + offline `.pcap` replay** | Validates detection logic reproducibly (19 tests + CI smoke test) | **IDENTIFY/PROTECT** | **A.8.29** Security testing in development and acceptance |

---

## NIST CSF 2.0 — function view

- **DETECT (DE):** the core of the tool — continuous network monitoring with four stateful detectors, analysing packets for ARP/DNS/ICMP/TCP attacks and enriching alerts with MITRE ATT&CK techniques.
- **RESPOND (RS):** severity-rated, de-duplicated alerts are pushed to Telegram in real time so a responder can act quickly.
- **PROTECT (PR):** SIEM-ready logging and secure configuration (secrets kept out of source) support the surrounding controls.

> Out of scope for this tool: GOVERN, IDENTIFY (asset/risk management) and RECOVER, which are organisational/process functions.

## ISO/IEC 27001:2022 — Annex A controls addressed

| Control | Title | How SpoofSentry addresses it |
|---|---|---|
| **A.5.7** | Threat intelligence | Detections mapped to MITRE ATT&CK techniques |
| **A.5.24** | Information security incident management planning and preparation | A ready detection-and-alert pipeline for LAN intrusions |
| **A.5.25** | Assessment and decision on information security events | Severity levels + deduplication drive triage |
| **A.5.26** | Response to information security incidents | Real-time Telegram alerting for fast response |
| **A.8.9** | Configuration management | Tunable thresholds; secrets in `.env`, version-controlled |
| **A.8.15** | Logging | SIEM-ready JSON-lines event log |
| **A.8.16** | Monitoring activities | Continuous real-time network monitoring |
| **A.8.20** | Networks security | Detects ARP spoofing / ICMP-redirect MITM attacks |
| **A.8.21** | Security of network services | Detects DNS spoofing / cache poisoning |
| **A.8.29** | Security testing in development and acceptance | 19 unit tests + offline pcap replay validate detection |

---

## How to talk about this in an interview

> "I mapped SpoofSentry to NIST CSF and ISO 27001:2022 — it's primarily a Detect
> capability (ISO A.8.16 Monitoring, A.8.20/A.8.21 network security), with a
> Respond element through real-time alerting (A.5.26). It's a homelab mapping, not
> a certified audit, but it made me think about detection in control terms."
