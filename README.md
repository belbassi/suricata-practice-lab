# Suricata Offline Practice Lab

A tiny, isolated lab for learning how Suricata rules and alerts work. It uses **synthetic packets only**: no Internet traffic, real hosts, credentials, exploit payloads, or scanning. Suricata is an IDS/IPS/network-threat-detection engine; a SIEM typically collects and correlates alerts from tools like Suricata.

## What you'll practice

- Read a small custom rule and identify its header, options, message, and SID.
- Replay an offline PCAP through Suricata (`-r`) without monitoring a live interface.
- Inspect `fast.log` and `eve.json`, then explain why each alert matched.
- Change a rule safely and compare the results.

## Requirements

- Linux, macOS, or WSL with Suricata installed and available as `suricata`.
- Python 3 (standard library only) to regenerate the sample capture.

Install Suricata using the official package or installation instructions for your OS. This lab does not install packages or require Docker.

## Run it

From this directory:

```sh
python3 generate_traffic.py
mkdir -p output
suricata -r traffic.pcap -S rules/local.rules -l output
```

If Suricata reports that a rule keyword or option is unsupported, check `suricata --build-info` and the installed version's documentation. The lab runs against an offline capture; do not replace `-r traffic.pcap` with a live interface.

Check alerts:

```sh
cat output/fast.log
```

For structured events, inspect `output/eve.json` (one JSON object per line). If `jq` is installed:

```sh
jq 'select(.event_type == "alert") | {timestamp, src_ip, dest_ip, alert: .alert.signature}' output/eve.json
```

Expected signatures include `LAB DNS query for demo.local`, `LAB HTTP request to /admin`, and `LAB SSH connection attempt`. Suricata may also report non-alert events; focus on entries with `event_type` equal to `alert`.

## Exercises — don't peek at the hint first

1. **Map the rule.** For each line in `rules/local.rules`, mark the action, protocol, source/destination, direction, and options. Which part assigns the SID?
2. **Predict before running.** Which of the three synthetic conversations should match each rule? Why should the HTTP match require an established flow?
3. **Trace an alert.** In `eve.json`, find the HTTP alert. Which endpoint initiated it, and what signature matched?
4. **Tune it.** Change the HTTP rule to match `/private` instead of `/admin`, replay the PCAP, and explain why that alert disappears. Restore the original rule afterward.
5. **Think defensively.** Why does a Suricata alert indicate a rule match rather than prove a successful intrusion? What additional telemetry would a SIEM correlate?

## Hints

- Rule headers are read left to right; `->` is direction, not a shell arrow.
- `flow:established,to_server` constrains inspection to a server-bound established stream.
- `http.uri` selects the parsed HTTP URI buffer; `content` searches that buffer.
- An alert is an observation. Validate it with packet context and other logs before deciding what happened.

## Files

- `traffic.pcap` — generated locally, seven synthetic Ethernet packets.
- `generate_traffic.py` — regenerates that capture using only Python's standard library.
- `rules/local.rules` — three lab-specific signatures.
- `output/` — created by Suricata when you run it.

This is for authorized learning in an offline environment. It is not a production ruleset or a substitute for an approved monitoring policy.
