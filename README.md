# UniFi log parser for Wazuh

This project provides **decoders** and **rules** so Wazuh can ingest and analyze UniFi logs (CEF export and device syslog).

## What's included

| File | Purpose |
|------|--------|
| `wazuh/decoders/unifi_decoders.xml` | Decoders for UniFi CEF and device syslog |
| `wazuh/rules/unifi_rules.xml` | Rules to categorize, alert, and correlate UniFi events |
| `wazuh/ossec-unifi.conf.snippet` | Example `ossec.conf` snippet for remote syslog |
| `tests/sample_logs.txt` | Sample log lines for testing with `wazuh-logtest` |

## Supported log sources

1. **UniFi CEF export (SIEM)**
   Logs from the **SIEM Server** destination of UniFi's activity logging (**Settings > Control Plane > Integrations > Activity Logging** on Network 9.x/10.x; the page moved in 11.x). Format: `CEF:0|Ubiquiti|UniFi Network|...`, usually behind a syslog header (`Dec 11 10:01:11 gw CEF:0|...`). Both forms decode.

2. **UniFi device syslog**
   Raw syslog from UniFi devices (APs, switches, gateways), e.g. `hostapd`, `ath*`, STA association/disassociation.

3. **Gateway firewall (netfilter)**
   When you enable **Log** on a gateway firewall / traffic rule (UDM/UXG/USG), the gateway sends kernel netfilter lines like `[WAN_LOCAL-D-0] DESCR="..." SRC=... DST=... PROTO=... DPT=...`. The `unifi-fw` decoder captures IPv4 and IPv6 endpoints, including compressed and IPv4-mapped forms. It records transport ports when present and handles portless events such as ICMPv6. For syslog headers with the `kernel` program name, it uses a child of the stock Wazuh `kernel` decoder. Rules classify accepts, drops, rejects, and NAT hits and correlate repeated blocks from the same source.

## Deployment

### 1. Copy decoder and rules to the Wazuh manager

On the Wazuh manager:

```bash
# Decoders
sudo cp wazuh/decoders/unifi_decoders.xml /var/ossec/etc/decoders/

# Rules
sudo cp wazuh/rules/unifi_rules.xml /var/ossec/etc/rules/
```

> **Rule file load order matters.** `wazuh-analysisd` loads *every* rule file — both the built-in ruleset in `ruleset/rules/` and everything you drop in `etc/rules/` — into **one combined list sorted alphabetically by filename**, ignoring which directory a file actually came from (confirmed by reading `src/config/rules-config.c`: the sort compares basenames only, so `<rule_dir>` order in `ossec.conf` has no effect on load order). Every file in Wazuh's own stock ruleset is named `NNNN-description.xml` (`0010-rules_config.xml` ... `0999-malicious-ioc-rules.xml`), so a custom file whose name *starts with a digit* can sort ahead of a stock file it depends on and silently fail to attach — logged as `(7617)`/`(7619)`/`(7620)` "signature ID not found" warnings that read as if the referenced rule doesn't exist, when it actually just hasn't loaded yet.
>
> `unifi_rules.xml` is unaffected by that specific trap as shipped: every rule here chains from its own self-contained anchors (`100100`, `100200`, matched via `<decoded_as>`, not `<if_sid>1</if_sid>`), and because the filename starts with a letter, it naturally sorts after Wazuh's entire (digit-prefixed) stock ruleset. Keep this in mind if you customize:
>
> - Don't rename this file to start with a digit (e.g. `0000_unifi_rules.xml`) unless you also make sure it still sorts after the stock ruleset — a `9999_`-style prefix keeps it last; a low prefix like `0000_` will not, and can break it.
> - Any additional custom rule file that references these rule IDs (`100100`-`100235`) via `<if_sid>` needs to sort *after* `unifi_rules.xml` in the same combined, directory-agnostic order.
> - After adding or renaming rule files, dry-run with `sudo /var/ossec/bin/wazuh-analysisd -t` before restarting — it runs the real parser without touching the live daemon — and check for `(7611)`/`(7617)`/`(7619)`/`(7620)` warnings.
> - Warning counts alone are not a completeness check. The Wazuh API (`GET /rules?filename=...`) and the dashboard's Rules view list rule definitions from XML files; they do not prove that `analysisd` attached those rules to its runtime rule tree. In addition to the parser check above, replay representative events with `sudo /var/ossec/bin/wazuh-logtest` and verify the expected final rule IDs (keep correlated event sequences in the same logtest session). Logtest validates the on-disk ruleset in a test session, not the already-running daemon: after the supported ruleset reload or restart, confirm that the expected alerts are produced in normal operation.

### 2. (Optional) Receive syslog on the manager

If UniFi (or your SIEM) sends syslog **to the Wazuh manager**, add the snippet from `wazuh/ossec-unifi.conf.snippet` into `/var/ossec/etc/ossec.conf` inside `<ossec_config>`:

- Set `<allowed-ips>` to your UniFi/network range (e.g. `192.168.0.0/16`).
- Use `udp` for classic syslog; use `tcp` and port 514 if your sender uses TCP.

### 3. Alternative: syslog to file, then Wazuh reads the file

If another host (e.g. rsyslog) receives UniFi syslog and writes to a file, point Wazuh at that file.

**Example rsyslog** (e.g. `/etc/rsyslog.d/unifi.conf`) to write UniFi messages to a file:

```
# Receive UDP syslog on 514, write UniFi to file
module(load="imudp")
input(type="imudp" port="514")
if $msg contains "CEF:0|Ubiquiti" or $msg contains "hostapd" or $msg contains "ath" or $msg contains "] DESCR=" then {
  action(type="omfile" file="/var/log/unifi.log")
}
```

**Wazuh** - on the host that has `/var/log/unifi.log` (manager or agent), add to `ossec.conf` inside `<ossec_config>`:

```xml
<localfile>
  <location>/var/log/unifi.log</location>
  <log_format>syslog</log_format>
</localfile>
```

- If the file is on the **manager**, add this in the manager's `ossec.conf`.
- If the file is on another server, install a Wazuh **agent** there and add this block to the **agent** `ossec.conf` (or equivalent) so the agent forwards that log to the manager.

Either way the line Wazuh sees keeps the gateway's syslog header, and Wazuh's pre-decoder takes `CEF` as the program name. The `unifi-cef` decoder handles that (and bare `CEF:0|...` lines too). A UniFi gateway sends from its address on the network that faces the receiver, which may not be its management address: allow the whole range in `<allowed-ips>` or the rsyslog allow-list.

### 4. Restart Wazuh

```bash
sudo systemctl restart wazuh-manager
```

## UniFi side: sending logs to Wazuh

- **CEF (recommended)**
  In UniFi: **Settings > Control Plane > Integrations > Activity Logging** > choose **SIEM Server** > set your Wazuh manager (or syslog relay) **IP** and **port** (e.g. **514**).
  Logs will be in CEF and decoded by `unifi_decoders.xml`.

- **Device syslog**
  On the UniFi controller / device, set **Remote syslog** to the same IP and port. Devices will send hostapd-style messages; the same decoders/rules handle them.

## Rule groups and levels

| Group / concept | Examples |
|----------------|----------|
| `unifi` | All UniFi events |
| Admin / config | Admin accessed (100101/100119, level 3), config created/modified/resumed (100102, level 5), config removed/paused (100121, level 6). Descriptions name the admin, the settings section and entry, and the source IP. |
| Client WiFi | Client connected/disconnected/roaming (level 2), hotspot guest connected (100123, level 3) |
| Security | Threat detected and blocked, honeypot, firewall block (level 5-8), WiFi impersonation (100124, level 10) |
| WAN / performance | Failover, high latency, packet loss (level 4-5), Internet down (100125, level 7) and restored (100126, level 3) |
| Power | PoE / AP underpowered, PoE availability exceeded (level 5-6) |
| Gateway firewall | Netfilter accepts (level 0), drops, rejects, NAT hits, and local IGMPv3 audit (level 4) |
| Correlation | Possible brute force, deauthentication, firewall block bursts, and repeated threats (level 8-14) |

In the Wazuh UI you can filter with e.g. `rule.groups:unifi`, `rule.groups:firewall`, or by rule ID range `100100`-`100235`.

Rule `100235` records dropped local IGMPv3 report traffic in `network_audit` and `igmp_control`. It matches IPv4 protocol `2` or `IGMP` to `224.0.0.22` with TTL 1, an ingress interface, no egress interface, and no transport ports in a non-WAN `_LOCAL` zone. These events stay visible in Wazuh and leave the generic block counter unaffected. [RFC 9776](https://www.rfc-editor.org/rfc/rfc9776.html#section-4)

## Correlation / frequency rules

CEF firewall blocks use 100111 (level 5) when the event lacks a destination port and 100127 (level 5) when it includes one. Only 100127 feeds the port correlations. Wazuh compares each earlier port with the current one. Repeated attempts to a single port stay at level 5. A match can involve just two different ports and does not establish a scan.

Rule 100215 normally fires before 100212 on a stream of changing ports. For the longer threshold alone, disable 100215.

| Rule ID | Triggers on | Frequency / Window | Level | Description |
|---------|------------|-------------------|-------|-------------|
| 100210 | 100204 (RADIUS) | 5 in 60 s | 10 | Possible RADIUS brute-force |
| 100211 | 100201 (disassociated) | 10 in 60 s | 8 | Rapid disassociations (deauth / flapping) |
| 100212 | 100127 | 10 in 120 s, same src | 8 | Blocks across destination ports |
| 100213 | 100109 (threat) | 3 in 120 s | 12 | Multiple threat detections |
| 100214 | 100120 (internal threat) | 3 in 300 s, same src | 12 | Multiple internal threats from one host |
| 100234 | 100232 (netfilter drop/reject) | 10 in 120 s, same src | 10 | Repeated blocks that may indicate probing or retries |

### Aggressive correlation rules

These are **more sensitive and potentially noisier**. They all add `aggressive` to `rule.groups` so you can filter or treat them differently:

| Rule ID | Triggers on | Frequency / Window | Level | Description |
|---------|------------|-------------------|-------|-------------|
| 100215 | 100127 | 3 in 300 s, same src | 10 | Early warning across destination ports |
| 100216 | 100204 (RADIUS) | 3 in 300 s, same src | 10 | Aggressive: early RADIUS brute-force suspicion |
| 100217 | 100214 (internal threat) | 2 in 900 s, same src | 14 | Aggressive: persistent internal threat source |
| 100218 | 100109 (threat) | 2 in 600 s, same src | 14 | Aggressive: source triggering multiple threat detections |

## MITRE ATT&CK mappings

Rules include `<mitre>` tags so events appear in the Wazuh MITRE dashboard:

| Technique | ID | Rules |
|-----------|-----|-------|
| Adversary-in-the-Middle | T1557 | 100124 (WiFi impersonation) |
| Valid Accounts | T1078 | 100101 (admin access) |
| Impair Defenses | T1562 | 100102 (config changes) |
| Hardware Additions | T1200 | 100103 (device adopted) |
| Service Stop | T1489 | 100104, 100112 (device offline, WAN failover) |
| Application Layer Protocol | T1071 | 100109, 100111, 100213, 100232 (threats, firewall blocks) |
| Network Service Scanning | T1046 | 100110, 100212, 100215, 100234 (honeypot and possible probing) |
| Exploit Public-Facing Application | T1190 | 100233 (DNAT / port-forward hit on an exposed service) |
| Brute Force | T1110 | 100210 (RADIUS brute-force) |
| Network Denial of Service | T1498 | 100211 (deauth flapping) |

## Testing decoders and rules

Use a fresh logtest session for each independent example. Replaying all samples together can trigger 100213 on the third qualifying IPS event in 120 seconds. Use a single session for intentional correlation tests.

Use `wazuh-logtest` on the manager:

```bash
/var/ossec/bin/wazuh-logtest
```

Paste a sample line, for example (Network 11.x, as it arrives through syslog):

```
Dec 11 11:49:35 gw-example CEF:0|Ubiquiti|UniFi Network|11.1.61|544|Network Accessed|4|UNIFIcategory=Audit UNIFIhost=gw-example UNIFIaccessMethod=web UNIFIadmin=admin src=192.0.2.204 msg=admin accessed UniFi Network using the web. Source IP: 192.0.2.204
```

You should see the `unifi-cef` decoder and rule 100101: `UniFi: admin accessed UniFi Network (web) from 192.0.2.204.`

Run `wazuh-logtest` after `wazuh-analysisd -t`, not instead of it: a rule-file error that the config test misses can still stop the logtest session (and, after a restart, analysisd) from loading.

A full set of annotated sample logs is in `tests/sample_logs.txt` -- each line notes the expected decoder and rule ID.

## File layout

```
Wazuh-Unifi/
|-- README.md
|-- LICENSE
|-- CHANGELOG.md
|-- .gitignore
|-- tests/
|   |-- sample_logs.txt
|-- wazuh/
|   |-- decoders/
|   |   |-- unifi_decoders.xml
|   |-- rules/
|   |   |-- unifi_rules.xml
|   |-- ossec-unifi.conf.snippet
```

## Compatibility

Verified against the official [UniFi System Logs & SIEM Integration](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs) documentation as of February 2026. Tested with **UniFi Network Application 10.0.x** (latest: 10.0.162).

**December 2026:** every sample in `tests/sample_logs.txt` verified with `wazuh-logtest` on **Wazuh 4.14.11**, including anonymized syslog samples from a UCG-Fiber on **UniFi Network 11.1.61**, and anonymized firewall, IPS, client and WAN events from a UniFi gateway on **11.0.104 and 11.1.61**. Not yet seen live on 11.x: honeypot CEF events and device syslog; those rules are checked against the documented format only.

| Component | Status |
|-----------|--------|
| **CEF (SIEM export)** | Compatible with UniFi Network 9.3.x and 10.0.x. Format is unchanged: `CEF:0\|Ubiquiti\|UniFi Network\|Version\|EventID\|Name\|Severity\|Extension`. Decoder accepts optional "UniFi Network Application" product name for future versions. |
| **Network 11.x CEF** | Same header. Observed categories include `Audit`, `Client Devices`, `Security`, `UniFi Devices` and `Internet and WAN`; event 544 is named "Network Accessed"; config changes are 545 Created, 546 Modified, 548 Resumed, 549 Removed (547 Paused is assumed from the numbering, not yet seen). Admin rules match on the event ID, so they work across versions. |
| **CEF keys** | Header (`unifi_device_version`, `unifi_event_id`, `unifi_event_name`, `unifi_severity`) plus `srcip` (from `src`, IPv4/IPv6), `srcuser` (from `UNIFIadmin`), `unifi_category`, `unifi_subcategory`, `unifi_host`, `unifi_access_method`, `unifi_settings_section`, `unifi_settings_entry`, `unifi_client_mac`, `unifi_client_ip`, `unifi_client_alias`, `unifi_wifi_name`, `unifi_network_name`, `unifi_device_name` and `unifi_msg`. Firewall and IPS events (Network 11.x) add a fallback for `srcip` from `UNIFIsrcClientIp` on firewall blocks without a `src` key, `unifi_src_alias`, `unifi_src_mac`, `unifi_src_zone`, `unifi_dst_zone`, `unifi_policy_name`, `unifi_firewall_policy`, `unifi_direction`, `protocol`, `dstport`, `unifi_ips_signature`, `unifi_ips_signature_id`, `unifi_dst_domain` and `unifi_src_region`. Text fields can contain spaces and end before the next `key=`. Empty text fields are omitted. |
| **Event names** | Rules match all current event names from the [official docs](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs): Admin Accessed/Made Config Changes, Device Adopted/Offline, WiFi Client Connected/Disconnected/Roaming/Roamed, Hotspot Guest Connected, WiFi Impersonation Detected, Internet Down/Restored, Threat Detected and Blocked, Honeypot Triggered, Blocked by Firewall, WAN Failover, High Latency/Packet Loss, Insufficient PoE Output/PoE Availability Exceeded/AP Underpowered. |
| **Log categories** | Monitoring (Guest Hotspot, WiFi, Wired, Status), Internet (Outage & Failover, Performance), Power (PoE, Redundancy), Security (Firewall, Honeypot, Intrusion Prevention), System (Admin Activity, Devices, Network, VPN, WiFi, Wired). VPN events under System stay at the level-0 grouping rule (100100). |
| **CyberSecure / Traffic Flows** | Traffic Flow logs (DPI/IDS) are not yet exported via CEF per the [official Traffic Flows docs](https://help.ui.com/hc/en-us/articles/32201256219799). They are available as CSV and NetFlow/IPFIX only. When Ubiquiti adds CEF support for traffic flows, new decoders/rules may be needed. |
| **Device syslog** | Compatible with hostapd/ath-style logs from UniFi APs and devices forwarding to remote syslog (STA association/disassociation, RADIUS). Device firmware may also emit JSON; this parser targets the classic syslog format. |

If Ubiquiti adds new event types, they stay at the level-0 grouping rule (100100) in the `unifi` group without alerting. Add specific rules as needed. (There used to be a separate catch-all, 100199; it shadowed every other rule on Wazuh 4.14 and was removed.)

## References

- [UniFi System Logs & SIEM Integration](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs-SIEM-Integration)
- [Wazuh - Configuring syslog](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/syslog.html)
- [Wazuh - Custom decoders](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/custom.html)
