# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Fixed (verified with wazuh-logtest on Wazuh 4.14.11, December 2026)
- **Decoder file failed to load**: the `unifi-cef` regex used PCRE syntax (`(?: Application)?`) without `type="pcre2"`, so Wazuh rejected the whole decoder file (`(1452): Syntax error on regex`). The header is now parsed with `type="pcre2"`.
- **Rule file failed to load**: rule 100120 used `<if_srcip>`, which isn't a Wazuh option (`Invalid option 'if_srcip'`). Replaced with one `<srcip>` per private range (they're ORed). Internal-source threats now reach 100120; external ones stay at 100109.
- **CEF behind a syslog header never decoded**: UniFi sends `<timestamp> <host> CEF:0|...`, Wazuh's pre-decoder takes `CEF` as the program name, and a decoder without `<program_name>` isn't offered such lines. `unifi-cef` is now declared twice under one name: `<program_name>^CEF$</program_name>` for syslog-wrapped lines, and a `CEF:0|` prematch for bare lines.
- **Only one CEF field was ever extracted**: the child decoders had different names, and Wazuh stops at the first child that matches. They now share one name (`unifi-cef-fields`), so every field is extracted.
- **First CEF extension field**: Extract the field immediately after the CEF header in bare and syslog-wrapped events.
- **CEF parsing and classification**: Omit empty text fields, read `msg` in any extension position, and match event names from the header.
- **Gateway firewall over syslog**: Decode netfilter events when the syslog header identifies the `kernel` program and include firewall messages in the example rsyslog file filter.
- **Values with spaces were truncated**: `UNIFIcategory=(\S+)` read "Client" from "Client Devices". Values are now read up to the next ` key=`.
- **Catch-all 100199 shadowed every other CEF rule**: as an unconditional level-0 child of 100100 it was evaluated first, so all CEF events ended there. Removed; 100100 is already level 0.

### Added
- Decode IPv4 and IPv6 firewall endpoints and record local IGMPv3 report drops under rule `100235` without feeding generic block-burst correlation.
- **UniFi Network 11.x** support (tested on 11.1.61): admin rules match the CEF event ID, since 11.x renamed the events (544 "Network Accessed") and split config changes into 545 Created / 546 Modified / 548 Resumed / 549 Removed.
  - 100101: admin access by event ID 544, with admin, method and source IP in the description. The old name match moved to 100119.
  - 100102: config created/modified/resumed by event ID (545/546/548), naming the admin, settings section, entry and source IP. The old name match moved to 100122.
  - 100121 (level 6): config removed/paused (549/547).
- New decoded fields: `srcuser`, `unifi_host`, `unifi_access_method`, `unifi_settings_section`, `unifi_settings_entry`, `unifi_client_ip`, `unifi_client_alias`, `unifi_wifi_name`, `unifi_network_name`, `unifi_device_name`, `unifi_msg`. The CEF extension is no longer copied whole into `extra_data`.
- Sanitized real Network 11.1 samples in `tests/sample_logs.txt`, including syslog-wrapped and bare forms.
- **Network 11.x firewall and IPS fields**: 11.x "Blocked by Firewall" events (ID 203) carry no `src=`; the client is named by `UNIFIsrcClient*` keys. `srcip` is now also read from `UNIFIsrcClientIp`, so the same-source firewall correlation (100212, 100215) can group 11.x blocks. New fields: `unifi_src_alias`, `unifi_src_mac`, `unifi_src_zone`, `unifi_dst_zone`, `unifi_policy_name`, `unifi_firewall_policy` (some 11.1.x blocks carry only this), `unifi_direction`, `protocol`, `dstport`, and for IPS events (which carry no client IP) `unifi_ips_signature`, `unifi_ips_signature_id`, `unifi_dst_domain`, `unifi_src_region`.
- **Event names seen live on 11.1.61**: 100117 also matches "WiFi Client Roamed"; new 100123 Hotspot Guest Connected (level 3), 100124 WiFi Impersonation Detected (level 10), 100125 Internet Down (level 7), 100126 Internet Restored (level 3).
- Sanitized real 11.0.104 and 11.1.61 firewall, IPS, client and WAN samples in `tests/sample_logs.txt`.

### Known
- 100212 (10 firewall blocks in 120 s) can't fire while 100215 (3 in 5 min) is loaded: 100215 takes every third event. 100213 counts only 100109, so internal-source threats (which end at 100120) don't count toward it.

### Documentation
- **Rule file load-order warning**: Added a note to the deployment section explaining that `wazuh-analysisd` merges the stock ruleset and `etc/rules/` into one alphabetical-by-filename load order (directory of origin is ignored), that Wazuh's stock rule files are all digit-prefixed, and why `unifi_rules.xml`'s letter-leading name and self-contained anchors keep it safe from that trap — plus guidance for anyone renaming it or layering more custom rules on top.

### Verified
- **Verified against official Ubiquiti docs** (February 2026): All decoders, rules, and event names cross-checked with the [UniFi System Logs & SIEM Integration](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs) documentation and the [Traffic Flows](https://help.ui.com/hc/en-us/articles/32201256219799) page.
- **UniFi Network Application 10.0.x** (latest: 10.0.162): CEF format unchanged (`CEF:0|Ubiquiti|UniFi Network|...`).
- **CyberSecure Traffic Flows**: Not yet available via CEF export (CSV and NetFlow/IPFIX only per official docs).

### Fixed
- **Rule ordering bug**: Swapped rules 100201/100202 so "disassociated" is evaluated before "associated" (substring match conflict).
- **README typo**: Corrected `<locfile>` to `<localfile>` in the rsyslog-to-file example.
- **Rule 100109 description**: Restored to "detected and blocked" to match the official event name "Threat Detected and Blocked" per Ubiquiti docs.

### Improved
- **IPv6 support**: `unifi-cef-srcip` decoder now captures both IPv4 and IPv6 source addresses.
- **UNIFIadmin with spaces**: Admin decoder now uses `<pcre2>` (Wazuh 4.2+) to capture values containing spaces (reads up to the next CEF key).
- **Device syslog prematch**: Removed overly broad `UniFi` token; narrowed to `ubnt-` to avoid accidental overlap with CEF decoder.
- **Sample logs updated**: All samples now include `UNIFIsubCategory` and use official event names from Ubiquiti docs. Added verification notes and version references.

### Added
- **Gateway firewall (netfilter) support** — new decoder `unifi-fw` and rules `100230`-`100234`. UniFi gateways (UDM/UXG/USG) log firewall rule hits to syslog when **Log** is enabled on a rule (`[<ZONE>-<ACTION>-<N>] DESCR="..." SRC=... DST=... PROTO=... DPT=...`):
  - `100231` ACCEPT (silenced, level 0), `100232` DROP/REJECT (level 4), `100233` **DNAT/SNAT** = inbound to a port-forwarded/exposed service (level 4, MITRE T1190), `100234` repeated blocks from one source in 120 s (level 10, possible probing, MITRE T1046).
  - The action code is matched as a generic `[A-Za-z]+` so **DNAT** hits are captured, not silently ignored (a narrow `[ADR]` match misses inbound access to exposed services).
  - Firewall sample lines added to `tests/sample_logs.txt` (RFC 5737 documentation IPs).
- **New rule 100117**: WiFi Client Roaming (Monitoring category, level 2). Event listed in official docs under Monitoring > WiFi.
- **New rule 100118**: PoE Availability Exceeded (Power category, level 5). Event listed in official docs under Power > Redundancy.
- **New decoder `unifi-cef-subcategory`**: Extracts `UNIFIsubCategory` CEF key (e.g. Admin, WiFi, Firewall, PoE).
- **New decoder `unifi-cef-clientmac`**: Extracts `UNIFIclientMac` CEF key for client tracking.
- **MITRE ATT&CK mappings**: Rules for admin access (T1078), config changes (T1562), device adopted (T1200), device offline (T1489), threats (T1071), honeypot (T1046), firewall blocks (T1071), WAN failover (T1489).
- **Frequency / correlation rules**:
  - 100210: Multiple RADIUS events in 60s (brute-force, T1110).
  - 100211: Rapid disassociations in 60s (deauth attack, T1498).
  - 100212: Repeated firewall blocks from same source in 120s (scanning, T1046).
  - 100213: Multiple threat detections in 120s (T1071).
- **Sample test logs**: `tests/sample_logs.txt` with representative log lines and expected decoder/rule annotations.
- **LICENSE**: MIT license.
- **CHANGELOG**: This file.
- **.gitignore**: Ignore OS, editor, and runtime files.
