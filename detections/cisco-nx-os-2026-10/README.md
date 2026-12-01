# Cisco NX-OS October 2026 Critical Bundle (NX-API, NGOAM, MPLS OAM) — Detection & Response Package

**Published:** 2026-11-29
**CVSS:** 9.8 (Critical) for all five
**Type:** Unauthenticated remote code execution as root on Nexus switches
**CVEs (per SOCRadar's breakdown of the three Cisco advisories — confirm against Cisco's advisories for your release):**

| CVE | Feature | Required condition |
|---|---|---|
| CVE-2026-76471 | NX-API (heap overflow, CWE-122, crafted HTTP request) | NX-API enabled |
| CVE-2026-76485 | NGOAM | NGOAM enabled |
| CVE-2026-76486 | NGOAM | NGOAM + SRv6 or NV Overlay |
| CVE-2026-76501 | NGOAM | NGOAM + SRv6 |
| CVE-2026-76465 | MPLS OAM | MPLS OAM enabled |

**Affected:** Nexus 3000 and Nexus 9000 Series in **standalone NX-OS** mode. Not affected: Nexus 7000, Nexus 9000 in ACI mode. Nexus 3000 doesn't support SRv6; Silicon One–based Nexus 9000 can't enable MPLS OAM.
**Fixed:** Cisco's October 7, 2026 semiannual NX-OS bundle (use Cisco Software Checker for your release)
**Exploitation:** None known at disclosure, per Cisco PSIRT.
**References:**
- [SOCRadar: Critical Cisco NX-OS flaws](https://socradar.io/blog/critical-cisco-nx-os-nexus-switches/)
- [eSecurity Planet: what to check](https://www.esecurityplanet.com/news/news-critical-cisco-nexus-vulnerabilities/)
- [Field Effect: NX-API RCE](https://fieldeffect.com/blog/cisco-critical-nx-os-remote-code-execution-vulnerability)
- [insomnisec Coverage](https://insomnisec.com/posts/2026-10-10-cisco-nexus-nx-os-critical-rce_insomnisec_v3/)

> **Scope note.** Cisco hasn't published packet-level detail for any of the five. Some early press coverage used different CVE numbers and descriptions; verify against the Cisco advisories. This package concentrates on **exposure** (is the vulnerable feature reachable by someone who shouldn't reach it?) and **post-exploitation signs** on the switch, which work regardless of the exact trigger.

---

## Table of Contents

1. [Am I Exposed?](#am-i-exposed)
2. [Detection Limitations](#detection-limitations)
3. [Suricata Rules](#suricata-rules)
4. [Wazuh Rules](#wazuh-rules)
5. [Hunting](#hunting)
6. [MISP Event Template](#misp-event-template)
7. [Patching & Remediation](#patching--remediation)
8. [Key IoCs Reference](#key-iocs-reference)

---

## Am I Exposed?

On each Nexus 3000/9000 in standalone mode:

```
show version
show feature | include nxapi
show feature | include ngoam
show running-config | include "feature mpls oam|mpls oam"
show running-config | include "segment-routing srv6|feature nv overlay"
show nxapi
```

A switch is in scope for a CVE only if its release is vulnerable **and** the feature in the table above is enabled.

---

## Detection Limitations

> **Read this before deploying any rules.**

1. **No public trigger details.** The network rules flag NX-API reached from outside management networks, oversized NX-API requests, and MPLS LSP-ping traffic from unexpected sources — useful against these CVEs and in general, but not CVE-specific signatures.
2. **NX-API usually runs over HTTPS.** Payload rules need decrypted traffic; the exposure rules (SYN to the NX-API port) work without it.
3. **NGOAM probes travel in the data plane** inside VXLAN/SRv6 encapsulation. Sensors on underlay links rarely parse them; rely on exposure control (OAM should only come from your fabric) and switch-side crash logs.
4. **Root on a switch can silence syslog.** Alert on logging changes and on switches that go quiet.

---

## Suricata Rules

Save as `cisco-nx-os-2026-10.rules`. The rules use `$HOME_NET` for switch management addresses; narrow it to your Nexus management subnet if you can.

<!-- deploy: suricata.rules -->
```
# =============================================================
# Cisco NX-OS October 2026 critical bundle
#   1960521 — NX-API HTTPS (443) reached from external network        [policy]
#   1960522 — NX-API HTTP (80) reached from external network          [policy]
#   1960523 — NX-API /ins request with oversized URI or headers       [medium]
#   1960524 — MPLS LSP ping (UDP 3503) from external network          [policy]
# =============================================================

alert tcp $EXTERNAL_NET any -> $HOME_NET 443 \
    (msg:"Cisco NX-OS CVE-2026-76471 - HTTPS to switch management (possible NX-API) from external"; \
    flow:to_server; flags:S,12; \
    threshold: type limit, track by_dst, count 1, seconds 3600; \
    classtype:policy-violation; \
    reference:cve,2026-76471; \
    sid:1960521; rev:1;)

alert http $EXTERNAL_NET any -> $HOME_NET any \
    (msg:"Cisco NX-OS CVE-2026-76471 - cleartext NX-API request from external"; \
    flow:established,to_server; \
    http.uri; content:"/ins"; startswith; \
    threshold: type limit, track by_src, count 1, seconds 3600; \
    classtype:policy-violation; \
    reference:cve,2026-76471; \
    sid:1960522; rev:1;)

alert http any any -> $HOME_NET any \
    (msg:"Cisco NX-OS CVE-2026-76471 - NX-API request with oversized URI or header"; \
    flow:established,to_server; \
    http.uri; content:"/ins"; startswith; \
    http.header; pcre:"/^[^\r\n]{4096,}/m"; \
    classtype:attempted-admin; \
    reference:cve,2026-76471; \
    sid:1960523; rev:1;)

alert udp $EXTERNAL_NET any -> $HOME_NET 3503 \
    (msg:"Cisco NX-OS CVE-2026-76465 - MPLS LSP ping (OAM) from external network"; \
    threshold: type limit, track by_src, count 1, seconds 3600; \
    classtype:policy-violation; \
    reference:cve,2026-76465; \
    sid:1960524; rev:1;)
```

---

## Wazuh Rules

Save as `/var/ossec/etc/rules/cisco-nx-os-2026-10.xml`. Send NX-OS syslog (`logging server <wazuh> 6 use-vrf management`) to Wazuh.

<!-- deploy: wazuh.xml -->
```xml
<group name="cisco_nx_os_2026_10,cisco,nxos,">

<rule id="114501" level="12">
    <regex type="pcre2">%SYSMGR-\d-(SERVICE_CRASHED|HEARTBEAT_FAILURE).*(nginx|nxapi|ngoam|mpls_oam|oam)</regex>
    <description>Cisco NX-OS Oct 2026 bundle: NX-API/NGOAM/MPLS OAM process crashed - possible exploitation attempt</description>
    <group>attack,</group>
</rule>

<rule id="114502" level="10">
    <regex type="pcre2">%SYSMGR-\d-(SERVICE_CRASHED|CORE_SAVE|CORE_DUMP)</regex>
    <description>Cisco NX-OS: service crashed or core saved - check against the October 2026 bundle</description>
</rule>

<rule id="114503" level="12">
    <regex type="pcre2">(?i)(feature (bash-shell|nxapi) (enabled|configured)|run bash|guestshell (enable|activated)|feature bash-shell)</regex>
    <description>Cisco NX-OS: Bash/guest shell or NX-API enabled - confirm change was planned</description>
    <group>config_changed,</group>
</rule>

<rule id="114504" level="12">
    <regex type="pcre2">(?i)(no logging server|logging server \S+ .*removed|%SYSLOG-\d-SYSTEM_MSG.*logging disabled)</regex>
    <description>Cisco NX-OS: syslog server removed or logging disabled (anti-forensics)</description>
    <group>config_changed,</group>
</rule>

<rule id="114505" level="10">
    <regex type="pcre2">(?i)%(AAA|SECURITYD)-\d-.*(user \S+ (added|created)|username \S+ .*role network-admin)</regex>
    <description>Cisco NX-OS: local user or network-admin role added</description>
    <group>account_changed,</group>
</rule>

<rule id="114506" level="15" timeframe="1800">
    <if_matched_sid>114501</if_matched_sid>
    <regex type="pcre2">(?i)(bash-shell|guestshell|username \S+ .*network-admin|no logging server)</regex>
    <description>Cisco NX-OS CRITICAL: vulnerable-feature crash followed by shell/user/logging change</description>
    <group>attack,high_confidence,</group>
</rule>

</group>
```

---

## Hunting

1. Exposure first: from outside your management network, can you reach NX-API (TCP 80/443/custom per `show nxapi`)? NX-API should be bound to the management VRF with an ACL.
2. On each switch: `show cores`, `show system reset-reason`, `show logging logfile | include CRASH|CORE`, `show accounting log` (look for commands nobody on your team ran), `show user-account`, `show feature | include bash`.
3. `dir bootflash:` and `dir bootflash:scripts` for unexpected files; `show event manager policy registered` for unexpected EEM policies.
4. Compare `show running-config` with your last known-good backup.

---

## MISP Event Template

<!-- deploy: misp-event.json -->
```json
{
    "Event": {
        "info": "Cisco NX-OS October 2026 critical bundle: NX-API, NGOAM and MPLS OAM unauthenticated root RCE (Nexus 3000/9000 standalone)",
        "threat_level_id": "2",
        "analysis": "1",
        "distribution": "3",
        "date": "2026-11-29",
        "Tag": [{"name": "tlp:clear"}],
        "Attribute": [
            {"uuid": "bddc9d52-6aad-4b5e-b94d-bd438b9ba672", "type": "vulnerability", "category": "External analysis", "to_ids": false, "value": "CVE-2026-76471"},
            {"uuid": "4db1a7fb-4379-4c11-9e62-e77f8e7ae4b1", "type": "vulnerability", "category": "External analysis", "to_ids": false, "value": "CVE-2026-76485"},
            {"uuid": "805a2ba4-ad42-46f6-897b-9abb1cd3045f", "type": "vulnerability", "category": "External analysis", "to_ids": false, "value": "CVE-2026-76486"},
            {"uuid": "0f4a039a-25f2-4051-8cdf-895716ed7038", "type": "vulnerability", "category": "External analysis", "to_ids": false, "value": "CVE-2026-76501"},
            {"uuid": "d80f072d-ff67-4549-946f-1910d9def95d", "type": "vulnerability", "category": "External analysis", "to_ids": false, "value": "CVE-2026-76465"},
            {"uuid": "301fa366-2d0b-416f-9a48-126b40c2094b", "type": "link", "category": "External analysis", "to_ids": false, "value": "https://insomnisec.com/posts/2026-10-10-cisco-nexus-nx-os-critical-rce_insomnisec_v3/"},
            {"uuid": "28002283-7910-4d0b-a295-1cc56ff5bf1f", "type": "text", "category": "Other", "to_ids": false, "value": "Nexus 3000/9000 standalone only. No known exploitation at disclosure. Exposure depends on NX-API / NGOAM / MPLS OAM being enabled."}
        ]
    }
}
```

---

## Patching & Remediation

1. Upgrade to a fixed NX-OS release from Cisco Software Checker.
2. Until then, disable features you don't use (`no feature nxapi`, remove NGOAM/MPLS OAM config), and restrict NX-API to the management VRF with an ACL (`nxapi use-vrf management`, plus an ingress ACL on mgmt0).
3. Make sure OAM traffic can only enter from fabric interfaces (CoPP and edge ACLs).
4. If a switch shows signs of compromise, open a TAC case before rebooting (cores and logs are lost on reload), then reimage and restore a reviewed configuration.

---

## Key IoCs Reference

| Indicator | Value | Confidence / notes |
|---|---|---|
| Exposure | NX-API reachable from non-management networks | Policy |
| Log | `%SYSMGR-…-SERVICE_CRASHED` for nginx/NX-API/NGOAM/OAM | Medium–high |
| Config | Bash shell enabled, new network-admin users, logging removed | High (in combination) |
| CVE-specific IoCs | None published | — |
