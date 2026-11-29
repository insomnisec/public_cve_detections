# FortiBleed — FortiGate Credential-Harvesting Campaign — Detection & Response Package

**Published:** 2026-11-29
**Type:** Campaign (no single CVE). Mass credential stuffing/brute force against FortiGate admin SSH and SSL-VPN, then on-device packet sniffing with FortiOS's own `diagnose sniffer packet` to harvest credentials crossing the firewall.
**Actor:** Assessed by SOCRadar as a Russian-origin initial access broker, later linked to the Inc Ransom and Lynx ransomware operations
**Scale (SOCRadar):** active since at least February 2026; 430,000+ FortiGates targeted; verified credentials for 86,644 devices; the sniffer installed on about 12,000 firewalls at last count; 110M+ credentials captured
**Status:** Ongoing. FBI IC3 issued an IoC advisory (CSA 261006, October 2026).
**References:**
- [FBI IC3 CSA 261006 (PDF)](https://www.ic3.gov/CSA/2026/261006.pdf)
- [SOCRadar: Dismantling FortiBleed (PDF)](https://socradar.io/wp-content/uploads/2026/06/Dismantling-FortiBleed.pdf)
- [SOCRadar: FortiBleed still active (Oct 2026)](https://socradar.io/blog/fortibleed-still-active-locking-organizations-out/)
- [SOCRadar FortiBleed exposure checker](https://socradar.io/free-tools/fortibleed)
- [BleepingComputer](https://bleepingcomputer.com/news/security/fortibleed-campaign-used-custom-fortigate-sniffer-to-steal-credentials)
- [insomnisec Coverage](https://insomnisec.com/posts/2026-06-24-fortibleed-fortinet-credential-campaign_v2/)

---

## Table of Contents

1. [Campaign Summary](#campaign-summary)
2. [Attack Chain](#attack-chain)
3. [Detection Limitations](#detection-limitations)
4. [Immediate Mitigation](#immediate-mitigation)
5. [Suricata Rules](#suricata-rules)
6. [Wazuh Rules](#wazuh-rules)
7. [YARA Rule](#yara-rule)
8. [Hunting](#hunting)
9. [MISP Event Template](#misp-event-template)
10. [Remediation](#remediation)
11. [Key IoCs Reference](#key-iocs-reference)

---

## Campaign Summary

No exploit is involved. The operators get **valid admin credentials** (stuffing, brute force, and configuration files harvested from earlier access), log in over **SSH**, and run FortiOS's built-in **`diagnose sniffer packet`** from a Go tool SOCRadar calls **FortigateSniffer**. The packet hex is streamed back over the SSH session, rebuilt into PCAPs (a component called SNIFTRAN), and mined for cleartext and crackable credentials (NetNTLM, Kerberos, LDAP binds, HTTP basic, and so on). Those are cracked offline and replayed against VPN, SMB, LDAP and Kerberos inside the victim network. Configuration exports to external IPs were also seen during victim investigations.

Because the sniffing uses a legitimate diagnostic command over a legitimate admin login, the best signals are: **admin SSH logins from unexpected sources**, **long-lived admin SSH sessions**, and **sniffer use you didn't start**.

---

## Attack Chain

```
1. Credential stuffing / brute force → FortiGate admin SSH or SSL-VPN        [fw event log]
2. SSH admin login (ui="ssh(<attacker IP>)")                                  [fw event log]
3. diagnose sniffer packet <intf> '<filter>' 6 0 a   (runs for hours)        [CLI audit, if enabled]
4. Hex output streamed over SSH to sniffer node → SNIFTRAN → PCAP              [netflow: long SSH session, high bytes out]
5. Credentials cracked (Hashtopolis) → replayed to VPN / SMB / LDAP / Kerberos [VPN + AD logs]
6. Optional: config backup exported to external IP                           [fw event log]
7. Access sold / handed to ransomware affiliates (Inc, Lynx)
```

---

## Detection Limitations

> **Read this before deploying any rules.**

1. **Everything is "legitimate".** Admin SSH and the sniffer are normal tools. Context (source IP, time, duration, who) is what makes them suspicious.
2. **Diagnose commands are not logged on every FortiOS version or configuration.** Where CLI command auditing isn't available, rely on the admin-login and session-duration signals.
3. **IPs age out.** SOCRadar notes cloud addresses get reassigned; corroborate against current telemetry before blocking, and expect new infrastructure.

---

## Immediate Mitigation

1. Remove admin access (SSH, HTTPS GUI) from internet-facing interfaces. Use `set trusthost` on every admin account.
2. Rotate every FortiGate admin password; enable MFA for admins and SSL-VPN.
3. Check whether your ranges appear in the campaign via SOCRadar's free checker, and review IC3 CSA 261006.

---

## Suricata Rules

Save as `fortibleed.rules`. `$HOME_NET` should include your FortiGate public and management addresses.

<!-- deploy: suricata.rules -->
```
# =============================================================
# FortiBleed — FortiGate credential-harvesting campaign
#   1960541 — traffic to/from published FortiBleed C2/proxy/relay/sniffer infra  [high]
#   1960542 — same, outbound direction                                            [high]
#   1960543 — SSH from external to firewall management, rate-tracked brute force  [medium]
#   1960544 — long, high-volume outbound SSH from firewall to external            [medium]
# =============================================================

alert ip [45.154.12.132,154.202.59.169,103.27.186.156,45.155.250.158,193.8.187.2,193.8.187.42,193.8.187.26,194.113.39.71,77.91.122.13] any -> $HOME_NET any \
    (msg:"FortiBleed - inbound from published C2/proxy/sniffer infrastructure"; \
    threshold: type limit, track by_src, count 1, seconds 3600; \
    classtype:trojan-activity; \
    reference:url,www.ic3.gov/CSA/2026/261006.pdf; \
    sid:1960541; rev:1;)

alert ip $HOME_NET any -> [45.154.12.132,154.202.59.169,103.27.186.156,45.155.250.158,193.8.187.2,193.8.187.42,193.8.187.26,194.113.39.71,77.91.122.13] any \
    (msg:"FortiBleed - outbound to published C2/proxy/sniffer infrastructure"; \
    threshold: type limit, track by_src, count 1, seconds 3600; \
    classtype:trojan-activity; \
    reference:url,www.ic3.gov/CSA/2026/261006.pdf; \
    sid:1960542; rev:1;)

alert tcp $EXTERNAL_NET any -> $HOME_NET 22 \
    (msg:"FortiBleed - SSH brute force against firewall management"; \
    flow:to_server; flags:S,12; \
    threshold: type both, track by_src, count 20, seconds 120; \
    classtype:attempted-admin; \
    reference:url,socradar.io/blog/fortibleed-still-active-locking-organizations-out/; \
    sid:1960543; rev:1;)

alert ssh $HOME_NET 22 -> $EXTERNAL_NET any \
    (msg:"FortiBleed - high-volume SSH session from device to external client (sniffer output streaming)"; \
    flow:established,to_client; \
    stream_size:server,>,50000000; \
    threshold: type limit, track by_dst, count 1, seconds 3600; \
    classtype:policy-violation; \
    reference:url,socradar.io/blog/fortibleed-still-active-locking-organizations-out/; \
    sid:1960544; rev:1;)
```

---

## Wazuh Rules

Save as `/var/ossec/etc/rules/fortibleed.xml`. Send FortiGate event logs (system and VPN subtypes) to Wazuh; the stock Fortinet decoder extracts `srcip`.

<!-- deploy: wazuh.xml -->
```xml
<group name="fortibleed,fortigate,">

<rule id="114521" level="14">
    <regex type="pcre2">\b(45\.154\.12\.132|154\.202\.59\.169|103\.27\.186\.156|45\.155\.250\.158|193\.8\.187\.(2|26|42)|194\.113\.39\.71|77\.91\.122\.13)\b</regex>
    <description>FortiBleed: published C2/proxy/sniffer infrastructure seen in FortiGate log</description>
    <group>attack,high_confidence,</group>
</rule>

<rule id="114522" level="10">
    <regex type="pcre2">\b(193\.8\.186\.33|45\.227\.254\.210|77\.91\.118\.10|80\.75\.212\.113|87\.251\.64\.(13|16|17|44)|66\.175\.220\.111)\b</regex>
    <description>FortiBleed: additional SOCRadar-listed infrastructure seen in FortiGate log</description>
    <group>attack,</group>
</rule>

<rule id="114523" level="12">
    <regex type="pcre2">(?i)diagnose\s+sniffer\s+packet</regex>
    <description>FortiBleed: diagnose sniffer packet executed on FortiGate - confirm an admin started it</description>
    <group>attack,</group>
</rule>

<rule id="114524" level="8">
    <regex type="pcre2">action="login".*status="success".*ui="ssh\(|ui="ssh\(.*action="login".*status="success"</regex>
    <description>FortiGate: admin SSH login succeeded</description>
</rule>

<rule id="114525" level="6">
    <regex type="pcre2">action="login".*status="failed".*ui="(ssh|https?)\(|logdesc="Admin login failed"</regex>
    <description>FortiGate: admin login failed</description>
</rule>

<rule id="114526" level="12" frequency="15" timeframe="300">
    <if_matched_sid>114525</if_matched_sid>
    <same_source_ip />
    <description>FortiBleed: FortiGate admin brute force (15 failures in 5 min from one IP)</description>
    <group>attack,authentication_failures,</group>
</rule>

<rule id="114527" level="14" timeframe="900">
    <if_matched_sid>114526</if_matched_sid>
    <regex type="pcre2">action="login".*status="success"</regex>
    <same_source_ip />
    <description>FortiBleed CRITICAL: FortiGate admin login success after brute force from same IP</description>
    <group>attack,high_confidence,</group>
</rule>

<rule id="114528" level="12">
    <regex type="pcre2">(?i)(logdesc="?(System config backup|Configuration backup)|execute backup (config|full-config) (ftp|tftp|sftp|scp))</regex>
    <description>FortiBleed: FortiGate configuration backup/export - verify destination</description>
    <group>attack,</group>
</rule>

<rule id="114529" level="10">
    <regex type="pcre2">logdesc="?(Admin(istrator)? (account )?added|Object attribute configured).*system\.admin</regex>
    <description>FortiGate: administrator account added or modified</description>
    <group>account_changed,</group>
</rule>

</group>
```

---

## YARA Rule

For Linux hosts and file shares (operator tooling) and for files recovered during incident response. Matches Go binaries that drive FortiGate sniffing over SSH, plus the published `fg_sniffer_linux_amd64` hash.

<!-- deploy: fortibleed.yar -->
```yara
import "hash"

rule FortiBleed_FortigateSniffer
{
    meta:
        description = "Go tool that runs FortiOS 'diagnose sniffer packet' over SSH (FortiBleed FortigateSniffer) or the published fg_sniffer_linux_amd64 sample"
        author = "insomnisec"
        date = "2026-11-29"
        reference = "https://socradar.io/wp-content/uploads/2026/06/Dismantling-FortiBleed.pdf"

    strings:
        $go1   = "Go build ID:" ascii
        $go2   = "runtime.gopanic" ascii
        $ssh   = "golang.org/x/crypto/ssh" ascii
        $cmd   = "diagnose sniffer packet" ascii nocase
        $fg1   = "FortiGate" ascii nocase
        $fg2   = "fg_sniffer" ascii nocase
        $fg3   = "sniftran" ascii nocase

    condition:
        hash.sha256(0, filesize) == "4d0b62d3162d4be391e3ba1e191dad28e5e5d5b161cfdef60eeb4361a92d8413"
        or (
            filesize < 30MB
            and uint32(0) == 0x464c457f
            and any of ($go*)
            and $ssh and $cmd
            and any of ($fg*)
        )
}
```

---

## Hunting

1. **Admin logins:** every successful FortiGate admin login (SSH and GUI) since **2026-02-01**: source IP, account, time. Anything from outside your admin networks is an incident until explained.
2. **Sniffer use:** `diagnose sniffer packet` in CLI audit logs, or sniffer sessions that lasted hours. On the device, `diagnose sys session list` / `get system session list` during an active session, and check `diagnose debug crashlog read` for odd activity.
3. **Long SSH sessions** from your firewalls to external IPs in NetFlow (high bytes from firewall to client, hours long).
4. **Config exports** to external destinations.
5. **Downstream:** credential replay — VPN logins from new geographies, NTLM/Kerberos authentication anomalies, and LDAP binds from unusual hosts, especially for accounts whose traffic crossed the firewall.
6. Match all IPs in the Key IoCs table against firewall, VPN and proxy logs.

---

## MISP Event Template

<!-- deploy: misp-event.json -->
```json
{
    "Event": {
        "info": "FortiBleed: FortiGate credential-harvesting campaign (diagnose sniffer packet abuse; IAB linked to Inc / Lynx)",
        "threat_level_id": "1",
        "analysis": "1",
        "distribution": "3",
        "date": "2026-11-29",
        "Tag": [{"name": "tlp:clear"}],
        "Attribute": [
            {"uuid": "7f64cf10-d601-4707-9d63-a07d9786453d", "type": "link", "category": "External analysis", "to_ids": false, "value": "https://www.ic3.gov/CSA/2026/261006.pdf"},
            {"uuid": "726e1e97-c2f4-4172-afb2-8f57b79c264c", "type": "link", "category": "External analysis", "to_ids": false, "value": "https://socradar.io/wp-content/uploads/2026/06/Dismantling-FortiBleed.pdf"},
            {"uuid": "4b6f3b89-7c60-4765-bfcd-15938a0dff26", "type": "link", "category": "External analysis", "to_ids": false, "value": "https://insomnisec.com/posts/2026-06-24-fortibleed-fortinet-credential-campaign_v2/"},
            {"uuid": "86e201f0-750c-4827-aed3-97cb1e51e2c6", "type": "ip-dst", "category": "Network activity", "to_ids": true, "value": "45.154.12.132", "comment": "C2"},
            {"uuid": "e0b71a14-4439-4212-a62b-c0f6926488c5", "type": "ip-dst", "category": "Network activity", "to_ids": true, "value": "154.202.59.169", "comment": "Proxy node"},
            {"uuid": "2cf64c72-6f37-4aa6-8f1b-39c6aba75168", "type": "ip-dst", "category": "Network activity", "to_ids": true, "value": "103.27.186.156", "comment": "Proxy node"},
            {"uuid": "a3d62bd9-d4e4-402a-89ed-12a8045de33a", "type": "ip-dst", "category": "Network activity", "to_ids": true, "value": "45.155.250.158", "comment": "Beacon relay"},
            {"uuid": "a1191779-7666-45e0-8f34-9ae3726c5c81", "type": "ip-dst", "category": "Network activity", "to_ids": true, "value": "193.8.187.2"},
            {"uuid": "af244b2e-bb45-4a82-acf8-42a96b781a76", "type": "ip-dst", "category": "Network activity", "to_ids": true, "value": "193.8.187.42"},
            {"uuid": "dc28c409-c86a-4ab7-8088-ce569ed27cd8", "type": "ip-dst", "category": "Network activity", "to_ids": true, "value": "193.8.187.26", "comment": "Sniffer node"},
            {"uuid": "fe849099-37d5-418d-bfc1-8233262ec879", "type": "ip-dst", "category": "Network activity", "to_ids": true, "value": "194.113.39.71", "comment": "Sniffer node"},
            {"uuid": "e980a71f-658f-4562-b9c8-524253328966", "type": "ip-dst", "category": "Network activity", "to_ids": true, "value": "77.91.122.13", "comment": "Sniffer node"},
            {"uuid": "8104d3c7-a519-4a21-8b2a-9ffb58328e82", "type": "filename|sha256", "category": "Payload delivery", "to_ids": true, "value": "fg_sniffer_linux_amd64|4d0b62d3162d4be391e3ba1e191dad28e5e5d5b161cfdef60eeb4361a92d8413"},
            {"uuid": "6428228f-4206-4e4a-9ad4-5d7938c62b76", "type": "text", "category": "Other", "to_ids": false, "value": "TTP: admin SSH login with valid/cracked credentials, then 'diagnose sniffer packet' streamed over SSH; offline cracking via Hashtopolis; config export to external IPs."}
        ]
    }
}
```

---

## Remediation

If a FortiGate shows signs of FortiBleed activity:

1. Remove internet-facing admin access, kill active admin sessions, and change **every** admin password (and remove unknown admin accounts).
2. Treat **every credential that crossed the firewall in cleartext or crackable form** since first compromise as exposed: AD service accounts, LDAP bind accounts, RADIUS secrets, VPN users. Prioritise privileged and service accounts; reset `krbtgt` twice if Kerberos material may have been captured.
3. Rotate VPN pre-shared keys and certificates stored in the config if a config export happened.
4. Hunt internally for replay (see Hunting step 5). FortiBleed access has been handed to ransomware operators.
5. Report to IC3 if you're in the US.

---

## Key IoCs Reference

| Indicator | Value | Confidence / notes |
|---|---|---|
| IP | 45.154.12.132 | C2 (IC3, SOCRadar) |
| IP | 154.202.59.169, 103.27.186.156 | Proxy nodes (IC3, SOCRadar) |
| IP | 45.155.250.158 | Beacon relay (SOCRadar) |
| IP | 193.8.187.2, 193.8.187.42 | Facilitating infrastructure (SOCRadar) |
| IP | 193.8.187.26, 194.113.39.71, 77.91.122.13 | Sniffer nodes |
| IP | 193.8.186.33, 45.227.254.210, 77.91.118.10, 80.75.212.113, 87.251.64.13/.16/.17/.44, 66.175.220.111 | Additional SOCRadar-listed infrastructure (lower confidence) |
| SHA-256 | `4d0b62d3162d4be391e3ba1e191dad28e5e5d5b161cfdef60eeb4361a92d8413` | `fg_sniffer_linux_amd64` |
| TTP | `diagnose sniffer packet` over a remote admin SSH session | **High** |
