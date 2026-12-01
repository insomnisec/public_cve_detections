# {{ID}}: {{TITLE}} — Detection & Response Package

**Published:** {{DATE}}
**CVSS:** TODO (score and vector, with source)
**Type:** TODO (e.g. Unauthenticated RCE, Local Privilege Escalation)
**Component:** TODO
**Affected:** TODO (exact versions; say which are fixed)
**CVEs:** {{CVES}}
**References:**
- TODO vendor advisory (primary source)
- TODO original research / disclosure
- [insomnisec Coverage]({{BLOG}})

<!--
Authoring notes (delete this comment before publishing):

* Only blocks preceded by a `<!-- deploy: <file> -->` marker are extracted to rules/.
  Untagged blocks (shell commands, queries, examples) stay in the write-up only.
* File names decide the validator: suricata.rules, auditd.rules, wazuh.xml,
  <id>.yar, sigma.yml, modsecurity.conf, misp-event.json.
* Your reserved ID blocks (registry.yml):
    Wazuh       {{WAZUH_RANGE}}
    Suricata    {{SID_RANGE}}
    ModSecurity {{MODSEC_RANGE}}
* Delete any rule section that doesn't fit this vulnerability. A package with
  two good rule types beats one with six weak ones.
* Every claim about exploit behaviour should trace to a reference above.
  Mark anything inferred rather than observed.
* `tools/build.py check` refuses to pass a published package that still says TODO.
-->

---

## Table of Contents

1. [Vulnerability Summary](#vulnerability-summary)
2. [How the Exploit Works](#how-the-exploit-works)
3. [Detection Limitations](#detection-limitations)
4. [Immediate Mitigation](#immediate-mitigation)
5. [Auditd Rules](#auditd-rules)
6. [Suricata Rules](#suricata-rules)
7. [Wazuh Rules](#wazuh-rules)
8. [Sigma Rules](#sigma-rules)
9. [YARA Rules](#yara-rules)
10. [MISP Event Template](#misp-event-template)
11. [Patching & Remediation](#patching--remediation)
12. [Key IoCs Reference](#key-iocs-reference)

---

## Vulnerability Summary

TODO: two or three paragraphs. What it is, who is affected, exploitation status
(PoC public? in the wild? KEV?), and the precondition that matters most.

---

## How the Exploit Works

```
TODO: step-by-step chain, attacker action → system behaviour → outcome.
Mark which steps leave observable artifacts (syscalls, logs, network, files).
```

---

## Detection Limitations

> **Read this before deploying any rules.**

TODO: what these rules cannot see (encrypted traffic, in-memory only, no logging
by default, trivially changed PoC strings…), and the expected false positives.

---

## Immediate Mitigation

```bash
# TODO: workaround if one exists, and how to verify it took effect
```

---

## Auditd Rules

Save as `/etc/audit/rules.d/{{KEY}}.rules` and reload with `sudo augenrules --load`.

<!-- deploy: auditd.rules -->
```bash
## {{ID}} — auditd rules
## TODO: replace with real rules; every -a / -w line needs a -k key.
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k {{KEY}}_example
```

---

## Suricata Rules

Save as `{{KEY}}.rules` and add it to `rule-files:` in `suricata.yaml`.

<!-- deploy: suricata.rules -->
```
# {{ID}} — Suricata rules (SIDs {{SID_RANGE}})
alert http $EXTERNAL_NET any -> $HOME_NET any \
    (msg:"{{ID}} TODO describe the exploit request"; \
    flow:established,to_server; \
    http.uri; content:"/TODO"; \
    classtype:web-application-attack; \
    reference:url,{{BLOG}}; \
    sid:{{SID}}; rev:1;)
```

---

## Wazuh Rules

Save as `/var/ossec/etc/rules/{{KEY}}.xml` and restart the manager.

<!-- deploy: wazuh.xml -->
```xml
<group name="{{KEY}},">

<rule id="{{WAZUH}}" level="10">
    <if_group>auditd</if_group>
    <field name="audit.key">{{KEY}}_example</field>
    <description>{{ID}}: TODO what this hit means</description>
    <group>cve,</group>
</rule>

<rule id="{{WAZUH2}}" level="14" frequency="3" timeframe="120">
    <if_matched_sid>{{WAZUH}}</if_matched_sid>
    <description>{{ID}}: TODO correlated / escalated condition</description>
    <group>cve,high_confidence,</group>
</rule>

</group>
```

---

## Sigma Rules

For SIEMs other than Wazuh. Convert with [sigma-cli](https://github.com/SigmaHQ/sigma-cli).

<!-- deploy: sigma.yml -->
```yaml
title: "{{ID}} TODO"
id: 00000000-0000-0000-0000-000000000000  # TODO: run `python3 -c "import uuid; print(uuid.uuid4())"`
status: experimental
description: TODO
references:
  - {{BLOG}}
author: insomnisec
date: {{DATE}}
tags:
  - attack.TODO
logsource:
  product: linux
  service: auditd
detection:
  selection:
    key: {{KEY}}_example
  condition: selection
falsepositives:
  - TODO
level: high
```

---

## YARA Rules

<!-- deploy: {{KEY}}.yar -->
```yara
rule {{YARA}}_TODO
{
    meta:
        description = "{{ID}}: TODO"
        reference = "{{BLOG}}"
        author = "insomnisec"
        date = "{{DATE}}"
    strings:
        $a = "TODO_REPLACE_WITH_REAL_INDICATOR"
    condition:
        $a
}
```

---

## MISP Event Template

Import via MISP → Events → Import from → MISP JSON. Generate fresh UUIDs for every attribute.

<!-- deploy: misp-event.json -->
```json
{
    "Event": {
        "info": "{{ID}}: TODO",
        "threat_level_id": "1",
        "analysis": "2",
        "distribution": "3",
        "date": "{{DATE}}",
        "Tag": [{"name": "tlp:clear"}],
        "Attribute": [
            {"type": "vulnerability", "category": "External analysis", "to_ids": false, "value": "TODO-CVE"},
            {"type": "link", "category": "External analysis", "to_ids": false, "value": "{{BLOG}}"}
        ]
    }
}
```

---

## Patching & Remediation

TODO: fixed versions, upgrade commands, how to verify, and what to check if you
were exposed before patching (patching doesn't remove what an attacker left behind).

---

## Key IoCs Reference

| Indicator | Value | Confidence / notes |
|---|---|---|
| TODO | TODO | TODO |
