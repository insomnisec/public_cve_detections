# public_cve_detections

Free detection & response packages from [insomnisec](https://insomnisec.com) for the vulnerabilities and campaigns we cover on the [insomnisec blog](https://insomnisec.com/blog/). Each package pairs a plain explanation of the exploit with rules you can deploy today, and an honest account of what those rules can and can't catch.

## Using a package

Every package lives in `detections/<id>/`:

```
detections/CVE-2026-23918/
├── README.md          # the write-up: how the exploit works, limitations, mitigation, IoCs
└── rules/             # drop-in files, generated from the README
    ├── suricata.rules
    ├── auditd.rules
    ├── wazuh.xml
    ├── cve-2026-23918.yar
    └── misp-event.json
```

Read the **Detection Limitations** section of the README before you deploy anything. Then copy what you need from `rules/`:

| File | Where it goes |
|---|---|
| `suricata.rules` | Add to `rule-files:` in `suricata.yaml`, then `suricata -T` to test |
| `auditd.rules` | `/etc/audit/rules.d/`, then `sudo augenrules --load` |
| `wazuh.xml` | `/var/ossec/etc/rules/`, then restart the Wazuh manager |
| `*.yar` | `yara -r <file>.yar /path/to/scan` |
| `modsecurity.conf` | Include from your ModSecurity / Coraza config |
| `misp-event.json` | MISP → Events → Import from → MISP JSON |

Rule IDs (Wazuh rule IDs, Suricata SIDs, ModSecurity IDs) are reserved per package in [`registry.yml`](registry.yml), so you can load several packages side by side without collisions.

## Packages

<!-- index:start -->

**33 packages** · 29 blog posts awaiting a package (see [registry.yml](registry.yml))

| Package | What | Rule files | Blog |
|---|---|---|---|
| [CVE-2026-123903](detections/CVE-2026-123903/) | VMware VMSA-2026-0011: second vCenter login bypass + ESX flaws | [`misp-event.json`](detections/CVE-2026-123903/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-123903/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-123903/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-11-28-vmware-vmsa-2026-0011-vcenter-cve-2026-123903-esx_insomnisec_v2/) |
| [CVE-2026-123890](detections/CVE-2026-123890/) | VMware vCenter zero-day exploited by ARMORY CASTLE | [`auditd.rules`](detections/CVE-2026-123890/rules/auditd.rules), [`cve-2026-123890.yar`](detections/CVE-2026-123890/rules/cve-2026-123890.yar), [`misp-event.json`](detections/CVE-2026-123890/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-123890/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-123890/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-11-24-vmware-vcenter-zero-day-cve-2026-123890-armory-castle_insomnisec_v1/) |
| [CVE-2026-123007](detections/CVE-2026-123007/) | NGINX2Root: five critical NGINX flaws | [`auditd.rules`](detections/CVE-2026-123007/rules/auditd.rules), [`misp-event.json`](detections/CVE-2026-123007/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-123007/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-123007/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-11-19-nginx2root-cve-2026-123007_insomnisec_v7/) |
| [CVE-2026-114938](detections/CVE-2026-114938/) | Java4Shell: OpenJDK Base64 flaw | [`misp-event.json`](detections/CVE-2026-114938/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-114938/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-114938/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-11-18-java4shell-openjdk-base64-cve-2026-114938_insomnisec_v1/) |
| [CVE-2026-119618](detections/CVE-2026-119618/) | Apache HTTP Server mod_http2 RCE | [`auditd.rules`](detections/CVE-2026-119618/rules/auditd.rules), [`misp-event.json`](detections/CVE-2026-119618/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-119618/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-119618/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-11-13-apache-http-server-mod-http2-cve-2026-119618_insomnisec_v2/) |
| [GHSA-xqc2-xf4c-x3h3](detections/GHSA-xqc2-xf4c-x3h3/) | React Server Components flaw with public exploit | [`auditd.rules`](detections/GHSA-xqc2-xf4c-x3h3/rules/auditd.rules), [`misp-event.json`](detections/GHSA-xqc2-xf4c-x3h3/rules/misp-event.json), [`suricata.rules`](detections/GHSA-xqc2-xf4c-x3h3/rules/suricata.rules), [`wazuh.xml`](detections/GHSA-xqc2-xf4c-x3h3/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-11-11-react-server-components-ghsa-xqc2-xf4c-x3h3_insomnisec_v3/) |
| [CVE-2026-109618](detections/CVE-2026-109618/) | PHP2Shell: unauthenticated PHP RCE | [`auditd.rules`](detections/CVE-2026-109618/rules/auditd.rules), [`misp-event.json`](detections/CVE-2026-109618/rules/misp-event.json), [`modsecurity.conf`](detections/CVE-2026-109618/rules/modsecurity.conf), [`suricata.rules`](detections/CVE-2026-109618/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-109618/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-10-22-php2shell-cve-2026-109618-109619_insomnisec_v3/) · [update](https://insomnisec.com/posts/2026-10-28-php2shell-update-kev-exploitation-cve-2026-115560_insomnisec_v2/) |
| [CVE-2026-76268](detections/CVE-2026-76268/) | Splunk Enterprise search head cluster RCE | [`auditd.rules`](detections/CVE-2026-76268/rules/auditd.rules), [`misp-event.json`](detections/CVE-2026-76268/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-76268/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-76268/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-10-12-splunk-enterprise-cve-2026-76268-patroni-rce_insomnisec_v3/) |
| [CVE-2026-102255](detections/CVE-2026-102255/) | SonicWall SMA1000 third max-severity flaw of 2026 | [`misp-event.json`](detections/CVE-2026-102255/rules/misp-event.json), [`modsecurity.conf`](detections/CVE-2026-102255/rules/modsecurity.conf), [`suricata.rules`](detections/CVE-2026-102255/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-102255/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-10-11-sonicwall-sma1000-cve-2026-102255_insomnisec_v1/) |
| [cisco-nx-os-2026-10](detections/cisco-nx-os-2026-10/) | Five critical Cisco NX-OS flaws | [`misp-event.json`](detections/cisco-nx-os-2026-10/rules/misp-event.json), [`suricata.rules`](detections/cisco-nx-os-2026-10/rules/suricata.rules), [`wazuh.xml`](detections/cisco-nx-os-2026-10/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-10-10-cisco-nexus-nx-os-critical-rce_insomnisec_v3/) |
| [CVE-2026-88771](detections/CVE-2026-88771/) | Citrix NetScaler zero-days | [`misp-event.json`](detections/CVE-2026-88771/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-88771/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-88771/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-10-05-citrix-netscaler-pitscaler-cve-2026-88771-88772_insomnisec_v3/) |
| [CVE-2026-76504](detections/CVE-2026-76504/) | Cisco Catalyst SD-WAN Manager zero-day | [`misp-event.json`](detections/CVE-2026-76504/rules/misp-event.json), [`modsecurity.conf`](detections/CVE-2026-76504/rules/modsecurity.conf), [`suricata.rules`](detections/CVE-2026-76504/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-76504/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-10-02-cisco-sd-wan-manager-cve-2026-76504_insomnisec_v1/) |
| [CVE-2026-91843](detections/CVE-2026-91843/) | Check Point unauthenticated root RCE (SmartCenter/log server) | [`auditd.rules`](detections/CVE-2026-91843/rules/auditd.rules), [`misp-event.json`](detections/CVE-2026-91843/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-91843/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-91843/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-09-20-cve-2026-91843-checkpoint-root-rce_insomnisec_v2/) |
| [CVE-2026-76461](detections/CVE-2026-76461/) | Cisco Secure Email Gateway + ISE auth bypass zero-days | [`misp-event.json`](detections/CVE-2026-76461/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-76461/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-76461/rules/wazuh.xml), [`yara.yar`](detections/CVE-2026-76461/rules/yara.yar) | [post](https://insomnisec.com/posts/2026-09-17-cisco-cve-2026-76460-76461_insomnisec_v2/) |
| [CVE-2026-85706](detections/CVE-2026-85706/) | GitLab path traversal (CVSS 10) | [`cve-2026-85706.yar`](detections/CVE-2026-85706/rules/cve-2026-85706.yar), [`misp-event.json`](detections/CVE-2026-85706/rules/misp-event.json), [`wazuh.xml`](detections/CVE-2026-85706/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-09-15-cve-2026-85706-gitlab-path-traversal_v2/) |
| [CVE-2025-25249](detections/CVE-2025-25249/) | FortiGate CAPWAP overflow delivering PivotC2 | [`misp-event.json`](detections/CVE-2025-25249/rules/misp-event.json), [`suricata.rules`](detections/CVE-2025-25249/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2025-25249/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-09-09-cve-2025-25249-pivotc2-fortigate_v2/) |
| [CVE-2026-67276](detections/CVE-2026-67276/) | MikroTrick: MikroTik RouterOS hijacking | [`misp-event.json`](detections/CVE-2026-67276/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-67276/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-67276/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-09-08-mikrotik-routeros-mikrotrick_v2/) |
| [CVE-2026-83548](detections/CVE-2026-83548/) | SonicWall SMA 1000 zero-days | [`misp-event.json`](detections/CVE-2026-83548/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-83548/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-83548/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-09-02-cve-2026-83548-cve-2026-83549-sonicwall-sma1000_v3/) |
| [CVE-2026-18963](detections/CVE-2026-18963/) | Keycloak password reset bypass | [`cve_2026_18963.yar`](detections/CVE-2026-18963/rules/cve_2026_18963.yar), [`misp-event.json`](detections/CVE-2026-18963/rules/misp-event.json), [`modsecurity.conf`](detections/CVE-2026-18963/rules/modsecurity.conf), [`suricata.rules`](detections/CVE-2026-18963/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-18963/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-08-25-cve-2026-18963-keycloak-password-reset_v2/) |
| [CVE-2026-69836](detections/CVE-2026-69836/) | Entra ID max-severity flaw exploited pre-disclosure | [`hunting.kql`](detections/CVE-2026-69836/rules/hunting.kql), [`misp-event.json`](detections/CVE-2026-69836/rules/misp-event.json), [`sigma.yml`](detections/CVE-2026-69836/rules/sigma.yml) | [post](https://insomnisec.com/posts/2026-08-22-cve-2026-69836-entra-id-rce_v2/) |
| [CVE-2026-59310](detections/CVE-2026-59310/) | VMware vCenter RCE exploited by China-nexus actor | [`auditd.rules`](detections/CVE-2026-59310/rules/auditd.rules), [`misp-event.json`](detections/CVE-2026-59310/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-59310/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-59310/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-08-19-cve-2026-59310-vmware-vcenter-rce_v2/) |
| [CVE-2026-20245](detections/CVE-2026-20245/) | Cisco SD-WAN root escalation zero-day | [`cve_2026_20245.yar`](detections/CVE-2026-20245/rules/cve_2026_20245.yar), [`misp-event.json`](detections/CVE-2026-20245/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-20245/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-20245/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-07-01-cve-2026-20245-cisco-sdwan-root-escalation_v2/) |
| [CVE-2026-20230](detections/CVE-2026-20230/) | Cisco Unified CM WebDialer SSRF to root webshell | [`cve-2026-20230.yar`](detections/CVE-2026-20230/rules/cve-2026-20230.yar), [`misp-event.json`](detections/CVE-2026-20230/rules/misp-event.json), [`modsecurity.conf`](detections/CVE-2026-20230/rules/modsecurity.conf), [`suricata.rules`](detections/CVE-2026-20230/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-20230/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-07-01-cve-2026-20230-cisco-unified-cm-webdialer_v2/) |
| [fortibleed](detections/fortibleed/) | FortiBleed FortiGate credential-harvesting campaign | [`fortibleed.yar`](detections/fortibleed/rules/fortibleed.yar), [`misp-event.json`](detections/fortibleed/rules/misp-event.json), [`suricata.rules`](detections/fortibleed/rules/suricata.rules), [`wazuh.xml`](detections/fortibleed/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-06-24-fortibleed-fortinet-credential-campaign_v2/) |
| [CVE-2026-39808](detections/CVE-2026-39808/) | FortiSandbox three critical flaws under attack | [`misp-event.json`](detections/CVE-2026-39808/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-39808/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-39808/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-06-19-fortisandbox-cve-2026-39808-39813-25089/) |
| [CVE-2026-48907](detections/CVE-2026-48907/) | Joomla JCE unauthenticated RCE | [`auditd.rules`](detections/CVE-2026-48907/rules/auditd.rules), [`cve-2026-48907.yar`](detections/CVE-2026-48907/rules/cve-2026-48907.yar), [`misp-event.json`](detections/CVE-2026-48907/rules/misp-event.json), [`modsecurity.conf`](detections/CVE-2026-48907/rules/modsecurity.conf), [`suricata.rules`](detections/CVE-2026-48907/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-48907/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-06-19-cve-2026-48907-joomla-jce-rce_v2/) |
| [CVE-2026-5027](detections/CVE-2026-5027/) | Langflow path traversal to RCE | [`auditd.rules`](detections/CVE-2026-5027/rules/auditd.rules), [`misp-event.json`](detections/CVE-2026-5027/rules/misp-event.json), [`modsecurity.conf`](detections/CVE-2026-5027/rules/modsecurity.conf), [`suricata.rules`](detections/CVE-2026-5027/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-5027/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-06-18-cve-2026-5027-langflow-path-traversal_v2/) |
| [CVE-2026-41089](detections/CVE-2026-41089/) | Netlogon zero-click RCE | [`misp-event.json`](detections/CVE-2026-41089/rules/misp-event.json), [`sigma.yml`](detections/CVE-2026-41089/rules/sigma.yml), [`suricata.rules`](detections/CVE-2026-41089/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-41089/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-06-08-cve-2026-41089-netlogon-rce_v2/) |
| [CVE-2026-0257](detections/CVE-2026-0257/) | GlobalProtect authentication bypass | [`misp-event.json`](detections/CVE-2026-0257/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-0257/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-0257/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-05-30-cve-2026-0257-globalprotect-auth-bypass_v2/) |
| [CVE-2026-42945](detections/CVE-2026-42945/) | NGINX Rift | [`auditd.rules`](detections/CVE-2026-42945/rules/auditd.rules), [`cve_2026_42945.yar`](detections/CVE-2026-42945/rules/cve_2026_42945.yar), [`misp-event.json`](detections/CVE-2026-42945/rules/misp-event.json), [`suricata.rules`](detections/CVE-2026-42945/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-42945/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-05-19-nginx-rift-cve-2026-42945_v3/) |
| [CVE-2026-43284](detections/CVE-2026-43284/) | Dirty Frag Linux LPE | [`auditd.rules`](detections/CVE-2026-43284/rules/auditd.rules), [`cve_2026_43284.yar`](detections/CVE-2026-43284/rules/cve_2026_43284.yar), [`misp-event.json`](detections/CVE-2026-43284/rules/misp-event.json), [`wazuh.xml`](detections/CVE-2026-43284/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-05-10-cve-2026-43284-dirty-frag_v2/) |
| [CVE-2026-23918](detections/CVE-2026-23918/) | Apache HTTP/2 double-free (mod_http2) | [`apache-hardening.conf`](detections/CVE-2026-23918/rules/apache-hardening.conf), [`auditd.rules`](detections/CVE-2026-23918/rules/auditd.rules), [`cve-2026-23918.yar`](detections/CVE-2026-23918/rules/cve-2026-23918.yar), [`misp-event.json`](detections/CVE-2026-23918/rules/misp-event.json), [`modsecurity.conf`](detections/CVE-2026-23918/rules/modsecurity.conf), [`suricata.rules`](detections/CVE-2026-23918/rules/suricata.rules), [`wazuh.xml`](detections/CVE-2026-23918/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-05-05-cve-2026-23918-apache-http2-rce_v2/) |
| [CVE-2026-31431](detections/CVE-2026-31431/) | Copy Fail Linux LPE | [`auditd.rules`](detections/CVE-2026-31431/rules/auditd.rules), [`cve-2026-31431.yar`](detections/CVE-2026-31431/rules/cve-2026-31431.yar), [`misp-event.json`](detections/CVE-2026-31431/rules/misp-event.json), [`wazuh.xml`](detections/CVE-2026-31431/rules/wazuh.xml) | [post](https://insomnisec.com/posts/2026-05-03-cve-2026-31431-copy-fail/) |

<details><summary>Backlog: covered on the blog, no package yet</summary>

| Package id | What | Blog |
|---|---|---|
| fastunlock | FastUnlock: Windows 11 Narrator lock-screen bypass (unpatched) | [post](https://insomnisec.com/posts/2026-11-24-fastunlock-windows-narrator-lock-screen-bypass_insomnisec_v1/) |
| CVE-2026-126714 | PHP November release: phpAfterShell + six critical flaws | [post](https://insomnisec.com/posts/2026-11-20-php-november-security-release-phpaftershell-cve-2026-126714_insomnisec_v1/) |
| optimjack | OPTIMJACK: Optimizely supply-chain attack | [post](https://insomnisec.com/posts/2026-11-17-optimizely-optimjack-supply-chain-attack_insomnisec_v2/) |
| CVE-2026-98432 | Linux kernel TCP remote root | [post](https://insomnisec.com/posts/2026-10-30-linux-kernel-tcp-cve-2026-98432_insomnisec_v2/) |
| CVE-2026-86950 | Apple CoreGraphics zero-day (Glyph Grift) | [post](https://insomnisec.com/posts/2026-10-05-cve-2026-86950-coregraphics-glyph-grift_insomnisec_v2/) |
| CVE-2026-14157 | ASUS router flaws (poisoned VPN file, debug switch) | [post](https://insomnisec.com/posts/2026-10-05-asus-router-cve-2026-14157-13313_insomnisec_v2/) |
| CVE-2026-86296 | D-Link DIR-822A unpatched CVSS 10 | [post](https://insomnisec.com/posts/2026-10-03-cve-2026-86296-dlink-dir-822a_insomnisec_v2/) |
| click2shell | Click2Shell: WordPress theme-install RCE | [post](https://insomnisec.com/posts/2026-10-01-click2shell-wordpress-theme-install-rce_insomnisec/) |
| cisa-kev-linux-2026-09 | CISA KEV Linux kernel trio | [post](https://insomnisec.com/posts/2026-09-21-cisa-kev-linux-kernel-trio_insomnisec_v2/) |
| CVE-2026-85102 | Check Point VPN flaws | [post](https://insomnisec.com/posts/2026-09-14-cve-2026-85102-85103-checkpoint-vpn_v2/) |
| CVE-2026-73299 | Microsoft Prompty Nunjucks template RCE | [post](https://insomnisec.com/posts/2026-09-11-cve-2026-73299-prompty-nunjucks-rce_v3/) |
| patch-tuesday-2026-09 | Microsoft September 2026 Patch Tuesday | [post](https://insomnisec.com/posts/2026-09-10-microsoft-september-2026-patch-tuesday_v2/) |
| hardbreacher | HardBreacher: Kaspersky Endpoint Security EoP PoC | [post](https://insomnisec.com/posts/2026-09-03-hardbreacher-kaspersky-endpoint-eop_v3/) |
| flooding-dropper | Flooding Dropper: malicious npm packages | [post](https://insomnisec.com/posts/2026-08-20-flooding-dropper-npm-malware_v2/) |
| shieldbreak | ShieldBreak: Defender RoguePlanet patch bypass | [post](https://insomnisec.com/posts/2026-08-13-shieldbreak-defender-patch-bypass_v2/) |
| CVE-2026-53359 | Januscape: KVM guest-to-host escape | [post](https://insomnisec.com/posts/2026-07-07-cve-2026-53359-januscape_v2/) |
| CVE-2026-43503 | DirtyClone Linux LPE | [post](https://insomnisec.com/posts/2026-07-01-cve-2026-43503-dirtyclone_v2/) |
| CVE-2026-55200 | libssh2 RCE | [post](https://insomnisec.com/posts/2026-06-30-cve-2026-55200-libssh2-rce_v3/) |
| CVE-2026-8461 | FFmpeg PixelSmash | [post](https://insomnisec.com/posts/2026-06-25-ffmpeg-pixelsmash-cve-2026-8461_v2/) |
| CVE-2026-42530 | NGINX HTTP/3 + HTTP/2 flaws | [post](https://insomnisec.com/posts/2026-06-24-cve-2026-42530-cve-2026-42055-nginx-http3-http2_v2/) |
| arystinger | AryStinger botnet | [post](https://insomnisec.com/posts/2026-06-24-arystinger-botnet_v1/) |
| usbliter8 | usbliter8: Apple A12/A13 BootROM flaw | [post](https://insomnisec.com/posts/2026-06-20-usbliter8-apple-bootrom-exploit_v2/) |
| CVE-2026-50656 | RoguePlanet: Defender zero-day | [post](https://insomnisec.com/posts/2026-06-18-rogueplanet-cve-2026-50656-defender-zero-day_v3/) |
| CVE-2026-49975 | HTTP/2 Bomb | [post](https://insomnisec.com/posts/2026-06-09-http2-bomb-cve-2026-49975_v2/) |
| CVE-2026-33829 | Snipping Tool NTLM credential leak | [post](https://insomnisec.com/posts/2026-06-09-cve-2026-33829-snipping-tool-ntlm_v2/) |
| CVE-2026-31635 | DirtyDecrypt + ssh-keysign-pwn Linux LPEs | [post](https://insomnisec.com/posts/2026-05-22-dirtydecrypt-cve-2026-31635_v2/) |
| yellowkey | YellowKey: BitLocker bypass zero-day | [post](https://insomnisec.com/posts/2026-05-17-yellowkey-bitlocker-bypass_v2/) |
| CVE-2026-46300 | Fragnesia Linux LPE | [post](https://insomnisec.com/posts/2026-05-17-fragnesia-cve-2026-46300_v2/) |
| CVE-2025-48804 | BitUnlocker: BitLocker bypass | [post](https://insomnisec.com/posts/2026-05-17-bitunlocker-cve-2025-48804_v2/) |

</details>

<!-- index:end -->

## Contributing

New packages and fixes are welcome. Please see [CONTRIBUTING.md](CONTRIBUTING.md). The short version:

```bash
python3 tools/build.py new CVE-2026-12345 --title "Short description" --blog https://insomnisec.com/posts/...
# edit detections/CVE-2026-12345/README.md, then:
python3 tools/build.py build
python3 tools/build.py check
```

## Disclaimer

These rules are provided as-is, without warranty. They are a starting point for detection, not a guarantee of it. Test in your environment, in alert-only mode, before you rely on them, and patch.
