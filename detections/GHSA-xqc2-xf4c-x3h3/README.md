# GHSA-xqc2-xf4c-x3h3 / CVE-2026-126187 "React Server Components Typed-Array RCE" — Detection & Response Package

**Published:** 2026-11-29
**Severity:** Critical (CVSS v4 9.5)
**Type:** Unauthenticated remote code execution in React Server Components (RSC) Flight serialization
**Advisories:** React [GHSA-xqc2-xf4c-x3h3](https://github.com/react/react/security/advisories/GHSA-xqc2-xf4c-x3h3) (2026-10-14), Next.js [GHSA-673q-mjm6-r5xr](https://github.com/vercel/next.js/security/advisories/GHSA-673q-mjm6-r5xr)
**Affected:**
- `react-server-dom-webpack`, `-turbopack`, `-parcel` 19.x before **19.0.9, 19.1.10, 19.2.9, 19.3.1**
- **Next.js 16.0.0 – 16.4.0** App Router apps using **Cache Components** with a `use cache` function returning several typed arrays
**Fixed:** Next.js **16.4.1** (15.x: **15.5.28**); react-server-dom-* fixed 19.x releases above. Updating `react` alone does **not** fix Next.js.
**Exploitation:** Public lab PoC (Hash Security); no public claim of in-the-wild exploitation at the time of the insomnisec post. Separate from React2Shell (CVE-2025-55182): detections for that bug don't cover this one.
**References:**
- [Cloudflare Radar zero-wire brief](https://radar.cloudflare.com/security/zero-wire/rsc-typed-array-rce)
- [Corgea advisory record (CVE-2026-126187)](https://corgea.com/advisories/vulnerabilities/CVE-2026-126187)
- [insomnisec Coverage](https://insomnisec.com/posts/2026-11-11-react-server-components-ghsa-xqc2-xf4c-x3h3_insomnisec_v3/)

> **Scope note.** The trigger is several large typed arrays that share one underlying buffer inside a Flight payload. The byte-level request format isn't public, and Flight payloads are application-specific, so there is no reliable network signature. This package focuses on **finding affected apps** and **catching post-exploitation** on Node.js hosts.

---

## Table of Contents

1. [Vulnerability Summary](#vulnerability-summary)
2. [Detection Limitations](#detection-limitations)
3. [Find Affected Applications](#find-affected-applications)
4. [Suricata Rules](#suricata-rules)
5. [Auditd Rules](#auditd-rules)
6. [Wazuh Rules](#wazuh-rules)
7. [Hunting](#hunting)
8. [MISP Event Template](#misp-event-template)
9. [Patching & Remediation](#patching--remediation)
10. [Key IoCs Reference](#key-iocs-reference)

---

## Vulnerability Summary

React Server Components exchange data between server and client in a format called Flight. When a Flight payload contains several large typed arrays (`Uint8Array`, `Float64Array`, …) backed by the same buffer, the serializer mishandles them, and an unauthenticated attacker can turn that into code execution in the Node.js server process. In Next.js the reachable path is the App Router with **Cache Components** and a `use cache` function that returns several typed arrays.

Two practical points: many security scanners check the `react` version, but the vulnerable code lives in `react-server-dom-*` and in the copy Next.js bundles; and fixing the lockfile doesn't fix a container image that was built before the change.

---

## Detection Limitations

> **Read this before deploying any rules.**

1. **No public request signature.** The network rule below is a volume heuristic (very large RSC/Server Action bodies), not an exploit match.
2. **The host is where you see success**: the Node.js process spawning shells or downloaders, or new files and outbound connections.
3. **Serverless/edge hosting** (Vercel, Netlify, Cloudflare Workers) gives you no auditd. Use the platform's function logs and the dependency checks.

---

## Find Affected Applications

```bash
# In each repo / monorepo workspace
npm ls next react-server-dom-webpack react-server-dom-turbopack react-server-dom-parcel 2>/dev/null
grep -E '"(next|react-server-dom-(webpack|turbopack|parcel))"' package-lock.json pnpm-lock.yaml yarn.lock bun.lock 2>/dev/null
npm audit --omit=dev | grep -iE "GHSA-673q-mjm6-r5xr|GHSA-xqc2-xf4c-x3h3"

# Is Cache Components / "use cache" in play? (Next.js 16)
grep -rE "cacheComponents|dynamicIO" next.config.* 2>/dev/null
grep -rlE "['\"]use cache['\"]" app src 2>/dev/null | head

# In running containers: check what's actually deployed
docker exec <container> node -e "console.log(require('next/package.json').version)"
```

Affected if: Next.js 16.0.0–16.4.0 with Cache Components and `use cache` returning typed arrays, **or** any RSC framework/bundler using `react-server-dom-*` 19.x below the fixed versions.

---

## Suricata Rules

Save as `ghsa-xqc2-xf4c-x3h3.rules`. Set `$HTTP_SERVERS` to your Next.js/RSC origins (behind the CDN if you have one). Needs decrypted HTTP.

<!-- deploy: suricata.rules -->
```
# =============================================================
# GHSA-xqc2-xf4c-x3h3 React Server Components typed-array RCE
#   (heuristic: the trigger needs "several large typed arrays")
#   1960301 — Server Action / RSC request with very large body (>= 1 MB)
#   1960302 — burst of large Server Action requests from one source
# =============================================================

alert http any any -> $HTTP_SERVERS any \
    (msg:"GHSA-xqc2-xf4c-x3h3 RSC/Server Action request with >=1MB body (typed-array RCE heuristic)"; \
    flow:established,to_server; \
    http.method; content:"POST"; \
    http.header; pcre:"/^(Next-Action|RSC|Next-Router-State-Tree):/mi"; \
    http.content_len; pcre:"/^[0-9]{7,}$/"; \
    classtype:web-application-attack; \
    reference:url,github.com/react/react/security/advisories/GHSA-xqc2-xf4c-x3h3; \
    sid:1960301; rev:1;)

alert http any any -> $HTTP_SERVERS any \
    (msg:"GHSA-xqc2-xf4c-x3h3 repeated large Server Action requests from one source"; \
    flow:established,to_server; \
    http.method; content:"POST"; \
    http.header; content:"Next-Action|3a|"; nocase; \
    http.content_len; pcre:"/^[0-9]{6,}$/"; \
    threshold: type both, track by_src, count 10, seconds 60; \
    classtype:web-application-attack; \
    reference:url,github.com/react/react/security/advisories/GHSA-xqc2-xf4c-x3h3; \
    sid:1960302; rev:1;)
```

> Apps that legitimately upload large files through Server Actions will trip 1960301; scope it to routes that shouldn't receive big bodies, or raise the size.

---

## Auditd Rules

On self-hosted Node.js servers/containers. Replace `1001` with the UID the Next.js/Node process runs as (`ps -o uid,cmd -C node`).

<!-- deploy: auditd.rules -->
```bash
## ============================================================
## GHSA-xqc2-xf4c-x3h3 — post-exploitation from the Node.js app user
## Replace 1001 with the app's UID before loading.
## ============================================================
-a always,exit -F arch=b64 -S execve -F uid=1001 -F exe=/usr/bin/dash -k rsc_typedarray_exec
-a always,exit -F arch=b64 -S execve -F uid=1001 -F exe=/usr/bin/bash -k rsc_typedarray_exec
-a always,exit -F arch=b64 -S execve -F uid=1001 -F exe=/bin/busybox -k rsc_typedarray_exec
-a always,exit -F arch=b64 -S execve -F uid=1001 -F exe=/usr/bin/curl -k rsc_typedarray_exec
-a always,exit -F arch=b64 -S execve -F uid=1001 -F exe=/usr/bin/wget -k rsc_typedarray_exec
-a always,exit -F arch=b64 -S execve -F uid=1001 -F dir=/tmp -k rsc_typedarray_tmp_exec
```

> Some apps shell out on purpose (image processing, `git`). Baseline first; anything from `/tmp` stays high priority. In Kubernetes, prefer a runtime sensor (Falco/Tetragon) rule for "shell spawned by node" over node-level auditd.

---

## Wazuh Rules

Save as `/var/ossec/etc/rules/ghsa-xqc2-xf4c-x3h3.xml`.

<!-- deploy: wazuh.xml -->
```xml
<group name="ghsa_xqc2_xf4c_x3h3,react_rsc,">

<rule id="114281" level="13">
    <if_group>audit</if_group>
    <field name="audit.key">rsc_typedarray_exec|rsc_typedarray_tmp_exec</field>
    <description>GHSA-xqc2-xf4c-x3h3: shell/downloader executed by the Node.js app user - possible RSC RCE</description>
    <group>attack,</group>
</rule>

<rule id="114282" level="9">
    <regex type="pcre2">(?i)(RangeError|TypeError).*(ArrayBuffer|TypedArray|Uint8Array|Float64Array|byteOffset|byteLength)</regex>
    <description>GHSA-xqc2-xf4c-x3h3: typed-array error in Node.js app log - possible exploitation attempt</description>
    <group>web_error,</group>
</rule>

<rule id="114283" level="12" frequency="10" timeframe="300">
    <if_matched_sid>114282</if_matched_sid>
    <description>GHSA-xqc2-xf4c-x3h3: burst of typed-array errors - exploit tuning likely</description>
    <group>attack,</group>
</rule>

</group>
```

---

## Hunting

1. Server Action / RSC requests (`Next-Action`, `RSC: 1` headers) with unusually large bodies in CDN/WAF/origin logs since **2026-10-14**.
2. Node.js process children: `ps -eo pid,ppid,user,cmd --forest | grep -A3 node`.
3. New files under the app directory, `/tmp` and `.next/` that don't match the deployed build; outbound connections from app containers to unknown hosts.
4. Environment-secret exposure: if a vulnerable app was internet-facing, rotate secrets present in its environment (database URLs, API keys, signing keys).

---

## MISP Event Template

<!-- deploy: misp-event.json -->
```json
{
    "Event": {
        "info": "GHSA-xqc2-xf4c-x3h3 / CVE-2026-126187 React Server Components typed-array RCE (Next.js GHSA-673q-mjm6-r5xr)",
        "threat_level_id": "1",
        "analysis": "1",
        "distribution": "3",
        "date": "2026-11-29",
        "Tag": [{"name": "tlp:clear"}],
        "Attribute": [
            {"uuid": "44d0fb34-f5c0-4b5b-93d9-c2e23f8f5ebd", "type": "vulnerability", "category": "External analysis", "to_ids": false, "value": "CVE-2026-126187"},
            {"uuid": "f4c1072c-b951-4c6c-b447-58f55b1f4dd1", "type": "link", "category": "External analysis", "to_ids": false, "value": "https://github.com/react/react/security/advisories/GHSA-xqc2-xf4c-x3h3"},
            {"uuid": "5e4ecae8-7d0d-4366-b023-db8821fa7a7d", "type": "link", "category": "External analysis", "to_ids": false, "value": "https://github.com/vercel/next.js/security/advisories/GHSA-673q-mjm6-r5xr"},
            {"uuid": "1604846a-5a64-4c07-bb33-227c41842ca9", "type": "link", "category": "External analysis", "to_ids": false, "value": "https://insomnisec.com/posts/2026-11-11-react-server-components-ghsa-xqc2-xf4c-x3h3_insomnisec_v3/"},
            {"uuid": "93aaca61-c7ea-4aea-af86-ebd127ff15eb", "type": "text", "category": "Other", "to_ids": false, "value": "Fixed: Next.js 16.4.1 / 15.5.28; react-server-dom-* 19.0.9, 19.1.10, 19.2.9, 19.3.1"}
        ]
    }
}
```

---

## Patching & Remediation

1. Upgrade **Next.js to 16.4.1** (15.x: 15.5.28) and/or `react-server-dom-*` to a fixed 19.x release. Rebuild and redeploy every image; verify the **running** version.
2. If you can't upgrade immediately, remove typed-array return values from `use cache` functions or turn off Cache Components (test first).
3. If post-exploitation signs appear: rebuild from a clean image, rotate every secret in the app's environment, and review outbound access from the app tier.

---

## Key IoCs Reference

| Indicator | Value | Confidence / notes |
|---|---|---|
| Version | Next.js 16.0.0–16.4.0 with Cache Components; react-server-dom-* below fixed 19.x | Exposure |
| Network | Very large `POST` with `Next-Action`/`RSC` headers | Low–medium (heuristic) |
| Process | Node.js app user spawning shells/downloaders | **High** after baselining |
| Published IoCs | None | — |
