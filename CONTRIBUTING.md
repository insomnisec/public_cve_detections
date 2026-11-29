# Contributing a detection package

A package is one folder, `detections/<id>/`, with a `README.md` written for the defender who has to act on it. The deployable rule files in `rules/` are generated from that README, so there is only one copy of each rule to maintain.

## 1. Start from the registry

`registry.yml` lists every vulnerability or campaign covered on the blog, and whether it has a package yet. Pick a `backlog` entry, or add your own.

```bash
python3 tools/build.py new CVE-2026-12345                      # already in registry.yml
python3 tools/build.py new CVE-2026-12345 \
    --title "Vendor Product unauthenticated RCE" \
    --blog https://insomnisec.com/posts/2026-12-01-...         # not in the registry yet
python3 tools/build.py new fortibleed                          # campaigns use a slug
```

This creates `detections/<id>/README.md` from [the template](templates/PACKAGE_TEMPLATE.md), sets the package to `draft`, and reserves the next free block of 20 IDs for each rule engine. If a post covers several CVEs, use one package named after the primary CVE and list the others under `cves:`.

## 2. Write the README

Keep the sections from the template, and delete any rule sections that don't fit. The sections readers rely on most:

- **Detection Limitations.** What these rules cannot see, and the false positives you expect. Be honest: a rule that catches the stock PoC but not a renamed copy should say so.
- **How the Exploit Works.** Mark which steps leave something observable.
- **Key IoCs Reference.** Each indicator with a confidence level.

Cite a primary source (vendor advisory, original research, the PoC itself) for every claim about how the exploit behaves. If something is inferred rather than observed, say so.

## 3. Tag the deployable blocks

Put a hidden marker on the line before any code block that should become a file:

````markdown
<!-- deploy: suricata.rules -->
```
alert http ...
```
````

The file name decides how it's validated:

| File name | Validated as |
|---|---|
| `suricata.rules` | Suricata: `sid`/`rev`/`msg` present, SID fits uint32, inside your block; CI also runs `suricata -T` |
| `auditd.rules` | auditctl syntax; every `-a`/`-w` line should carry a `-k` key |
| `wazuh.xml` | well-formed XML, IDs inside your block, levels 0–16 (wrapped in a `<group>` automatically if you leave it out) |
| `<id>.yar` | compiled with yara-python |
| `sigma.yml` | YAML with `title`, `id`, `logsource`, `detection` |
| `modsecurity.conf` | IDs inside your block |
| `misp-event.json` | valid MISP JSON with `Event.info`, unique attribute UUIDs |
| anything else (`.conf`, `.kql`, `.sh`, …) | extracted as-is |

Untagged blocks (one-off shell commands, hunting queries, examples) stay in the write-up only.

## 4. Rule IDs

Never pick IDs by hand. Use the block `new` reserved for you in `registry.yml`. CI fails on any ID outside the block or used by another package, because people load several packages side by side.

| Engine | Block base | Why |
|---|---|---|
| Wazuh | 114000 + 20n | Wazuh's custom rule range is 100000–120000 |
| Suricata | 1960000 + 20n | Local SID range, must fit in a 32-bit integer |
| ModSecurity | 10000 + 20n | CRS reserves 1–99,999 for local rules |

Naming conventions: auditd keys `cve_2026_12345_<what>`; YARA rules `CVE_2026_12345_<What>`; Wazuh groups include `cve,` and the package key.

## 5. Build, check, publish

```bash
python3 tools/build.py build   # regenerates rules/ and the index in README.md
python3 tools/build.py check   # same checks CI runs (minus suricata -T)
```

When it's ready, change `status: draft` to `status: published` in `registry.yml`. `check` refuses to pass a published package that still contains `TODO` or template placeholders. Commit the README, `rules/`, `registry.yml` and the top-level `README.md` together, and open a PR. The PR template has the checklist.

If nothing about a vulnerability is meaningfully detectable (a hardware flaw with no observable exploitation, say), set `status: wontfix` and add a `note:` explaining why. That's a useful answer for readers too.

Local requirements: Python 3.9+ and PyYAML (`pip install pyyaml`). `pip install yara-python` gets you the YARA compile check locally.
