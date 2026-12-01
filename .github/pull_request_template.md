## Package

- Package id: <!-- e.g. CVE-2026-12345 -->
- Blog post: <!-- https://insomnisec.com/posts/... -->

## Checklist

- [ ] `python3 tools/build.py build` run and `rules/` committed
- [ ] `python3 tools/build.py check` passes locally
- [ ] Every rule uses IDs from the package's block in `registry.yml`
- [ ] **Detection Limitations** says what these rules miss and the expected false positives
- [ ] Exploit behaviour is backed by a cited primary source (advisory, PoC, original research)
- [ ] Rules tested against the PoC or sample logs where possible (say how below)
- [ ] `status: published` set in `registry.yml` (or left as `draft`)

## How it was tested
