# Skill description violations — actionable worklist

Generated from `tmp/gate_skill_description.py`. 296 skills scanned, **116 over the 500-char cap**, **48 with the trigger sentence past the cut** (a model reading the catalogue never sees when to load those).

The gate never edits these: they are user-installed skills, many from a marketplace. This is a worklist, not a patch.

## A. Trigger invisible (48) — highest priority

| skill | desc len | trigger at | file |
|---|---:|---:|---|
| `offensive-osint` | 2778 | 2629 | `C:\Users\20484/.agents/skills\offensive-osint\SKILL.md` |
| `org-attack-surface` | 2538 | 2227 | `C:\Users\20484/.agents/skills\org-attack-surface\SKILL.md` |
| `identity-provider-recon` | 2006 | 1711 | `C:\Users\20484/.agents/skills\identity-provider-recon\SKILL.md` |
| `continuous-exposure-monitoring` | 1895 | 1569 | `C:\Users\20484/.agents/skills\continuous-exposure-monitoring\SKILL.md` |
| `bb-local-toolkit` | 1764 | 1501 | `C:\Users\20484/.agents/skills\bb-local-toolkit\SKILL.md` |
| `cloud-saas-exposure` | 1719 | 1462 | `C:\Users\20484/.agents/skills\cloud-saas-exposure\SKILL.md` |
| `email-domain-security` | 1594 | 1249 | `C:\Users\20484/.agents/skills\email-domain-security\SKILL.md` |
| `offensive-windows-privesc` | 1523 | 732 | `C:\Users\20484/.agents/skills\offensive-windows-privesc\SKILL.md` |
| `bug-bounty` | 1405 | 1168 | `C:\Users\20484/.agents/skills\bug-bounty\SKILL.md` |
| `offensive-k8s-attacks` | 1152 | 700 | `C:\Users\20484/.agents/skills\offensive-k8s-attacks\SKILL.md` |
| `exposure-risk-quantification` | 1065 | 867 | `C:\Users\20484/.agents/skills\exposure-risk-quantification\SKILL.md` |
| `offensive-cloud` | 1050 | 931 | `C:\Users\20484/.agents/skills\offensive-cloud\SKILL.md` |
| `offensive-data-exfiltration` | 1025 | 916 | `C:\Users\20484/.agents/skills\offensive-data-exfiltration\SKILL.md` |
| `hunt-ato` | 1015 | 878 | `C:\Users\20484/.agents/skills\hunt-ato\SKILL.md` |
| `hunt-llm-ai` | 1012 | 946 | `C:\Users\20484/.agents/skills\hunt-llm-ai\SKILL.md` |
| `hunt-auth-bypass` | 1001 | 896 | `C:\Users\20484/.agents/skills\hunt-auth-bypass\SKILL.md` |
| `hunt-http-smuggling` | 981 | 878 | `C:\Users\20484/.agents/skills\hunt-http-smuggling\SKILL.md` |
| `hunt-rag-vector` | 979 | 850 | `C:\Users\20484/.agents/skills\hunt-rag-vector\SKILL.md` |
| `cloud-iam-deep` | 976 | 827 | `C:\Users\20484/.agents/skills\cloud-iam-deep\SKILL.md` |
| `hunt-spa-api` | 960 | 507 | `C:\Users\20484/.agents/skills\hunt-spa-api\SKILL.md` |
| `hunt-shadow-api` | 915 | 724 | `C:\Users\20484/.agents/skills\hunt-shadow-api\SKILL.md` |
| `hunt-saml` | 884 | 763 | `C:\Users\20484/.agents/skills\hunt-saml\SKILL.md` |
| `hunt-fintech-graphql` | 883 | 654 | `C:\Users\20484/.agents/skills\hunt-fintech-graphql\SKILL.md` |
| `hunt-api-misconfig` | 880 | 779 | `C:\Users\20484/.agents/skills\hunt-api-misconfig\SKILL.md` |
| `offensive-container-escape` | 880 | 645 | `C:\Users\20484/.agents/skills\offensive-container-escape\SKILL.md` |
| `offensive-toctou` | 864 | 683 | `C:\Users\20484/.agents/skills\offensive-toctou\SKILL.md` |
| `hunt-mfa-bypass` | 856 | 784 | `C:\Users\20484/.agents/skills\hunt-mfa-bypass\SKILL.md` |
| `osint-methodology` | 856 | 667 | `C:\Users\20484/.agents/skills\osint-methodology\SKILL.md` |
| `hunt-cloud-misconfig` | 853 | 727 | `C:\Users\20484/.agents/skills\hunt-cloud-misconfig\SKILL.md` |
| `offensive-mobile` | 850 | 772 | `C:\Users\20484/.agents/skills\offensive-mobile\SKILL.md` |
| `hunt-file-upload` | 842 | 705 | `C:\Users\20484/.agents/skills\hunt-file-upload\SKILL.md` |
| `bugcrowd-reporting` | 840 | 590 | `C:\Users\20484/.agents/skills\bugcrowd-reporting\SKILL.md` |
| `offensive-iot` | 791 | 696 | `C:\Users\20484/.agents/skills\offensive-iot\SKILL.md` |
| `hunt-ssti` | 779 | 620 | `C:\Users\20484/.agents/skills\hunt-ssti\SKILL.md` |
| `update-verdict-veracity-audit` | 752 | 577 | `C:\Users\20484/.dsh/skills\update-verdict-veracity-audit\SKILL.md` |
| `ios-redteam-pipeline` | 750 | 504 | `C:\Users\20484/.agents/skills\ios-redteam-pipeline\SKILL.md` |
| `hunt-cache-poison` | 732 | 660 | `C:\Users\20484/.agents/skills\hunt-cache-poison\SKILL.md` |
| `hunt-sharepoint` | 710 | 523 | `C:\Users\20484/.agents/skills\hunt-sharepoint\SKILL.md` |
| `vmware-vcenter-attack` | 706 | 582 | `C:\Users\20484/.agents/skills\vmware-vcenter-attack\SKILL.md` |
| `offensive-wifi` | 704 | 603 | `C:\Users\20484/.agents/skills\offensive-wifi\SKILL.md` |
| `hunt-csrf` | 683 | 612 | `C:\Users\20484/.agents/skills\hunt-csrf\SKILL.md` |
| `hunt-dom` | 678 | 573 | `C:\Users\20484/.agents/skills\hunt-dom\SKILL.md` |
| `enterprise-vpn-attack` | 673 | 508 | `C:\Users\20484/.agents/skills\enterprise-vpn-attack\SKILL.md` |
| `offensive-active-directory` | 663 | 579 | `C:\Users\20484/.agents/skills\offensive-active-directory\SKILL.md` |
| `okta-attack` | 641 | 494 | `C:\Users\20484/.agents/skills\okta-attack\SKILL.md` |
| `hunt-ssrf` | 610 | 516 | `C:\Users\20484/.agents/skills\hunt-ssrf\SKILL.md` |
| `hunt-race-condition` | 593 | 524 | `C:\Users\20484/.agents/skills\hunt-race-condition\SKILL.md` |
| `offensive-wpa-enterprise` | 579 | 501 | `C:\Users\20484/.agents/skills\offensive-wpa-enterprise\SKILL.md` |

## B. Long but trigger visible (37) — truncation only

| skill | desc len | file |
|---|---:|---|
| `offensive-cicd-secrets` | 1058 | `C:\Users\20484/.agents/skills\offensive-cicd-secrets\SKILL.md` |
| `agent-browser__skillhub` | 989 | `C:\Users\20484/.agents/skills\agent-browser__skillhub\SKILL.md` |
| `marvis-upstream-model-routing-verification` | 802 | `C:\Users\20484/.dsh/skills\marvis-upstream-model-routing-verification\SKILL.md` |
| `ultimate-reverse` | 703 | `C:\Users\20484/.agents/skills\ultimate-reverse\SKILL.md` |
| `offensive-netexec` | 692 | `C:\Users\20484/.agents/skills\offensive-netexec\SKILL.md` |
| `supply-chain-attack-recon` | 689 | `C:\Users\20484/.agents/skills\supply-chain-attack-recon\SKILL.md` |
| `offensive-business-logic` | 664 | `C:\Users\20484/.agents/skills\offensive-business-logic\SKILL.md` |
| `apk-redteam-pipeline` | 662 | `C:\Users\20484/.agents/skills\apk-redteam-pipeline\SKILL.md` |
| `hunt-jwt-crypto` | 651 | `C:\Users\20484/.agents/skills\hunt-jwt-crypto\SKILL.md` |
| `offensive-lorawan-sub-ghz` | 649 | `C:\Users\20484/.agents/skills\offensive-lorawan-sub-ghz\SKILL.md` |
| `redteam-report-template` | 633 | `C:\Users\20484/.agents/skills\redteam-report-template\SKILL.md` |
| `mid-engagement-ir-detection` | 614 | `C:\Users\20484/.agents/skills\mid-engagement-ir-detection\SKILL.md` |
| `github-batch-search-crawl` | 609 | `C:\Users\20484/.dsh/skills\github-batch-search-crawl\SKILL.md` |
| `hunt-sqli` | 601 | `C:\Users\20484/.agents/skills\hunt-sqli\SKILL.md` |
| `hunt-k8s` | 596 | `C:\Users\20484/.agents/skills\hunt-k8s\SKILL.md` |
| `offensive-osint-checklist` | 588 | `C:\Users\20484/.agents/skills\offensive-osint-checklist\SKILL.md` |
| `hunt-subdomain` | 579 | `C:\Users\20484/.agents/skills\hunt-subdomain\SKILL.md` |
| `dsh-plugin-ui-slot-integration` | 572 | `C:\Users\20484/.dsh/skills\dsh-plugin-ui-slot-integration\SKILL.md` |
| `imagegen` | 570 | `C:\Users\20484/.agents/skills\imagegen\SKILL.md` |
| `m365-entra-attack` | 560 | `C:\Users\20484/.agents/skills\m365-entra-attack\SKILL.md` |
| `offensive-sqli` | 560 | `C:\Users\20484/.agents/skills\offensive-sqli\SKILL.md` |
| `osint-autopilot` | 559 | `C:\Users\20484/.agents/skills\osint-autopilot\SKILL.md` |
| `security-review` | 554 | `C:\Users\20484/.agents/skills\security-review\SKILL.md` |
| `hunt-grpc` | 545 | `C:\Users\20484/.agents/skills\hunt-grpc\SKILL.md` |
| `meme-coin-audit` | 541 | `C:\Users\20484/.agents/skills\meme-coin-audit\SKILL.md` |
| `offensive-bluetooth-ble` | 541 | `C:\Users\20484/.agents/skills\offensive-bluetooth-ble\SKILL.md` |
| `crashpad-minidump-x64-stack-unwind` | 537 | `C:\Users\20484/.dsh/skills\crashpad-minidump-x64-stack-unwind\SKILL.md` |
| `offensive-zigbee-thread-matter` | 533 | `C:\Users\20484/.agents/skills\offensive-zigbee-thread-matter\SKILL.md` |
| `aihot` | 528 | `C:\Users\20484/.agents/skills\aihot\SKILL.md` |
| `hunt-ldap` | 523 | `C:\Users\20484/.agents/skills\hunt-ldap\SKILL.md` |
| `skill-assistant-pro__skillhub` | 514 | `C:\Users\20484/.agents/skills\skill-assistant-pro__skillhub\SKILL.md` |
| `hunt-business-logic` | 510 | `C:\Users\20484/.agents/skills\hunt-business-logic\SKILL.md` |
| `offensive-bluetooth-classic` | 507 | `C:\Users\20484/.agents/skills\offensive-bluetooth-classic\SKILL.md` |
| `offensive-wpa2-psk` | 506 | `C:\Users\20484/.agents/skills\offensive-wpa2-psk\SKILL.md` |
| `cad` | 504 | `C:\Users\20484/.agents/skills\cad\SKILL.md` |
| `hunt-cicd` | 504 | `C:\Users\20484/.agents/skills\hunt-cicd\SKILL.md` |
| `security-research` | 504 | `C:\Users\20484/.agents/skills\security-research\SKILL.md` |

## C. No trigger phrase at all (31) — cannot be fixed by shortening

These descriptions never say when to load the skill, so the cap is not the whole problem: even a 200-character version would not tell a model what to look for. They need a "Use when ..." clause added, which is a content decision, not an edit this report can make.

| skill | desc len | opening |
|---|---:|---|
| `offensive-tls-attacks` | 1506 | Comprehensive methodology for auditing and exploiting TLS/SSL implemen… |
| `offensive-dependency-confusion` | 1420 | Deep-dive offensive methodology for dependency confusion and namespace… |
| `offensive-supply-chain` | 1407 | Comprehensive offensive methodology for software supply chain attacks … |
| `offensive-social-engineering` | 1341 | Social engineering attack techniques beyond email phishing for authori… |
| `offensive-linux-privesc` | 1313 | Comprehensive Linux privilege escalation methodology for offensive sec… |
| `offensive-crypto-attacks` | 1303 | Systematic methodology for identifying and exploiting cryptographic im… |
| `offensive-phishing` | 1290 | Phishing campaign execution methodology for authorized red team engage… |
| `offensive-cicd-pipeline` | 1177 | Comprehensive CI/CD pipeline exploitation methodology covering GitHub … |
| `offensive-anti-forensics` | 1149 | Anti-forensics and evidence destruction techniques for red team operat… |
| `offensive-persistence` | 1132 | Comprehensive persistence tradecraft for authorized red team engagemen… |
| `offensive-api-abuse` | 1111 | Advanced API exploitation methodology focused on business logic abuse … |
| `offensive-graphql` | 1108 | Offensive methodology for attacking GraphQL APIs during penetration te… |
| `offensive-c2-frameworks` | 1088 | Command and Control framework deployment, configuration, and operation… |
| `offensive-reporting` | 967 | Penetration test and red team report writing methodology. Covers execu… |
| `offensive-lateral-movement` | 960 | Comprehensive lateral movement tradecraft for authorized red team enga… |
| `offensive-api-security` | 938 | Comprehensive API security testing methodology covering REST, gRPC, an… |
| `offensive-deserialization` | 931 | Insecure deserialization exploitation across Java, PHP, .NET, Python, … |
| `browser-act` | 926 | Browser automation CLI for AI agents. NEVER run browser-act commands d… |
| `hunt-forgot-password` | 910 | Hunt Forgot Password / Account Recovery Authentication Flaws — 5 disti… |
| `evidence-hygiene` | 896 | Evidence-capture and PoC-redaction discipline for bug-bounty submissio… |
| `hunt-captcha-bypass` | 819 | Hunt CAPTCHA Bypass — 6 distinct patterns: (1) CAPTCHA field simply om… |
| `offensive-advanced-redteam` | 801 | Comprehensive red team operations methodology covering full engagement… |
| `recon-scope-triage` | 679 | Triage ASM/recon output for ownership before testing — separate the ta… |
| `hunt-host-header` | 662 | Hunt Host Header Injection — password reset poisoning → ATO, web cache… |
| `hunt-tls-network` | 655 | Hunt TLS/SSL and DNS misconfigurations — missing HSTS (downgrade attac… |
| `hunt-brute-force` | 646 | Hunt Missing/Weak Rate Limiting — login brute force, OTP/2FA brute for… |
| `hunt-session` | 603 | Hunt Session Management vulnerabilities — session fixation (no regener… |
| `offensive-evil-twin` | 570 | Evil Twin / KARMA / Mana access point methodology — rogue AP construct… |
| `offensive-wifi-recon` | 548 | Wi-Fi reconnaissance methodology — adapter selection, monitor mode and… |
| `report-writing` | 531 | Bug bounty report writing for H1/Bugcrowd/Intigriti/Immunefi — report … |
| `hunt-clickjacking` | 514 | Hunt Clickjacking — missing X-Frame-Options / CSP frame-ancestors lets… |

*A+B+C = 116, which is the 116 the gate counts as over cap.*

## D. Suggested rewrites for the 15 longest

Keep the trigger sentence first, then the opening clause. Copy by hand — this text is generated, not applied.

### `offensive-osint` — 2778 → 499 chars

```
Use when you need concrete probe paths, regexes, payloads, scoring rules, curl one-liners, and tool URLs for an authorized external recon engagement. Operational arsenal for external red-team and bug-bounty reconnaissance. Concrete wordlists (28 Swagger paths, 13 GraphQL paths, 35 high-risk ports, 6 missing-header findings, 15 always-on HTTP checks, 5 SAML paths, cloud bucket permutations, JS guess-paths, vendor product fingerprints for Citrix/F5/Pulse/Fortinet/Cisco/PaloAlto/VMware/Exchange, c
```

### `org-attack-surface` — 2538 → 498 chars

```
Use when mapping an organization's full corporate-family internet footprint, resolving a legal entity to its LEI/subsidiaries, discovering domains/netblocks/ASNs an org owns beyond its one seed domain, auditing M&A/shadow-IT sprawl, or scoping an engagement that starts from a company NAME rather than a domain. Org-grade attack-surface mapping: given a company's legal identity, discover its ENTIRE owned internet footprint — corporate family -> owned domains -> owned netblocks/ASN -> live assets
```

### `identity-provider-recon` — 2006 → 499 chars

```
Use when fingerprinting an organization's identity provider, mapping its tenant/federation boundary, running an authorized pre-auth user-enumeration pass, or synthesizing login candidates from harvested names to feed that oracle — never for password spray, credential submission, or auth bypass. Organization-grade identity-fabric mapping: tenant/federation fingerprinting and the pre-auth user-ENUMERATION oracle methodology — enumeration and fingerprint only, never credential submission. Covers d
```

### `continuous-exposure-monitoring` — 1895 → 499 chars

```
Use when setting up ongoing monitoring for a retainer or MSSP engagement, tuning alert thresholds to avoid fatigue, triaging a finding's lifecycle status, investigating adversary chatter about a brand, building a 'what changed on the perimeter since last week' report, or deciding whether a persisting finding should re-alert. Turns one-shot external recon into a continuous monitoring program. Covers the scheduled re-scan-and-diff loop (baseline snapshot -> interval sleep -> re-scan -> asset/find
```

### `bb-local-toolkit` — 1764 → 499 chars

```
Use when you need the local install path of a tool / wordlist / clone for a hunt, or as the full-workflow variant when operating from this local toolkit; for general routing use the bug-bounty skill. Local-tooling companion to the bug-bounty orchestrator — carries the SAME complete bug-bounty workflow, but reach for THIS variant when you also need to resolve where tools, wordlists, and clones are installed on the local machine (jhaddix, SecLists, trufflehog, ffuf, dalfox, ghauri); for pure orch
```

### `cloud-saas-exposure` — 1719 → 499 chars

```
Use when enumerating a target's cloud storage footprint, recovering an AWS account ID from a leaked key, confirming a supply-chain dependency-confusion vector, or fingerprinting cloud-native/K8s/CI infrastructure for an authorized external recon engagement. Organization-grade cloud and supply-chain attack-surface discovery: S3/GCS/Azure Blob bucket discovery via observed-name mining (CNAME/cert-SAN/Wayback) and bounded two-class permutation (6 prefixes x 15 suffixes on trusted tokens, bounded t
```

### `email-domain-security` — 1594 → 499 chars

```
Use when auditing a domain's real spoofing resistance (not just its published records), explaining to a client why 'we have SPF -all' does not mean they're covered, investigating an SPF PermError or an unusually long include chain, evaluating a dead SPF include as a takeover lead, or writing a defensible spoofability finding for a deliverable. Rigorous, defensible email-spoofability verdict and SPF supply-chain risk analysis computed from published DNS alone. Deepens the record-level SPF/DMARC/
```

### `offensive-windows-privesc` — 1523 → 90 chars

```
Comprehensive Windows privilege escalation methodology for offensive security engagements.
```

### `bug-bounty` — 1405 → 499 chars

```
触发词：漏洞赏金、安全测试、渗透测试、漏洞挖掘、信息收集、子域名枚举、XSS测试、SQL注入、SSRF、安全审计、漏洞报告 Complete bug bounty workflow — recon (subdomain enumeration, asset discovery, fingerprinting, HackerOne scope, source code audit), pre-hunt learning (disclosed reports, tech stack research, mind maps, threat modeling), vulnerability hunting (IDOR, SSRF, XSS, auth bypass, CSRF, race conditions, SQLi, XXE, file upload, business logic, GraphQL, HTTP smuggling, cache poisoning, OAuth, timing side-channels, OIDC, SSTI, subdomain takeover,
```

### `offensive-k8s-attacks` — 1152 → 499 chars

```
Use this skill when assessing Kubernetes clusters, attacking from within a compromised pod, exploiting RBAC or kubelet misconfigurations, or performing cloud-native lateral movement. Kubernetes cluster attack techniques covering the full attack lifecycle from initial foothold in a pod to cluster-wide compromise. Covers service account token theft and impersonation, RBAC misconfiguration exploitation including wildcard permissions and privilege escalation via role binding, direct etcd access for
```

### `exposure-risk-quantification` — 1065 → 499 chars

```
Use when asked to score risk, quantify exposure, estimate breach cost, build a board report, translate technical findings to dollars, or explain why a grade or dollar figure came out the way it did. FAIR-aligned exposure quantification: turns a pile of recon findings into a defensible 0-100 + A-F org risk score (Likelihood x Impact, three ownership-aware factors: exposure/threat/impact), an ownership + proof demotion cap so unproven or weakly-owned findings can't inflate the number, a $-denomin
```

### `offensive-cloud` — 1050 → 499 chars

```
Use when the engagement scope is cloud accounts, when you've stolen cloud credentials, or when assessing cloud posture. Cloud security attack methodology covering AWS, Azure, and GCP. Includes credential harvesting (IMDS, ~/.aws, env vars, leaked CI secrets, instance roles), enumeration with cloud-specific tools (pacu, ScoutSuite, Prowler, ROADtools, gcp_enum), privilege escalation paths (IAM PassRole, AssumeRole chains, Lambda/Functions privilege flips, Azure Owner-on-self, GCP serviceAccountT
```

### `offensive-data-exfiltration` — 1025 → 499 chars

```
Use when planning or executing data exfiltration during authorized red team engagements or post-exploitation. Dense methodology covering DNS exfiltration (dnscat2, iodine, dns2tcp), HTTPS tunneling (domain fronting, CDN abuse, legitimate service channels), ICMP tunneling (icmpsh, ptunnel-ng), cloud storage dead drops (S3 presigned URLs, Azure Blob SAS tokens, GCS signed URLs), email-based exfil (SMTP, EWS, draft method), steganography (image, audio, document metadata), encoding/encryption (base
```

### `hunt-ato` — 1015 → 499 chars

```
Use when hunting ATO chains, testing password reset / email change / MFA / OAuth / session / JWT, or chaining primitives toward Critical. Hunt account takeover taxonomy — 9 distinct paths to ATO, plus chains. Paths: (1) password reset flaws (host-header injection redirects token, predictable/numeric token, Referer leak, no-expiry/reuse), (2) email change without re-auth, (3) OAuth account-link CSRF, (4) MFA bypass (per hunt-mfa-bypass), (5) session fixation, (6) JWT manipulation (forge token to
```

### `hunt-llm-ai` — 1012 → 499 chars

```
Use when hunting AI features, chatbots, RAG, agentic systems, MCP. Hunt LLM/AI feature bugs — prompt injection, indirect injection, exfiltration via tool-use/markdown, ASCII smuggling, agentic AI security (OWASP Agentic Apps 2026, ASI01-ASI10). Patterns: direct injection ('ignore previous instructions'), indirect injection via documents/web pages/email the model reads, ASCII smuggling (Unicode Tags block U+E0000-U+E007F, invisible to humans, decoded by the model), tool-use exfiltration (model h
```

