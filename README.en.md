<picture>
  <source media="(max-width: 600px)" srcset="assets/portfolio-banner-mobile.svg">
  <img src="assets/portfolio-banner.svg" width="100%" alt="Python ASM — authorized attack surface analysis">
</picture>

<p align="right"><a href="README.md">한국어</a> / <strong>English</strong></p>

# Python ASM — Authorized Attack Surface Analysis

**Python · Nmap · HTTP context · Finding JSON**  
**Documented development/test activity:** January–September 2026

## Why this project?

An open port and a service label do not establish a verified vulnerability. An observed Nmap fingerprint mismatch prompted the question: **can we separate observations from hypotheses while producing repeatable findings only for authorized targets?**

## Actual execution evidence

### 01 · Generated ASM report

Recovered from the historical AWS EC2 lab run on **2026-01-22 at 09:04 UTC**. The target IP has been replaced in the public copies.

| Observed service | Result | Service risk |
|---|---|---:|
| 80/TCP · HTTP | nginx 1.18.0 · HTTP 200 · 6 missing security headers | 19/100 · Low |
| 8080/TCP · HTTP proxy | HTTP 200 · 4 missing security headers | 20/100 · Medium |
| **Aggregate asset risk** | **Medium** | **22/100** |

Swagger returned HTTP 404 and CVE mapping was empty. These are historical project-specific scores, not CVSS scores or confirmed vulnerabilities.

**[Generated report (Korean)](assets/demo/report-20260122.md)** · **[Actual JSON output](assets/demo/result-20260122.json)**

### 02 · Service identification verification

Original screenshots from the preceding team lab on January 10, 2026 illustrate the distinction between Nmap's default service labels and observed protocol behavior.

<p align="center"><img src="assets/demo/nmap-service-observation.png" width="690" alt="Actual Nmap port observation"></p>
<p align="center"><sub>Nmap output, cropped from the original screenshot</sub></p>

<p align="center"><img src="assets/demo/curl-protocol-verification.png" width="420" alt="Actual curl protocol verification"></p>
<p align="center"><sub>curl output, cropped and target IP redacted</sub></p>

### 03 · Team work and individual extension

The earlier service scanner was a collaborative project; this repository extends the work toward attack surface analysis and normalized findings. Related team repositories are linked for context, not as claims of individual ownership of all features.

[Team scanner (suhyeon514)](https://github.com/suhyeon514/port-scanner) · [Scanner implementation (hwanseung1)](https://github.com/hwanseung1/scanner)

## Implemented workflow

1. **Constrain scope:** Validate authorization and target allowlists
2. **Observe exposure:** Combine service, HTTP and API surface information
3. **Record evidence:** Normalize observations and contextual risk into versioned Finding JSON

**Evidence:** Six offline unit tests passed for authorization boundaries, scoring and output formatting. Live end-to-end scan coverage and field detection accuracy have not been verified.

---

## Architecture

Port lists alone rarely communicate what an exposed service means. This prototype joins Nmap service discovery, optional HTTP/OpenAPI observations and public vulnerability references into an evidence-oriented risk summary.

```mermaid
flowchart LR
 A["Authorization / Allowlist"] --> B["Nmap Service Discovery"]
 B --> C["HTTP / OpenAPI Observations"]
 C --> D["Optional CVE Context"]
 D --> E["Risk Scoring / Finding v1.0"]
```

## Capabilities and boundaries

| Component | Intended role |
| --- | --- |
| Scope guard | Explicitly authorized target allowlist |
| Service inventory | Port, service and version observations via Nmap integration |
| Application surface | HTTP headers, Swagger/OpenAPI, optional Selenium observations |
| Context enrichment | Optional Vulners / NVD references; **not vulnerability confirmation** |
| Risk scoring | Combines exposure, configuration, functionality and CVE context |
| Export | `result.json`, versioned `findings.json`, Markdown report |

**No exploitation, authentication bypass, malicious payloads, data alteration, or PoC validation** is claimed by this project.

## Recorded engineering evidence

- [PR #2](https://github.com/rasasoe/python-asm-framework/pull/2/files) documents allowlist/authorization checks, Finding v1.0 export and deterministic tests.
- **6 unit tests passed on September 16, 2026**, covering boundary checks, risk scores and normalization.
- This checkpoint did **not** validate live end-to-end Nmap, Selenium, or external CVE API collection. CVE matches are leads, not proven vulnerabilities.

## Where it fits

| Repository | Focus |
| --- | --- |
| [Python ASM Framework](https://github.com/rasasoe/python-asm-framework) | External asset/service exposure |
| [VSH](https://github.com/rasasoe/VSH) | Source and dependency security |
| [DotasPlus](https://github.com/rasasoe/DotasPlus) | External intelligence and IOC relationships |

Findings use a versioned export contract designed for potential later aggregation. No combined operational dashboard is claimed.

## Setup / tests / safe use

**[한국어 상세 README](README.md)** has the actual configuration and execution instructions. Use only infrastructure that you own or have permission to assess, and keep external API credentials out of version control.

---

*Python ASM Framework · Authorized Attack Surface Management Prototype*
