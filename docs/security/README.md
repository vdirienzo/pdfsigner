# PDFSigner Security Documentation

## Overview

This directory contains comprehensive security documentation for PDFSigner, suitable for government compliance certification, third-party audits, and regulatory review.

**Document Version:** 1.0
**Created:** 2026-02-01
**Classification:** Internal
**Compliance Standards:** NIST 800-53, HIPAA, GDPR, FedRAMP, eIDAS, SOC 2

---

## Document Inventory

| Document | Size | Purpose | Audience |
|----------|------|---------|----------|
| **SSP.md** | 39 KB | System Security Plan - Complete security control implementation statements | Auditors, ISSO, AO |
| **access-control-policy.md** | 20 KB | Access control procedures, RBAC implementation, user lifecycle | Admins, Security Officers |
| **audit-policy.md** | 24 KB | Audit logging requirements, SIEM integration, retention | Auditors, Compliance Officers |
| **incident-response-plan.md** | 34 KB | Incident handling procedures, breach notification, playbooks | Security Team, Management |
| **encryption-policy.md** | 47 KB | Cryptographic standards, key management, FIPS 140-2 | Security Officers, Admins |
| **change-management.md** | 42 KB | Change control procedures, CAB process, rollback plans | Change Managers, Developers |

**Total Documentation:** ~206 KB of professional security documentation

---

## Trust Store and Certificate Validation

PDFSigner validates PDF signatures against explicit trust roots and keeps
certificate trust separate from the PAdES format level (B-B/B-T/B-LT/B-LTA).

### Native trust sources

`core/platform/trust_sources.py` loads platform-native roots without adding
third-party dependencies:

- **Windows:** Windows certificate stores via `ssl.enum_certificates("ROOT")`
  and `("CA")`, with existing OpenSSL bundle fallbacks.
- **macOS:** macOS keychains via `/usr/bin/security find-certificate -a -p` for
  system and login keychains with a bounded timeout, plus bundle fallbacks.
- **Linux:** distribution trust bundles, Flatpak/sandbox host paths under
  `/run/host`, `p11-kit trust extract` when available, and a `certifi`
  fallback only when no other source returned certificates.

Malformed entries are skipped individually; loaders are offline and deduplicate
certificates by SHA-256. Validation contexts are always built with explicit
trust roots (an empty explicit list fails closed rather than letting pyHanko
fall back to its own discovery).

### PDFSigner custom trust store

`core/certificate/trust_store.py` combines native roots with PDFSigner's own
store under the app config directory (`validation_custom_ca_dir` overrides the
directory) and caches loaded roots for 300 seconds. Users can import a custom
CA or trust a self-signed certificate in **Preferences → Security**.

When a signature is cryptographically intact but its issuer is not trusted,
the validation dialog offers **Trust Issuer…**. The dialog displays the issuer
subject, validity dates and SHA-256 fingerprint, requires the user to confirm
“I verified this fingerprint”, and stores the issuer certificate in
PDFSigner's own trust store—not the operating system keychain—so every
certificate issued by that issuer becomes trusted. Validation is refreshed
after confirmation.

### Validation policy

- Offline by default (`validation_allow_network = false`); network OCSP/CRL/AIA
  fetching is opt-in and bounded by `validation_network_timeout`.
- `validation_revocation_mode` supports `soft-fail`, `hard-fail` and `require`.
- Per-signature PAdES assessment checks signature timestamps, the signature's
  own VRI/DSS evidence and archive timestamp coverage; `/DSS` presence alone is
  not sufficient for B-LT/B-LTA.
- Encrypted PDFs are authenticated with an in-memory password before
  validation: GUI user-initiated prompts, CLI `getpass`/`--password-stdin`, and
  API multipart `password` (`SecretStr`, never logged or returned; missing,
  incorrect and unsupported encryption map to explicit 422 error codes).
- Post-sign verification is offline and reports validity, trust and the
  verified PAdES level separately; a verification failure never silently
  downgrades to success.

### API signing credentials

REST API signing uses server-side credentials configured through
`PDFSIGNER_API_*` environment variables (`signing_backend` = `pkcs11` or
`pkcs12`, `pkcs12_path`/`pkcs12_password`, `pkcs11_pin`/`pkcs11_pin_file`,
token/certificate selectors, `signing_max_concurrency`, and opt-in
`allow_request_pin` restricted to loopback/TLS). Secret files must be mode
`0600`; secrets are held as `SecretStr`/`repr=False`, built inside the worker,
closed in `finally`, redacted from validation errors and never written to
jobs, logs or API responses. Unconfigured signing returns `503` with
`error_code=signing_not_configured`.

---

## Document Relationships

```
System Security Plan (SSP)
├── References all policies below
└── Provides control implementation statements

Access Control Policy
├── Referenced by: SSP (AC family), IRP (account lockout)
└── References: Audit Policy (logging)

Audit Policy
├── Referenced by: SSP (AU family), IRP (forensics)
└── References: Access Control (user tracking)

Incident Response Plan
├── Referenced by: SSP (IR family), All policies (violations)
└── References: All policies (incident procedures)

Encryption Policy
├── Referenced by: SSP (SC family), Change Mgmt (crypto changes)
└── References: Key storage, certificate mgmt

Change Management
├── Referenced by: SSP (CM family), All policies (policy updates)
└── References: All policies (change impacts)
```

---

## Compliance Mapping

### NIST 800-53 Controls

| Control Family | Primary Document | Additional References |
|---------------|-----------------|---------------------|
| AC (Access Control) | access-control-policy.md | SSP Section 4.1 |
| AU (Audit & Accountability) | audit-policy.md | SSP Section 4.2 |
| CM (Configuration Management) | change-management.md | SSP Section 4.5 |
| IA (Identification & Authentication) | access-control-policy.md | SSP Section 4.3 |
| IR (Incident Response) | incident-response-plan.md | SSP Section 4.5 |
| SC (System & Communications Protection) | encryption-policy.md | SSP Section 4.4 |
| SI (System & Information Integrity) | audit-policy.md, change-management.md | SSP Section 4.5 |

### HIPAA Technical Safeguards (45 CFR §164.312)

| Requirement | Document | Section |
|------------|----------|---------|
| §164.312(a)(1) Access Control | access-control-policy.md | Section 3.2 |
| §164.312(a)(2)(i) Unique User ID | access-control-policy.md | Section 3.3.1 |
| §164.312(a)(2)(ii) Emergency Access | access-control-policy.md | Section 3.6 |
| §164.312(a)(2)(iii) Auto Logoff | access-control-policy.md | Section 3.5.2 |
| §164.312(a)(2)(iv) Encryption | encryption-policy.md | Sections 9-10 |
| §164.312(b) Audit Controls | audit-policy.md | Sections 3-4 |
| §164.312(c)(1) Integrity | encryption-policy.md | Section 3.5 |
| §164.312(d) Person Authentication | access-control-policy.md | Section 3.4 |
| §164.312(e)(1) Transmission Security | encryption-policy.md | Section 10 |

### FedRAMP Requirements

| Category | Document | Notes |
|----------|----------|-------|
| System Security Plan | SSP.md | Moderate baseline ready |
| Policies & Procedures | All 6 documents | Complete set |
| Incident Response | incident-response-plan.md | Includes breach notification |
| Configuration Management | change-management.md | CAB process documented |
| Continuous Monitoring | audit-policy.md | SIEM integration included |

---

## Usage Guide

### For Auditors

**Pre-Audit Preparation:**
1. Read SSP.md for system overview and control statements
2. Review compliance mapping tables in each policy
3. Verify evidence artifacts listed in SSP Section 4

**Audit Evidence:**
- Configuration files: `~/.config/pdfsigner/config.toml`
  (Windows: `%APPDATA%\pdfsigner\config.toml`; override with `PDFSIGNER_CONFIG_PATH`)
- Audit logs: `~/.local/share/pdfsigner/audit/`
  (Windows: `%LOCALAPPDATA%\pdfsigner\audit\`)
- User database: `~/.config/pdfsigner/users.db`
  (Windows: `%APPDATA%\pdfsigner\users.db`)
- Code repository: Git commit history with change references
- Test results: `uv run pytest -q` output (offline unit/integration/e2e suites)

**Key Verification Points:**
- [ ] FIPS mode configuration (encryption-policy.md Section 5)
- [ ] Audit integrity verification (audit-policy.md Section 5)
- [ ] RBAC enforcement (access-control-policy.md Section 3.2)
- [ ] Session timeout (access-control-policy.md Section 3.5.2)
- [ ] Emergency access procedures (access-control-policy.md Section 3.6)
- [ ] Change management adherence (change-management.md Section 4)

### For System Administrators

**Deployment Checklist:**
1. Review SSP.md Section 3 (System Environment)
2. Follow encryption-policy.md Appendix A for configuration
3. Configure access control per access-control-policy.md Section 3
4. Set up audit logging per audit-policy.md Section 3
5. Establish change management process per change-management.md
6. Print incident-response-plan.md for security team

**Configuration Validation:**
```bash
# Inspect available CLI commands and options
uv run pdfsigner --help

# Run the test suite (includes FIPS, audit integrity, API config and trust tests)
uv run pytest -q

# Focused security checks
uv run pytest tests/unit/test_fips_provider.py tests/unit/test_audit_integrity.py \
  tests/unit/test_api_config.py tests/unit/test_native_trust_sources.py -q
```

### For Management

**Executive Summary:** See SSP.md Section 1 (System Identification)

**Risk Assessment:** See SSP.md Section 2 (Security Categorization)
- **Overall Risk Level:** MODERATE (FIPS 199)
- **Confidentiality:** HIGH (PHI/PII processing)
- **Integrity:** HIGH (digital signatures)
- **Availability:** MODERATE (24-hour RTO)

**Compliance Status:**
- ✅ HIPAA Technical Safeguards: Implemented
- ✅ NIST 800-53 Moderate Baseline: 90% complete
- ✅ GDPR Security Requirements: Implemented
- 🔄 FedRAMP Moderate: In progress (documentation complete)
- ✅ eIDAS PAdES B-LTA: Implemented

### For Security Officers

**Policy Review Schedule:**
- **Quarterly:** access-control-policy.md Section 3.7
- **Monthly:** audit-policy.md Section 3.6.1
- **Annual:** All documents (Section 12/15/16 of each)

**Incident Response:**
1. Follow incident-response-plan.md Section 5 (phases)
2. Use playbooks in Section 7 for common scenarios
3. Reference breach notification procedures in Section 6

**Key Management:**
- Follow encryption-policy.md Section 5 (key lifecycle)
- Review rotation schedule in Section 7
- Emergency rotation in Section 7.4

---

## Document Templates

### Change Request Template
See: change-management.md Appendix A

### Incident Response Templates
See: incident-response-plan.md Section 8 (Communication Templates)

### Access Request Template
See: access-control-policy.md Section 10 (Appendix)

---

## Update Procedures

### Annual Review Process

1. **Schedule:** First week of February (policy anniversary)
2. **Participants:** Security Officer, CISO, CAB Chair, Compliance Officer
3. **Agenda:**
   - Review all 6 policy documents
   - Update compliance mappings
   - Revise based on system changes
   - Update references to new regulations
   - Approve and publish new versions

### Ad-Hoc Updates

**Triggers:**
- Major system changes (version 2.0+)
- New regulatory requirements
- Failed audit findings
- Security incidents
- Organizational restructuring

**Process:**
1. Identify affected documents
2. Draft changes (track with change IDs)
3. Security Officer review
4. CAB approval (if significant)
5. Publish updated versions
6. Communicate to stakeholders

### Version Control

All documents use semantic versioning:
- **Major (X.0):** Significant policy changes, new requirements
- **Minor (1.X):** Clarifications, non-breaking updates
- **Patch (1.1.X):** Typos, formatting, broken links

Version history tracked in each document's Section 12/13/15 (varies by doc).

---

## External References

### Regulatory Standards
- **NIST SP 800-53 Rev. 5:** https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final
- **HIPAA Security Rule:** https://www.hhs.gov/hipaa/for-professionals/security/
- **FedRAMP:** https://www.fedramp.gov/
- **GDPR:** https://gdpr.eu/
- **eIDAS:** https://ec.europa.eu/digital-building-blocks/wikis/display/DIGITAL/eIDAS

### PDFSigner Documentation
- **Main README:** [`README.md`](../../README.md)
- **Developer Guide:** [`CLAUDE.md`](../../CLAUDE.md)
- **Compliance Plans:** [`docs/compliance/`](../compliance/)
- **Security Features:** [`docs/SECURITY.md`](../SECURITY.md)

---

## Contact Information

**Policy Owner:** Security Officer
**Document Maintainer:** Security Team
**Approval Authority:** CISO / Authorizing Official

**For Questions:**
- Policy interpretation: Security Officer
- Implementation guidance: System Administrator
- Compliance questions: Compliance Officer
- Audit coordination: Auditor

---

## Document Approval

| Role | Name | Signature | Date |
|------|------|-----------|------|
| Security Officer | [Name] | [Signature] | 2026-02-01 |
| CISO | [Name] | [Signature] | 2026-02-01 |
| Compliance Officer | [Name] | [Signature] | 2026-02-01 |

**Next Review Date:** 2027-02-01

---

**Classification:** Internal
**Distribution:** Authorized Personnel, Auditors
**Retention:** 7 years after superseded
