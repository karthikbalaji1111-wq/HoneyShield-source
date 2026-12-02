# Is HoneyShield ready for companies?

Re-audit of 1.6.0 plus the weekly report (PR #29), 29 November 2026. It follows the audits of 1.2.0 and
1.3.0. Every claim below points at something that was run and can be run again. Where something has
not been done, it says so.

## The short answer

**Yes, for a company that runs it for itself.** The audit stack was built from source and installed
fresh in production mode, on its own ports and network next to an existing installation. It did
everything it is documented to do:
* every decoy type detected;
* alerts delivered, signed and verifiable, to a webhook and by email over STARTTLS;
* Active Directory reports accepted, de-duplicated and labelled as Kerberoasting;
* source addresses described with country and network;
* the weekly report sent exactly once.

Hits survive database and API outages, the evidence is tamper-evident, and the console passes an
automated accessibility audit with no violations.

**Not yet as a product sold to many companies, or as a hosted service.** That needs things software
alone cannot provide:
* an independent penetration test;
* contracts and privacy documents;
* trials against real customer systems: a real domain controller, a real Microsoft Sentinel workspace,
  a real PagerDuty account;
* an operations team.

The gaps are listed below with what it takes to close each.

## What was checked on 29 November 2026

| Check | Result |
|---|---|
| Unit, API and integration suite with real PostgreSQL 16, S3 Object Lock (MinIO) and Valkey | 1,097 passed (plus 13 added for the weekly report), 0 failed. 2 PowerShell tests run in CI only |
| Fresh install from source (production mode, TLS edge, two API replicas), `scripts/verify_deployment.py` | 60 of 60 passed: host separation, TLS 1.2+ only, HSTS, CSP, MFA enforcement and enrolment, every web decoy type, the integration hook and forged signatures, X-Forwarded-For spoofing ignored, masking, evidence and audit chains, password reset, API key scopes, CSV export, session renewal, edge rate limit |
| Additional end-to-end checks on the same stack | 22 of 22 passed: Active Directory decoy (setup script, collector download, signed manifest, Kerberoasting event stored once, wrong account refused, CRITICAL with T1558.003); IP details on events and alerts after the documented five-minute pickup; signed webhook alert verified with its secret; email alert over STARTTLS; weekly report preview; email destination |
| Splunk Enterprise (official `splunk/splunk` image), HEC over TLS with the test CA | 10 of 10 passed: test alert and a real password-guessing detection indexed under `sourcetype=honeyshield:detection` with severity, ATT&CK and source network; token masked in the API; both deliveries recorded as DELIVERED (HTTP 200) |
| Weekly report through the real worker | Sent once to both users of the tenant, multipart text and HTML, no decoy values; a tenant without users skipped; a second run sent nothing |
| Accessibility, axe-core 4.14.0, WCAG 2.0, 2.1 and 2.2 A/AA plus best practices | 0 violations on every view in light and dark mode, at 1366 px and 375 px, and on sign-in, after fixing contrast and keyboard issues the first run found |
| Python dependencies (pip-audit) | No known vulnerabilities |
| Static analysis (bandit, medium and high) | Clean. CI also runs CodeQL, Trivy on every image and an OWASP ZAP scan |
| Release 1.6.0 | Multi-arch images on GHCR, publicly pullable, build attestations verify, installer defaults to 1.6.0 |

### Found and fixed during this audit

* **Accessibility:** small grey text in the redesigned console was below 4.5:1 contrast, and the
  report preview could not be reached by keyboard. Both are fixed.
* **The weekly report:**
  * A tenant with one decoy read "All 1 decoy are still in place".
  * A single touch read "touched 1 time".
  * The HTML part did not declare its character set.

  All three are fixed.
* **IP details:** a process started within five minutes of the machine booting skipped loading the
  data for its first five minutes. Fixed in 1.6.0 before release, and caught by CI.

## Can it fail to detect a hit?

This was the most important question, and until 1.3.0 the answer was yes: a decoy hit was
written to the database while the visitor's request was being handled, so if PostgreSQL was down, or
every API replica was down, the hit raised an error and was lost (finding HONEY-067). An outage is
exactly when an attacker might be probing.

Now the edge (nginx) handles that case itself. When the backend errors, times out or cannot be
reached, nginx answers the visitor exactly as the backend would, so nothing reveals the outage, and
writes the hit to a spool file. A small worker sends spooled hits to the backend once it is back. Each
hit keeps the time the edge saw it and the edge's request id, and the database stores at most one event
per request id, so a hit can never be counted twice.

Measured:

| Test | Result |
|---|---|
| Compose: every API replica stopped, 20 hits sent, replicas restarted | 20 of 20 recorded, original times, 0 duplicates |
| Compose: database stopped, 20 hits sent, database restarted | 20 of 20 recorded, 0 duplicates |
| Kubernetes: API scaled to 0, 20 hits sent, scaled back | 20 of 20 recorded, 0 duplicates |
| Visitor's view during the outages | normal 204 responses and a byte-identical pixel |
| Evidence chains after all of the above | verify |
| Load test, 31,442 hits through the TLS edge | 31,442 events and 31,542 chain links for 31,542 events: none lost, none extra |

What can still lose a hit, stated plainly:

- The machine itself is lost (Compose, single host), or on Kubernetes the volume holding an edge
  pod's spool is lost before it has been replayed. Since 1.8.0 each edge pod keeps its spool on its
  own PersistentVolumeClaim, so deleting, evicting or moving edge pods during an outage loses nothing
  (tested on k3s: 40 of 40). With node-local storage, losing the node loses that volume; use
  network-attached storage (docs/kubernetes.md).
- A single address sending more than the edge allows (20 per second with a burst of 40, configurable)
  gets 429 answers for the excess. By then that address has been recorded many times; floods are
  summarised on purpose so they cannot fill the database.
- Fake API keys and form honeypots are detected inside the customer's own application and reported by
  its hook. The reference client keeps a report it cannot deliver and retries it, with the same
  idempotency key, until HoneyShield accepts it; with `spool_path` set it also survives a graceful
  restart. A report is lost only if the application crashes before sending it or its queue (10,000
  by default) overflows.
- No software detects a decoy nobody planted, or one planted where an attacker never looks. Placement
  guidance is in the decoy deployment guide.


## Area by area

| Area | Where it stands | Evidence | What is missing |
|---|---|---|---|
| Detection reliability | Strong | outage tests above, including edge and DNS pods deleted mid-outage on Kubernetes; the suite; 60 + 22 end-to-end checks | Spool loss if the host (Compose) or the spool's volume (Kubernetes) is lost |
| Detection breadth | Broad | nine decoy types, from hidden URLs to Active Directory accounts and real AWS keys; country, network and Tor details | Proof on real customer systems: AD decoys on a real domain controller, AWS keys against a real account, DNS decoys on a real delegated zone |
| Evidence integrity | Strong | per-tenant hash chains, sealed audit chain, write-once (S3 Object Lock) checkpoints, application role cannot alter evidence; restore drill re-verifies every chain | Independent review of the design |
| Alerting and SIEM | Strong | signed webhook, email and Splunk HEC delivered end to end to real receivers; Sentinel, PagerDuty and syslog/CEF tested against simulated or local receivers; weekly report | A trial against a real Sentinel workspace and a real PagerDuty account. A private CA for self-hosted receivers works through the standard `SSL_CERT_FILE`, documented in alerting-and-outbox.md |
| Availability | Good on Kubernetes, single point of failure on Compose | rolling upgrades with migrations: 0 failed requests in 6,000+ during each; API and edge run 2+ replicas | Database high availability is whatever PostgreSQL service you use |
| Scale | Fine for a company; not proven for a large hosted service | 312 to 382 hits/s on a laptop through the full TLS edge; lists and charts in milliseconds at 10 million events | Time partitioning of the events table, per-tenant quotas, a load test on real servers |
| Security | Solid design, not independently tested | MFA (TOTP or passkeys) for admins, OIDC and SAML SSO, SCIM provisioning, least-privilege database roles, strict console CSP with no third-party code, signed integrations and alerts, vulnerability gate on every image, dependency audit, findings register | External penetration test; secrets from a vault or cloud KMS; SCIM tried with a real Okta or Entra ID tenant |
| Operations | Good | watchdog with notices and a heartbeat, Prometheus metrics and alert rules, runbooks, end-to-end verification script, scripted restore drill, weekly report to every team member | A status page and on-call |
| Accessibility | Good | 0 axe-core violations, every view, both themes, desktop and phone (29 Nov 2026) | A screen-reader walkthrough by a person |
| Privacy and legal | Basic | free-use licence, third-party notices, configurable retention; IP lookups are local, nothing is sent to third parties | Customer licence agreement, privacy policy, data processing agreement (source addresses are personal data under GDPR) |
| Distribution | Ready | one-command installer, public multi-arch images with verifiable build attestations, Helm chart, public source | Automatic source publishing needs the `SOURCE_REPO_DEPLOY_KEY` secret (done by hand today) |
| Commercial | Not started | | Self-service sign-up, billing, support process and SLA |


## Not yet proven on real systems

These are built and tested end to end against faithful stand-ins. They have not run against the real
thing:

* **Active Directory decoys:** the PowerShell setup script and the domain controller collector need a
  real Windows domain. The collector's signing and report format are tested in CI with PowerShell 7.
* **Microsoft Sentinel and PagerDuty delivery:** these need a real Azure workspace and a real
  PagerDuty account. The Sentinel ARM template has not been deployed.
* **The Tor exit-list download:** check.torproject.org could not be reached from the development
  network. The DB-IP downloads were verified for real.

Splunk was proven against a real Splunk Enterprise instance in this audit (see above).


## What to do, in order

Before the first company relies on it:

1. Run it on a real server with real DNS names and certificates (the installer's server mode), and work
   through `docs/release-checklist.md` there.
2. Set `BACKUP_S3_*` to a bucket somewhere else, keep `backup-key.txt` off the server, and run
   `scripts/restore_drill.sh --dump` once with a downloaded backup.
3. Give the watchdog a notice channel and a heartbeat URL, and set up SMTP so the weekly report and
   email alerts go out.
4. Try the integrations you will use on real systems: a lab domain for the AD decoys, your Splunk or
   Sentinel, your PagerDuty.
5. Have an independent penetration test done, and fix what it finds.
6. Get a lawyer to turn `LICENSE` into a customer agreement, and write a privacy policy and data
   processing agreement.

For larger companies:

7. Try SAML sign-in and SCIM provisioning with your own Okta or Entra ID tenant (docs/sso.md).
8. Secrets from HashiCorp Vault or the cloud provider's KMS.
9. A load test on production-sized hardware; partition the events table by month past roughly 100
   million events.

For a hosted service run by you:

10. Per-tenant quotas, sign-up and billing, a status page, and an on-call rota.

Done since this audit:
* the Kubernetes edge keeps its spool on durable storage (1.8.0), so a pod deleted mid-outage
  loses nothing. Losing the storage itself is the remaining case;
* SAML 2.0 single sign-on and SCIM 2.0 provisioning (1.9.0). SAML was tested against
  Keycloak, and SCIM against requests shaped like Entra ID's and Okta's, not yet against those
  services themselves.


## How this was checked

Everything above can be re-run:

- `pytest` with real PostgreSQL, S3 Object Lock and Valkey (`docs/testing-strategy.md`).
- `scripts/verify_deployment.py` against a fresh Compose install (also run in earlier audits against
  the installer and Kubernetes).
- The extra end-to-end checks used real receivers next to the audit stack:
  - an HTTPS webhook receiver with a throwaway certificate authority, trusted through `SSL_CERT_FILE`;
  - an SMTP relay that required STARTTLS;
  - the AD collector's wire format, posted signed to the ingest host;
  - IP data loaded with `python -m app.workers.ip_intel_update --from-dir`.
- The weekly report was sent by calling the worker's `weekly_report.run_once` with Monday's time,
  inside the running worker container.
- axe-core was served from the console's own origin, so the console's CSP stayed in force during the
  audit.
- The outage tests (API replicas stopped, database stopped, every hit recorded exactly once) and the
  31,442-hit load test through the TLS edge, all verifiable in the hash chain, come from the 1.3.0
  audit and have not changed since.
