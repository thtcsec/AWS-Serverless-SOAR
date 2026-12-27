# Changelog

All notable changes to **AWS Serverless SOAR** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.0.0] - 2026-12-27

Read the [migration guide](https://github.com/thtcsec/AWS-Serverless-SOAR/blob/v3.0.0/MIGRATION_v3.md) before upgrading from v2 or RC1. The Lambda ZIP is unsigned. Sign the exact stable artifact before deploying with Enforce. The RC1 signature and sandbox plan cover only the earlier build.

### Changes since v2

- Require analyst review for critical findings. Scope correlation by entity and time, guard against duplicate delivery and enforce approval deadlines.
- Enforce Lambda signing, move responders into private networking and handle partial SQS batch failures with DynamoDB approval records.

### Final hardening since RC1

- Reject invalid numeric scoring inputs and ignore padded placeholder identities. Trim protected resource and action names before matching.
- Bundle the reviewed runtime policy and verify its bytes before publishing. Lambda and VPC flow log creation now wait for the relevant IAM policies.
- Publish [reproducible component measurements](https://github.com/thtcsec/AWS-Serverless-SOAR/blob/v3.0.0/docs/BENCHMARK.md), including the increase in false positives. Live end-to-end execution and rollback remain unverified.

## [3.0.0-rc.1] - 2026-12-26

**Release candidate for sandbox evaluation.** Read the [v2 to v3 migration guide](https://github.com/thtcsec/AWS-Serverless-SOAR/blob/v3.0.0-rc.1/MIGRATION_v3.md) before changing infrastructure.

### Breaking changes

- Lambda now enforces AWS Signer verification and uses private VPC networking. The release ZIP is unsigned. Sign it before deployment.
- Supply the signing profile version ARN, check the regional concurrency quota and review the new NAT, KMS and logging costs. Dev also needs the archive destinations and worker digest.

### Delivery and response

- Six EventBridge rules can send original envelopes to SQS. The queue processor stores approvals in DynamoDB and reports individual message failures.
- The Windows builder packages Linux Python 3.12 wheels with portable ZIP paths. It leaves the signed deployment ZIP untouched.
- Workflow timeouts end in manual review. The legacy state machine no longer invokes termination.

### Shared safeguards

- Weighted correlation and behavioral baselines inform scoring. Critical findings require analyst review. Duplicate delivery and approval deadlines are checked.
- CI scans Git history and dependencies, validates locked Terraform providers and blocks failed Checkov checks.
- Linux Python 3.12 package tests used simulated external services. Terraform previews used stand-in inputs. Live deployment and rollback remain unverified.

## [2.1.4] — 2026-09-28

### Added
- Markdown incident report on `REQUIRE_APPROVAL` and `AUTO_ISOLATE` (`report_id`, `report_path`)
- Slack approval payload includes anomaly score and MITRE TTPs

## [2.1.3] — 2026-09-27

### Added
- Lab Terraform DynamoDB table `soar-pending-approvals` and IAM for pending approvals
- Responder Lambdas set `APPROVAL_STORE=dynamodb` and `APPROVAL_TABLE`

## [2.1.2] — 2026-09-16

### Added
- Docs: README / ARCHITECTURE note Nickel policy source and corrected 40–69 band wording

## [2.1.1] — 2026-09-16

### Added
- Nickel policy source `config/soar_policy.ncl` (+ exported `soar_policy.json`)
- `ScoringEngine` thresholds loaded from Nickel JSON artifact
- Scripts `export_ncl_config.py` / `check_ncl_export.py`; CI Nickel export sync check
- Pipeline perf smoke test (`tests/test_pipeline_perf.py`)

## [2.1.0] — 2026-09-16

### Added
- PolicyEngine wires `AnomalyDetector` into live scoring (`anomaly_score` + optional +15 boost)
- Pipeline attaches MITRE TTPs via `ThreatClassifier` (`mitre_ttps`, `threat_type` on responses)
- Auto-archive audit trail on finalize when `AUDIT_BUCKET` is set
- Decision metrics: `Decision`, `RiskScore`, `PendingApproval`, `Ignored`
- Lambda `health()` probe (`{"health": true}` / `{"action":"health"}`)

### Changed
- `UnifiedIncident` carries `anomaly_score` and `threat_classification`

## [2.0.0] — 2026-09-06

### Added
- Unified `IncidentPipeline` spine: normalize → correlate → score → decision → playbook → audit
- Slack **interactive approval** (Block Kit Approve/Reject) with pending-approval store (`memory` / `dynamodb`)
- Resume API envelope: `{"approval_action":"approve|reject","incident_id":"..."}`
- `slack_interactions` Lambda handler for Slack Interactivity Request URL
- Lab Lambda packaging (`scripts/build_lambda_package.ps1`) with handler `src.handlers.lambda_handler`
- Master multi-cloud architecture diagram (`images/master_architecture.png`)
- CloudWatch `PutMetricData` IAM for SOAR namespace; `LAB_MOCK_INTEL` for deterministic lab scoring
- SQS `queue_processor` routes to `handle_event()` (no Step Functions fan-out)

### Changed
- Scoring decision bands remain canonical: IGNORE &lt;40, REQUIRE_APPROVAL 40–69, AUTO_ISOLATE ≥70
- CI/CD playbook thresholds read from `ScoringEngine` constants
- Architecture docs aligned to pipeline spine; Step Functions marked legacy wiring only

### Removed / Deprecated
- Step Functions–centric hot path (modules may remain as optional infra)
- Monolith responders remain as deprecated re-exports only
- Unused deprecated diagram variants purged; legacy diagram kept for reference

### Migration
See [MIGRATION_v2.md](./MIGRATION_v2.md).

## [1.0.0] — 2026-03-11

### Added
- Initial public release: GuardDuty/CloudTrail responders, Terraform lab, playbooks, attack simulator
