<p align="center">
  <img src="docs/soar_logo.png" alt="SOAR Logo" width="640">
</p>

# 🚀 AWS Serverless Security Orchestration, Automation, and Response (SOAR)

**[v3.0.0](https://github.com/thtcsec/AWS-Serverless-SOAR/releases/tag/v3.0.0)** · [Migration and rollback](MIGRATION_v3.md) · [Reproduce the benchmark](docs/BENCHMARK.md)

The Lambda ZIP is unsigned. Sign the exact stable artifact before deploying with Enforce. The RC1 signature and sandbox plan cover only the earlier build.

On 6,000 synthetic inputs, scorer recall rose from 83.72% to 85.91% and false positives rose from 308 to 325. All 1,000 replay checks passed locally. See the benchmark for assumptions and limits.

![Release](https://img.shields.io/github/v/release/thtcsec/AWS-Serverless-SOAR?display_name=tag)
![AWS](https://img.shields.io/badge/AWS-%23FF9900.svg?style=for-the-badge&logo=amazon-aws&logoColor=white) 
![Terraform](https://img.shields.io/badge/terraform-%235835CC.svg?style=for-the-badge&logo=terraform&logoColor=white) 
![Python](https://img.shields.io/badge/python-3670A0?style=for-the-badge&logo=python&logoColor=ffdd54)
![Checkov](https://img.shields.io/badge/Checkov-IaC%20Scan-blueviolet?style=for-the-badge)
![Serverless](https://img.shields.io/badge/serverless-%23FD5750.svg?style=for-the-badge&logo=serverless&logoColor=white)

Automated security incident response platform that detects threats and automatically isolates compromised resources while preserving forensic evidence.

**[🇬🇧 English Architecture Guide](./ARCHITECTURE.md) | [🇻🇳 Bản giải thích tiếng Việt](./ARCHITECTURE_vi.md) | [Changelog](./CHANGELOG.md) | [Migrate v2 to v3](./MIGRATION_v3.md) | [Migrate v1→v2](./MIGRATION_v2.md)**

## Architecture Overview

### Single Incident Pipeline (Production)

```mermaid
flowchart LR
    A[Event Sources] --> B[EventBridge / SQS]
    B --> C[src.handlers.lambda_handler]
    C --> D[IncidentPipeline]
    D --> E[EventNormalizer]
    E --> F[IncidentCorrelator]
    F --> G[PolicyEngine]
    G --> H{Decision}
    H -->|IGNORE| I[AuditLogger]
    H -->|REQUIRE_APPROVAL| J[Slack + Audit]
    H -->|AUTO_ISOLATE / EVALUATE| K[PlaybookRegistry]
    K --> L[Playbooks]
    L --> I
```

**Entry point:** `src/handlers.py` → `handle_event()` (Terraform handler: `src.handlers.lambda_handler` via `scripts/build_lambda_package.ps1`)

**Deprecated:** `lambda_function.py`, `iam_compromise_response.py`, `s3_exfiltration_response.py` — re-export only. Step Functions Terraform modules (if present) are **legacy wiring**, not the business spine. `src/queue_processor.py` routes SQS → `handlers.handle_event()` (no Step Functions fan-out).

### Logical Data Flow
```mermaid
sequenceDiagram
    participant Attacker
    participant EC2 as AWS EC2
    participant GD as GuardDuty
    participant EB as EventBridge
    participant L as Lambda (handlers)
    participant P as IncidentPipeline
    participant PE as PolicyEngine
    participant PB as EC2ContainmentPlaybook
    participant A as AuditLogger
    participant Sec as Security Team

    Attacker->>EC2: Exploits RCE / installs miner
    EC2->>Internet: Suspicious DNS (mining pool)

    rect rgb(255, 200, 200)
        Note over GD,EB: Detection
        GD->>EB: GuardDuty Finding (EventBridge)
    end

    rect rgb(200, 220, 255)
        Note over EB,P: Unified pipeline
        EB->>L: invoke (src.handlers.lambda_handler)
        L->>P: handle_event() → process()
        P->>P: normalize + correlate
        P->>PE: evaluate()
        PE-->>P: AUTO_ISOLATE (score ≥ 70, gates passed)
        P->>PB: PlaybookRegistry.dispatch()
    end

    rect rgb(255, 230, 200)
        Note over PB,EC2: Playbook actions (or dry_run preview)
        PB->>EC2: isolate SG, IMDSv2, snapshot, stop
    end

    rect rgb(200, 255, 200)
        Note over P,Sec: Audit & notify
        P->>A: lifecycle audit
        P->>Sec: Slack/Jira on REQUIRE_APPROVAL
    end
```

### Workflow Process
1. **Detection:** GuardDuty, CloudTrail, Security Hub, VPC Flow Logs, Inspector, Macie
2. **Transport:** EventBridge → optional SQS buffer (+ DLQ)
3. **Pipeline:** `IncidentPipeline` — normalize → correlate → score → decision → dispatch
4. **Playbooks:** containment logic lives only under `src/playbooks/`
5. **Policy gate:** `IGNORE` (<40) | `REQUIRE_APPROVAL` (40–69) | `AUTO_ISOLATE` (≥70) | `EVALUATE` (S3 preview)
   Bands + anomaly boost are defined in **`config/soar_policy.ncl`** (Nickel), exported to `config/soar_policy.json`, and loaded by `ScoringEngine` at runtime. Sync check: `python scripts/check_ncl_export.py` (CI installs Nickel).
6. **Audit:** `AuditLogger` records every phase

### 🖼️ High-Level Architecture

**Multi-cloud master (UIRP — shared spine):**

![Master Architecture](images/master_architecture.png)

**AWS lab detail:**

![Architecture Diagram](images/aws_soar.png)

Legacy Step Functions–centric diagram: `images/aws_soar_deprecated_stepfunctions.png`

## 🕵️ Threat Scenario

**Scenario:** An attacker discovers a Remote Code Execution (RCE) vulnerability on your public-facing application and installs a Monero cryptocurrency miner.

**Detection:** The malware begins making outbound DNS requests to known mining pools (e.g., `pool.minexmr.com`). GuardDuty analyzes the DNS logs and flags the instance with a *High-Severity* finding (`CryptoCurrency:EC2/BitcoinTool.B`).

**Response Flow (playbook steps — use `dry_run=True` locally without cloud APIs):**
1. Event reaches `handlers.handle_event()` via EventBridge (optional SQS buffer).
2. `PolicyEngine` scores the incident; high risk → `EC2ContainmentPlaybook`.
3. Playbook may: swap security group, enforce IMDSv2, detach instance profile, snapshot EBS, stop instance.
4. `AuditLogger` records normalize → correlate → score → decision → playbook phases.

### Response phases (logical order — not measured cloud latency)
```mermaid
flowchart LR
    A[GuardDuty finding] --> B[EventBridge]
    B --> C[Lambda pipeline]
    C --> D[PolicyEngine]
    D --> E[EC2ContainmentPlaybook]
    E --> F[AuditLogger]
    D -.->|REQUIRE_APPROVAL| G[Slack/Jira]
```

## 🗂️ Project Structure
- `config/`: Nickel policy source (`soar_policy.ncl`) + exported JSON consumed by Python
- `src/`: Python code for AWS Lambda responders.
  - `handlers.py`: **Single entry** — `handle_event()`, `lambda_handler`, `health()`
  - `core/pipeline.py`: `IncidentPipeline` (normalize → correlate → policy → classify → dispatch → audit)
  - `core/policy_config.py`: loads Nickel-exported decision bands
  - `core/event_normalizer.py`, `core/correlator.py`, `core/policy.py`, `core/audit_logger.py`
  - `playbooks/`: **Only** containment execution (`ec2_containment`, `s3_exfiltration`, `iam_compromise`, …)
  - `integrations/scoring.py`, `integrations/intel.py`, `integrations/anomaly_detector.py`
  - `lambda_function.py`, `iam_compromise_response.py`, `s3_exfiltration_response.py`: **deprecated** re-exports
- `scripts/export_ncl_config.py`, `scripts/check_ncl_export.py`: regenerate / verify policy JSON
- `terraform/`: Infrastructure as Code (IaC) definitions to deploy all AWS resources.
  - `modules/monitoring/`: CloudWatch Dashboard and Alarms
- `attack_simulation/`: Interactive Attack Simulator Container (Docker wrapper for scripts targeting EC2, S3, and IAM).

## 🥊 Attack Simulator

To test the SOAR capabilities, a powerful built-in Red Team Docker container is provided.
You do not need to export credentials manually; the container maps your local AWS credentials automatically.

```bash
# From the root of this project:
docker compose run --rm attacker
```

This will launch an interactive menu allowing you to:
1. Trigger the EC2 Crypto Miner / Ransomware
2. Trigger S3 Exfiltration
3. Trigger IAM SSRF Compromise

## 🛡️ Advanced Features

### 🧠 AI/ML Threat Intelligence (Phase 9)
- **Threat Classifier**: ML-driven engine that predicts incident severity, maps to MITRE ATT&CK TTPs, and auto-generates response playbooks based on historical attack patterns.
- **Behavioral Analytics**: Establishes behavioral baselines for users and service accounts to detect anomalies in IP location, temporal patterns (off-hours), and API action frequencies.
- **Attack Forecaster**: Predictive security module that analyzes historical incidents to forecast probable future attack vectors and generates proactive security recommendations.

### Unified Incident Pipeline
- **Single hot path:** `handlers.handle_event()` → `IncidentPipeline.process()`
- **8 playbooks** registered in `handlers.py`
- **Human approval:** `REQUIRE_APPROVAL` (score 40–69 or safety override) → Slack notify (includes anomaly score and MITRE TTPs), no auto-remediation. A Markdown incident report is written for `REQUIRE_APPROVAL` and `AUTO_ISOLATE`. Lab Terraform creates DynamoDB `soar-pending-approvals` and sets `APPROVAL_STORE=dynamodb` on the responder Lambdas so pending records survive cold starts.
- **Legacy:** Step Functions modules in Terraform (if enabled) do not contain playbook logic

### Message Queue Layer (SQS)
- **Buffer layer** prevents system overload during attacks
- **Dead Letter Queue** handles failed processing
- **Batch processing** for improved performance
- **Cross-account message routing**

### Container Workers (ECS Fargate)
- **Optional Terraform module** for long-running forensic scans (not on the Lambda hot path)
- Forensic snapshots and metadata are also created inside playbooks (e.g. `EC2ContainmentPlaybook`)

### Multi-Account Security
- **Centralized security account** with cross-account roles
- **GuardDuty master/member** configuration
- **Cross-account incident response** capabilities
- **Secure role assumption** with external IDs

### Integrations
- **Slack/Teams** for real-time notifications
- **Jira/ServiceNow** for ticket management
- **SIEM integration** (Splunk, Chronicle, Elastic)
- **Threat intelligence** feeds (VirusTotal, AbuseIPDB)
- **Automated Scoring Engine** for decision-based orchestration

### Multi-Cloud Orchestration
- **Unified Event Normalizer** converts GuardDuty/CloudTrail events into a standard `UnifiedIncident` schema
- **Incident Correlator** requires an actor or resource match within five minutes. Shared IP alone cannot connect two incidents. Campaign members must match the seed directly.
- The in-memory index retains at most 10,000 events for one hour per warm instance. For durable queries, set `CORRELATION_TABLE` to a dedicated DynamoDB table with string partition key `entity`, string sort key `iid` and numeric TTL `expires_at`. Grant PutItem and Query. Provision separately from the approval store. Active rows include identities and IPs. Restrict access and monitor query volume per entity.

### Security changes before deployment

Review the Terraform plan before upgrading. The following defaults change what the responder can do. Do not reuse existing state for another environment. Protect state, plan files, audit archives and approval records as sensitive data.

- The lab Lambda can change the lab instance and snapshot its root volume. Inbound access is closed, the target has no public address and IMDSv2 is required. Managed enterprise instances must have the `SOARManaged=true` tag for containment.
- The root module grants no user or bucket changes by default. Set `response_iam_users` to exact IAM user paths and `response_buckets` to explicit local bucket names. S3 reads require analyst approval before blocking a principal or changing retention. A dry run cannot authorize changes.
- The IAM playbook disables access keys and leaves session revocation and policy edits to an analyst. The execution role cannot write arbitrary inline IAM policies. Confirm partial failures in the audit log. Cross-account response no longer grants termination, deletion or deployment permissions.
- Supply `worker_digest` as `sha256:` followed by 64 lowercase hex digits for dev and prod. Confirm the registry and digest with your release owner. Each integration reads only its named SSM parameters. The responder reads `/soar/slack/webhook_url`. SecureString values supplied through Terraform may still exist in state.
- Mock intelligence defaults to off. Simulated scores require approval. Internal IP addresses stay local. A misspelled approval backend fails at startup. Configure durable storage explicitly in production.
- Subnets no longer auto-assign public IPs. Worker and lab security groups allow outbound TCP 443 only. The EC2 root disk is encrypted and the ECS worker root filesystem is read-only. Review the Terraform plan for instance replacement before applying to existing labs. Flow Logs writes are restricted to streams in the designated group. Both SQS queues explicitly use SQS-managed encryption.
- The CI workflow scans Git history with Gitleaks and audits Python requirements without CVE exclusions. All Checkov Terraform failures block CI. Provider lock files and action commit pins are reviewed inputs. The release build has read access. Only the publish job receives repository write access. Release tags follow `vMAJOR.MINOR.PATCH` with an optional suffix.

### Approval and scoring safeguards

The 40/70 bands are provisional. CRITICAL findings and maximum severity always require analyst approval, even at 30 or 100 points. Configure comma-separated exact matches in `PROTECTED_RESOURCES` and `HIGH_IMPACT_ACTIONS` to require review before dispatch, including storage evaluation. Both lists default to empty. They refer to the normalized resource and incoming action. Review each playbook's downstream operations separately.

Missing intelligence is marked `UNKNOWN` or `PARTIAL` and blocks score-based automatic isolation. Explicit zero reports count as observations. The production score retains its existing weights. `risk_v2_shadow` reports a separate normalized score and observed weight coverage for evaluation. Coverage is not calibrated confidence. Severity, intelligence, asset criticality, anomaly and impact have weights 30/20/20/15/15. The current pipeline omits asset and impact inputs, uses the larger of AbuseIPDB confidence and capped 5 × VT count, and renormalizes observed weights.

Slack buttons require `SLACK_SIGNING_SECRET` and `SLACK_APPROVER_IDS` (comma-separated workspace and member ID pairs such as `T123:U456`). Configure the interaction handler against the same durable approval store as the responder. Requests outside ±300 seconds fail verification. Direct `approval_action` commands including status are disabled by default. Enable `ALLOW_DIRECT_APPROVALS=true` only in an isolated lab where every caller is trusted to approve. The payload's actor field is self-reported. Health checks return only `{"status":"ok"}`.

### Behavioral anomaly detection

Set `ANOMALY_BASELINE_FILE` to a trusted JSON file with `schema` equal to 2 and `entities` mapping `platform:scope:actor:value` (or `platform:scope:resource:value`) to at least 100 reviewed normal vectors each, oldest first. Each vector contains `hour_sin`, `hour_cos` (UTC time of day) and `events_1m`, `events_5m`, `events_60m` including the current event. These count pipeline events for the actor, falling back to resource. Missing or timezone-naive timestamps skip correlation and behavioral inference.

The first 80% fit a detector at initialization. The last 20% calibrate a 5% upper-tail decision. Default deployments use maximum absolute Z-score. Isolation Forest requires separately packaged scikit-learn. With no matching baseline the anomaly boost is zero. Incoming incidents never retrain the detector.

### Process-Level Containment (SSM)
- **Kill malicious processes** directly on EC2 via SSM Run Command
- **Quarantine suspicious files** to `/var/quarantine`
- **Suspicious process detection** (xmrig, cryptominer, kinsing, etc.)
- **Containment hierarchy**: Function > Process > Permissions > Network

### Audit Trail & Compliance
- **Application audit logging** for all SOAR actions (containment, scoring, approvals)
- **CloudWatch Logs** integration for real-time audit streaming
- **S3 archival** for long-term audit retention and compliance
- **Filterable audit queries** by resource, action type, or time range

### Monitoring & Observability (Terraform)
- **CloudWatch Dashboard** with incident volume, error rate, MTTR, SQS depth
- **CloudWatch Alarms** for Lambda errors and DLQ backlogs
- **Lambda / pipeline audit** via `AuditLogger` → CloudWatch Logs
- **SLO/SLI metrics** for playbook success rate

### Secret Rotation
- **Automated key age detection** for all SOAR API keys
- **SSM Parameter Store rotation** with audit trail
- **90-day rotation policy** with configurable thresholds
- **Rotation report** for compliance dashboards

### GenAI Incident Summarization (Amazon Bedrock)
- **AI-powered alert summaries** via Claude 3 Haiku injected into Slack notifications
- **Automatic fallback** to rule-based templates when Bedrock is unavailable
- **Actionable context**: what happened, affected resource, severity, recommended next step

## 🚀 Deployment

### Plan before deployment

The legacy deploy scripts can create infrastructure and apply changes immediately. For a review, use the Terraform root directly. Confirm the account, region, backend and workspace first. An empty state can produce a create-only plan even when resources already exist. Reconcile ownership before deploying. Keep local variable files outside version control.

1. Check the AWS identity, S3 state key and region. The lab defaults to `us-east-1`. Verify the GuardDuty detector and VPC CIDRs before provisioning.
2. Build with `scripts/build_lambda_package.ps1` on Windows or `scripts/build_release_artifacts.sh` on Linux. The Windows builder writes `dist/soar-lambda-unsigned.zip` with Linux wheels and portable ZIP paths. Sign the artifact, then place the signed file at `terraform/lambda_package.zip`.
3. Supply `aws_region`, `alert_email` and the trusted `signing_profile_version_arn` in a private input file. Verify regional concurrency. Three root functions reserve five units each by default. AWS requires an additional 100 units to remain unreserved. Low-quota labs can explicitly set `lambda_reserved_concurrency = null` in a .tfvars file to use the shared pool. This removes the per-function cap and reservation.

```bash
terraform -chdir=terraform init -input=false -lockfile=readonly -backend-config=backend.generated.hcl
terraform -chdir=terraform plan -input=false -var-file=/absolute/path/lab.tfvars -detailed-exitcode
```

Use a verified backend config. Stop on any state migration prompt. The dev and prod roots have separate backends and inputs. Dev connects six EventBridge rules to SQS and stores approval requests in a dedicated DynamoDB table. Provision the approved Slack webhook at `/soar/slack/webhook_url` for notifications. The prod root currently provisions the network and SOAR worker modules only. It does not reproduce the dev routing stack.

Exit code 2 means Terraform proposes changes. It does not establish deployability. Check signed artifacts or container digests, runtime permissions, quotas and event delivery separately. Prerelease tags such as `v3.0.0-rc.1` are published as prereleases without changing Latest.

## 📊 Security Coverage

| Threat Type | Detection | Playbook | Notes |
|-------------|-----------|----------|-------|
| EC2 Ransomware/Compromise | GuardDuty | EC2ContainmentPlaybook | Scoring + optional approval |
| S3 Exfiltration | CloudTrail | S3ExfiltrationPlaybook | Analyst approval before bucket changes |
| IAM Compromise | CloudTrail | IAMCompromisePlaybook | Key deactivation and manual session review |
| EKS Pod Compromise | GuardDuty | EKSPodIsolationPlaybook | Pod eviction |
| RDS Abuse | CloudTrail | RDSCompromisePlaybook | Forensic snapshot |
| API / WAF abuse | WAF / API GW | APIGatewayAbusePlaybook | Rate / block patterns |
| CI/CD supply chain | CodePipeline / CloudTrail | CICDSupplyChainPlaybook | Pipeline lockdown |

## 🔧 Configuration

### Local Development Environment
A `.env.example` file is provided in the repository root documenting all OS environment variables used by the playbooks. 
- For local testing, copy this file to `.env` and adjust the values.
- In production, these parameters are securely injected into the Lambda runtime by Terraform.
- On Windows, run `.\scripts\doctor.ps1` for a quick readiness check of `.venv`, AWS auth, Terraform, Docker, and next-step commands.

### Dry-Run Preview
Use the playbook preview mode when you want to inspect the remediation plan without changing cloud resources.

```python
from src.handlers import lambda_handler

event["dry_run"] = True
preview = lambda_handler(event, None)
```

The response body includes the selected playbook, target resource, and ordered `planned_actions`.

### Variables
- `worker_desired_count`: Container worker instances (prod: 3, dev: 1)
- `approval_wait_time`: Review delay. The legacy state machine stops with `ManualReviewRequired` after the wait. It cannot invoke a termination function.
- `enable_multi_account`: Cross-account security (default: true)
- `enable_integrations`: Slack/Jira/SIEM (default: true)

### Integration Setup
```bash
# Slack integration
aws ssm put-parameter --name "/soar/slack/webhook_url" --value "URL" --type "SecureString"

# Jira integration
aws ssm put-parameter --name "/soar/jira/url" --value "https://your-domain.atlassian.net" --type "String"
aws ssm put-parameter --name "/soar/jira/user" --value "email@example.com" --type "String"
aws ssm put-parameter --name "/soar/jira/api_token" --value "TOKEN" --type "SecureString"
aws ssm put-parameter --name "/soar/jira/project_key" --value "SEC" --type "String"

# SIEM integration
aws ssm put-parameter --name "/soar/siem/api_key" --value "KEY" --type "SecureString"
```

## 💰 Cost Estimation

Since this platform is built entirely on native Serverless architecture, the cost is heavily optimized and strictly **pay-as-you-go**. There is virtually zero idle cost.

### Estimated Monthly Cost (Low/Moderate Traffic): `~5 - 15 / month`
- **AWS GuardDuty:** Priced per GB of VPC Flow Logs / CloudTrail events analyzed. For a small/medium environment, this is usually under **5-10/month**.
- **AWS Lambda:** 1 Million free requests/month. Hot path is one invocation per incident (**0** at lab scale).
- **AWS Step Functions:** Only if legacy Terraform modules are enabled — **not** the application spine (**0** when unused).
- **AWS SQS / EventBridge:** Both offer massive free tiers (1+ Million events). Usage for this platform is negligible (**0**).
- **AWS ECS Fargate:** Billed per second of compute for forensics tasks. Since tasks only spin up during an incident and run for ~5-15 mins, cost is extremely low (**< 2/month**).
- **Threat Intel (VirusTotal/AbuseIPDB):** Free Community API keys limit queries to ~500-1000/day. More than enough for SOAR alerts (**0**).

*Note: Enabling Multi-Account organizational trails or operating in a high-attack-volume environment will scale costs up proportionally to log volume.*

## 📄 License

This project is licensed under the **Apache License 2.0**. See the [LICENSE](LICENSE) file for details.

## Local Validation and Approval Recovery

See [event deduplication and approval lifecycle](docs/INCIDENT_LIFECYCLE.md) for
retry behavior, approval deadlines, stalled execution status, and operational recovery.

Run all Python CI checks with the root virtualenv:

```powershell
.\scripts\check.ps1
# If Nickel is unavailable locally (CI still validates the policy):
.\scripts\check.ps1 --skip-nickel
```

Install developer tools with `python -m pip install -r requirements.txt ruff pip-audit`.
The checker uses the same interpreter for every gate and stops on the first failure.
It runs Ruff lint and format, Bandit, mypy, pytest with coverage, policy export validation,
and dependency audit. Bash users can run `bash scripts/check.sh` with the same flags.

Approval state changes are atomic. Only a pending approval can be claimed for execution;
concurrent or repeated approval requests return HTTP 409. A playbook failure is recorded
as `failed`, not `executed`. Inspect the audit trail and resource state before creating
a new approval after failure; failed or interrupted executions are never replayed automatically.

Transport adapters propagate pipeline errors to their queue triggers. Enable retries and
dead-letter handling in the deployed trigger. AWS SQS mappings use `ReportBatchItemFailures`
to retry only failed records. Apply the Terraform mapping update when deploying this version.


### Deployment changes and migration checks

- **Signing required.** Build the full Python 3.12 archive using `scripts/build_release_artifacts.sh`. Sign it with AWS Signer for Lambda and put the signed ZIP at `terraform/lambda_package.zip`. Supply the trusted profile version ARN as `signing_profile_version_arn`. CI only builds an unsigned archive for static validation. The release ZIP is an input to signing. Lambda enforces the signature on deployment.
- **Networking and cost.** The root lab uses a private responder subnet (`responder_subnet_cidr`), a NAT gateway and an Elastic IP. Check CIDR overlap, NAT cost, detailed EC2 monitoring, KMS charges, 365-day log retention and reserved concurrency quotas before applying. Enterprise functions need private subnet egress. An SQS event source still uses its queue redrive policy. The Lambda failure queue covers asynchronous invocations.
- **Security groups.** Review the plan before adopting the default group and revoking its rules. The enterprise stack uses that empty group for quarantine. Do not add rules to it. Migrate any existing attachments off the retired enterprise isolation and lab groups before removing them. The worker group moves to the SOAR module with Terraform 1.1+ state migration. The root lab retains its dedicated isolation group.
- **GuardDuty.** Both detectors remain enabled. Organization enrollment is conditional. Only set `manage_guardduty_organization=true` in a delegated administrator account after reviewing regional scope. This covers new members. Check existing account enrollment separately.
- **Central archive (dev security module).** Supply `audit_destinations` with a same-region `access_bucket` accepting S3 log delivery, a versioned cross-region `replica_bucket_arn`, its regional `replica_key_arn` and a dedicated `replication_role_arn`. Authorize S3 replication, source key decryption and destination key encryption before enabling replication. Verify delivery separately. Existing objects need a separate backfill.
- **Sensitive data.** The workflow logs execution data to an encrypted log group. Pass sanitized incident fields only, exclude credentials and limit log readers. Protect remote Terraform state, including previous versions, because SecureString inputs may be stored there. Checkov scans configuration only. Validate effective permissions, connectivity and signing in a sandbox before production.
