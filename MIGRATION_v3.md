# AWS Serverless SOAR migration from v2 to v3.0.0

This release changes infrastructure inputs, permissions and event delivery. Use an isolated sandbox first. Keep the v2 deployment available while testing.

### Upgrading from RC1

The Lambda ZIP is unsigned. Sign the exact stable artifact before deploying with Enforce. The RC1 signature and sandbox plan cover only the earlier build. Verify the new checksum and inspect `config/soar_policy.json` inside the archive. Lambda and VPC flow log creation now wait for the relevant IAM policies. Replay representative events with your protected resource names and inspect approval decisions. Keep the previous artifact and policy together for rollback.

## 1. Preserve the current deployment

Record the active revision, resource IDs, backend, workspace and region. Back up state securely. Keep pending approvals and event records intact. Reconcile any existing infrastructure missing from state before planning. Do not run the legacy deployment scripts for a preview. They can apply changes.

Download `soar-lambda-v3.0.0.zip` and `SHA256SUMS` from the same release. In the download directory run `sha256sum -c SHA256SUMS` before extracting the archive.

## 2. Prepare the Lambda package and networking

Sign the verified ZIP with an AWS Signer profile for Lambda in the target region. Place the signed output at `terraform/lambda_package.zip`. The checksum above covers the unsigned input only. Retain the signed version and signing job record. The Windows build script now writes `dist/soar-lambda-unsigned.zip`.

Supply `alert_email`, `aws_region` and `signing_profile_version_arn` to the lab root. Check that `responder_subnet_cidr` is free and HTTPS traffic can reach the required endpoints. Review NAT, public IPv4, encryption, detailed monitoring and 365-day logging costs. Keep credentials out of execution inputs.

| Stack | Migration checks |
|---|---|
| Root | Confirm the S3 backend and existing GuardDuty detector. Review EC2 replacement and default security group rule removal. |
| Dev | Supply `worker_digest`, the ECR registry and `audit_destinations`. Verify the archive access bucket, versioned cross-region replica, replica KMS key and replication role. Configure the Slack webhook in SSM at `/soar/slack/webhook_url`. |
| Prod | Review the network and worker stack separately. It does not include the dev event routing module. |

Use Terraform 1.1 or later for the worker security group move. Check attachments before retiring old groups. The enterprise default group must remain empty for quarantine. Only enable `manage_guardduty_organization` in the delegated administrator account after reviewing scope.

Check [regional Lambda capacity](https://docs.aws.amazon.com/lambda/latest/dg/configuration-concurrency.html). The root reserves 5 units for each of 3 functions by default. Dev has 4 functions. Leave 100 units unreserved. In a low-quota lab, setting `lambda_reserved_concurrency = null` in a private tfvars file uses shared capacity without a per-function cap.

## 3. Preview and verify

From the repository root, after reviewing the backend file and supplying real inputs:

```bash
terraform -chdir=terraform init -input=false -lockfile=readonly -backend-config=backend.generated.hcl
terraform -chdir=terraform plan -input=false -detailed-exitcode -var-file=/absolute/path/lab.tfvars
```

Stop on backend migration prompts. Reject unexplained replacements, excessive grants or public access. In a separately approved sandbox deployment, replay a synthetic critical GuardDuty finding twice. Verify one pending approval and no containment. Verify SQS partial batch failures, queue redrive, notification delivery and log encryption.

## 4. Roll back safely

Pause event sources before switching versions. Preserve queues and reconcile in-flight approvals. Restore a known-good signed function version and its compatible configuration. A v2 unsigned ZIP cannot be redeployed under the enforced signing policy. Review a reverse Terraform plan separately. Retain KMS keys needed to decrypt historical data.
