from typing import Any

from botocore.exceptions import ClientError
from pydantic import ValidationError

from src.clients.aws import AWSClientFacade
from src.core.event_normalizer import UnifiedIncident
from src.core.logger import logger
from src.core.metrics import PlaybookTimer, emit_metric
from src.models.events import S3CloudTrailEvent
from src.playbooks._helpers import coerce_incident, is_dry_run
from src.playbooks.base import Playbook


class S3ExfiltrationPlaybook(Playbook):
    """Playbook to block S3 data exfiltration detected via CloudTrail."""

    def __init__(self):
        self.s3 = AWSClientFacade.s3()

    def can_handle(self, incident: UnifiedIncident | dict[str, Any]) -> bool:
        incident = coerce_incident(incident)
        try:
            event = S3CloudTrailEvent.model_validate(incident.raw_event)
            return event.detail.eventName in ["GetObject", "ListObjects", "DownloadFile"]
        except ValidationError:
            return False

    def execute(self, incident: UnifiedIncident | dict[str, Any]) -> bool | dict[str, Any]:
        incident = coerce_incident(incident)
        with PlaybookTimer("S3Exfiltration"):
            try:
                event = S3CloudTrailEvent.model_validate(incident.raw_event)

                # Extract basic data
                bucket_name = (
                    event.detail.requestParameters.get("bucketName") if event.detail.requestParameters else None
                )
                user_arn = event.detail.userIdentity.get("arn")
                event_name = event.detail.eventName

                if not bucket_name or not user_arn:
                    return False

                if is_dry_run(incident):
                    return self._build_preview(bucket_name, user_arn, event_name)

                if incident.decision != "AUTO_ISOLATE" or not incident.pipeline_options.get("approved_by"):
                    return False

                logger.warning(f"S3 Exfiltration detected on bucket {bucket_name} by user {user_arn}")
                emit_metric("FindingsProcessed", 1.0, "Count", {"Playbook": "S3Exfiltration"})

                self._block_user_access(user_arn, bucket_name)
                self._enable_s3_protection(bucket_name)

                return True

            except Exception as e:
                logger.error(f"S3 Exfiltration Response failed: {str(e)}")
                return False

    def _block_user_access(self, user_arn: str, bucket_name: str) -> None:
        import json
        from datetime import datetime

        try:
            deny_statement = {
                "Sid": f"S3ExfilBlock{datetime.now().strftime('%Y%m%d%H%M%S')}",
                "Effect": "Deny",
                "Principal": {"AWS": user_arn},
                "Action": "s3:*",
                "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"],
            }

            try:
                response = self.s3.get_bucket_policy(Bucket=bucket_name)
                policy = json.loads(response["Policy"])
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "NoSuchBucketPolicy":
                    raise
                policy = {"Version": "2012-10-17", "Statement": []}

            if "Statement" in policy:
                policy["Statement"].append(deny_statement)
            else:
                policy["Statement"] = [deny_statement]

            self.s3.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(policy))
            logger.info("S3 Bucket Policy updated to block user.")
        except Exception as e:
            logger.error("Bucket policy update failed (%s)", type(e).__name__)
            raise

    def _enable_s3_protection(self, bucket_name: str) -> None:
        try:
            self.s3.put_bucket_versioning(Bucket=bucket_name, VersioningConfiguration={"Status": "Enabled"})
            # Enable Object Lock in Governance Mode
            try:
                self.s3.put_object_lock_configuration(
                    Bucket=bucket_name,
                    ObjectLockConfiguration={
                        "ObjectLockEnabled": "Enabled",
                        "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 30}},
                    },
                )
            except self.s3.exceptions.ClientError as e:
                logger.warning(f"Could not enable object lock: {str(e)}")
        except Exception as e:
            logger.error("S3 protection failed (%s)", type(e).__name__)
            raise

    @staticmethod
    def _build_preview(bucket_name: str, user_arn: str, event_name: str) -> dict[str, Any]:
        return {
            "mode": "dry_run",
            "playbook": "S3Exfiltration",
            "target_resource": bucket_name,
            "summary": "Preview only. No S3 bucket policies or protections were changed.",
            "planned_actions": [
                {
                    "step": 1,
                    "action": "put_bucket_policy",
                    "target": bucket_name,
                    "details": f"Deny s3:* for user {user_arn} triggered by {event_name}.",
                },
                {
                    "step": 2,
                    "action": "put_bucket_versioning",
                    "target": bucket_name,
                    "details": "Enable bucket versioning to preserve object history.",
                },
                {
                    "step": 3,
                    "action": "put_object_lock_configuration",
                    "target": bucket_name,
                    "details": "Enable object lock in governance mode with 30-day retention.",
                },
            ],
        }
