variable "audit_destinations" {
  description = "Existing access log bucket and versioned cross-region replica, KMS key and S3 replication role"
  type = object({
    access_bucket        = string
    replica_bucket_arn   = string
    replica_key_arn      = string
    replication_role_arn = string
  })
  nullable = false
}

resource "aws_s3_bucket_logging" "central" {
  bucket        = aws_s3_bucket.central_logs.id
  target_bucket = var.audit_destinations.access_bucket
  target_prefix = "${var.environment}/central-logs/"
}

resource "aws_s3_bucket_notification" "central" {
  bucket      = aws_s3_bucket.central_logs.id
  eventbridge = true
}

resource "aws_s3_bucket_lifecycle_configuration" "central" {
  bucket = aws_s3_bucket.central_logs.id
  rule {
    id     = "abort-stale-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_replication_configuration" "central" {
  depends_on = [aws_s3_bucket_versioning.central_logs]
  role       = var.audit_destinations.replication_role_arn
  bucket     = aws_s3_bucket.central_logs.id
  lifecycle {
    precondition {
      condition     = try(split(":", var.audit_destinations.replica_key_arn)[3] != data.aws_region.current.name, false)
      error_message = "The replica KMS key must be in a different region."
    }
  }
  rule {
    id       = "encrypted-audit-replica"
    status   = "Enabled"
    priority = 1
    filter {}
    delete_marker_replication {
      status = "Disabled"
    }
    source_selection_criteria {
      sse_kms_encrypted_objects {
        status = "Enabled"
      }
    }
    destination {
      bucket = var.audit_destinations.replica_bucket_arn
      encryption_configuration {
        replica_kms_key_id = var.audit_destinations.replica_key_arn
      }
    }
  }
}
