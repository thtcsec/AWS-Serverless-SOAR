# Enterprise SOAR Security Module
# Multi-account security architecture with cross-account roles

terraform {
  required_version = ">= 1.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

# ==========================================
# SOAR Central Security Account IAM Roles
# ==========================================

# Main SOAR execution role with cross-account access
resource "aws_iam_role" "soar_central_role" {
  lifecycle {
    precondition {
      condition     = !(var.enable_dev_account_access || var.enable_staging_account_access || var.enable_prod_account_access) || length(trimspace(var.cross_account_external_id)) >= 2
      error_message = "Set a nonempty cross-account external ID before enabling remote accounts."
    }
  }
  name        = "${var.environment}-soar-central-execution-role"
  description = "Central SOAR role with cross-account incident response capabilities"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = [
            "lambda.amazonaws.com",
            "states.amazonaws.com",
            "ecs-tasks.amazonaws.com"
          ]
        }
      }
    ]
  })

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-central-role"
      Environment = var.environment
      Purpose     = "central-soar-execution"
    },
  )
}

# Cross-account SOAR responder role
resource "aws_iam_role" "soar_cross_account_responder" {
  name        = "${var.environment}-soar-cross-account-responder"
  description = "Role for cross-account incident response operations"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          AWS = [
            aws_iam_role.soar_central_role.arn
          ]
        }
        Condition = {
          StringEquals = {
            "sts:ExternalId" = var.cross_account_external_id
          }
        }
      }
    ]
  })

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-cross-account-responder"
      Environment = var.environment
      Purpose     = "cross-account-response"
    },
  )
}

# ==========================================
# SOAR Cross-Account Policies
# ==========================================

# Central SOAR policy
resource "aws_iam_policy" "soar_central_policy" {
  name        = "${var.environment}-soar-central-policy"
  description = "Comprehensive SOAR policy for central security account"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "sts:AssumeRole"
      Resource = concat([aws_iam_role.soar_cross_account_responder.arn], [
        for account in compact([var.enable_dev_account_access ? var.dev_account_id : "", var.enable_staging_account_access ? var.staging_account_id : "", var.enable_prod_account_access ? var.prod_account_id : ""]) :
        "arn:aws:iam::${account}:role/${var.environment}-soar-cross-account-responder"
      ])
      Condition = { StringEquals = { "sts:ExternalId" = var.cross_account_external_id } }
    }]
  })
}

# Cross-account responder policy
resource "aws_iam_policy" "soar_cross_account_policy" {
  name        = "${var.environment}-soar-cross-account-policy"
  description = "Policy for cross-account incident response operations"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = ["ec2:DescribeInstances", "ec2:DescribeVolumes", "ec2:DescribeSecurityGroups", "ec2:DescribeSnapshots"]
      Resource  = "*"
      Condition = { StringEquals = { "aws:RequestedRegion" = data.aws_region.current.name } }
      }, {
      Effect    = "Allow"
      Action    = ["ec2:ModifyInstanceAttribute", "ec2:StopInstances"]
      Resource  = "arn:aws:ec2:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:instance/*"
      Condition = { StringEquals = { "ec2:ResourceTag/SOARManaged" = "true" } }
    }]
  })
}

# ==========================================
# Policy Attachments
# ==========================================
resource "aws_iam_role_policy_attachment" "soar_central_policy_attach" {
  role       = aws_iam_role.soar_central_role.name
  policy_arn = aws_iam_policy.soar_central_policy.arn
}

resource "aws_iam_role_policy_attachment" "soar_cross_account_policy_attach" {
  role       = aws_iam_role.soar_cross_account_responder.name
  policy_arn = aws_iam_policy.soar_cross_account_policy.arn
}

# ==========================================
# Cross-Account Trust Relationships
# ==========================================

# Dev account access
resource "aws_iam_role" "dev_account_access" {
  count = var.enable_dev_account_access ? 1 : 0
  name  = "${var.environment}-soar-dev-account-access"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${var.dev_account_id}:role/${var.environment}-soar-central-execution-role"
        }
        Condition = {
          StringEquals = {
            "sts:ExternalId" = var.cross_account_external_id
          }
        }
      }
    ]
  })

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-dev-access"
      Environment = var.environment
      Account     = "dev"
    }
  )
}

# Staging account access
resource "aws_iam_role" "staging_account_access" {
  count = var.enable_staging_account_access ? 1 : 0
  name  = "${var.environment}-soar-staging-account-access"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${var.staging_account_id}:role/${var.environment}-soar-central-execution-role"
        }
        Condition = {
          StringEquals = {
            "sts:ExternalId" = var.cross_account_external_id
          }
        }
      }
    ]
  })

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-staging-access"
      Environment = var.environment
      Account     = "staging"
    }
  )
}

# Production account access
resource "aws_iam_role" "prod_account_access" {
  count = var.enable_prod_account_access ? 1 : 0
  name  = "${var.environment}-soar-prod-account-access"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${var.prod_account_id}:role/${var.environment}-soar-central-execution-role"
        }
        Condition = {
          StringEquals = {
            "sts:ExternalId" = var.cross_account_external_id
          }
        }
      }
    ]
  })

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-prod-access"
      Environment = var.environment
      Account     = "production"
    }
  )
}

# ==========================================
# Security Account Configuration
# ==========================================

# GuardDuty master account configuration
resource "aws_guardduty_detector" "central_detector" {
  enable = true

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-guardduty-master"
      Environment = var.environment
      Purpose     = "central-threat-detection"
    }
  )
}

# GuardDuty member account invitations
resource "aws_guardduty_member" "dev_member" {
  count                      = var.enable_dev_account_access ? 1 : 0
  detector_id                = aws_guardduty_detector.central_detector.id
  account_id                 = var.dev_account_id
  email                      = var.dev_account_email
  invite                     = true
  disable_email_notification = false

  depends_on = [aws_guardduty_detector.central_detector]
}

resource "aws_guardduty_member" "staging_member" {
  count                      = var.enable_staging_account_access ? 1 : 0
  detector_id                = aws_guardduty_detector.central_detector.id
  account_id                 = var.staging_account_id
  email                      = var.staging_account_email
  invite                     = true
  disable_email_notification = false

  depends_on = [aws_guardduty_detector.central_detector]
}

resource "aws_guardduty_member" "prod_member" {
  count                      = var.enable_prod_account_access ? 1 : 0
  detector_id                = aws_guardduty_detector.central_detector.id
  account_id                 = var.prod_account_id
  email                      = var.prod_account_email
  invite                     = true
  disable_email_notification = false

  depends_on = [aws_guardduty_detector.central_detector]
}

# ==========================================
# Central Logging Configuration
# ==========================================
resource "aws_s3_bucket" "central_logs" {
  bucket = "${var.environment}-soar-central-logs-${data.aws_caller_identity.current.account_id}"

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-central-logs"
      Environment = var.environment
      Purpose     = "centralized-logging"
    }
  )
}

resource "aws_s3_bucket_versioning" "central_logs" {
  bucket = aws_s3_bucket.central_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "central_logs" {
  bucket = aws_s3_bucket.central_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.soar_key.arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "central_logs" {
  bucket = aws_s3_bucket.central_logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ==========================================
# Security Hub
# ==========================================
resource "aws_securityhub_account" "main" {}

resource "aws_securityhub_standards_subscription" "cis" {
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.4.0"
}

resource "aws_securityhub_standards_subscription" "aws_best_practices" {
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:aws:securityhub:${data.aws_region.current.name}::standards/aws-foundational-security-best-practices/v/1.0.0"
}

# Import GuardDuty findings into Security Hub
resource "aws_securityhub_product_subscription" "guardduty" {
  depends_on  = [aws_securityhub_account.main]
  product_arn = "arn:aws:securityhub:${data.aws_region.current.name}::product/aws/guardduty"
}

# Import Inspector findings into Security Hub
resource "aws_securityhub_product_subscription" "inspector" {
  depends_on  = [aws_securityhub_account.main]
  product_arn = "arn:aws:securityhub:${data.aws_region.current.name}::product/aws/inspector"
}

# Import Macie findings into Security Hub
resource "aws_securityhub_product_subscription" "macie" {
  depends_on  = [aws_securityhub_account.main]
  product_arn = "arn:aws:securityhub:${data.aws_region.current.name}::product/aws/macie"
}

# ==========================================
# Amazon Inspector v2
# ==========================================
resource "aws_inspector2_enabler" "inspector" {
  account_ids    = [data.aws_caller_identity.current.account_id]
  resource_types = ["EC2", "ECR", "LAMBDA"]
}

# ==========================================
# Amazon Macie
# ==========================================
resource "aws_macie2_account" "main" {}

resource "aws_macie2_classification_export_configuration" "s3_export" {
  depends_on = [aws_macie2_account.main]

  s3_destination {
    bucket_name = aws_s3_bucket.central_logs.id
    key_prefix  = "macie-findings/"
    kms_key_arn = aws_kms_key.soar_key.arn
  }
}

# KMS key for Macie export encryption
resource "aws_kms_key" "soar_key" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
      }, {
      Effect    = "Allow"
      Principal = { Service = "macie.amazonaws.com" }
      Action    = ["kms:GenerateDataKey", "kms:Encrypt"]
      Resource  = "*"
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        ArnLike      = { "aws:SourceArn" = "arn:aws:macie2:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:*" }
      }
    }]
  })
  description             = "KMS key for SOAR data encryption"
  deletion_window_in_days = 7
  enable_key_rotation     = true

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-kms-key"
      Environment = var.environment
    }
  )
}

resource "aws_kms_alias" "soar_key" {
  name          = "alias/${var.environment}-soar-key"
  target_key_id = aws_kms_key.soar_key.id
}

# Data source for current account
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
