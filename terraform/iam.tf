# ==========================================
# IAM Role for Lambda SOAR Responder
# ==========================================

# 1. Trust Relationship (Allow Lambda to assume this role)
resource "aws_iam_role" "lambda_exec_role" {
  name = "soar-lambda-execution-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
      }
    ]
  })
}

variable "response_iam_users" {
  type        = set(string)
  default     = []
  description = "Exact IAM user paths without leading slash eligible for key deactivation"
  validation {
    condition     = alltrue([for name in var.response_iam_users : can(regex("^[A-Za-z0-9_+=,.@/-]+$", name))])
    error_message = "Use exact IAM paths without wildcards."
  }
}

variable "response_buckets" {
  type        = set(string)
  default     = []
  description = "Exact local S3 bucket names eligible for approved containment"
  validation {
    condition     = alltrue([for name in var.response_buckets : can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", name))])
    error_message = "Use exact S3 bucket names without wildcards."
  }
}

locals {
  responder_ec2  = "arn:aws:ec2:${var.aws_region}:${data.aws_caller_identity.current.account_id}"
  responder_logs = "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda"
}

# 2b. Attach X-Ray tracing privileges
resource "aws_iam_role_policy_attachment" "lambda_xray_access" {
  role       = aws_iam_role.lambda_exec_role.name
  policy_arn = "arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess"
}

# 3. Custom Policy: The "SOAR Privileges"
# This policy is strictly scoped down (Least Privilege Principle constraint) 
# instead of granting 'AdministratorAccess' or full EC2 access.
resource "aws_iam_policy" "soar_incident_response_policy" {
  name        = "SOAR-IncidentResponse-Policy"
  description = "Allows Lambda to modify SGs, take snapshots, tag instances, and send SNS alerts"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid      = "LabInstance"
        Effect   = "Allow"
        Action   = ["ec2:ModifyInstanceAttribute", "ec2:ModifyInstanceMetadataOptions", "ec2:StopInstances"]
        Resource = [aws_instance.target_ec2.arn, aws_security_group.isolation_sg.arn]
      },
      {
        Sid      = "LabEvidence"
        Effect   = "Allow"
        Action   = "ec2:CreateSnapshot"
        Resource = ["${local.responder_ec2}:volume/${aws_instance.target_ec2.root_block_device[0].volume_id}", "arn:aws:ec2:${var.aws_region}::snapshot/*"]
      },
      {
        Effect    = "Allow"
        Action    = "ec2:CreateTags"
        Resource  = "arn:aws:ec2:${var.aws_region}::snapshot/*"
        Condition = { StringEquals = { "ec2:CreateAction" = "CreateSnapshot" } }
      },
      {
        Effect    = "Allow"
        Action    = "ec2:DescribeInstances"
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.aws_region } }
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = [for prefix in ["", "iam-", "s3-"] : "${local.responder_logs}/${prefix}soar-incident-responder:*"]
      },
      {
        Sid      = "SlackNotificationParameter"
        Effect   = "Allow"
        Action   = "ssm:GetParameter"
        Resource = "arn:aws:ssm:${var.aws_region}:${data.aws_caller_identity.current.account_id}:parameter/soar/slack/webhook_url"
      },
      {
        # SNS Notification Permission
        Sid      = "SNSAlerting"
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.soar_alerts.arn
      },
      {
        # CloudWatch custom metrics for SOAR pipeline observability
        # Fixes AccessDenied on PutMetricData observed in lab run
        Sid      = "CloudWatchMetrics"
        Effect   = "Allow"
        Action   = "cloudwatch:PutMetricData"
        Resource = "*"
        Condition = {
          StringEquals = {
            "cloudwatch:namespace" = "SOAR"
          }
        }
      }
      ], length(var.response_iam_users) == 0 ? [] : [{
        Sid      = "ApprovedUsers"
        Effect   = "Allow"
        Action   = ["iam:ListAccessKeys", "iam:UpdateAccessKey"]
        Resource = [for user in var.response_iam_users : "arn:aws:iam::${data.aws_caller_identity.current.account_id}:user/${user}"]
        }], length(var.response_buckets) == 0 ? [] : [{
        Sid       = "ApprovedBuckets"
        Effect    = "Allow"
        Action    = ["s3:GetBucketPolicy", "s3:PutBucketPolicy", "s3:PutBucketVersioning", "s3:PutBucketObjectLockConfiguration"]
        Resource  = [for bucket in var.response_buckets : "arn:aws:s3:::${bucket}"]
        Condition = { StringEquals = { "s3:ResourceAccount" = data.aws_caller_identity.current.account_id } }
    }])
  })
}

# 4. Attach Custom Policy to Lambda Role
resource "aws_iam_role_policy_attachment" "attach_soar_policy" {
  role       = aws_iam_role.lambda_exec_role.name
  policy_arn = aws_iam_policy.soar_incident_response_policy.arn
}
