# Enterprise SOAR Events Module
# EventBridge integration with message queue buffering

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
# EventBridge Rules for Security Events
# ==========================================
resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  name        = "${var.environment}-soar-guardduty-findings"
  description = "Capture GuardDuty findings for SOAR processing"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      resource = {
        resourceType = ["Instance"]
      }
    }
  })

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-guardduty-rule"
      Environment = var.environment
      Purpose     = "security-event-routing"
    }
  )
}

resource "aws_cloudwatch_event_rule" "cloudtrail_iam_events" {
  name        = "${var.environment}-soar-cloudtrail-iam"
  description = "Capture CloudTrail IAM events for SOAR processing"

  event_pattern = jsonencode({
    source      = ["aws.iam"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["iam.amazonaws.com"]
      eventName = [
        "CreateUser",
        "CreateAccessKey",
        "AddUserToGroup",
        "AttachUserPolicy",
        "CreateRole",
        "AttachRolePolicy"
      ]
    }
  })

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-cloudtrail-iam-rule"
      Environment = var.environment
      Purpose     = "security-event-routing"
    }
  )
}

resource "aws_cloudwatch_event_rule" "s3_data_events" {
  name        = "${var.environment}-soar-s3-data-events"
  description = "Capture S3 data events for potential exfiltration detection"

  event_pattern = jsonencode({
    source      = ["aws.s3"]
    detail-type = ["Object Created", "Object Accessed"]
    detail = {
      eventSource = ["s3.amazonaws.com"]
      eventName = [
        "GetObject",
        "ListObjects",
        "DownloadFile"
      ]
    }
  })

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-s3-events-rule"
      Environment = var.environment
      Purpose     = "security-event-routing"
    }
  )
}

# ==========================================
# Security Hub Findings EventBridge Rule
# ==========================================
resource "aws_cloudwatch_event_rule" "securityhub_findings" {
  name        = "${var.environment}-soar-securityhub-findings"
  description = "Capture Security Hub findings for SOAR processing"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity = {
          Label = ["CRITICAL", "HIGH"]
        }
      }
    }
  })

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-securityhub-rule"
      Environment = var.environment
      Purpose     = "security-event-routing"
    }
  )
}

# ==========================================
# Inspector Findings EventBridge Rule
# ==========================================
resource "aws_cloudwatch_event_rule" "inspector_findings" {
  name        = "${var.environment}-soar-inspector-findings"
  description = "Capture Amazon Inspector findings for SOAR processing"

  event_pattern = jsonencode({
    source      = ["aws.inspector2"]
    detail-type = ["Inspector2 Finding"]
    detail = {
      severity = ["CRITICAL", "HIGH"]
    }
  })

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-inspector-rule"
      Environment = var.environment
      Purpose     = "security-event-routing"
    }
  )
}

# ==========================================
# Macie Findings EventBridge Rule
# ==========================================
resource "aws_cloudwatch_event_rule" "macie_findings" {
  name        = "${var.environment}-soar-macie-findings"
  description = "Capture Macie findings for SOAR processing"

  event_pattern = jsonencode({
    source      = ["aws.macie"]
    detail-type = ["Macie Finding"]
    detail = {
      severity = {
        description = ["High", "Critical"]
      }
    }
  })

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-macie-rule"
      Environment = var.environment
      Purpose     = "security-event-routing"
    }
  )
}

# ==========================================
# EventBridge Targets - Send to SQS
# ==========================================
# Preserve the complete EventBridge envelope for the event normalizer.
resource "aws_sqs_queue_policy" "event_delivery" {
  queue_url = var.main_queue_url
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OnlySoarEventRules"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = var.main_queue_arn
      Condition = {
        ArnEquals = {
          "aws:SourceArn" = [
            aws_cloudwatch_event_rule.guardduty_findings.arn,
            aws_cloudwatch_event_rule.cloudtrail_iam_events.arn,
            aws_cloudwatch_event_rule.s3_data_events.arn,
            aws_cloudwatch_event_rule.securityhub_findings.arn,
            aws_cloudwatch_event_rule.inspector_findings.arn,
            aws_cloudwatch_event_rule.macie_findings.arn,
          ]
        }
      }
    }]
  })
}

resource "aws_cloudwatch_event_target" "guardduty_to_sqs" {
  rule       = aws_cloudwatch_event_rule.guardduty_findings.name
  target_id  = "GuarddutyToSQS"
  arn        = var.main_queue_arn
  depends_on = [aws_sqs_queue_policy.event_delivery]
}

resource "aws_cloudwatch_event_target" "cloudtrail_to_sqs" {
  rule       = aws_cloudwatch_event_rule.cloudtrail_iam_events.name
  target_id  = "CloudTrailToSQS"
  arn        = var.main_queue_arn
  depends_on = [aws_sqs_queue_policy.event_delivery]
}

resource "aws_cloudwatch_event_target" "s3_to_sqs" {
  rule       = aws_cloudwatch_event_rule.s3_data_events.name
  target_id  = "S3ToSQS"
  arn        = var.main_queue_arn
  depends_on = [aws_sqs_queue_policy.event_delivery]
}

resource "aws_cloudwatch_event_target" "securityhub_to_sqs" {
  rule       = aws_cloudwatch_event_rule.securityhub_findings.name
  target_id  = "SecurityHubToSQS"
  arn        = var.main_queue_arn
  depends_on = [aws_sqs_queue_policy.event_delivery]
}

resource "aws_cloudwatch_event_target" "inspector_to_sqs" {
  rule       = aws_cloudwatch_event_rule.inspector_findings.name
  target_id  = "InspectorToSQS"
  arn        = var.main_queue_arn
  depends_on = [aws_sqs_queue_policy.event_delivery]
}

resource "aws_cloudwatch_event_target" "macie_to_sqs" {
  rule       = aws_cloudwatch_event_rule.macie_findings.name
  target_id  = "MacieToSQS"
  arn        = var.main_queue_arn
  depends_on = [aws_sqs_queue_policy.event_delivery]
}

resource "aws_iam_role" "queue_processor_role" {
  name = "${var.environment}-soar-queue-processor-role"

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

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-queue-processor-role"
      Environment = var.environment
    }
  )
}

resource "aws_iam_policy" "queue_processor_policy" {
  name = "${var.environment}-soar-queue-processor-policy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "sqs:ReceiveMessage",
          "sqs:DeleteMessage",
          "sqs:GetQueueAttributes"
        ]
        Resource = var.main_queue_arn
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.approvals.arn
      },
      {
        Effect   = "Allow"
        Action   = "ssm:GetParameter"
        Resource = "arn:aws:ssm:${data.aws_region.scope.name}:${data.aws_caller_identity.scope.account_id}:parameter/soar/slack/webhook_url"
      },
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:${data.aws_region.scope.name}:${data.aws_caller_identity.scope.account_id}:log-group:/aws/lambda/${var.environment}-soar-queue-processor:*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "queue_processor_policy_attach" {
  role       = aws_iam_role.queue_processor_role.name
  policy_arn = aws_iam_policy.queue_processor_policy.arn
}

resource "aws_iam_role_policy_attachment" "queue_processor_xray_access" {
  role       = aws_iam_role.queue_processor_role.name
  policy_arn = "arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess"
}


resource "aws_lambda_function" "queue_processor" {
  depends_on              = [aws_iam_role_policy_attachment.runtime_queue_processor_role]
  code_signing_config_arn = var.runtime.signing
  kms_key_arn             = var.runtime.key
  dead_letter_config {
    target_arn = var.runtime.dlq
  }
  vpc_config {
    subnet_ids         = var.runtime.subnets
    security_group_ids = [var.runtime.group]
  }
  reserved_concurrent_executions = var.lambda_reserved_concurrency

  filename         = "${path.root}/../../lambda_package.zip"
  function_name    = "${var.environment}-soar-queue-processor"
  role             = aws_iam_role.queue_processor_role.arn
  handler          = "src.queue_processor.lambda_handler"
  runtime          = "python3.12"
  source_code_hash = filebase64sha256("${path.root}/../../lambda_package.zip")
  memory_size      = 256
  timeout          = 300

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = {
      APPROVAL_STORE = "dynamodb"
      APPROVAL_TABLE = aws_dynamodb_table.approvals.name
      LOG_LEVEL      = "INFO"
    }
  }

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-queue-processor"
      Environment = var.environment
      Purpose     = "queue-processing"
    }
  )
}

# ==========================================
# SQS Lambda Event Source Mapping
# ==========================================
resource "aws_lambda_event_source_mapping" "sqs_to_lambda" {
  event_source_arn                   = var.main_queue_arn
  function_name                      = aws_lambda_function.queue_processor.arn
  batch_size                         = 10
  maximum_batching_window_in_seconds = 5
  function_response_types            = ["ReportBatchItemFailures"]

  depends_on = [aws_lambda_function.queue_processor, aws_iam_role_policy_attachment.queue_processor_policy_attach, aws_cloudwatch_log_group.queue_processor_logs]
}

# ==========================================
# CloudWatch Log Group
# ==========================================
resource "aws_cloudwatch_log_group" "queue_processor_logs" {
  name              = "/aws/lambda/${aws_lambda_function.queue_processor.function_name}"
  retention_in_days = 365
  kms_key_id        = var.runtime.key

  tags = merge(
    var.tags,
    {
      Name        = "${var.environment}-soar-queue-processor-logs"
      Environment = var.environment
    }
  )
}


data "aws_caller_identity" "scope" {}
data "aws_region" "scope" {}
