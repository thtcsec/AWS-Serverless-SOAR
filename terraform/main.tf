data "aws_caller_identity" "current" {}

# ==========================================
# 1. NETWORKING (VPC, Subnet, SG)
# ==========================================
resource "aws_vpc" "soar_vpc" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true

  tags = {
    Name = "soar-vpc"
  }
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.soar_vpc.id

  tags = {
    Name = "soar-igw"
  }
}

resource "aws_subnet" "public_subnet" {
  vpc_id                  = aws_vpc.soar_vpc.id
  cidr_block              = var.public_subnet_cidr
  map_public_ip_on_launch = false

  tags = {
    Name = "soar-public-subnet"
  }
}

resource "aws_route_table" "public_rt" {
  vpc_id = aws_vpc.soar_vpc.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }

  tags = {
    Name = "soar-public-rt"
  }
}

resource "aws_route_table_association" "public_rta" {
  subnet_id      = aws_subnet.public_subnet.id
  route_table_id = aws_route_table.public_rt.id
}

# Keep the existing lab security group address. Revoke unmanaged ingress.
resource "aws_security_group" "vulnerable_sg" {
  name        = "vulnerable-sg-for-testing"
  description = "Intentionally permissive SG for testing GuardDuty"
  vpc_id      = aws_vpc.soar_vpc.id

  ingress = []

  egress {
    description = "HTTPS to service endpoints"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "soar-vulnerable-sg"
  }
}

# Isolation SG: Used by SOAR Lambda to immediately cut off network
resource "aws_security_group" "isolation_sg" {
  name        = "soar-isolation-sg"
  description = "Zero ingress/egress. Applied purely by Incident Response Lambda."
  vpc_id      = aws_vpc.soar_vpc.id

  ingress = []
  egress  = []

  tags = {
    Name = "soar-isolation-sg"
  }
}

# ==========================================
# 2. COMPUTE (Target EC2)
# ==========================================
data "aws_ami" "amazon_linux_2" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["amzn2-ami-hvm-*-x86_64-gp2"]
  }
}

resource "aws_instance" "target_ec2" {
  ami                         = data.aws_ami.amazon_linux_2.id
  instance_type               = "t3.micro"
  ebs_optimized               = true
  monitoring                  = true
  iam_instance_profile        = aws_iam_instance_profile.target.name
  subnet_id                   = aws_subnet.public_subnet.id
  vpc_security_group_ids      = [aws_security_group.vulnerable_sg.id]
  associate_public_ip_address = false
  root_block_device {
    encrypted = true
  }

  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  tags = {
    Name = "SOAR-Target-Instance"
  }
}

# ==========================================
# 3. SECURITY (GuardDuty)
# ==========================================
resource "aws_guardduty_detector" "detector" {
  enable = true
}

# ==========================================
# 4. NOTIFICATION (SNS)
# ==========================================
resource "aws_sns_topic" "soar_alerts" {
  name              = "soar-security-alerts"
  kms_master_key_id = module.runtime.settings.key
}

resource "aws_sns_topic_subscription" "email_sub" {
  topic_arn = aws_sns_topic.soar_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ==========================================
# 5. AUTOMATION (Lambda & EventBridge)
# ==========================================

# ZIP built by scripts/build_lambda_package.ps1 (src/ + pip deps)
locals {
  lambda_package_path = "${path.module}/lambda_package.zip"
  lambda_package_hash = filebase64sha256(local.lambda_package_path)
}

resource "aws_lambda_function" "soar_responder" {
  depends_on = [
    aws_iam_role_policy_attachment.runtime_lambda_exec_role,
    aws_iam_role_policy_attachment.attach_approval_store,
    aws_iam_role_policy_attachment.attach_soar_policy,
    aws_iam_role_policy_attachment.lambda_xray_access,
  ]
  code_signing_config_arn = module.runtime.settings.signing
  kms_key_arn             = module.runtime.settings.key
  dead_letter_config {
    target_arn = module.runtime.settings.dlq
  }
  vpc_config {
    subnet_ids         = module.runtime.settings.subnets
    security_group_ids = [aws_security_group.responders.id]
  }

  filename                       = local.lambda_package_path
  function_name                  = "soar-incident-responder"
  role                           = aws_iam_role.lambda_exec_role.arn
  handler                        = "src.handlers.lambda_handler"
  runtime                        = "python3.12"
  source_code_hash               = local.lambda_package_hash
  memory_size                    = var.lambda_memory_size
  timeout                        = var.lambda_timeout
  reserved_concurrent_executions = var.lambda_reserved_concurrency

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = merge(local.approval_env, {
      ISOLATION_SG_ID = aws_security_group.isolation_sg.id
      SNS_TOPIC_ARN   = aws_sns_topic.soar_alerts.arn
      LAB_MOCK_INTEL  = var.lab_mock_intel ? "true" : "false"
    })
  }

  tags = {
    Name = "SOAR-Respondent-Lambda"
  }
}

# EventBridge Rule to capture GuardDuty Findings
resource "aws_cloudwatch_event_rule" "guardduty_finding" {
  name        = "capture-guardduty-findings"
  description = "Capture specific EC2 GuardDuty findings to trigger SOAR"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      # You can filter specific findings. We'll capture everything related to an Instance
      resource = {
        resourceType = ["Instance"]
      }
    }
  })
}

# Point EventBridge Rule to Lambda
resource "aws_cloudwatch_event_target" "trigger_lambda" {
  rule      = aws_cloudwatch_event_rule.guardduty_finding.name
  target_id = "TriggerSOARLambda"
  arn       = aws_lambda_function.soar_responder.arn
}

# Grant EventBridge permission to invoke the Lambda Function
resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.soar_responder.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty_finding.arn
}

# ==========================================
# 6. AUTOMATION: IAM COMPROMISE (Lambda & EventBridge)
# ==========================================

resource "aws_lambda_function" "iam_soar_responder" {
  depends_on = [
    aws_iam_role_policy_attachment.runtime_lambda_exec_role,
    aws_iam_role_policy_attachment.attach_approval_store,
    aws_iam_role_policy_attachment.attach_soar_policy,
    aws_iam_role_policy_attachment.lambda_xray_access,
  ]
  code_signing_config_arn = module.runtime.settings.signing
  kms_key_arn             = module.runtime.settings.key
  dead_letter_config {
    target_arn = module.runtime.settings.dlq
  }
  vpc_config {
    subnet_ids         = module.runtime.settings.subnets
    security_group_ids = [aws_security_group.responders.id]
  }

  filename                       = local.lambda_package_path
  function_name                  = "iam-soar-incident-responder"
  role                           = aws_iam_role.lambda_exec_role.arn
  handler                        = "src.handlers.lambda_handler"
  runtime                        = "python3.12"
  source_code_hash               = local.lambda_package_hash
  memory_size                    = var.lambda_memory_size
  timeout                        = var.lambda_timeout
  reserved_concurrent_executions = var.lambda_reserved_concurrency

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = merge(local.approval_env, {
      SNS_TOPIC_ARN  = aws_sns_topic.soar_alerts.arn
      LAB_MOCK_INTEL = var.lab_mock_intel ? "true" : "false"
    })
  }

  tags = {
    Name = "IAM-SOAR-Respondent-Lambda"
  }
}

resource "aws_cloudwatch_event_rule" "iam_finding" {
  name        = "capture-iam-findings"
  description = "Capture IAM updates to trigger SOAR"

  event_pattern = jsonencode({
    source = ["aws.iam"]
  })
}

resource "aws_cloudwatch_event_target" "trigger_iam_lambda" {
  rule      = aws_cloudwatch_event_rule.iam_finding.name
  target_id = "TriggerIAMSOARLambda"
  arn       = aws_lambda_function.iam_soar_responder.arn
}

resource "aws_lambda_permission" "allow_eventbridge_iam" {
  statement_id  = "AllowExecutionFromEventBridgeIAM"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.iam_soar_responder.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.iam_finding.arn
}

# ==========================================
# 7. AUTOMATION: S3 EXFILTRATION (Lambda & EventBridge)
# ==========================================

resource "aws_lambda_function" "s3_soar_responder" {
  depends_on = [
    aws_iam_role_policy_attachment.runtime_lambda_exec_role,
    aws_iam_role_policy_attachment.attach_approval_store,
    aws_iam_role_policy_attachment.attach_soar_policy,
    aws_iam_role_policy_attachment.lambda_xray_access,
  ]
  code_signing_config_arn = module.runtime.settings.signing
  kms_key_arn             = module.runtime.settings.key
  dead_letter_config {
    target_arn = module.runtime.settings.dlq
  }
  vpc_config {
    subnet_ids         = module.runtime.settings.subnets
    security_group_ids = [aws_security_group.responders.id]
  }

  filename                       = local.lambda_package_path
  function_name                  = "s3-soar-incident-responder"
  role                           = aws_iam_role.lambda_exec_role.arn
  handler                        = "src.handlers.lambda_handler"
  runtime                        = "python3.12"
  source_code_hash               = local.lambda_package_hash
  memory_size                    = var.lambda_memory_size
  timeout                        = var.lambda_timeout
  reserved_concurrent_executions = var.lambda_reserved_concurrency

  tracing_config {
    mode = "Active"
  }

  environment {
    variables = merge(local.approval_env, {
      SNS_TOPIC_ARN  = aws_sns_topic.soar_alerts.arn
      LAB_MOCK_INTEL = var.lab_mock_intel ? "true" : "false"
    })
  }

  tags = {
    Name = "S3-SOAR-Respondent-Lambda"
  }
}

resource "aws_cloudwatch_event_rule" "s3_finding" {
  name        = "capture-s3-findings"
  description = "Capture S3 read events for exfiltration SOAR"

  event_pattern = jsonencode({
    source = ["aws.s3"]
    detail = {
      eventName = ["GetObject", "ListObjects", "DownloadFile"]
    }
  })
}

resource "aws_cloudwatch_event_target" "trigger_s3_lambda" {
  rule      = aws_cloudwatch_event_rule.s3_finding.name
  target_id = "TriggerS3SOARLambda"
  arn       = aws_lambda_function.s3_soar_responder.arn
}

resource "aws_lambda_permission" "allow_eventbridge_s3" {
  statement_id  = "AllowExecutionFromEventBridgeS3"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.s3_soar_responder.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.s3_finding.arn
}

# Adopt the VPC default group and revoke all rules, including default egress.
resource "aws_default_security_group" "quarantine" {
  vpc_id  = aws_vpc.soar_vpc.id
  ingress = []
  egress  = []
}
