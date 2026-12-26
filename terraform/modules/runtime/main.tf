# Shared controls for the root lab and enterprise stacks.
variable "prefix" { type = string }
variable "signing_profile_version_arn" { type = string }
variable "subnet_ids" { type = list(string) }
variable "security_group_id" { type = string }

data "aws_caller_identity" "account" {}
data "aws_region" "region" {}
locals {
  account = data.aws_caller_identity.account.account_id
  region  = data.aws_region.region.name
}

resource "aws_kms_key" "runtime" {
  description             = "${var.prefix} runtime encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DelegateToAccountIAM"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.account}:root" }
      Action    = "kms:*"
      Resource  = "*"
      }, {
      Sid       = "RegionalLogGroups"
      Effect    = "Allow"
      Principal = { Service = "logs.${local.region}.amazonaws.com" }
      Action    = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
      Resource  = "*"
      Condition = {
        ArnLike = { "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${local.region}:${local.account}:log-group:*" }
      }
    }]
  })
}

resource "aws_lambda_code_signing_config" "trusted" {
  allowed_publishers {
    signing_profile_version_arns = [var.signing_profile_version_arn]
  }
  policies {
    untrusted_artifact_on_deployment = "Enforce"
  }
}

resource "aws_sqs_queue" "async_failures" {
  name                      = "${var.prefix}-lambda-failures"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_iam_policy" "runtime" {
  name = "${var.prefix}-lambda-runtime"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["sqs:SendMessage"]
      Resource = aws_sqs_queue.async_failures.arn
      }, {
      Effect   = "Allow"
      Action   = ["kms:Decrypt", "kms:GenerateDataKey"]
      Resource = aws_kms_key.runtime.arn
      Condition = {
        StringEquals = { "kms:ViaService" = [for service in ["sns", "dynamodb", "lambda", "ssm"] : "${service}.${local.region}.amazonaws.com"] }
      }
      }, {
      # Lambda manages ENIs with the execution role. Never grant these actions to function code.
      Effect    = "Allow"
      Action    = ["ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses"]
      Resource  = [for kind in ["subnet", "network-interface", "security-group"] : "arn:aws:ec2:${local.region}:${local.account}:${kind}/*"]
      Condition = { Null = { "lambda:SourceFunctionArn" = "true" } }
      }, {
      Effect    = "Allow"
      Action    = ["ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets"]
      Resource  = "*"
      Condition = { StringEquals = { "aws:RequestedRegion" = local.region } }
    }]
  })
}

output "settings" {
  value = {
    key     = aws_kms_key.runtime.arn
    dlq     = aws_sqs_queue.async_failures.arn
    signing = aws_lambda_code_signing_config.trusted.arn
    policy  = aws_iam_policy.runtime.arn
    subnets = var.subnet_ids
    group   = var.security_group_id
  }
}
