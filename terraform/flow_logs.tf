resource "aws_flow_log" "vpc_flow_log" {
  depends_on           = [aws_iam_role_policy.vpc_flow_log_policy]
  vpc_id               = aws_vpc.soar_vpc.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow_logs.arn
  iam_role_arn         = aws_iam_role.vpc_flow_log_role.arn

  tags = {
    Name        = "lab-soar-vpc-flow-log"
    Environment = "lab"
    Purpose     = "network-monitoring"
  }
}

resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/aws/vpc-flow-logs/lab-soar"
  retention_in_days = 365
  kms_key_id        = module.runtime.settings.key

  tags = {
    Name        = "lab-soar-vpc-flow-logs"
    Environment = "lab"
  }
}

data "aws_region" "current" {}
data "aws_partition" "current" {}

resource "aws_iam_role" "vpc_flow_log_role" {
  name = "lab-soar-vpc-flow-log-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action = "sts:AssumeRole"
      Effect = "Allow"
      Principal = {
        Service = "vpc-flow-logs.amazonaws.com"
      }
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        ArnLike = {
          "aws:SourceArn" = "arn:${data.aws_partition.current.partition}:ec2:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:vpc-flow-log/*"
        }
      }
    }]
  })

  tags = { Name = "lab-soar-flow-log-role" }
}

resource "aws_iam_role_policy" "vpc_flow_log_policy" {
  name = "lab-soar-vpc-flow-log-policy"
  role = aws_iam_role.vpc_flow_log_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.vpc_flow_logs.arn}:log-stream:*"
      }, {
      Effect   = "Allow"
      Action   = "logs:DescribeLogStreams"
      Resource = aws_cloudwatch_log_group.vpc_flow_logs.arn
      }, {
      # Group discovery is regional. Terraform creates the destination group.
      Effect   = "Allow"
      Action   = "logs:DescribeLogGroups"
      Resource = "*"
      Condition = {
        StringEquals = { "aws:RequestedRegion" = data.aws_region.current.name }
      }
    }]
  })
}
