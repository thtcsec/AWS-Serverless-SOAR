variable "runtime" {
  type = object({
    key     = string
    dlq     = string
    signing = string
    policy  = string
    group   = string
    subnets = list(string)
  })
}

resource "aws_iam_role_policy_attachment" "runtime_slack_integration_role" {
  role       = aws_iam_role.slack_integration_role.name
  policy_arn = var.runtime.policy
}

resource "aws_iam_role_policy_attachment" "runtime_jira_integration_role" {
  role       = aws_iam_role.jira_integration_role.name
  policy_arn = var.runtime.policy
}

resource "aws_iam_role_policy_attachment" "runtime_siem_integration_role" {
  role       = aws_iam_role.siem_integration_role.name
  policy_arn = var.runtime.policy
}
