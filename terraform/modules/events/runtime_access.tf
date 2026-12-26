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

resource "aws_iam_role_policy_attachment" "runtime_queue_processor_role" {
  role       = aws_iam_role.queue_processor_role.name
  policy_arn = var.runtime.policy
}
