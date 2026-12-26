
resource "aws_iam_role_policy_attachment" "runtime_lambda_exec_role" {
  role       = aws_iam_role.lambda_exec_role.name
  policy_arn = module.runtime.settings.policy
}
