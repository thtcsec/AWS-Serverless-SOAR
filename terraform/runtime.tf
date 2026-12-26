variable "signing_profile_version_arn" {
  description = "Trusted AWS Signer Lambda profile version ARN"
  type        = string
  nullable    = false
}
module "runtime" {
  source                      = "./modules/runtime"
  prefix                      = "soar-lab"
  signing_profile_version_arn = var.signing_profile_version_arn
  subnet_ids                  = [aws_subnet.responders.id]
  security_group_id           = aws_security_group.responders.id
}
