variable "signing_profile_version_arn" {
  description = "Trusted AWS Signer Lambda profile version ARN"
  type        = string
  nullable    = false
}
module "runtime" {
  source                      = "../../modules/runtime"
  prefix                      = "${var.environment}-soar"
  signing_profile_version_arn = var.signing_profile_version_arn
  subnet_ids                  = module.network.private_subnet_ids
  security_group_id           = module.soar.worker_security_group_id
}
