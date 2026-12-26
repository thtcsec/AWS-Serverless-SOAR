variable "audit_destinations" {
  description = "Existing access log bucket and versioned cross-region replica, KMS key and S3 replication role"
  type = object({
    access_bucket        = string
    replica_bucket_arn   = string
    replica_key_arn      = string
    replication_role_arn = string
  })
  nullable = false
}
variable "manage_guardduty_organization" {
  description = "Enable automatic coverage of new members only in a delegated administrator account"
  type        = bool
  default     = false
}
