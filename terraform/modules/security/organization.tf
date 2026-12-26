variable "manage_guardduty_organization" {
  description = "Enable automatic coverage of new members only in a delegated administrator account"
  type        = bool
  default     = false
}

resource "aws_guardduty_organization_configuration" "new_members" {
  count                            = var.manage_guardduty_organization ? 1 : 0
  detector_id                      = aws_guardduty_detector.central_detector.id
  auto_enable_organization_members = "NEW"
}
