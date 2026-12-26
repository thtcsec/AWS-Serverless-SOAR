# Durable pending-approval records for REQUIRE_APPROVAL (survives Lambda cold starts).

resource "aws_dynamodb_table" "approvals" {
  name         = "${var.environment}-soar-pending-approvals"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "incident_id"

  attribute {
    name = "incident_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    kms_key_arn = var.runtime.key
    enabled     = true
  }

  tags = {
    Name = "SOAR-Pending-Approvals"
  }
}
