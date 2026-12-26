variable "environment" {
  description = "Environment name (dev, staging, prod)"
  type        = string
}

variable "main_queue_arn" {
  description = "ARN of the main SQS queue"
  type        = string
}

variable "tags" {
  description = "Common tags to apply to all resources"
  type        = map(string)
  default = {
    Project     = "SOAR"
    ManagedBy   = "terraform"
    Environment = "production"
  }
}

variable "main_queue_url" { type = string }

variable "lambda_reserved_concurrency" {
  description = "Reserved concurrency per Lambda. Explicit null uses the shared pool in low-quota labs."
  type        = number
  default     = 5
  validation {
    condition     = var.lambda_reserved_concurrency == null ? true : (var.lambda_reserved_concurrency >= 1 && floor(var.lambda_reserved_concurrency) == var.lambda_reserved_concurrency)
    error_message = "Supply a positive integer, or null to explicitly opt into shared concurrency."
  }
}
