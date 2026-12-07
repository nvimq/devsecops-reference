variable "bucket_name" {
  description = "Globally-unique S3 bucket name."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9.-]{3,63}$", var.bucket_name))
    error_message = "bucket_name must be 3-63 chars, lowercase letters, numbers, dots and hyphens."
  }
}

variable "log_bucket_name" {
  description = "Name of the companion S3 access-log bucket."
  type        = string
}

variable "replica_bucket_arn" {
  description = "ARN of a pre-existing destination bucket for cross-region replication (least-priv CRR). Set to enable CKV_AWS_144 compliance."
  type        = string
  default     = null
}

variable "replication_role_arn" {
  description = "IAM role ARN assumed by S3 for replication. Required when replica_bucket_arn is set."
  type        = string
  default     = null
}

variable "noncurrent_version_expiration_days" {
  description = "Days after which noncurrent object versions are expired."
  type        = number
  default     = 90
}

variable "tags" {
  description = "Tags applied to all resources."
  type        = map(string)
  default     = {}
}
