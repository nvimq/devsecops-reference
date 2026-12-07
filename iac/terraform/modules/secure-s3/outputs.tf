output "bucket_id" {
  description = "Primary bucket name."
  value       = aws_s3_bucket.this.id
}

output "bucket_arn" {
  description = "Primary bucket ARN."
  value       = aws_s3_bucket.this.arn
}

output "log_bucket_id" {
  description = "Access-log bucket name."
  value       = aws_s3_bucket.logs.id
}

output "kms_key_arn" {
  description = "ARN of the CMK encrypting the buckets."
  value       = aws_kms_key.this.arn
}
