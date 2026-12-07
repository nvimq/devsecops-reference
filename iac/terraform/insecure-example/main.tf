# ⚠️  DELIBERATELY INSECURE — DO NOT DEPLOY.
# This file exists so tfsec / checkov / trivy config demonstrably FLAG the
# anti-patterns that the secure module remediates. The CI/Makefile asserts that
# scanning this directory produces findings (see scripts/scan-iac.sh).
#
# Before/after remediation map -> ../secure + ../modules/secure-s3.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region                      = "eu-central-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

# BAD: public, unencrypted, unversioned bucket, no logging, ACL public-read.
resource "aws_s3_bucket" "bad" {
  bucket = "devsecops-ref-insecure-demo"
}

resource "aws_s3_bucket_public_access_block" "bad" {
  bucket                  = aws_s3_bucket.bad.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_acl" "bad" {
  bucket = aws_s3_bucket.bad.id
  acl    = "public-read"
}

# BAD: wide-open security group (world ingress on all ports).
resource "aws_security_group" "bad" {
  name   = "insecure-demo"
  vpc_id = "vpc-0123456789abcdef0"

  ingress {
    description = "world to everything"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# BAD: admin wildcard IAM policy.
resource "aws_iam_policy" "bad" {
  name = "insecure-admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

# BAD: unencrypted KMS-less, no rotation key.
resource "aws_kms_key" "bad" {
  description         = "no rotation"
  enable_key_rotation = false
}
