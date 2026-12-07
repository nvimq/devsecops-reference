data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  bucket_name = "${var.name_prefix}-data-${data.aws_caller_identity.current.account_id}"
  log_bucket  = "${var.name_prefix}-logs-${data.aws_caller_identity.current.account_id}"
}

########################################
# Locked-down S3 (reusable module)
########################################

module "data_bucket" {
  source = "../modules/secure-s3"

  bucket_name     = local.bucket_name
  log_bucket_name = local.log_bucket

  tags = {
    dataClass = "pci-scoped"
    owner     = "platform-security"
  }
}

########################################
# VPC + private subnet + flow logs
########################################

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${var.name_prefix}-vpc" }
}

# Lock the default security group down to zero rules (checkov CKV_AWS_382).
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "${var.name_prefix}-default-locked" }
}

resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.this.id
  cidr_block              = var.private_subnet_cidr
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.name_prefix}-private" }
}

# ---- VPC flow logs -> encrypted CloudWatch log group ----
resource "aws_kms_key" "logs" {
  description             = "CMK for VPC flow log group"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.logs_kms.json
}

data "aws_iam_policy_document" "logs_kms" {
  # In a KMS *key policy*, resource "*" means "this key" (AWS requires this
  # syntax) and the root statement is the AWS-recommended default that keeps the
  # key manageable. Checkov evaluates it as a generic IAM document and cannot see
  # that scope, so these three are suppressed with justification.
  # checkov:skip=CKV_AWS_111:KMS key-policy root statement; "*" = this key only
  # checkov:skip=CKV_AWS_356:KMS key-policy resource "*" is scoped to the key itself
  # checkov:skip=CKV_AWS_109:KMS key-policy root admin is the AWS default pattern
  statement {
    sid       = "EnableRoot"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
  statement {
    sid    = "AllowCloudWatchLogs"
    effect = "Allow"
    actions = [
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:DescribeKey",
    ]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${data.aws_region.current.region}.amazonaws.com"]
    }
  }
}

resource "aws_cloudwatch_log_group" "flow" {
  name              = "/vpc/flow/${var.name_prefix}"
  retention_in_days = 365 # checkov CKV_AWS_338
  kms_key_id        = aws_kms_key.logs.arn
}

data "aws_iam_policy_document" "flow_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "flow" {
  name               = "${var.name_prefix}-flow-logs"
  assume_role_policy = data.aws_iam_policy_document.flow_assume.json
}

data "aws_iam_policy_document" "flow_perms" {
  statement {
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogStreams",
    ]
    # CloudWatch log streams can only be scoped to the log-group ARN with a
    # trailing :* — this IS least privilege.
    # tfsec:ignore:aws-iam-no-policy-wildcards
    resources = ["${aws_cloudwatch_log_group.flow.arn}:*"]
  }
}

resource "aws_iam_role_policy" "flow" {
  name   = "${var.name_prefix}-flow-logs"
  role   = aws_iam_role.flow.id
  policy = data.aws_iam_policy_document.flow_perms.json
}

resource "aws_flow_log" "this" {
  log_destination = aws_cloudwatch_log_group.flow.arn
  iam_role_arn    = aws_iam_role.flow.arn
  traffic_type    = "ALL"
  vpc_id          = aws_vpc.this.id
}

########################################
# Least-privilege security group
########################################

resource "aws_security_group" "app" {
  # checkov:skip=CKV2_AWS_5:SG is attached to workloads at deploy time (ENI/Service); this root defines the reusable SG + its least-priv rules.
  name        = "${var.name_prefix}-app"
  description = "App SG: inbound 443 from internal CIDR only, egress 443 only."
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${var.name_prefix}-app" }
}

resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = aws_security_group.app.id
  description       = "HTTPS from internal network only"
  cidr_ipv4         = var.app_ingress_cidr
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "https_out" {
  security_group_id = aws_security_group.app.id
  description       = "HTTPS egress to VPC endpoints / internal services only"
  cidr_ipv4         = var.vpc_cidr
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

########################################
# Least-privilege IAM role for the app
########################################

data "aws_iam_policy_document" "app_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app" {
  name                 = "${var.name_prefix}-app"
  assume_role_policy   = data.aws_iam_policy_document.app_assume.json
  permissions_boundary = aws_iam_policy.boundary.arn
}

# Permissions boundary caps what the role can ever do.
resource "aws_iam_policy" "boundary" {
  name   = "${var.name_prefix}-boundary"
  policy = data.aws_iam_policy_document.boundary.json
}

data "aws_iam_policy_document" "boundary" {
  statement {
    sid    = "AllowScopedS3AndKms"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:ListBucket",
      "kms:Decrypt",
      "kms:GenerateDataKey",
    ]
    # object-level S3 actions require the "<bucket-arn>/*" object suffix; scope
    # is one bucket + its CMK only.
    # tfsec:ignore:aws-iam-no-policy-wildcards
    resources = [
      module.data_bucket.bucket_arn,
      "${module.data_bucket.bucket_arn}/*",
      module.data_bucket.kms_key_arn,
    ]
  }
}

# Least-privilege: only read/write the module's bucket under its CMK.
data "aws_iam_policy_document" "app" {
  statement {
    sid     = "ReadWriteDataObjects"
    effect  = "Allow"
    actions = ["s3:GetObject", "s3:PutObject"]
    # tfsec:ignore:aws-iam-no-policy-wildcards object-level actions need the /* suffix.
    resources = ["${module.data_bucket.bucket_arn}/*"]
  }
  statement {
    sid       = "ListDataBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [module.data_bucket.bucket_arn]
  }
  statement {
    sid       = "UseBucketCmk"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [module.data_bucket.kms_key_arn]
  }
}

resource "aws_iam_role_policy" "app" {
  name   = "${var.name_prefix}-app-s3"
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.app.json
}
