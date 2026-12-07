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
  region = var.region

  # No apply is ever intended from this reference repo. These settings let
  # `terraform validate`/plan run without live credentials.
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true

  default_tags {
    tags = {
      project   = "devsecops-reference"
      managedBy = "terraform"
    }
  }
}
