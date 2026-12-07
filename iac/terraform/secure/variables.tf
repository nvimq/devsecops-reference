variable "region" {
  description = "AWS region."
  type        = string
  default     = "eu-central-1"
}

variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "devsecops-ref"
}

variable "vpc_cidr" {
  description = "CIDR block for the VPC."
  type        = string
  default     = "10.42.0.0/16"
}

variable "private_subnet_cidr" {
  description = "CIDR block for the single private subnet."
  type        = string
  default     = "10.42.1.0/24"
}

variable "app_ingress_cidr" {
  description = "CIDR allowed to reach the app on 443 (internal only; never 0.0.0.0/0)."
  type        = string
  default     = "10.42.0.0/16"
}
