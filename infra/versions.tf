terraform {
  required_version = ">= 1.10.0"

  # State in the versioned, encrypted, non-public evidence bucket, with S3-native
  # locking (no DynamoDB table). Settings in backend.hcl:
  #   terraform init -backend-config=backend.hcl
  # On pull requests CI runs `terraform init -backend=false` and never reads state. The
  # plan job on main reads it with the read-only nodegoat-github-plan role (plan.tf).
  backend "s3" {}

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}
