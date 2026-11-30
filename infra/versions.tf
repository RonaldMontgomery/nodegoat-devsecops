terraform {
  required_version = ">= 1.10.0"

  # State in the versioned, encrypted, non-public evidence bucket, with S3-native
  # locking (no DynamoDB table). Settings in backend.hcl:
  #   terraform init -backend-config=backend.hcl
  # CI runs `terraform init -backend=false` and never reads state.
  backend "s3" {}

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}
