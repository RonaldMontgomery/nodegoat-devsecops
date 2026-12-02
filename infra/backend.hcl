# Partial backend configuration: terraform init -backend-config=backend.hcl
# The bucket is the evidence bucket created by main.tf (versioning, SSE, public access blocked).
bucket       = "nodegoat-evidence-5598ffe1498c45eb89c4219dea"
key          = "terraform/terraform.tfstate"
region       = "us-east-1"
encrypt      = true
use_lockfile = true
