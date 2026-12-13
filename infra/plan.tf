# Read-only role for the "Terraform plan + OPA evaluation" job in iac-policy.yml.
#
# Until 2026-12-13 that job never ran in this repository: it was skipped whenever the
# AWS_PLAN_ROLE_ARN variable was unset, and no plan role existed here (the Lab 7 plan role
# trusted any branch of another repository and was deleted in the Nov 30 account review).
# The OPA policies were therefore only unit-tested, never evaluated against the real plan
# (threat T12, case 12).
#
# Trust: only the GitHub "infra-plan" environment of this repository, matched by numeric
# owner and repository IDs; the environment allows the main branch only. Pull requests get
# no AWS credentials (midterm T1).
# Permissions: read what `terraform plan` refreshes for the resources in this directory,
# read the state object, and decrypt it through S3. No write action anywhere.
resource "aws_iam_role" "github_plan" {
  name                 = "nodegoat-github-plan"
  description          = "GitHub Actions infra-plan environment of nodegoat-devsecops (main only): read-only terraform plan"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = data.aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = var.github_plan_subject
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "github_plan" {
  #checkov:skip=CKV_AWS_355:Describe/Get/List actions for EC2, IAM, SSM, KMS and CloudWatch Logs reads have no useful resource-level scoping across every resource Terraform refreshes; all actions are read-only.
  #checkov:skip=CKV_AWS_356:Same read-only refresh actions as CKV_AWS_355. Parameter reads, S3 reads and kms:Decrypt (through S3 only) are scoped.
  name = "terraform-plan-read-only"
  role = aws_iam_role.github_plan.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "RefreshManagedResources"
        Effect = "Allow"
        Action = [
          "ec2:Describe*",
          "iam:GetRole",
          "iam:GetRolePolicy",
          "iam:ListRolePolicies",
          "iam:ListAttachedRolePolicies",
          "iam:GetInstanceProfile",
          "iam:ListInstanceProfilesForRole",
          "iam:GetOpenIDConnectProvider",
          "iam:ListOpenIDConnectProviders",
          "iam:GetPolicy",
          "iam:GetPolicyVersion",
          "ssm:DescribeDocument",
          "ssm:DescribeDocumentPermission",
          "ssm:GetDocument",
          "ssm:DescribeParameters",
          "ssm:ListTagsForResource",
          "ssm:DescribeAssociation",
          "ssm:ListAssociations",
          "kms:DescribeKey",
          "kms:GetKeyPolicy",
          "kms:GetKeyRotationStatus",
          "kms:ListResourceTags",
          "kms:ListAliases",
          "logs:DescribeLogGroups",
          "logs:ListTagsForResource",
          "logs:ListTagsLogGroup",
        ]
        Resource = "*"
      },
      {
        Sid    = "ReadOnlyTheTwoParametersInThisConfiguration"
        Effect = "Allow"
        Action = ["ssm:GetParameter", "ssm:GetParameters"]
        Resource = [
          aws_ssm_parameter.cloudwatch_agent.arn,
          "arn:aws:ssm:${var.aws_region}::parameter${data.aws_ssm_parameter.ubuntu_ami.name}",
        ]
      },
      {
        Sid      = "ReadStateAndEvidenceBucket"
        Effect   = "Allow"
        Action   = ["s3:Get*", "s3:List*"]
        Resource = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]
      },
      {
        Sid      = "DecryptStateThroughS3"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.${var.aws_region}.amazonaws.com" }
        }
      },
    ]
  })
}
