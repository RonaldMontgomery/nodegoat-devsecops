# Runtime monitoring for the NodeGoat host (threat T7, requirement SR-10).
#
# - Falco (modern eBPF) watches syscalls on the host and in every container.
#   Installed and kept configured by the nodegoat-falco-setup document, which an
#   SSM association runs on creation and every 30 minutes.
# - The CloudWatch agent (installed from AWS's SSM Distributor package) ships
#   Falco's JSON events to the /nodegoat/falco log group.
# - scripts/deploy-host.sh refuses to deploy while Falco is not running.

locals {
  falco_log_group_name = "/nodegoat/falco"
}

# Customer-managed key for the Falco log group, usable by CloudWatch Logs only for
# that log group (encryption-context condition).
resource "aws_kms_key" "logs" {
  description             = "NodeGoat Falco log group"
  enable_key_rotation     = true
  deletion_window_in_days = 7

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "CloudWatchLogsForTheFalcoLogGroupOnly"
        Effect    = "Allow"
        Principal = { Service = "logs.${var.aws_region}.amazonaws.com" }
        Action    = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
        Resource  = "*"
        Condition = {
          ArnEquals = {
            "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:${local.falco_log_group_name}"
          }
        }
      },
    ]
  })
}

resource "aws_kms_alias" "logs" {
  name          = "alias/nodegoat-falco-logs"
  target_key_id = aws_kms_key.logs.key_id
}

resource "aws_cloudwatch_log_group" "falco" {
  #checkov:skip=CKV_AWS_338:30 days covers the course and grading period; one-year retention would only add cost.
  name              = local.falco_log_group_name
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

resource "aws_iam_role_policy" "app_host_logs" {
  name = "write-falco-logs"
  role = aws_iam_role.app_host.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "WriteOnlyTheFalcoLogGroup"
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
      Resource = [aws_cloudwatch_log_group.falco.arn, "${aws_cloudwatch_log_group.falco.arn}:*"]
    }]
  })
}

# CloudWatch agent configuration, read by AmazonCloudWatch-ManageAgent.
resource "aws_ssm_parameter" "cloudwatch_agent" {
  #checkov:skip=CKV2_AWS_34:Agent configuration only (file path and log group name); it contains no secret.
  name = "AmazonCloudWatch-nodegoat"
  type = "String"

  value = jsonencode({
    agent = {
      run_as_user = "root"
    }
    logs = {
      logs_collected = {
        files = {
          collect_list = [{
            file_path       = "/var/log/falco/events.json"
            log_group_name  = aws_cloudwatch_log_group.falco.name
            log_stream_name = "{instance_id}/falco"
          }]
        }
      }
    }
  })
}

resource "aws_ssm_document" "falco_setup" {
  name            = "nodegoat-falco-setup"
  document_type   = "Command"
  document_format = "JSON"

  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Install and configure Falco (modern eBPF) with the NodeGoat rules; idempotent."
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "falco"
      inputs = {
        timeoutSeconds = "900"
        runCommand = [
          "set -eu",
          "install -d -m 0755 /opt/nodegoat/falco",
          "echo '${base64encode(file("${path.module}/../monitoring/falco/nodegoat.yaml"))}' | base64 -d > /opt/nodegoat/falco/nodegoat.yaml",
          "echo '${base64encode(file("${path.module}/../monitoring/falco/nodegoat_rules.yaml"))}' | base64 -d > /opt/nodegoat/falco/nodegoat_rules.yaml",
          "echo '${base64encode(file("${path.module}/../scripts/host-falco.sh"))}' | base64 -d > /opt/nodegoat/falco/host-falco.sh",
          "bash /opt/nodegoat/falco/host-falco.sh",
        ]
      }
    }]
  })
}

# Installs the CloudWatch agent from AWS's signed SSM Distributor package.
resource "aws_ssm_association" "cloudwatch_agent_install" {
  association_name                 = "nodegoat-cloudwatch-agent-install"
  name                             = "AWS-ConfigureAWSPackage"
  wait_for_success_timeout_seconds = 600

  parameters = {
    action = "Install"
    name   = "AmazonCloudWatchAgent"
  }

  targets {
    key    = "InstanceIds"
    values = [aws_instance.app.id]
  }
}

resource "aws_ssm_association" "cloudwatch_agent_configure" {
  association_name                 = "nodegoat-cloudwatch-agent-configure"
  name                             = "AmazonCloudWatch-ManageAgent"
  wait_for_success_timeout_seconds = 300

  parameters = {
    action                        = "configure"
    mode                          = "ec2"
    optionalConfigurationSource   = "ssm"
    optionalConfigurationLocation = aws_ssm_parameter.cloudwatch_agent.name
    optionalRestart               = "yes"
  }

  targets {
    key    = "InstanceIds"
    values = [aws_instance.app.id]
  }

  depends_on = [aws_ssm_association.cloudwatch_agent_install, aws_iam_role_policy.app_host_logs]
}

resource "aws_ssm_association" "falco" {
  association_name                 = "nodegoat-falco"
  name                             = aws_ssm_document.falco_setup.name
  schedule_expression              = "rate(30 minutes)"
  wait_for_success_timeout_seconds = 900

  targets {
    key    = "InstanceIds"
    values = [aws_instance.app.id]
  }

  depends_on = [aws_ssm_association.cloudwatch_agent_configure]
}
