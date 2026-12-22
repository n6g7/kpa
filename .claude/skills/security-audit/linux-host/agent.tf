# The IAM user the audit agent works as. It can see the box, start, stop and
# reboot it, read its console, and open an SSH session to it through Session
# Manager, and nothing else: no shell through Session Manager (only the SSH
# document is allowed, so the box's SSH key is needed too), no Run Command, no
# change to the instance, its network or IAM, and nothing in another region.
#
# Its access key is in the state, and in .agent/: neither leaves this machine.

locals {
  instance_arn = aws_instance.audit.arn
  partition    = data.aws_partition.current.partition
  account_id   = data.aws_caller_identity.current.account_id
}

resource "aws_iam_user" "agent" {
  name = "${var.name}-agent"
  path = "/${var.name}/"

  force_destroy = true
}

resource "aws_iam_access_key" "agent" {
  user = aws_iam_user.agent.name
}

data "aws_iam_policy_document" "agent" {
  statement {
    sid = "SeeTheBox"
    actions = [
      "ec2:DescribeInstances",
      "ec2:DescribeInstanceStatus",
      "ssm:DescribeInstanceInformation",
      "ssm:DescribeSessions",
    ]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [var.region]
    }
  }

  statement {
    sid = "PowerAndConsole"
    actions = [
      "ec2:StartInstances",
      "ec2:StopInstances",
      "ec2:RebootInstances",
      "ec2:GetConsoleOutput",
      "ec2:GetConsoleScreenshot",
    ]
    resources = [local.instance_arn]
  }

  statement {
    sid     = "SshThroughSessionManager"
    actions = ["ssm:StartSession"]
    resources = [
      local.instance_arn,
      "arn:${local.partition}:ssm:${var.region}::document/AWS-StartSSHSession",
    ]

    # Without this, a session may also use the default shell document, which
    # needs no SSH key.
    condition {
      test     = "BoolIfExists"
      variable = "ssm:SessionDocumentAccessCheck"
      values   = ["true"]
    }
  }

  statement {
    sid = "OwnSessions"
    actions = [
      "ssm:TerminateSession",
      "ssm:ResumeSession",
    ]
    resources = ["arn:${local.partition}:ssm:${var.region}:${local.account_id}:session/$${aws:username}-*"]
  }

  dynamic "statement" {
    for_each = length(var.agent_allowed_cidrs) > 0 ? [1] : []

    content {
      sid       = "OnlyFromAllowedNetworks"
      effect    = "Deny"
      actions   = ["*"]
      resources = ["*"]

      condition {
        test     = "NotIpAddress"
        variable = "aws:SourceIp"
        values   = var.agent_allowed_cidrs
      }

      condition {
        test     = "Bool"
        variable = "aws:ViaAWSService"
        values   = ["false"]
      }
    }
  }
}

resource "aws_iam_policy" "agent" {
  name        = "${var.name}-agent"
  path        = "/${var.name}/"
  description = "The ${var.name} agent: run the box and reach it over SSH through Session Manager"
  policy      = data.aws_iam_policy_document.agent.json
}

resource "aws_iam_user_policy_attachment" "agent" {
  user       = aws_iam_user.agent.name
  policy_arn = aws_iam_policy.agent.arn
}

# What the agent connects with, in .agent/ (git-ignored, mode 0600): its AWS
# configuration with its access key, its SSH key, and an SSH configuration that
# is the only one its ssh reads (`ssh -F .agent/ssh_config kpa-audit`), so
# ~/.ssh, the user's keys, their SSH agent and ~/.aws stay out of it.
locals {
  agent_dir = "${abspath(path.module)}/.agent"
}

resource "local_sensitive_file" "aws_config" {
  filename             = "${local.agent_dir}/aws_config"
  file_permission      = "0600"
  directory_permission = "0700"
  content              = <<-EOT
    [default]
    region = ${var.region}
    aws_access_key_id = ${aws_iam_access_key.agent.id}
    aws_secret_access_key = ${aws_iam_access_key.agent.secret}
  EOT
}

resource "local_sensitive_file" "ssh_key" {
  filename             = "${local.agent_dir}/id_ed25519"
  file_permission      = "0600"
  directory_permission = "0700"
  content              = tls_private_key.agent.private_key_openssh
}

resource "local_file" "ssh_config" {
  filename             = "${local.agent_dir}/ssh_config"
  file_permission      = "0600"
  directory_permission = "0700"
  content = templatefile("${path.module}/ssh_config.tftpl", {
    dir         = local.agent_dir
    instance_id = aws_instance.audit.id
  })
}
