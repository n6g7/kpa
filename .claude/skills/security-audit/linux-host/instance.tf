data "aws_partition" "current" {}

data "aws_caller_identity" "current" {}

# The NixOS project's own AMIs, published from this account
# (https://nixos.github.io/amis/).
data "aws_ami" "nixos" {
  owners      = ["427812963091"]
  most_recent = true

  filter {
    name   = "name"
    values = ["nixos/${var.nixos_release}.*-${var.architecture == "arm64" ? "aarch64" : "x86_64"}-linux"]
  }

  filter {
    name   = "architecture"
    values = [var.architecture]
  }
}

# The instance's role lets its SSM agent register with Session Manager, and
# nothing else.
data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "instance" {
  name               = "${var.name}-instance"
  description        = "The ${var.name} box: Session Manager registration only"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.instance.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "instance" {
  name = "${var.name}-instance"
  role = aws_iam_role.instance.name
}

# The agent's SSH key. It is in the state, and in .agent/ (agent.tf): neither
# leaves this machine.
resource "tls_private_key" "agent" {
  algorithm = "ED25519"
}

locals {
  # amazon-init applies user data that is a Nix expression as the system's
  # configuration.nix, after adding the channel named on a `###` line. The
  # configuration is a function of these two values.
  user_data = join("", [
    "### https://nixos.org/channels/nixos-${var.nixos_release} nixos\n",
    "(\n",
    file("${path.module}/nixos/configuration.nix"),
    ") {\n",
    "  agentKey = \"${trimspace(tls_private_key.agent.public_key_openssh)}\";\n",
    "  stateVersion = \"${var.nixos_release}\";\n",
    "}\n",
  ])
}

# The AMI puts this key in root's authorized_keys at boot, which is the way
# in if the user data's configuration fails to apply. Once it has applied,
# root can't log in over SSH, and the key logs in as `audit`. Either way the
# connection comes through Session Manager.
resource "aws_key_pair" "agent" {
  key_name   = "${var.name}-agent"
  public_key = tls_private_key.agent.public_key_openssh
}

resource "aws_instance" "audit" {
  ami                                  = data.aws_ami.nixos.id
  instance_type                        = local.instance_type
  subnet_id                            = aws_subnet.audit.id
  vpc_security_group_ids               = [aws_security_group.instance.id]
  associate_public_ip_address          = true # for outbound traffic; no inbound rule exists
  iam_instance_profile                 = aws_iam_instance_profile.instance.name
  key_name                             = aws_key_pair.agent.key_name
  user_data                            = local.user_data
  instance_initiated_shutdown_behavior = "stop"

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_gb
    encrypted             = true
    delete_on_termination = true
  }

  tags        = { Name = var.name }
  volume_tags = { Name = var.name }

  lifecycle {
    # The configuration is applied once, at first boot, and changed on the
    # box after that: a new AMI or edited user data doesn't replace a box in
    # use. `tofu apply -replace=aws_instance.audit` starts afresh.
    ignore_changes = [ami, user_data]
  }

  depends_on = [aws_route_table_association.audit]
}

# Stops a box left idle, so a forgotten one costs its disk and not its CPUs.
resource "aws_cloudwatch_metric_alarm" "idle_stop" {
  count = var.idle_stop_hours > 0 ? 1 : 0

  alarm_name          = "${var.name}-idle-stop"
  alarm_description   = "Stop ${var.name} after ${var.idle_stop_hours} h with average CPU under 2%"
  namespace           = "AWS/EC2"
  metric_name         = "CPUUtilization"
  dimensions          = { InstanceId = aws_instance.audit.id }
  statistic           = "Average"
  period              = 300
  evaluation_periods  = var.idle_stop_hours * 12
  threshold           = 2
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = ["arn:${data.aws_partition.current.partition}:automate:${var.region}:ec2:stop"]
}
