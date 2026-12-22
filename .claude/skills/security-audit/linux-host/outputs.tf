output "instance_id" {
  value = aws_instance.audit.id
}

output "region" {
  value = var.region
}

output "instance_type" {
  value = local.instance_type
}

output "ami" {
  value = "${data.aws_ami.nixos.name} (${data.aws_ami.nixos.id})"
}

output "agent_user" {
  value = aws_iam_user.agent.name
}

output "ssh" {
  value = "ssh -F ${local.agent_dir}/ssh_config kpa-audit"
}
