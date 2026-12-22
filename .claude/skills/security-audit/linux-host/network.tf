# A VPC of the box's own, so nothing else in the account shares its network.
# The box takes no inbound traffic: it is reached through Session Manager,
# which its SSM agent connects out to. Outbound it may reach HTTP and HTTPS
# only (nix caches, crates.io, GitHub, AWS endpoints). DNS, NTP and instance
# metadata go to link-local addresses that security groups don't filter.

data "aws_ec2_instance_type_offerings" "here" {
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = [local.instance_type]
  }
}

locals {
  instance_type     = coalesce(var.instance_type, var.architecture == "arm64" ? "c7g.4xlarge" : "c7i.4xlarge")
  availability_zone = sort(data.aws_ec2_instance_type_offerings.here.locations)[0]
}

resource "aws_vpc" "audit" {
  cidr_block           = "10.42.0.0/24"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = var.name }
}

# The VPC's default security group, stripped of its rules: nothing uses it,
# and nothing that is put in it by mistake gets any traffic.
resource "aws_default_security_group" "audit" {
  vpc_id = aws_vpc.audit.id

  tags = { Name = "${var.name}-default-unused" }
}

resource "aws_internet_gateway" "audit" {
  vpc_id = aws_vpc.audit.id

  tags = { Name = var.name }
}

resource "aws_subnet" "audit" {
  vpc_id                  = aws_vpc.audit.id
  cidr_block              = aws_vpc.audit.cidr_block
  availability_zone       = local.availability_zone
  map_public_ip_on_launch = false

  tags = { Name = var.name }
}

resource "aws_route_table" "audit" {
  vpc_id = aws_vpc.audit.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.audit.id
  }

  tags = { Name = var.name }
}

resource "aws_route_table_association" "audit" {
  subnet_id      = aws_subnet.audit.id
  route_table_id = aws_route_table.audit.id
}

# No ingress rule. OpenTofu removes the allow-all egress rule AWS adds to a
# new group, so the two rules below are the whole of it.
resource "aws_security_group" "instance" {
  name        = "${var.name}-instance"
  description = "No inbound; outbound HTTP and HTTPS only"
  vpc_id      = aws_vpc.audit.id

  tags = { Name = "${var.name}-instance" }
}

resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.instance.id
  description       = "HTTPS: nix caches, crates.io, GitHub, SSM"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "http" {
  security_group_id = aws_security_group.instance.id
  description       = "HTTP: certificate revocation checks and plain mirrors"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}
