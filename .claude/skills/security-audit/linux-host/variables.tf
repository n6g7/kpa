variable "region" {
  description = "AWS region for the box. us-east-2 shares the lowest on-demand prices with us-east-1 and us-west-2."
  type        = string
  default     = "us-east-2"
}

variable "name" {
  description = "Prefix of every resource's name, and the Project tag."
  type        = string
  default     = "kpa-audit"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name))
    error_message = "name is lower-case letters, digits and dashes, at most 31 characters."
  }
}

variable "architecture" {
  description = "CPU architecture: x86_64 or arm64. Match the Linux machines kpa is used on."
  type        = string
  default     = "x86_64"

  validation {
    condition     = contains(["x86_64", "arm64"], var.architecture)
    error_message = "architecture is x86_64 or arm64."
  }
}

variable "instance_type" {
  description = "EC2 instance type. Unset: c7i.4xlarge on x86_64, c7g.4xlarge on arm64 (16 vCPU, 32 GiB)."
  type        = string
  default     = null
}

variable "root_volume_gb" {
  description = "Size of the encrypted gp3 root volume, in GiB."
  type        = number
  default     = 100

  validation {
    condition     = var.root_volume_gb >= 60
    error_message = "The audit needs at least 60 GiB: nix store, build directories, fuzz corpora."
  }
}

variable "nixos_release" {
  description = "NixOS release of the AMI and of the channel the box rebuilds from."
  type        = string
  default     = "26.11"

  validation {
    condition     = can(regex("^[0-9]{2}\\.(05|11)$", var.nixos_release))
    error_message = "nixos_release is a release number such as 26.11."
  }
}

variable "agent_allowed_cidrs" {
  description = "If not empty, the agent's IAM user is refused every call from outside these networks (e.g. your public IP as a /32)."
  type        = list(string)
  default     = []
}

variable "idle_stop_hours" {
  description = "Stop the instance after this many hours with average CPU under 2%. 0 turns the alarm off."
  type        = number
  default     = 3

  validation {
    condition     = var.idle_stop_hours >= 0 && var.idle_stop_hours <= 24
    error_message = "idle_stop_hours is 0 to 24."
  }
}
