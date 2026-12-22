# The audit's Linux host

An EC2 instance running NixOS, for the security audit's Linux side. The whole
box is the audit's: it has root, a desktop of its own, a second user for checks
across the uid boundary, and nothing of the user's. The audit reaches it from
the machine it runs on, a Mac included.

## What it creates

- A VPC of its own, with one public subnet. The instance's security group has
  no inbound rule and lets out HTTP and HTTPS only; the VPC's default group
  has no rule at all. None of it costs anything but the instance's public
  IPv4 address, as in any VPC.
- The instance: `c7i.4xlarge` (16 vCPU, 32 GiB), or `c7g.4xlarge` on arm64,
  from the NixOS project's own AMI (account `427812963091`,
  <https://nixos.github.io/amis/>). Its root volume is a 100 GiB encrypted gp3,
  and its metadata service takes IMDSv2 only.
- The instance's role, which its SSM agent uses to register with Session
  Manager, and which allows nothing else.
- `kpa-audit-agent`, the IAM user the audit agent works as, its access key and
  a policy of its own. It can see the box, start, stop and reboot it, read its
  console, and open an SSH session to it through Session Manager's SSH
  document. It can't open a Session Manager shell, run a command, or change the
  instance, its network, IAM or anything else, in that region or another. With
  `agent_allowed_cidrs` set, its key works only from those networks.
- An alarm that stops the box after `idle_stop_hours` (3 by default) with
  average CPU under 2%, so a forgotten box costs its disk and not its CPUs.

## How the agent gets in

Over SSH, as `audit`, tunnelled through Session Manager: no port is open, and
a session needs both the IAM user's access key and the SSH key. OpenTofu makes
both, keeps them in its state and writes them to `.agent/` (git-ignored, mode
`0600`) with an SSH configuration the agent uses alone:

```sh
ssh -F .agent/ssh_config kpa-audit
```

That configuration reads no `~/.ssh`, talks to no SSH agent and forwards
nothing, and its AWS calls use `.agent/aws_config`, never `~/.aws` or the
environment's credentials. The agent starts and stops the box the same way:

```sh
AWS_CONFIG_FILE=.agent/aws_config AWS_SHARED_CREDENTIALS_FILE=/dev/null \
  aws ec2 start-instances --instance-ids "$(tofu output -raw instance_id)"
```

## The box

[`nixos/configuration.nix`](nixos/configuration.nix), sent as user data and
applied at first boot; after that the box is configured in place. It has:

- `audit`: the agent's login, its SSH key only, passwordless `sudo`,
  subordinate ids for user namespaces, and a desktop: logged in at boot to a
  headless sway, under a real logind session and user service manager.
- `other`: another uid, with no login, for checks across the uid boundary.
- sshd for `audit` alone, no root login, no forwarding of any kind; the
  firewall opens no port.
- Nix with flakes, the tracing tools (`strace`, `ltrace`, `gdb`, `bpftrace`),
  `fzf` for `kpa pick`, Chromium and Firefox. The rest comes from the
  repository's dev shell.

## Use

With your own AWS credentials, OpenTofu 1.8 or later, the AWS CLI v2 and the
Session Manager plugin, in this directory:

```sh
umask 077
tofu init
tofu apply
```

OpenTofu creates `terraform.tfstate` and `terraform.tfstate.backup` with the
shell's umask, and both hold the agent's keys: `umask 077` keeps them `0600`.
Use it for every `tofu` command here, `destroy` included.

Every variable has a default (us-east-2, x86_64, `c7i.4xlarge`).
`terraform.tfvars.example` lists them: copy it to `terraform.tfvars` to change
one.

The state holds the agent's keys, so it stays on this machine, next to
`.agent/`. `tofu apply -replace=aws_instance.audit` starts the box afresh, and
`tofu destroy` removes everything, the agent's user and keys included.

## Cost

On demand, a `c7i.4xlarge` costs about $0.70–0.80 an hour depending on the
region, and the volume about $8 a month. Stopped, the box costs its volume
alone.
