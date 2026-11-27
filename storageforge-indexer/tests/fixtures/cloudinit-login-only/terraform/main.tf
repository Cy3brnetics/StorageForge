# Terraform for the workloads of StorageForge change plan "golden", generated DATE.
#   terraform init && terraform plan        # read it first; StorageForge itself applies through its signed runner, not this
# One provider block per kind: each points at the host its steps are on (docker over ssh://, an incus remote, qemu+ssh:// for libvirt).

terraform {
  required_providers {
    libvirt = {
      "source" = "dmacvicar/libvirt"
      "version" = "~> 0.8"
    }
  }
}

provider "libvirt" {
  uri = "qemu+ssh://root@kvm/system"
}

resource "libvirt_volume" "kvm_alpine324_nopasswd_agent_base" {
  name = "alpine324-nopasswd-agent-base.qcow2"
  pool = "default"
  source = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/cloud/generic_alpine-3.24.1-x86_64-bios-cloudinit-r0.qcow2"
}

resource "libvirt_volume" "kvm_alpine324_nopasswd_agent_root" {
  name = "alpine324-nopasswd-agent-root.qcow2"
  pool = "default"
  base_volume_id = libvirt_volume.kvm_alpine324_nopasswd_agent_base.id
  size = 21474836480
}

resource "libvirt_cloudinit_disk" "kvm_alpine324_nopasswd_agent_seed" {
  name = "alpine324-nopasswd-agent-seed.iso"
  pool = "default"
  user_data = "#cloud-config\n{\"hostname\": \"alpine324-nopasswd-agent\", \"ssh_pwauth\": false, \"users\": [{\"name\": \"admin\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"], \"sudo\": \"ALL=(ALL) NOPASSWD:ALL\"}]}"
}

resource "libvirt_domain" "kvm_alpine324_nopasswd_agent" {
  name = "alpine324-nopasswd-agent"
  memory = 2048
  vcpu = 2
  cloudinit = libvirt_cloudinit_disk.kvm_alpine324_nopasswd_agent_seed.id
  disk {
    volume_id = libvirt_volume.kvm_alpine324_nopasswd_agent_root.id
  }
  network_interface {
    network_name = "default"
  }
  graphics {
    type = "spice"
    listen_type = "address"
    listen_address = "127.0.0.1"
  }
  console {
    type = "pty"
    target_port = "0"
    target_type = "serial"
  }
}

resource "libvirt_volume" "kvm_alpine324_nopasswd_noagent_base" {
  name = "alpine324-nopasswd-noagent-base.qcow2"
  pool = "default"
  source = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/cloud/generic_alpine-3.24.1-x86_64-bios-cloudinit-r0.qcow2"
}

resource "libvirt_volume" "kvm_alpine324_nopasswd_noagent_root" {
  name = "alpine324-nopasswd-noagent-root.qcow2"
  pool = "default"
  base_volume_id = libvirt_volume.kvm_alpine324_nopasswd_noagent_base.id
  size = 21474836480
}

resource "libvirt_cloudinit_disk" "kvm_alpine324_nopasswd_noagent_seed" {
  name = "alpine324-nopasswd-noagent-seed.iso"
  pool = "default"
  user_data = "#cloud-config\n{\"hostname\": \"alpine324-nopasswd-noagent\", \"ssh_pwauth\": false, \"users\": [{\"name\": \"admin\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"], \"sudo\": \"ALL=(ALL) NOPASSWD:ALL\"}]}"
}

resource "libvirt_domain" "kvm_alpine324_nopasswd_noagent" {
  name = "alpine324-nopasswd-noagent"
  memory = 2048
  vcpu = 2
  cloudinit = libvirt_cloudinit_disk.kvm_alpine324_nopasswd_noagent_seed.id
  disk {
    volume_id = libvirt_volume.kvm_alpine324_nopasswd_noagent_root.id
  }
  network_interface {
    network_name = "default"
  }
  graphics {
    type = "spice"
    listen_type = "address"
    listen_address = "127.0.0.1"
  }
  console {
    type = "pty"
    target_port = "0"
    target_type = "serial"
  }
}

resource "libvirt_volume" "kvm_debian13_nopasswd_agent_base" {
  name = "debian13-nopasswd-agent-base.qcow2"
  pool = "default"
  source = "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2"
}

resource "libvirt_volume" "kvm_debian13_nopasswd_agent_root" {
  name = "debian13-nopasswd-agent-root.qcow2"
  pool = "default"
  base_volume_id = libvirt_volume.kvm_debian13_nopasswd_agent_base.id
  size = 21474836480
}

resource "libvirt_cloudinit_disk" "kvm_debian13_nopasswd_agent_seed" {
  name = "debian13-nopasswd-agent-seed.iso"
  pool = "default"
  user_data = "#cloud-config\n{\"hostname\": \"debian13-nopasswd-agent\", \"ssh_pwauth\": false, \"users\": [{\"name\": \"admin\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"], \"sudo\": \"ALL=(ALL) NOPASSWD:ALL\"}]}"
}

resource "libvirt_domain" "kvm_debian13_nopasswd_agent" {
  name = "debian13-nopasswd-agent"
  memory = 2048
  vcpu = 2
  cloudinit = libvirt_cloudinit_disk.kvm_debian13_nopasswd_agent_seed.id
  disk {
    volume_id = libvirt_volume.kvm_debian13_nopasswd_agent_root.id
  }
  network_interface {
    network_name = "default"
  }
  graphics {
    type = "spice"
    listen_type = "address"
    listen_address = "127.0.0.1"
  }
  console {
    type = "pty"
    target_port = "0"
    target_type = "serial"
  }
}

resource "libvirt_volume" "kvm_debian13_nopasswd_noagent_base" {
  name = "debian13-nopasswd-noagent-base.qcow2"
  pool = "default"
  source = "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2"
}

resource "libvirt_volume" "kvm_debian13_nopasswd_noagent_root" {
  name = "debian13-nopasswd-noagent-root.qcow2"
  pool = "default"
  base_volume_id = libvirt_volume.kvm_debian13_nopasswd_noagent_base.id
  size = 21474836480
}

resource "libvirt_cloudinit_disk" "kvm_debian13_nopasswd_noagent_seed" {
  name = "debian13-nopasswd-noagent-seed.iso"
  pool = "default"
  user_data = "#cloud-config\n{\"hostname\": \"debian13-nopasswd-noagent\", \"ssh_pwauth\": false, \"users\": [{\"name\": \"admin\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"], \"sudo\": \"ALL=(ALL) NOPASSWD:ALL\"}]}"
}

resource "libvirt_domain" "kvm_debian13_nopasswd_noagent" {
  name = "debian13-nopasswd-noagent"
  memory = 2048
  vcpu = 2
  cloudinit = libvirt_cloudinit_disk.kvm_debian13_nopasswd_noagent_seed.id
  disk {
    volume_id = libvirt_volume.kvm_debian13_nopasswd_noagent_root.id
  }
  network_interface {
    network_name = "default"
  }
  graphics {
    type = "spice"
    listen_type = "address"
    listen_address = "127.0.0.1"
  }
  console {
    type = "pty"
    target_port = "0"
    target_type = "serial"
  }
}

resource "libvirt_volume" "kvm_alpine324_none_agent_base" {
  name = "alpine324-none-agent-base.qcow2"
  pool = "default"
  source = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/cloud/generic_alpine-3.24.1-x86_64-bios-cloudinit-r0.qcow2"
}

resource "libvirt_volume" "kvm_alpine324_none_agent_root" {
  name = "alpine324-none-agent-root.qcow2"
  pool = "default"
  base_volume_id = libvirt_volume.kvm_alpine324_none_agent_base.id
  size = 21474836480
}

resource "libvirt_cloudinit_disk" "kvm_alpine324_none_agent_seed" {
  name = "alpine324-none-agent-seed.iso"
  pool = "default"
  user_data = "#cloud-config\n{\"hostname\": \"alpine324-none-agent\", \"ssh_pwauth\": false, \"users\": [{\"name\": \"admin\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"], \"sudo\": \"ALL=(ALL) NOPASSWD:ALL\"}]}"
}

resource "libvirt_domain" "kvm_alpine324_none_agent" {
  name = "alpine324-none-agent"
  memory = 2048
  vcpu = 2
  cloudinit = libvirt_cloudinit_disk.kvm_alpine324_none_agent_seed.id
  disk {
    volume_id = libvirt_volume.kvm_alpine324_none_agent_root.id
  }
  network_interface {
    network_name = "default"
  }
  graphics {
    type = "spice"
    listen_type = "address"
    listen_address = "127.0.0.1"
  }
  console {
    type = "pty"
    target_port = "0"
    target_type = "serial"
  }
}

resource "libvirt_volume" "kvm_alpine324_none_noagent_base" {
  name = "alpine324-none-noagent-base.qcow2"
  pool = "default"
  source = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/cloud/generic_alpine-3.24.1-x86_64-bios-cloudinit-r0.qcow2"
}

resource "libvirt_volume" "kvm_alpine324_none_noagent_root" {
  name = "alpine324-none-noagent-root.qcow2"
  pool = "default"
  base_volume_id = libvirt_volume.kvm_alpine324_none_noagent_base.id
  size = 21474836480
}

resource "libvirt_cloudinit_disk" "kvm_alpine324_none_noagent_seed" {
  name = "alpine324-none-noagent-seed.iso"
  pool = "default"
  user_data = "#cloud-config\n{\"hostname\": \"alpine324-none-noagent\", \"ssh_pwauth\": false, \"users\": [{\"name\": \"admin\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"], \"sudo\": \"ALL=(ALL) NOPASSWD:ALL\"}]}"
}

resource "libvirt_domain" "kvm_alpine324_none_noagent" {
  name = "alpine324-none-noagent"
  memory = 2048
  vcpu = 2
  cloudinit = libvirt_cloudinit_disk.kvm_alpine324_none_noagent_seed.id
  disk {
    volume_id = libvirt_volume.kvm_alpine324_none_noagent_root.id
  }
  network_interface {
    network_name = "default"
  }
  graphics {
    type = "spice"
    listen_type = "address"
    listen_address = "127.0.0.1"
  }
  console {
    type = "pty"
    target_port = "0"
    target_type = "serial"
  }
}

resource "libvirt_volume" "kvm_debian13_none_agent_base" {
  name = "debian13-none-agent-base.qcow2"
  pool = "default"
  source = "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2"
}

resource "libvirt_volume" "kvm_debian13_none_agent_root" {
  name = "debian13-none-agent-root.qcow2"
  pool = "default"
  base_volume_id = libvirt_volume.kvm_debian13_none_agent_base.id
  size = 21474836480
}

resource "libvirt_cloudinit_disk" "kvm_debian13_none_agent_seed" {
  name = "debian13-none-agent-seed.iso"
  pool = "default"
  user_data = "#cloud-config\n{\"hostname\": \"debian13-none-agent\", \"ssh_pwauth\": false, \"users\": [{\"name\": \"admin\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"], \"sudo\": \"ALL=(ALL) NOPASSWD:ALL\"}]}"
}

resource "libvirt_domain" "kvm_debian13_none_agent" {
  name = "debian13-none-agent"
  memory = 2048
  vcpu = 2
  cloudinit = libvirt_cloudinit_disk.kvm_debian13_none_agent_seed.id
  disk {
    volume_id = libvirt_volume.kvm_debian13_none_agent_root.id
  }
  network_interface {
    network_name = "default"
  }
  graphics {
    type = "spice"
    listen_type = "address"
    listen_address = "127.0.0.1"
  }
  console {
    type = "pty"
    target_port = "0"
    target_type = "serial"
  }
}

resource "libvirt_volume" "kvm_debian13_none_noagent_base" {
  name = "debian13-none-noagent-base.qcow2"
  pool = "default"
  source = "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2"
}

resource "libvirt_volume" "kvm_debian13_none_noagent_root" {
  name = "debian13-none-noagent-root.qcow2"
  pool = "default"
  base_volume_id = libvirt_volume.kvm_debian13_none_noagent_base.id
  size = 21474836480
}

resource "libvirt_cloudinit_disk" "kvm_debian13_none_noagent_seed" {
  name = "debian13-none-noagent-seed.iso"
  pool = "default"
  user_data = "#cloud-config\n{\"hostname\": \"debian13-none-noagent\", \"ssh_pwauth\": false, \"users\": [{\"name\": \"admin\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"], \"sudo\": \"ALL=(ALL) NOPASSWD:ALL\"}]}"
}

resource "libvirt_domain" "kvm_debian13_none_noagent" {
  name = "debian13-none-noagent"
  memory = 2048
  vcpu = 2
  cloudinit = libvirt_cloudinit_disk.kvm_debian13_none_noagent_seed.id
  disk {
    volume_id = libvirt_volume.kvm_debian13_none_noagent_root.id
  }
  network_interface {
    network_name = "default"
  }
  graphics {
    type = "spice"
    listen_type = "address"
    listen_address = "127.0.0.1"
  }
  console {
    type = "pty"
    target_port = "0"
    target_type = "serial"
  }
}
