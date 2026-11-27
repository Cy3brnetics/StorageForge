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
  user_data = "#cloud-config\n{\"hostname\": \"alpine324-nopasswd-agent\", \"manage_etc_hosts\": true, \"ssh_pwauth\": false, \"disable_root\": true, \"users\": [{\"name\": \"admin\", \"lock_passwd\": false, \"hashed_passwd\": \"$6$q3Foc9uaV3xp3giC$J4iC.JzW7Dz5OL853J0e6s1SCuPPwAwbD0Kzo0YM0XnGHl0GyJUQt5qnxeR0Lp9JN0yvb8JTjXy9JkmYXKQMM9\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"], \"sudo\": \"ALL=(ALL) NOPASSWD:ALL\"}], \"packages\": [\"sudo\",\"qemu-guest-agent\"], \"runcmd\": [[\"sh\", \"-c\", \"systemctl start qemu-guest-agent 2>/dev/null || { rc-update add qemu-guest-agent default; rc-service qemu-guest-agent start; }\"]]}\n"
  lifecycle {
    ignore_changes = [user_data]
  }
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
  lifecycle {
    ignore_changes = [cloudinit]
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
  user_data = "#cloud-config\n{\"hostname\": \"alpine324-nopasswd-noagent\", \"manage_etc_hosts\": true, \"ssh_pwauth\": false, \"disable_root\": true, \"users\": [{\"name\": \"admin\", \"lock_passwd\": false, \"hashed_passwd\": \"$6$ORxZE75azI5Qjny4$4LW0UPtPqgRdhYgbUk.gON7CXMSLSs9RZbkAX6UWW9Wbr2An0Mprg8RYfChgBsF13JsGU.WpgM5mJUjJ2sKp8E\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"], \"sudo\": \"ALL=(ALL) NOPASSWD:ALL\"}], \"packages\": [\"sudo\"]}\n"
  lifecycle {
    ignore_changes = [user_data]
  }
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
  lifecycle {
    ignore_changes = [cloudinit]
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
  user_data = "#cloud-config\n{\"hostname\": \"debian13-nopasswd-agent\", \"manage_etc_hosts\": true, \"ssh_pwauth\": false, \"disable_root\": true, \"users\": [{\"name\": \"admin\", \"lock_passwd\": false, \"hashed_passwd\": \"$6$SfdPHYW0Xeh4uJ5s$4dNWzQYhsgYOKexcJKJNkVBjKhGLgmjDE6SaIOv9dRnoA8q.07hW.N08dDK.uXi22DBQPBuYrqN5yqL8rD3bAD\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"], \"sudo\": \"ALL=(ALL) NOPASSWD:ALL\"}], \"packages\": [\"qemu-guest-agent\"], \"runcmd\": [[\"sh\", \"-c\", \"systemctl start qemu-guest-agent 2>/dev/null || { rc-update add qemu-guest-agent default; rc-service qemu-guest-agent start; }\"]]}\n"
  lifecycle {
    ignore_changes = [user_data]
  }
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
  lifecycle {
    ignore_changes = [cloudinit]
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
  user_data = "#cloud-config\n{\"hostname\": \"debian13-nopasswd-noagent\", \"manage_etc_hosts\": true, \"ssh_pwauth\": false, \"disable_root\": true, \"users\": [{\"name\": \"admin\", \"lock_passwd\": false, \"hashed_passwd\": \"$6$1pGZsYtbp4p/p7.J$LW6Ym2JtfioZOq.g5DUuu8Q2dsdHmiN79YnLkXimFljc1X7johsvb6eXqH8iRrzx/tOrK3LJDQxYDjTfvKfW.C\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"], \"sudo\": \"ALL=(ALL) NOPASSWD:ALL\"}]}\n"
  lifecycle {
    ignore_changes = [user_data]
  }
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
  lifecycle {
    ignore_changes = [cloudinit]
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
  user_data = "#cloud-config\n{\"hostname\": \"alpine324-none-agent\", \"manage_etc_hosts\": true, \"ssh_pwauth\": false, \"disable_root\": true, \"users\": [{\"name\": \"admin\", \"lock_passwd\": false, \"hashed_passwd\": \"$6$tM.4ZxR5L/QQfLvQ$LCY/euISQJrlAFcwu6Z.Bhed57eB2al0iIJ7AQlKfoQTOYcDh0EsQX9C5DtXUitJjEmDheUCAJIcW1hAETJiGU\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"]}], \"packages\": [\"qemu-guest-agent\"], \"runcmd\": [[\"sh\", \"-c\", \"systemctl start qemu-guest-agent 2>/dev/null || { rc-update add qemu-guest-agent default; rc-service qemu-guest-agent start; }\"]]}\n"
  lifecycle {
    ignore_changes = [user_data]
  }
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
  lifecycle {
    ignore_changes = [cloudinit]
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
  user_data = "#cloud-config\n{\"hostname\": \"alpine324-none-noagent\", \"manage_etc_hosts\": true, \"ssh_pwauth\": false, \"disable_root\": true, \"users\": [{\"name\": \"admin\", \"lock_passwd\": false, \"hashed_passwd\": \"$6$A.dBW8WTaY0AkwPO$qhn7SfxzjbC9O5Ck6DDdYLXavCynXTvjICv0Yr4jlo7Zv16SVYS9MP9guyFHPXz9qTetZe.ui3.mJY7QCcr.SH\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"]}]}\n"
  lifecycle {
    ignore_changes = [user_data]
  }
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
  lifecycle {
    ignore_changes = [cloudinit]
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
  user_data = "#cloud-config\n{\"hostname\": \"debian13-none-agent\", \"manage_etc_hosts\": true, \"ssh_pwauth\": false, \"disable_root\": true, \"users\": [{\"name\": \"admin\", \"lock_passwd\": false, \"hashed_passwd\": \"$6$mu9jLwhRn/S59N4/$J8i6AM8E2Yag/S9WeGv9yQMuqLh2N0QsaS79eUumZGEn0lSOT5n5IfFRFL2BGc630UZtK5H3FaL2U.bGr9ZgEv\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"]}], \"packages\": [\"qemu-guest-agent\"], \"runcmd\": [[\"sh\", \"-c\", \"systemctl start qemu-guest-agent 2>/dev/null || { rc-update add qemu-guest-agent default; rc-service qemu-guest-agent start; }\"]]}\n"
  lifecycle {
    ignore_changes = [user_data]
  }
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
  lifecycle {
    ignore_changes = [cloudinit]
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
  user_data = "#cloud-config\n{\"hostname\": \"debian13-none-noagent\", \"manage_etc_hosts\": true, \"ssh_pwauth\": false, \"disable_root\": true, \"users\": [{\"name\": \"admin\", \"lock_passwd\": false, \"hashed_passwd\": \"$6$OpfSoEjbrmBpFypF$mZrVqKfQsDhxU4zhepjqEGpQoqCzTb/hTNIRFcIZDTFeN5CpRDQ2jXcyva5cnDNk/Hp5We2hWe2hnVeNR8aYgr\", \"ssh_authorized_keys\": [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@laptop\"]}]}\n"
  lifecycle {
    ignore_changes = [user_data]
  }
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
  lifecycle {
    ignore_changes = [cloudinit]
  }
}
