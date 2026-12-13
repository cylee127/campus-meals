# Independent W9 lab. Never point this local backend at the seven-role state.
terraform {
  required_version = "= 1.13.5"
  required_providers {
    cloudstack = {
      source  = "cloudstack/cloudstack"
      version = "= 0.5.0"
    }
  }
  backend "local" {
    path = ".state/reproduction.tfstate"
  }
}

provider "cloudstack" {
  api_url    = var.api_url
  api_key    = var.api_key
  secret_key = var.secret_key
}

variable "zone" {
  type     = string
  nullable = false
  validation {
    condition     = can(regex("(?i)^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$", var.zone))
    error_message = "Use a verified zone UUID."
  }
}

variable "catalog" {
  type = object({
    ubuntu_2404      = string
    small            = string
    isolated_network = string
  })
  nullable = false
  validation {
    condition     = alltrue([for v in values(var.catalog) : can(regex("(?i)^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$", v))]) && length(distinct(values(var.catalog))) == 3
    error_message = "Supply three distinct catalog UUIDs."
  }
}

variable "cidr" {
  type     = string
  nullable = false
  validation {
    condition     = try(cidrnetmask(var.cidr) == "255.255.255.0" && cidrhost(var.cidr, 0) == split("/", var.cidr)[0] && can(regex("^(10[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|192[.]168[.])", var.cidr)), false)
    error_message = "Use a canonical private IPv4 /24."
  }
}

variable "occupied" {
  type     = set(string)
  nullable = false
  validation {
    condition     = length(var.occupied) > 0 && alltrue([for v in var.occupied : can(cidrnetmask(v))])
    error_message = "Include all existing guest subnets and routed private ranges."
  }
}

data "cloudstack_network_offering" "guest" {
  filter {
    name  = "id"
    value = "(?i)^${var.catalog.isolated_network}$"
  }
}

resource "cloudstack_network" "lab" {
  name             = "campus-meals-repro-net"
  display_text     = "Campus Meals independent reproduction"
  zone             = var.zone
  network_offering = data.cloudstack_network_offering.guest.id
  cidr             = var.cidr
  gateway          = cidrhost(var.cidr, 1)

  lifecycle {
    precondition {
      condition     = lower(data.cloudstack_network_offering.guest.traffic_type) == "guest" && lower(data.cloudstack_network_offering.guest.guest_ip_type) == "isolated" && data.cloudstack_network_offering.guest.id == var.catalog.isolated_network
      error_message = "Use the verified isolated guest network offering."
    }
    precondition {
      condition = alltrue([for v in var.occupied :
        cidrhost("${split("/", v)[0]}/${min(24, tonumber(split("/", v)[1]))}", 0) !=
        cidrhost("${split("/", var.cidr)[0]}/${min(24, tonumber(split("/", v)[1]))}", 0)
      ])
      error_message = "The proposed subnet overlaps an existing subnet or route."
    }
  }
}

locals {
  payload = join("\n", ["#cloud-config", yamlencode({
    disable_root = true
    ssh_pwauth   = false
    users        = []
    write_files = [
      for name in ["probe.py", "report.py", "repro.service", "repro-check.service"] : {
        path        = endswith(name, ".service") ? "/etc/systemd/system/${name}" : "/opt/repro/${name}"
        owner       = "root:root"
        permissions = "0644"
        content     = replace(file("${path.module}/guest/${name}"), "\r\n", "\n")
      }
    ]
    runcmd = [
      ["systemctl", "daemon-reload"],
      ["systemctl", "enable", "--now", "repro.service"],
      ["systemctl", "enable", "repro-check.service"],
      ["systemctl", "start", "--no-block", "repro-check.service"]
    ]
  })])
}

resource "cloudstack_instance" "lab" {
  name             = "campus-meals-repro-01"
  display_name     = "campus-meals-repro-01"
  zone             = var.zone
  template         = var.catalog.ubuntu_2404
  service_offering = var.catalog.small
  network_id       = cloudstack_network.lab.id
  ip_address       = cidrhost(var.cidr, 11)
  user_data        = local.payload
  # W9: only this disposable instance. Requires a separate human review before each deletion.
  expunge = true

  lifecycle {
    precondition {
      condition     = length(base64encode(local.payload)) < 32768
      error_message = "The offline check must fit in CloudStack user data."
    }
    postcondition {
      condition     = self.root_disk_size == 20 && self.network_id == cloudstack_network.lab.id && self.ip_address == cidrhost(var.cidr, 11)
      error_message = "Check the new root volume, NIC and address before continuing."
    }
  }
}

output "guest_payload_sha256" {
  value = sha256(local.payload)
}

