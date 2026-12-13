variable "project_name" {
  type        = string
  nullable    = false
  description = "Prefix for the new guest network, five instances and data disk."
  default     = "campus-meals"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,31}[a-z0-9]$", var.project_name))
    error_message = "Use 2–33 lowercase DNS-label characters, starting with a letter."
  }
}

variable "zone" {
  type        = string
  nullable    = false
  description = "UUID of the DKU zone verified for the deployment account."

  validation {
    condition     = can(regex("(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$", var.zone))
    error_message = "Use the confirmed zone UUID."
  }
}

variable "catalog_ids" {
  type = object({
    ubuntu_2404      = string
    small            = string
    medium           = string
    isolated_network = string
    data_disk_20gib  = string
  })
  nullable    = false
  description = "UUIDs verified in the target zone: Ubuntu_24.04, 1 CPU/2 GiB and 2 CPU/4 GiB compute offerings, isolated Source NAT network offering, fixed 20 GiB data disk offering."

  validation {
    condition = alltrue([
      for id in values(var.catalog_ids) : can(regex("(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$", id))
    ]) && length(toset([for id in values(var.catalog_ids) : try(lower(id), "")])) == 5
    error_message = "Supply five distinct catalog UUIDs."
  }
}

variable "network_cidr" {
  type        = string
  nullable    = false
  description = "New, non-overlapping RFC 1918 IPv4 network, in canonical /24 form."

  validation {
    condition = try(
      can(cidrnetmask(var.network_cidr)) && split("/", var.network_cidr)[1] == "24" &&
      split("/", var.network_cidr)[0] == cidrhost(var.network_cidr, 0) &&
      can(regex("^(10[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|192[.]168[.])", var.network_cidr)),
    false)
    error_message = "Use a private IPv4 /24 network address with host bits cleared."
  }
}

variable "occupied_ipv4_cidrs" {
  type        = set(string)
  nullable    = false
  description = "Existing guest, management and VPN-specific IPv4 networks to exclude. Use directly connected or routed networks, excluding the default route."

  validation {
    condition = length(var.occupied_ipv4_cidrs) > 0 && alltrue([
      for block in var.occupied_ipv4_cidrs : try(
        can(cidrnetmask(block)) && tonumber(split("/", block)[1]) > 0 &&
        split("/", block)[0] == cidrhost(block, 0), false
      )
    ])
    error_message = "Supply the existing routed/guest IPv4 networks as canonical CIDRs."
  }
}

variable "ssh_public_key" {
  type        = string
  nullable    = false
  description = "Single OpenSSH public key for the administrative account mealsops, supplied through ignored local inputs."

  validation {
    condition     = can(regex("^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/]+={0,2}( [^\r\n]+)?$", trimspace(var.ssh_public_key)))
    error_message = "Supply one OpenSSH public-key line."
  }
}
