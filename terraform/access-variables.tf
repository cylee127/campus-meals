variable "access" {
  description = "Set after checking the new network's Source NAT and port occupancy. CIDRs refer to approved sources as seen by the virtual router."
  type = object({
    source_nat_id      = string
    ssh_source_cidrs   = set(string)
    https_source_cidrs = set(string)
    ssh_port           = optional(number, 2201)
    primary_https_port = optional(number, 443)
    standby_https_port = optional(number, 8443)
  })
  default = null

  validation {
    condition = var.access == null ? true : can(regex(
      "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
      var.access.source_nat_id
    ))
    error_message = "Use the verified Source NAT UUID of the new guest network."
  }

  validation {
    condition = var.access == null ? true : try(
      length(var.access.ssh_source_cidrs) > 0 && length(var.access.https_source_cidrs) > 0 &&
      alltrue([for block in setunion(var.access.ssh_source_cidrs, var.access.https_source_cidrs) :
        can(cidrnetmask(block)) && split("/", block)[0] == cidrhost(block, 0) && tonumber(split("/", block)[1]) > 0
      ]), false
    )
    error_message = "Provide nonempty approved SSH and HTTPS IPv4 source networks, using canonical CIDRs narrower than /0."
  }

  validation {
    condition = var.access == null ? true : (
      length(distinct([var.access.ssh_port, var.access.primary_https_port, var.access.standby_https_port])) == 3 &&
      alltrue([for port in [var.access.ssh_port, var.access.primary_https_port, var.access.standby_https_port] :
        port >= 1 && port <= 65535 && port == floor(port)
      ])
    )
    error_message = "Public SSH and both HTTPS ports must be distinct integers between 1 and 65535."
  }
}

variable "package_egress_dns_cidrs" {
  description = "For a default-deny network, approved DNS destinations for package installation. Empty leaves the offering's existing outbound policy in effect."
  type        = set(string)
  default     = []
  nullable    = false

  validation {
    condition = alltrue([for block in var.package_egress_dns_cidrs : try(
      can(cidrnetmask(block)) && split("/", block)[0] == cidrhost(block, 0) && tonumber(split("/", block)[1]) > 0,
      false
    )])
    error_message = "DNS destinations must be canonical IPv4 CIDRs narrower than /0."
  }
}
