variable "ntp_egress_enabled" {
  type        = bool
  nullable    = false
  default     = false
  description = "Enable the reviewed project NTP rule for ops and the two edge nodes."
}

variable "ntp_db_egress_enabled" {
  type        = bool
  nullable    = false
  default     = false
  description = "Extend the enabled NTP rule to the primary and replica only after separate review."

  validation {
    condition     = !var.ntp_db_egress_enabled || var.ntp_egress_enabled
    error_message = "DB NTP access requires the base project NTP rule to be enabled."
  }
}

variable "loadgen_ntp_egress_enabled" {
  type        = bool
  nullable    = false
  default     = false
  description = "Add a separate UDP 123 rule for the reviewed load generator without updating the five-node NTP rule."

  validation {
    condition     = !var.loadgen_ntp_egress_enabled || var.auxiliary_role == "loadgen-01"
    error_message = "Load-generator NTP requires auxiliary_role = loadgen-01."
  }
}

variable "app03_ntp_egress_enabled" {
  type        = bool
  nullable    = false
  default     = false
  description = "Allow UDP 123 from app-03 only, independently of the base and load-generator rules."

  validation {
    condition     = !var.app03_ntp_egress_enabled || var.app_count == 3
    error_message = "NTP for app-03 requires app_count = 3."
  }
}

# Provider 0.5.0 cidr_list restricts source addresses, not destinations.
# This provider cannot express destination CIDRs; the approved rule allows
# any IPv4 destination on UDP 123. DB sources remain excluded by default.
resource "cloudstack_egress_firewall" "project_ntp" {
  count      = var.ntp_egress_enabled ? 1 : 0
  network_id = cloudstack_network.project.id
  managed    = false

  rule {
    protocol = "udp"
    ports    = ["123"]
    cidr_list = [
      for role in concat(
        ["ops-01", "edge-app-01", "edge-app-02"],
        var.ntp_db_egress_enabled ? ["db-primary", "db-replica"] : [],
      ) :
      format("%s/32", cloudstack_instance.node[role].ip_address)
    ]
  }
}

# Keep ownership separate: updating project_ntp can recreate its live rule.
# As above, cidr_list restricts the source; this provider has no destination CIDR.
resource "cloudstack_egress_firewall" "loadgen_ntp" {
  count      = var.loadgen_ntp_egress_enabled && var.auxiliary_role == "loadgen-01" ? 1 : 0
  network_id = cloudstack_network.project.id
  managed    = false

  rule {
    protocol  = "udp"
    ports     = ["123"]
    cidr_list = [format("%s/32", cloudstack_instance.node["loadgen-01"].ip_address)]
  }
}

# Do not update either live rule when scaling up or down.
resource "cloudstack_egress_firewall" "app03_ntp" {
  count      = var.app03_ntp_egress_enabled && var.app_count == 3 ? 1 : 0
  network_id = cloudstack_network.project.id
  managed    = false

  rule {
    protocol  = "udp"
    ports     = ["123"]
    cidr_list = [format("%s/32", cloudstack_instance.node["app-03"].ip_address)]
  }
}
