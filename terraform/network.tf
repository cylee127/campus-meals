data "cloudstack_network_offering" "isolated" {
  filter {
    name  = "id"
    value = "(?i)^${var.catalog_ids.isolated_network}$"
  }
}

locals {
  # Two IPv4 networks overlap when their addresses agree up to the shorter prefix.
  overlapping_cidrs = [
    for block in var.occupied_ipv4_cidrs : block
    if cidrhost("${split("/", block)[0]}/${min(24, tonumber(split("/", block)[1]))}", 0) ==
    cidrhost("${split("/", var.network_cidr)[0]}/${min(24, tonumber(split("/", block)[1]))}", 0)
  ]
}

resource "cloudstack_network" "project" {
  name             = "${var.project_name}-net"
  display_text     = "${var.project_name} isolated guest network"
  zone             = var.zone
  network_offering = data.cloudstack_network_offering.isolated.id
  cidr             = var.network_cidr
  gateway          = cidrhost(var.network_cidr, 1)

  lifecycle {
    precondition {
      condition     = length(local.overlapping_cidrs) == 0
      error_message = "The proposed subnet overlaps a supplied existing guest or routed network."
    }
    precondition {
      condition     = lower(data.cloudstack_network_offering.isolated.guest_ip_type) == "isolated" && lower(data.cloudstack_network_offering.isolated.traffic_type) == "guest"
      error_message = "The selected offering must create an isolated Guest network."
    }
  }
}
