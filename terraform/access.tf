# Provider 0.5.0 filters underlying CloudStack API fields using regular expressions.
# associatednetworkid identifies the guest network; networkid identifies the source network.
data "cloudstack_ipaddress" "project_source_nat" {
  count = var.access == null ? 0 : 1

  filter {
    name  = "id"
    value = "^${lower(var.access.source_nat_id)}$"
  }
  filter {
    name  = "associatednetworkid"
    value = "^${cloudstack_network.project.id}$"
  }
  filter {
    name  = "zoneid"
    value = "^${lower(var.zone)}$"
  }
  filter {
    name  = "issourcenat"
    value = "^true$"
  }
  filter {
    name  = "state"
    value = "^Allocated$"
  }
}

resource "cloudstack_port_forward" "project" {
  count         = var.access == null ? 0 : 1
  ip_address_id = data.cloudstack_ipaddress.project_source_nat[0].id
  managed       = false

  forward {
    protocol           = "tcp"
    public_port        = var.access.ssh_port
    private_port       = 22
    virtual_machine_id = cloudstack_instance.node["ops-01"].id
  }
  forward {
    protocol           = "tcp"
    public_port        = var.access.primary_https_port
    private_port       = 443
    virtual_machine_id = cloudstack_instance.node["edge-app-01"].id
  }
  forward {
    protocol           = "tcp"
    public_port        = var.access.standby_https_port
    private_port       = 443
    virtual_machine_id = cloudstack_instance.node["edge-app-02"].id
  }
}

resource "cloudstack_firewall" "project" {
  count         = var.access == null ? 0 : 1
  ip_address_id = data.cloudstack_ipaddress.project_source_nat[0].id
  managed       = false

  rule {
    protocol  = "tcp"
    ports     = [tostring(var.access.ssh_port)]
    cidr_list = sort(tolist(var.access.ssh_source_cidrs))
  }
  rule {
    protocol  = "tcp"
    ports     = [tostring(var.access.primary_https_port), tostring(var.access.standby_https_port)]
    cidr_list = sort(tolist(var.access.https_source_cidrs))
  }
}

resource "cloudstack_egress_firewall" "packages" {
  count      = length(var.package_egress_dns_cidrs) > 0 ? 1 : 0
  network_id = cloudstack_network.project.id
  managed    = false

  rule {
    protocol  = "tcp"
    ports     = ["80", "443"]
    cidr_list = ["0.0.0.0/0"]
  }
  rule {
    protocol  = "udp"
    ports     = ["53"]
    cidr_list = sort(tolist(var.package_egress_dns_cidrs))
  }
  rule {
    protocol  = "tcp"
    ports     = ["53"]
    cidr_list = sort(tolist(var.package_egress_dns_cidrs))
  }
}
