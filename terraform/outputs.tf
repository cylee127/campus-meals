output "network_id" {
  description = "New guest network ID to match against the Source NAT address association."
  value       = cloudstack_network.project.id
}

output "inventory" {
  description = "Instances managed by this project in the selected profile."
  value = {
    for role, node in cloudstack_instance.node : role => {
      id            = node.id
      name          = node.name
      private_ip    = node.ip_address
      root_disk_gib = node.root_disk_size
    }
  }
}

output "candidate_vip" {
  description = "Proposed VIP, not assigned. Verify exclusion from the actual DHCP allocator on the implemented network before enabling Keepalived."
  value       = cidrhost(var.network_cidr, 200)
}

output "ops_data_volume" {
  description = "Check the CloudStack volume ID, attachment and guest device identity before preparing or mounting storage."
  value = {
    id          = cloudstack_disk.ops_data.id
    vm_id       = cloudstack_disk.ops_data.virtual_machine_id
    device_id   = cloudstack_disk.ops_data.device_id
    size_gib    = cloudstack_disk.ops_data.size
    mount_point = "/srv/campus-meals-data"
  }
}
