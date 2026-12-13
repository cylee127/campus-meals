# Synthetic inventory. All runs use a mock CloudStack provider and no real account.
mock_provider "cloudstack" {
  override_during = plan

  mock_data "cloudstack_network_offering" {
    defaults = { guest_ip_type = "Isolated", traffic_type = "Guest" }
  }
  mock_resource "cloudstack_instance" {
    defaults = { root_disk_size = 20 }
  }
  mock_resource "cloudstack_disk" {
    defaults = { size = 20 }
  }
  mock_resource "cloudstack_network" {
    defaults = { id = "00000000-0000-4000-8000-000000000010" }
  }
  mock_data "cloudstack_ipaddress" {
    defaults = { id = "00000000-0000-4000-8000-000000000007" }
  }
  mock_resource "cloudstack_port_forward" {
    defaults = { forward = { uuid = "mock-forward" } }
  }
  mock_resource "cloudstack_firewall" {
    defaults = { rule = { uuids = {}, icmp_code = 0, icmp_type = 0 } }
  }
  override_resource {
    target = cloudstack_instance.node["ops-01"]
    values = { id = "mock-ops", root_disk_size = 20 }
  }
  override_resource {
    target = cloudstack_instance.node["edge-app-01"]
    values = { id = "mock-edge-01", root_disk_size = 20 }
  }
  override_resource {
    target = cloudstack_instance.node["edge-app-02"]
    values = { id = "mock-edge-02", root_disk_size = 20 }
  }
}

variables {
  api_key    = "mock-api-key"
  secret_key = "mock-secret-key"
  zone       = "00000000-0000-4000-8000-000000000001"
  catalog_ids = {
    ubuntu_2404      = "00000000-0000-4000-8000-000000000002"
    small            = "00000000-0000-4000-8000-000000000003"
    medium           = "00000000-0000-4000-8000-000000000004"
    isolated_network = "00000000-0000-4000-8000-000000000005"
    data_disk_20gib  = "00000000-0000-4000-8000-000000000006"
  }
  network_cidr        = "172.25.96.0/24"
  occupied_ipv4_cidrs = ["172.25.97.0/24"]
  ssh_public_key      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
}

run "five_new_nodes_on_one_guest_network" {
  command = plan

  assert {
    condition = toset(keys(cloudstack_instance.node)) == toset([
      "edge-app-01", "edge-app-02", "db-primary", "db-replica", "ops-01",
      ]) && alltrue([for role, vm in cloudstack_instance.node :
      vm.network_id == cloudstack_network.project.id &&
      vm.service_offering == (startswith(role, "db-") ? var.catalog_ids.medium : var.catalog_ids.small)
    ])
    error_message = "Each required role must use the project network and its assigned compute offering."
  }
  assert {
    condition = length(toset(concat([for vm in cloudstack_instance.node : vm.ip_address],
      [output.candidate_vip, cloudstack_network.project.gateway]))) == 7 && (
      cloudstack_disk.ops_data.attach && cloudstack_disk.ops_data.virtual_machine_id == cloudstack_instance.node["ops-01"].id
    )
    error_message = "The five addresses, gateway and VIP candidate must be distinct; the data volume must attach to ops."
  }
  assert {
    condition = alltrue([for vm in cloudstack_instance.node :
      yamldecode(vm.user_data).ssh_pwauth == false &&
      yamldecode(vm.user_data).users[0].ssh_authorized_keys[0] == var.ssh_public_key
    ]) && length(cloudstack_port_forward.project) == 0 && length(cloudstack_firewall.project) == 0 && length(cloudstack_egress_firewall.packages) == 0 && length(cloudstack_egress_firewall.project_ntp) == 0
    error_message = "Bootstrap must install the supplied public key. The initial configuration must create no ingress or egress rules."
  }
}

run "reject_overlap_with_larger_network" {
  command = plan
  variables { occupied_ipv4_cidrs = ["172.25.0.0/16"] }
  expect_failures = [cloudstack_network.project]
}

run "ntp_egress_is_opt_in_and_limited_to_observers" {
  command = plan
  variables { ntp_egress_enabled = true }

  assert {
    condition = length(cloudstack_egress_firewall.project_ntp) == 1 && (
      one(cloudstack_egress_firewall.project_ntp).network_id == cloudstack_network.project.id &&
      !one(cloudstack_egress_firewall.project_ntp).managed &&
      length(one(cloudstack_egress_firewall.project_ntp).rule) == 1
    )
    error_message = "NTP must add one unmanaged rule group only to the assignment network."
  }
  assert {
    condition = alltrue([for rule in one(cloudstack_egress_firewall.project_ntp).rule :
      rule.protocol == "udp" && toset(rule.ports) == toset(["123"]) &&
      toset(rule.cidr_list) == toset([
        format("%s/32", cidrhost(var.network_cidr, 11)),
        format("%s/32", cidrhost(var.network_cidr, 12)),
        format("%s/32", cidrhost(var.network_cidr, 31)),
      ])
    ]) && length(cloudstack_instance.node) == 5 && length(cloudstack_egress_firewall.packages) == 0
    error_message = "Allow only edge-01, edge-02 and ops /32 sources on UDP 123; keep DB nodes and package egress excluded."
  }
}

run "db_ntp_opt_in_adds_only_primary_and_replica_sources" {
  command = plan
  variables {
    ntp_egress_enabled    = true
    ntp_db_egress_enabled = true
    app_count             = 3
    auxiliary_role        = "loadgen-01"
  }

  assert {
    condition = length(cloudstack_egress_firewall.project_ntp) == 1 && (
      one(cloudstack_egress_firewall.project_ntp).network_id == cloudstack_network.project.id &&
      !one(cloudstack_egress_firewall.project_ntp).managed &&
      length(one(cloudstack_egress_firewall.project_ntp).rule) == 1
    )
    error_message = "DB opt-in must preserve the single unmanaged project NTP group."
  }
  assert {
    condition = alltrue([for rule in one(cloudstack_egress_firewall.project_ntp).rule :
      rule.protocol == "udp" && toset(rule.ports) == toset(["123"]) &&
      toset(rule.cidr_list) == toset([
        format("%s/32", cidrhost(var.network_cidr, 11)),
        format("%s/32", cidrhost(var.network_cidr, 12)),
        format("%s/32", cidrhost(var.network_cidr, 21)),
        format("%s/32", cidrhost(var.network_cidr, 22)),
        format("%s/32", cidrhost(var.network_cidr, 31)),
      ])
    ]) && length(cloudstack_egress_firewall.packages) == 0
    error_message = "DB opt-in adds exactly two DB /32 sources; exclude app-03, loadgen, and package egress."
  }
}

run "reject_db_ntp_without_base_ntp" {
  command = plan
  variables {
    ntp_egress_enabled    = false
    ntp_db_egress_enabled = true
  }
  expect_failures = [var.ntp_db_egress_enabled]
}

run "reject_example_api_key" {
  command = plan
  variables { api_key = "<본인 W9 API Key>" }
  expect_failures = [var.api_key]
}

run "reject_blank_secret_key" {
  command = plan
  variables { secret_key = " " }
  expect_failures = [var.secret_key]
}

run "reject_overlap_with_smaller_network" {
  command = plan
  variables { occupied_ipv4_cidrs = ["172.25.96.128/25"] }
  expect_failures = [cloudstack_network.project]
}

run "reject_shared_network_offering" {
  command = plan
  override_data {
    target = data.cloudstack_network_offering.isolated
    values = { guest_ip_type = "Shared", traffic_type = "Guest" }
  }
  expect_failures = [cloudstack_network.project]
}

run "verified_ingress_targets_only_project_nodes" {
  command = plan
  variables {
    access = {
      source_nat_id      = "00000000-0000-4000-8000-000000000007"
      ssh_source_cidrs   = ["192.0.2.11/32"]
      https_source_cidrs = ["198.51.100.0/24"]
    }
  }
  assert {
    condition = (
      { for f in data.cloudstack_ipaddress.project_source_nat[0].filter : f.name => f.value } == {
        id                  = "^${var.access.source_nat_id}$"
        associatednetworkid = "^${cloudstack_network.project.id}$"
        zoneid              = "^${var.zone}$"
        issourcenat         = "^true$"
        state               = "^Allocated$"
      }
    )
    error_message = "Require the verified NAT ID, new guest network, zone and allocation state for ingress."
  }
  assert {
    condition = alltrue([
      for f in cloudstack_port_forward.project[0].forward :
      f.protocol == "tcp" &&
      lookup({
        "2201" = cloudstack_instance.node["ops-01"].id
        "443"  = cloudstack_instance.node["edge-app-01"].id
        "8443" = cloudstack_instance.node["edge-app-02"].id
      }, tostring(f.public_port), "") == f.virtual_machine_id &&
      f.private_port == (f.public_port == 2201 ? 22 : 443)
    ]) && length(cloudstack_port_forward.project[0].forward) == 3
    error_message = "The public SSH and both HTTPS ports must forward only to the intended project VM."
  }
  assert {
    condition = !cloudstack_port_forward.project[0].managed && !cloudstack_firewall.project[0].managed && alltrue([
      for rule in cloudstack_firewall.project[0].rule : toset(rule.cidr_list) == (
      contains(rule.ports, "2201") ? var.access.ssh_source_cidrs : var.access.https_source_cidrs)
    ])
    error_message = "Keep existing rules outside Terraform ownership and restrict ingress sources."
  }
}

run "reject_open_management_port" {
  command = plan
  variables {
    access = {
      source_nat_id      = "00000000-0000-4000-8000-000000000007"
      ssh_source_cidrs   = ["0.0.0.0/0"]
      https_source_cidrs = ["198.51.100.0/24"]
    }
  }
  expect_failures = [var.access]
}

run "reject_unexpected_data_volume_size" {
  command = plan
  override_resource {
    target          = cloudstack_disk.ops_data
    override_during = plan
    values          = { size = 40 }
  }
  expect_failures = [cloudstack_disk.ops_data]
}

run "reject_unexpected_root_volume_size" {
  command = plan
  override_resource {
    target          = cloudstack_instance.node["db-primary"]
    override_during = plan
    values          = { root_disk_size = 40 }
  }
  expect_failures = [cloudstack_instance.node["db-primary"]]
}

run "growth_profile" {
  command = plan
  variables {
    app_count      = 3
    auxiliary_role = "loadgen-01"
  }
  assert {
    condition     = length(local.nodes) == 7 && local.nodes["app-03"].host == 13 && local.nodes["loadgen-01"].offering == var.catalog_ids.medium && !can(yamldecode(cloudstack_instance.node["loadgen-01"].user_data).write_files)
    error_message = "Growth uses two extra private nodes with valid cloud-init."
  }
  assert {
    condition     = length(cloudstack_egress_firewall.app03_ntp) == 0
    error_message = "Adding app-03 must not implicitly enable NTP."
  }
}

run "independent_restore" {
  command = plan
  variables {
    auxiliary_role  = "restore-db"
    fresh_bootstrap = true
  }
  assert {
    condition     = length(local.nodes) == 6 && !contains(keys(local.nodes), "loadgen-01") && !can(yamldecode(cloudstack_instance.node["db-primary"].user_data).write_files) && length(yamldecode(cloudstack_instance.node["ops-01"].user_data).write_files) == 1
    error_message = "Restore runs alone; a fresh bootstrap omits empty cloud-init modules."
  }
}

run "loadgen_ntp_is_disabled_by_default" {
  command = plan
  variables { auxiliary_role = "loadgen-01" }

  assert {
    condition     = length(cloudstack_egress_firewall.loadgen_ntp) == 0 && length(cloudstack_instance.node) == 6
    error_message = "Creating the generator must not implicitly allow NTP or create app-03."
  }
}

run "loadgen_has_separate_ntp_and_preserves_base_sources" {
  command = plan
  variables {
    auxiliary_role             = "loadgen-01"
    ntp_egress_enabled         = true
    ntp_db_egress_enabled      = true
    loadgen_ntp_egress_enabled = true
  }

  assert {
    condition = length(cloudstack_instance.node) == 6 && (
      cloudstack_instance.node["loadgen-01"].ip_address == cidrhost(var.network_cidr, 41) &&
      cloudstack_instance.node["loadgen-01"].service_offering == var.catalog_ids.medium &&
      !contains(keys(cloudstack_instance.node), "app-03") &&
      !contains(keys(cloudstack_instance.node), "restore-db")
    )
    error_message = "The generator must be the only additional VM, using .41 and Medium."
  }
  assert {
    condition = length(cloudstack_egress_firewall.loadgen_ntp) == 1 && (
      one(cloudstack_egress_firewall.loadgen_ntp).network_id == cloudstack_network.project.id &&
      !one(cloudstack_egress_firewall.loadgen_ntp).managed &&
      length(one(cloudstack_egress_firewall.loadgen_ntp).rule) == 1 &&
      one(one(cloudstack_egress_firewall.loadgen_ntp).rule).protocol == "udp" &&
      toset(one(one(cloudstack_egress_firewall.loadgen_ntp).rule).ports) == toset(["123"]) &&
      toset(one(one(cloudstack_egress_firewall.loadgen_ntp).rule).cidr_list) == toset(["${cidrhost(var.network_cidr, 41)}/32"])
    )
    error_message = "Only the generator /32 may send UDP 123 in a separate unmanaged rule group."
  }
  assert {
    condition = toset(one(one(cloudstack_egress_firewall.project_ntp).rule).cidr_list) == toset([
      for role in ["ops-01", "edge-app-01", "edge-app-02", "db-primary", "db-replica"] :
      "${cloudstack_instance.node[role].ip_address}/32"
      ]) && length(cloudstack_port_forward.project) == 0 && length(cloudstack_firewall.project) == 0 && length(cloudstack_egress_firewall.packages) == 0 && alltrue([
      for role in ["edge-app-01", "edge-app-02", "db-primary", "db-replica"] :
      length(yamldecode(cloudstack_instance.node[role].user_data).write_files) == 0
    ])
    error_message = "Preserve base NTP sources and bootstrap bytes; do not add public ingress or package egress."
  }
}

run "reject_loadgen_ntp_without_generator" {
  command = plan
  variables { loadgen_ntp_egress_enabled = true }
  expect_failures = [var.loadgen_ntp_egress_enabled]
}

run "reject_loadgen_ntp_for_restore_vm" {
  command = plan
  variables {
    auxiliary_role             = "restore-db"
    loadgen_ntp_egress_enabled = true
  }
  expect_failures = [var.loadgen_ntp_egress_enabled]
}

run "invalid_auxiliary" {
  command = plan
  variables { auxiliary_role = "ops-01" }
  expect_failures = [var.auxiliary_role]
}

run "reject_app03_ntp_without_third_app" {
  command = plan
  variables {
    auxiliary_role           = "loadgen-01"
    app03_ntp_egress_enabled = true
  }
  expect_failures = [var.app03_ntp_egress_enabled]
}

run "app03_ntp_does_not_enable_other_rules" {
  command = plan
  variables {
    app_count                = 3
    app03_ntp_egress_enabled = true
  }
  assert {
    condition = (
      length(cloudstack_egress_firewall.app03_ntp) == 1 &&
      length(cloudstack_egress_firewall.project_ntp) == 0 &&
      length(cloudstack_egress_firewall.loadgen_ntp) == 0 &&
      length(cloudstack_egress_firewall.packages) == 0 &&
      length(cloudstack_port_forward.project) == 0 &&
      length(cloudstack_firewall.project) == 0
    )
    error_message = "The app-03 switch may enable only the separate app-03 egress rule."
  }
}

run "growth_preserves_base_and_generator_ntp" {
  command = plan
  variables {
    app_count                  = 3
    auxiliary_role             = "loadgen-01"
    ntp_egress_enabled         = true
    ntp_db_egress_enabled      = true
    loadgen_ntp_egress_enabled = true
    app03_ntp_egress_enabled   = true
  }
  assert {
    condition = (
      length(cloudstack_instance.node) == 7 &&
      cloudstack_instance.node["app-03"].service_offering == var.catalog_ids.small &&
      cloudstack_instance.node["app-03"].ip_address == cidrhost(var.network_cidr, 13) &&
      one(cloudstack_egress_firewall.app03_ntp).network_id == cloudstack_network.project.id &&
      !one(cloudstack_egress_firewall.app03_ntp).managed &&
      one(one(cloudstack_egress_firewall.app03_ntp).rule).protocol == "udp" &&
      toset(one(one(cloudstack_egress_firewall.app03_ntp).rule).ports) == toset(["123"]) &&
      toset(one(one(cloudstack_egress_firewall.app03_ntp).rule).cidr_list) == toset(["${cidrhost(var.network_cidr, 13)}/32"])
    )
    error_message = "Only the Small app-03 VM at .13/32 may use the new UDP 123 rule on the project network."
  }
  assert {
    condition = (
      toset(one(one(cloudstack_egress_firewall.project_ntp).rule).cidr_list) == toset([
        for host in [11, 12, 21, 22, 31] : "${cidrhost(var.network_cidr, host)}/32"
      ]) &&
      toset(one(one(cloudstack_egress_firewall.loadgen_ntp).rule).cidr_list) == toset(["${cidrhost(var.network_cidr, 41)}/32"])
    )
    error_message = "Keep the five original project sources and the load generator in their own NTP rules."
  }
}
