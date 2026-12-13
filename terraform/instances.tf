locals {
  base_nodes = {
    edge-app-01 = { host = 11, offering = var.catalog_ids.small }
    edge-app-02 = { host = 12, offering = var.catalog_ids.small }
    db-primary  = { host = 21, offering = var.catalog_ids.medium }
    db-replica  = { host = 22, offering = var.catalog_ids.medium }
    ops-01      = { host = 31, offering = var.catalog_ids.small }
  }

  nodes = merge(
    local.base_nodes,
    var.auxiliary_role == "none" ? {} : {
      (var.auxiliary_role) = { host = var.auxiliary_role == "loadgen-01" ? 41 : 42, offering = var.catalog_ids.medium }
    },
    var.app_count == 3 ? { app-03 = { host = 13, offering = var.catalog_ids.small } } : {}
  )

  ops_mount_helper = {
    path        = "/usr/local/sbin/campus-meals-mount-data"
    owner       = "root:root"
    permissions = "0750"
    content     = replace(file("${path.module}/templates/mount-ops-data.sh"), "\r\n", "\n")
  }
}

resource "cloudstack_instance" "node" {
  for_each = local.nodes

  name             = "${var.project_name}-${each.key}"
  display_name     = "${var.project_name}-${each.key}"
  zone             = var.zone
  template         = var.catalog_ids.ubuntu_2404
  service_offering = each.value.offering
  network_id       = cloudstack_network.project.id
  ip_address       = cidrhost(var.network_cidr, each.value.host)
  expunge          = false

  user_data = join("\n", ["#cloud-config", yamlencode(merge({
    disable_root = true
    ssh_pwauth   = false
    users = [{
      name                = "mealsops"
      lock_passwd         = true
      shell               = "/bin/bash"
      sudo                = "ALL=(ALL) NOPASSWD:ALL"
      ssh_authorized_keys = [trimspace(var.ssh_public_key)]
    }]
    }, each.key == "ops-01" ? { write_files = [local.ops_mount_helper] } : (
    contains(keys(local.base_nodes), each.key) && !var.fresh_bootstrap ? { write_files = [] } : {}
  )))])

  lifecycle {
    # The template supplies the root size. Provider 0.5.0 reads the VM's ROOT volume in GiB.
    postcondition {
      condition     = self.root_disk_size == 20
      error_message = "The Ubuntu template must provide a 20 GiB root. Check the created root volume before continuing."
    }
    postcondition {
      condition     = self.network_id == cloudstack_network.project.id && self.ip_address == cidrhost(var.network_cidr, each.value.host)
      error_message = "The new VM must have its assigned private address on the project network."
    }
  }
}

resource "cloudstack_disk" "ops_data" {
  name               = "${var.project_name}-ops-data"
  zone               = var.zone
  disk_offering      = var.catalog_ids.data_disk_20gib
  attach             = true
  virtual_machine_id = cloudstack_instance.node["ops-01"].id

  lifecycle {
    postcondition {
      condition     = self.size == 20
      error_message = "The ops data offering must provide a 20 GiB disk."
    }
  }
}
