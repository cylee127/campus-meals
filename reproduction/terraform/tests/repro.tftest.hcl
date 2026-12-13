mock_provider "cloudstack" {
  override_during = plan
  mock_data "cloudstack_network_offering" {
    defaults = { id = "00000000-0000-4000-8000-000000000004", guest_ip_type = "Isolated", traffic_type = "Guest" }
  }
  mock_resource "cloudstack_network" {
    defaults = { id = "00000000-0000-4000-8000-000000000005" }
  }
  mock_resource "cloudstack_instance" {
    defaults = { root_disk_size = 20 }
  }
}

variables {
  api_key    = "mock"
  secret_key = "mock"
  api_url    = "http://127.0.0.1:9/client/api"
  zone       = "00000000-0000-4000-8000-000000000001"
  catalog = {
    ubuntu_2404      = "00000000-0000-4000-8000-000000000002"
    small            = "00000000-0000-4000-8000-000000000003"
    isolated_network = "00000000-0000-4000-8000-000000000004"
  }
  occupied = ["10.10.0.0/16", "172.31.42.0/24"]
  cidr     = "172.31.43.0/24"
}

run "disposable_pair" {
  command = plan
  assert {
    condition = (
      cloudstack_network.lab.name == "campus-meals-repro-net" &&
      cloudstack_instance.lab.name == "campus-meals-repro-01" &&
      cloudstack_instance.lab.network_id == cloudstack_network.lab.id &&
      cloudstack_instance.lab.ip_address == "172.31.43.11" &&
      cloudstack_instance.lab.service_offering == var.catalog.small &&
      cloudstack_instance.lab.expunge && length(output.guest_payload_sha256) == 64
    )
    error_message = "Only the dedicated lab network and guest are permitted."
  }
}

run "reject_same_subnet" {
  command = plan
  variables { cidr = "172.31.42.0/24" }
  expect_failures = [cloudstack_network.lab]
}

run "reject_broader_route" {
  command = plan
  variables { cidr = "10.10.4.0/24" }
  expect_failures = [cloudstack_network.lab]
}

run "reject_more_specific_route" {
  command = plan
  variables { occupied = ["172.31.43.128/25"] }
  expect_failures = [cloudstack_network.lab]
}

run "refuse_shared_offering" {
  command = plan
  override_data {
    target = data.cloudstack_network_offering.guest
    values = { guest_ip_type = "Shared" }
  }
  expect_failures = [cloudstack_network.lab]
}

run "reject_other_root_size" {
  command = plan
  override_resource {
    override_during = plan
    target          = cloudstack_instance.lab
    values          = { root_disk_size = 40 }
  }
  expect_failures = [cloudstack_instance.lab]
}

