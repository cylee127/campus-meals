terraform {
  required_version = ">= 1.9.0, < 2.0.0"
  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "3.6.2"
    }
  }
  backend "local" {
    path = "stack.tfstate"
  }
}

variable "lab" {
  type = string
  validation {
    condition     = can(regex("^cm-rebuild-[0-9a-f]{16}$", var.lab))
    error_message = "Dedicated rebuild name required."
  }
}
variable "endpoint" {
  type = string
  validation {
    condition     = contains(["npipe:////./pipe/dockerDesktopLinuxEngine", "unix:///var/run/docker.sock"], var.endpoint)
    error_message = "Local engine only."
  }
}
variable "images" {
  type = map(string)
  validation {
    condition     = length(var.images) == 4 && alltrue([for v in var.images : can(regex("^sha256:[a-f0-9]{64}$", v))])
    error_message = "Use four preloaded image IDs."
  }
}
provider "docker" {
  host = var.endpoint
}

locals {
  tag = "campus.meals.rebuild"
  # Docker Desktop reports the Linux mount path for containers mixing a bind with a volume.
  base    = abspath(path.root)
  db_path = can(regex("^[A-Za-z]:/", local.base)) ? "/run/desktop/mnt/host/${lower(substr(local.base, 0, 1))}${substr(local.base, 2, -1)}/db" : abspath("db")
  roles = {
    writer   = "db"
    follower = "db"
    cache    = "redis"
    app1     = "app"
    app2     = "app"
    standby  = "app"
    edge1    = "nginx"
    edge2    = "nginx"
    probe    = "app"
  }
  db_args = ["--log-bin=mysql-bin", "--binlog-format=ROW", "--sync-binlog=1", "--innodb-flush-log-at-trx-commit=1"]
  commands = {
    writer   = concat(local.db_args, ["--server-id=1"])
    follower = concat(local.db_args, ["--server-id=2", "--read-only=1", "--relay-log=replica-relay", "--log-slave-updates", "--replicate-wild-do-table=campus\\_meals.%", "--replicate-wild-do-table=campus\\_meals\\_bench.%"])
    cache    = ["sh", "-c", "exec redis-server --appendonly no --save ''"]
    probe    = ["sleep", "infinity"]
  }
  binds = {
    db    = { "db" = "/run/db" }
    redis = {}
    app   = { "app" = "/srv/app", "web" = "/run/web" }
    nginx = { "edge.conf" = "/etc/nginx/conf.d/default.conf" }
  }
}

resource "docker_network" "private" {
  name     = var.lab
  internal = true
  driver   = "bridge"
  labels {
    label = local.tag
    value = var.lab
  }
}
resource "docker_volume" "data" {
  for_each = toset(["writer", "follower"])
  name     = "${var.lab}-${each.key}"
  labels {
    label = local.tag
    value = var.lab
  }
}
resource "docker_container" "node" {
  for_each              = local.roles
  name                  = "${var.lab}-${each.key}"
  image                 = var.images[each.value]
  restart               = "no"
  log_driver            = "none"
  destroy_grace_seconds = 20
  privileged            = false
  publish_all_ports     = false
  remove_volumes        = false
  command               = lookup(local.commands, each.key, null)
  tmpfs                 = each.key == "cache" ? { "/data" = "rw,nosuid,size=64m" } : {}
  env = each.value == "db" ? ["MARIADB_ROOT_PASSWORD_FILE=/run/db/admin", "MARIADB_ROOT_HOST=%"] : (
    each.value == "app" ? ["APP_NODE=${each.key}", "PYTHONPATH=/srv:/check", "DB_HOST=${each.key == "standby" ? "follower" : "writer"}", "DB_USER=app_lab", "DB_NAME=campus_meals", "DB_PASSWORD_FILE=/run/web/db", "REDIS_URL=redis://cache:6379/0", "SESSION_COOKIE_SECURE=0"] : []
  )
  networks_advanced {
    name    = docker_network.private.name
    aliases = [each.key]
  }
  labels {
    label = local.tag
    value = var.lab
  }
  dynamic "mounts" {
    for_each = merge(local.binds[each.value], each.key == "probe" ? { "db" = "/run/db", "check" = "/check", "client" = "/run/client" } : {})
    content {
      type      = "bind"
      source    = each.value == "db" ? local.db_path : abspath(mounts.key)
      target    = mounts.value
      read_only = true
    }
  }
  dynamic "mounts" {
    for_each = each.value == "db" ? [each.key] : []
    content {
      type      = "volume"
      source    = docker_volume.data[mounts.value].name
      target    = "/var/lib/mysql"
      read_only = false
    }
  }
}
