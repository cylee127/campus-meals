variable "app_count" {
  description = "Number of application nodes. Both original edge VMs remain in every profile."
  type        = number
  default     = 2
  nullable    = false
  validation {
    condition     = contains([2, 3], var.app_count)
    error_message = "Select two or three application nodes."
  }
}

variable "auxiliary_role" {
  description = "Single temporary VM on the private project network for independent restore or load testing."
  type        = string
  default     = "none"
  nullable    = false
  validation {
    condition     = contains(["none", "restore-db", "loadgen-01"], var.auxiliary_role)
    error_message = "Select none, restore-db or loadgen-01."
  }
}

variable "fresh_bootstrap" {
  description = "Enable on an empty state at P10 and retain in subsequent inputs. The current P3 state preserves its original bootstrap bytes."
  type        = bool
  default     = false
  nullable    = false
}