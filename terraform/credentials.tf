variable "api_url" {
  description = "Solid Cloud API endpoint for the course account."
  type        = string
  default     = "https://dku.kloud.zone/client/api"
}

variable "api_key" {
  description = "W9 API key from the local terraform.tfvars."
  type        = string
  sensitive   = true
  nullable    = false

  validation {
    condition     = trimspace(var.api_key) != "" && !startswith(trimspace(var.api_key), "<")
    error_message = "Enter your W9 API key in the local terraform.tfvars."
  }
}

variable "secret_key" {
  description = "W9 secret key from the local terraform.tfvars."
  type        = string
  sensitive   = true
  nullable    = false

  validation {
    condition     = trimspace(var.secret_key) != "" && !startswith(trimspace(var.secret_key), "<")
    error_message = "Enter your W9 secret key in the local terraform.tfvars."
  }
}
