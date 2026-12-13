terraform {
  required_version = "= 1.13.5"

  required_providers {
    cloudstack = {
      source  = "cloudstack/cloudstack"
      version = "= 0.5.0"
    }
  }

  backend "local" {
    path = ".state/campus-meals-p3.tfstate"
  }
}

provider "cloudstack" {
  api_url    = var.api_url
  api_key    = var.api_key
  secret_key = var.secret_key
}
