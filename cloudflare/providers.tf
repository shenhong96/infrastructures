terraform {
  required_version = ">= 1.8" # cross-type moved blocks
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "5.30.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }

  backend "remote" {
    organization = "ahlooii"
    workspaces {
      name = "infrastructure"
    }
  }
}

provider "cloudflare" {
  api_token = var.api_token
}