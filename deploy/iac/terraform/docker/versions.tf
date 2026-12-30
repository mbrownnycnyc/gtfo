terraform {
  required_version = ">= 1.6.0"

  required_providers {
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
  }

  # Pass -backend-config=path=<generated_dir>/terraform.tfstate so state (which contains the
  # feed password) stays next to the generated env file, not in the repo. The .gitignore already
  # ignores *.tfstate and the generated dir.
  backend "local" {}
}
