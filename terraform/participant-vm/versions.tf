terraform {
  required_version = ">= 1.5.0"

  # Declared explicitly (still just the default local backend - no `path`
  # set here) so vmAutoProvision.service.js can point a *copy* of this config
  # at one persistent state file per participant via `-backend-config`,
  # without a bare backend block `-backend-config` has nothing to configure.
  # deploy.sh's manual flow is unaffected: with no `path` override it behaves
  # exactly like the previously-implicit local backend.
  backend "local" {}

  required_providers {
    azurerm = {
      source = "hashicorp/azurerm"
      # Pinned: client VMs authenticate through the az shim (cmd/az-shim),
      # which mimics exactly the Azure CLI calls this version's go-azure-sdk
      # makes. Re-check the shim before bumping.
      version = "= 4.81.0"
    }
    null = {
      source  = "hashicorp/null"
      version = "~> 3.2"
    }
    external = {
      source  = "hashicorp/external"
      version = "~> 2.3"
    }
  }
}

# Auth comes from the environment; nothing here holds a credential.
#   - FL server VM ("user"), run by the orchestrator: the platform's own
#     Entra app as a service principal (ARM_CLIENT_ID / ARM_CLIENT_SECRET /
#     ARM_TENANT_ID / ARM_SUBSCRIPTION_ID), in our subscription.
#   - Client VMs ("data-provider"), run by the orchestrator: Azure CLI auth,
#     answered by a per-run az shim that returns the provider's stored,
#     short-lived ARM token for their own subscription/resource group.
#   - deploy.sh's manual flow: your own `az login` session.
# resource_provider_registrations = "none": a provider's token is limited
# to one resource group and cannot register resource providers.
provider "azurerm" {
  features {}
  subscription_id                 = var.subscription_id
  resource_provider_registrations = "none"
}
