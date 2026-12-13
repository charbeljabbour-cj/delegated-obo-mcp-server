data "azurerm_client_config" "current" {}

locals {
  mcp_scopes = {
    "crm.read"   = "Read CRM records you can already see"
    "mail.read"  = "Read your own mailbox"
    "mail.draft" = "Create drafts in your own mailbox"
  }
  tags = merge({ workload = "delegated-obo-mcp-server" }, var.tags)
}

resource "random_string" "suffix" {
  length  = 5
  upper   = false
  special = false
}

resource "random_uuid" "scope_id" {
  for_each = local.mcp_scopes
}

resource "azurerm_resource_group" "this" {
  name     = "rg-${var.name_prefix}-${random_string.suffix.result}"
  location = var.location
  tags     = local.tags
}

resource "azurerm_log_analytics_workspace" "this" {
  name                = "log-${var.name_prefix}-${random_string.suffix.result}"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags                = local.tags
}

resource "azurerm_user_assigned_identity" "app" {
  name                = "id-${var.name_prefix}-${random_string.suffix.result}"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  tags                = local.tags
}

# ---------------------------------------------------------------- Key Vault (OBO credential)
resource "azurerm_key_vault" "this" {
  name                          = "kv-${var.name_prefix}-${random_string.suffix.result}"
  location                      = azurerm_resource_group.this.location
  resource_group_name           = azurerm_resource_group.this.name
  tenant_id                     = data.azurerm_client_config.current.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  purge_protection_enabled      = true
  soft_delete_retention_days    = 30
  public_network_access_enabled = true
  tags                          = local.tags
}

resource "azurerm_role_assignment" "deployer_certificates" {
  scope                = azurerm_key_vault.this.id
  role_definition_name = "Key Vault Certificates Officer"
  principal_id         = data.azurerm_client_config.current.object_id
}

resource "azurerm_role_assignment" "app_secrets" {
  scope                = azurerm_key_vault.this.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.app.principal_id
}

# Certificate credential for the RFC 7523 client assertion. No client secret exists.
resource "azurerm_key_vault_certificate" "obo_client" {
  name         = "obo-client-credential"
  key_vault_id = azurerm_key_vault.this.id

  certificate_policy {
    issuer_parameters {
      name = "Self"
    }

    key_properties {
      exportable = true
      key_size   = 2048
      key_type   = "RSA"
      reuse_key  = false
    }

    secret_properties {
      content_type = "application/x-pkcs12"
    }

    x509_certificate_properties {
      subject            = "CN=${var.name_prefix}-obo-client"
      validity_in_months = var.certificate_validity_months
      key_usage          = ["digitalSignature"]
    }

    lifetime_action {
      action {
        action_type = "AutoRenew"
      }

      trigger {
        days_before_expiry = 30
      }
    }
  }

  depends_on = [azurerm_role_assignment.deployer_certificates]
}

# ---------------------------------------------------------------- Entra app registration
resource "azuread_application" "mcp_server" {
  display_name     = "${var.name_prefix}-delegated-mcp-server"
  sign_in_audience = var.sign_in_audience

  api {
    requested_access_token_version = 2

    dynamic "oauth2_permission_scope" {
      for_each = local.mcp_scopes
      content {
        id                         = random_uuid.scope_id[oauth2_permission_scope.key].result
        value                      = oauth2_permission_scope.key
        type                       = "User"
        enabled                    = true
        admin_consent_display_name = oauth2_permission_scope.value
        admin_consent_description  = "${oauth2_permission_scope.value} through the MCP server, as the signed-in user."
        user_consent_display_name  = oauth2_permission_scope.value
        user_consent_description   = "${oauth2_permission_scope.value} through the MCP server, as you."
      }
    }
  }

  # Delegated permissions on the downstream CRM and mail facades requested through OBO.
  dynamic "required_resource_access" {
    for_each = var.downstream_api_permissions
    content {
      resource_app_id = required_resource_access.value.resource_app_id

      dynamic "resource_access" {
        for_each = toset(required_resource_access.value.scope_ids)
        content {
          id   = resource_access.value
          type = "Scope"
        }
      }
    }
  }
}

resource "azuread_application_identifier_uri" "mcp_server" {
  application_id = azuread_application.mcp_server.id
  identifier_uri = "api://${azuread_application.mcp_server.client_id}"
}

resource "azuread_application_pre_authorized" "clients" {
  for_each             = toset(var.preauthorized_client_app_ids)
  application_id       = azuread_application.mcp_server.id
  authorized_client_id = each.value
  permission_ids       = [for scope in random_uuid.scope_id : scope.result]
}

resource "azuread_service_principal" "mcp_server" {
  client_id = azuread_application.mcp_server.client_id
}

resource "azuread_application_certificate" "obo_client" {
  application_id = azuread_application.mcp_server.id
  type           = "AsymmetricX509Cert"
  encoding       = "hex"
  value          = azurerm_key_vault_certificate.obo_client.certificate_data
  end_date       = azurerm_key_vault_certificate.obo_client.certificate_attribute[0].expires
}

# ---------------------------------------------------------------- Container Apps
resource "azurerm_container_app_environment" "this" {
  name                       = "cae-${var.name_prefix}-${random_string.suffix.result}"
  location                   = azurerm_resource_group.this.location
  resource_group_name        = azurerm_resource_group.this.name
  log_analytics_workspace_id = azurerm_log_analytics_workspace.this.id
  tags                       = local.tags
}

resource "azurerm_container_app" "mcp" {
  name                         = "ca-${var.name_prefix}-${random_string.suffix.result}"
  container_app_environment_id = azurerm_container_app_environment.this.id
  resource_group_name          = azurerm_resource_group.this.name
  revision_mode                = "Single"
  tags                         = local.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.app.id]
  }

  secret {
    name                = "obo-client-credential"
    key_vault_secret_id = azurerm_key_vault_certificate.obo_client.versionless_secret_id
    identity            = azurerm_user_assigned_identity.app.id
  }

  ingress {
    external_enabled = true
    target_port      = 8080
    transport        = "auto"

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = 1
    max_replicas = 3

    container {
      name   = "mcp"
      image  = var.container_image
      cpu    = 0.5
      memory = "1Gi"
      args   = ["obo-mcp", "serve", "--mode", "entra", "--host", "0.0.0.0", "--port", "8080"]

      env {
        name  = "OBO_API_AUDIENCE"
        value = "api://${azuread_application.mcp_server.client_id}"
      }

      env {
        name  = "OBO_CLIENT_ID"
        value = azuread_application.mcp_server.client_id
      }

      env {
        name  = "OBO_ALLOWED_TENANTS"
        value = join(",", var.allowed_tenant_ids)
      }

      env {
        name  = "OBO_ALLOWED_CLIENT_IDS"
        value = join(",", var.preauthorized_client_app_ids)
      }

      dynamic "env" {
        for_each = {
          OBO_CRM_BASE_URL     = var.downstream.crm_base_url
          OBO_CRM_SCOPE        = var.downstream.crm_scope
          OBO_MAIL_BASE_URL    = var.downstream.mail_base_url
          OBO_MAIL_READ_SCOPE  = var.downstream.mail_read_scope
          OBO_MAIL_WRITE_SCOPE = var.downstream.mail_write_scope
          OBO_PUBLIC_URL       = var.public_base_url
        }
        content {
          name  = env.key
          value = env.value
        }
      }

      env {
        name        = "OBO_CLIENT_CREDENTIAL_PFX_BASE64"
        secret_name = "obo-client-credential"
      }

      env {
        name  = "OTEL_SERVICE_NAME"
        value = "delegated-obo-mcp-server"
      }

      liveness_probe {
        transport = "TCP"
        port      = 8080
      }
    }
  }

  depends_on = [azurerm_role_assignment.app_secrets]
}
