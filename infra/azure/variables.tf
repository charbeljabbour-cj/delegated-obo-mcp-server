variable "name_prefix" {
  description = "Short prefix for every resource name (lowercase letters and digits)."
  type        = string
  default     = "obomcp"

  validation {
    condition     = can(regex("^[a-z0-9]{3,12}$", var.name_prefix))
    error_message = "name_prefix must be 3 to 12 lowercase letters or digits."
  }
}

variable "location" {
  description = "Azure region."
  type        = string
  default     = "westeurope"
}

variable "container_image" {
  description = "Fully qualified container image for the MCP server."
  type        = string
}

variable "sign_in_audience" {
  description = "Entra sign-in audience. Use AzureADMultipleOrgs for a multi-tenant MCP API."
  type        = string
  default     = "AzureADMultipleOrgs"
}

variable "allowed_tenant_ids" {
  description = "Tenant ids whose users may call the MCP server (validated against the tid claim)."
  type        = list(string)
}

variable "preauthorized_client_app_ids" {
  description = "Client application ids (for example an agent host) pre-authorized for the MCP scopes."
  type        = list(string)
  default     = []
}

variable "downstream" {
  description = "Base URLs and fully qualified OBO scopes of the downstream CRM and mail facades."
  type = object({
    crm_base_url     = string
    crm_scope        = string
    mail_base_url    = string
    mail_read_scope  = string
    mail_write_scope = string
  })
}

variable "downstream_api_permissions" {
  description = "Delegated permission (scope) ids on downstream app registrations, per resource app id."
  type = list(object({
    resource_app_id = string
    scope_ids       = list(string)
  }))
  default = []
}

variable "public_base_url" {
  description = "Public base URL (custom domain) advertised in OAuth protected resource metadata."
  type        = string
}

variable "certificate_validity_months" {
  description = "Validity of the self-signed OBO client certificate generated in Key Vault."
  type        = number
  default     = 6
}

variable "tags" {
  description = "Tags applied to Azure resources."
  type        = map(string)
  default     = {}
}
