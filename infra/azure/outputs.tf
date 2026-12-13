output "mcp_endpoint" {
  description = "Public streamable HTTP endpoint of the MCP server."
  value       = "https://${azurerm_container_app.mcp.ingress[0].fqdn}/mcp"
}

output "mcp_api_client_id" {
  description = "Application (client) id of the MCP server app registration."
  value       = azuread_application.mcp_server.client_id
}

output "mcp_api_identifier_uri" {
  description = "Audience that inbound user tokens must carry."
  value       = azuread_application_identifier_uri.mcp_server.identifier_uri
}

output "key_vault_name" {
  description = "Key Vault holding the OBO certificate credential."
  value       = azurerm_key_vault.this.name
}
