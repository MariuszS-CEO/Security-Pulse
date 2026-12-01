variable "subscription_id" {
  type        = string
  description = "Azure subscription to deploy into."
}

variable "project" {
  type    = string
  default = "securitypulse"
}

variable "environment" {
  type    = string
  default = "prod"
  validation {
    condition     = contains(["dev", "test", "prod"], var.environment)
    error_message = "environment must be dev, test or prod."
  }
}

variable "location" {
  type    = string
  default = "westeurope"
}

variable "api_image" {
  type        = string
  description = "Fully qualified API image, e.g. ghcr.io/<owner>/securitypulse-api:<tag>."
}

variable "web_image" {
  type        = string
  description = "Fully qualified web image, e.g. ghcr.io/<owner>/securitypulse-web:<tag>."
}

variable "key_vault_id" {
  type        = string
  description = "Resource ID of an existing Key Vault (RBAC mode) that holds the secrets below."
}

variable "postgres_admin_password_secret_name" {
  type        = string
  default     = "securitypulse-pg-admin-password"
  description = "Key Vault secret with the PostgreSQL administrator password."
}

variable "database_url_secret_name" {
  type        = string
  default     = "securitypulse-database-url"
  description = "Key Vault secret holding SP_DATABASE_URL (postgresql://user:password@host:5432/db?sslmode=require)."
}

variable "postgres_admin_login" {
  type    = string
  default = "spadmin"
}

variable "postgres_sku" {
  type    = string
  default = "GP_Standard_D2ds_v5"
}

variable "postgres_storage_mb" {
  type    = number
  default = 65536
}

variable "vnet_cidr" {
  type    = string
  default = "10.40.0.0/16"
}

variable "cors_origins" {
  type        = list(string)
  default     = []
  description = "Extra allowed browser origins for the API (the web app's own FQDN is added automatically)."
}

variable "nginx_resolver" {
  type        = string
  default     = "168.63.129.16"
  description = "DNS resolver nginx uses to find the internal API FQDN (Azure-provided DNS by default)."
}

variable "enable_managed_grafana" {
  type        = bool
  default     = false
  description = "Create an Azure Managed Grafana instance for the provisioned dashboard."
}

variable "tags" {
  type    = map(string)
  default = {}
}
