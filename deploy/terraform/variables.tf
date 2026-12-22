variable "region" {
  description = "Регион облака"
  type        = string
  default     = "eu-central-1"
}

variable "admin_cidr" {
  description = "Сеть администратора, из которой разрешён SSH"
  type        = string

  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && !endswith(var.admin_cidr, "/0")
    error_message = "Нужна конкретная сеть, а не весь интернет."
  }
}

variable "ami_id" {
  description = "Образ Ubuntu Server 24.04"
  type        = string
}

variable "ssh_key_name" {
  description = "Имя SSH-ключа, загруженного в облако"
  type        = string
}
