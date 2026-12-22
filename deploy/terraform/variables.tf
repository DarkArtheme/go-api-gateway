variable "region" {
  description = "Регион облака"
  type        = string
  default     = "eu-central-1"
}

variable "ami_id" {
  description = "Образ Ubuntu Server 24.04"
  type        = string
}

variable "ssh_key_name" {
  description = "Имя SSH-ключа, загруженного в облако"
  type        = string
}
