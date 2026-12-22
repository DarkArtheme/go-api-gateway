output "gateway_ip" {
  description = "Публичный адрес шлюза"
  value       = aws_eip.gateway.public_ip
}
