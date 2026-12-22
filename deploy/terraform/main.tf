# Облачный аналог стенда: одна VM со шлюзом. Файлы проверяет tfsec, ресурсы не создаются.

data "aws_caller_identity" "current" {}

resource "aws_vpc" "stand" {
  cidr_block           = "10.20.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "gateway-stand" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.stand.id
  cidr_block              = "10.20.1.0/24"
  map_public_ip_on_launch = false
  tags                    = { Name = "gateway-public" }
}

resource "aws_internet_gateway" "stand" {
  vpc_id = aws_vpc.stand.id
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.stand.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.stand.id
  }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# Правила записаны внутри группы: отдельные ресурсы aws_vpc_security_group_*_rule
# tfsec 1.28.14 не проверяет и пропустил бы открытый порт.
resource "aws_security_group" "gateway" {
  name        = "gateway"
  description = "API gateway VM"
  vpc_id      = aws_vpc.stand.id

  ingress {
    description = "Public HTTPS of the gateway"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    # Шлюз по назначению доступен из интернета.
    cidr_blocks = ["0.0.0.0/0"] #tfsec:ignore:aws-ec2-no-public-ingress-sgr
  }

  ingress {
    # VULN-30: SSH открыт всему интернету.
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Image registry and system updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    # У реестра образов и зеркал обновлений нет постоянных адресов.
    cidr_blocks = ["0.0.0.0/0"] #tfsec:ignore:aws-ec2-no-public-egress-sgr
  }
}

resource "aws_instance" "gateway" {
  ami                         = var.ami_id
  instance_type               = "t3.large"
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.gateway.id]
  key_name                    = var.ssh_key_name
  associate_public_ip_address = false
  monitoring                  = true

  # VULN-32: разрешён IMDSv1, учётные данные VM можно получить через SSRF.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "optional"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 60
    volume_type = "gp3"
    encrypted   = false # VULN-31: диск не зашифрован
  }

  tags = { Name = "gateway" }
}

resource "aws_eip" "gateway" {
  domain   = "vpc"
  instance = aws_instance.gateway.id
}

data "aws_iam_policy_document" "kms" {
  statement {
    sid       = "AccountAdministration"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }

  statement {
    sid       = "FlowLogEncryption"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_kms_key" "stand" {
  description             = "Stand disk and flow log encryption"
  enable_key_rotation     = false # VULN-33: ключ не меняется
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.kms.json
}

resource "aws_cloudwatch_log_group" "flow" {
  name              = "/gateway/vpc-flow"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.stand.arn
}

data "aws_iam_policy_document" "flow_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "flow_write" {
  statement {
    actions = ["logs:CreateLogStream", "logs:PutLogEvents"]
    # Имена потоков создаёт облако, шаблон ограничен одной группой журналов.
    resources = ["${aws_cloudwatch_log_group.flow.arn}:log-stream:*"] #tfsec:ignore:aws-iam-no-policy-wildcards
  }
}

resource "aws_iam_role" "flow" {
  name               = "gateway-vpc-flow"
  assume_role_policy = data.aws_iam_policy_document.flow_assume.json
}

resource "aws_iam_role_policy" "flow" {
  name   = "write-flow-logs"
  role   = aws_iam_role.flow.id
  policy = data.aws_iam_policy_document.flow_write.json
}

resource "aws_flow_log" "stand" {
  vpc_id          = aws_vpc.stand.id
  traffic_type    = "ALL"
  iam_role_arn    = aws_iam_role.flow.arn
  log_destination = aws_cloudwatch_log_group.flow.arn
}
