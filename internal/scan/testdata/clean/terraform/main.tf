resource "aws_security_group" "web" {
  name = "web-sg"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "readonly" {
  name = "agent-readonly"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = "arn:aws:s3:::my-assets/*"
    }]
  })
}

resource "aws_db_instance" "main" {
  identifier          = "prod-db"
  publicly_accessible = false
}

resource "aws_s3_bucket_acl" "assets" {
  bucket = "my-assets"
  acl    = "private"
}

variable "db_password" {
  default = var.db_password_from_secrets_manager
}
