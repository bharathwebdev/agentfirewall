resource "aws_security_group" "web" {
  name = "web-sg"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "admin" {
  name = "agent-admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_db_instance" "main" {
  identifier           = "prod-db"
  publicly_accessible  = true
}

resource "aws_s3_bucket_acl" "assets" {
  bucket = "my-assets"
  acl    = "public-read-write"
}

variable "aws_access_key" {
  default = "AKIAABCDEFGHIJKLMNOP"
}
