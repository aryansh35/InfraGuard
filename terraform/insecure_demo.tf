resource "aws_s3_bucket" "public_leak" {
  bucket = "infraguard-insecure-demo-bucket"
}

resource "aws_security_group" "open_ssh" {
  name        = "infraguard-open-ssh"
  description = "Insecure SSH open to the internet"

  ingress {
    description = "Open SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "exposed_db" {
  identifier          = "infraguard-exposed-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  storage_encrypted   = false
  publicly_accessible = true
  skip_final_snapshot = true
}
