resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v2"
}
resource "aws_vpc" "v" {
  cidr_block = "10.0.0.0/16"
}
resource "aws_security_group" "web" {
  name        = "web"
  description = "new"
  vpc_id      = aws_vpc.v.id
}
resource "aws_iam_role" "app" {
  name               = "app"
  path               = "/svc/"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }] })
  lifecycle {
    create_before_destroy = true
  }
}
