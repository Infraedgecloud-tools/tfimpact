resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v1"
}
resource "aws_vpc" "v" {
  cidr_block = "10.0.0.0/16"
}
resource "aws_security_group" "web" {
  name        = "web"
  description = "x"
  vpc_id      = aws_vpc.v.id
  lifecycle {
    create_before_destroy = true
  }
}
