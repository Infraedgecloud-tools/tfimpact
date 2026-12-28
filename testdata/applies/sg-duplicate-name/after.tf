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
  description = "x"
  vpc_id      = aws_vpc.v.id
}
resource "aws_security_group" "web2" {
  name        = "web"
  description = "x"
  vpc_id      = aws_vpc.v.id
}
