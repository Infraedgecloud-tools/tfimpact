resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v2"
}
resource "aws_vpc" "v" {
  count      = 2
  cidr_block = "10.0.0.0/16"
}
resource "aws_subnet" "s" {
  count      = 2
  vpc_id     = aws_vpc.v[count.index].id
  cidr_block = "10.0.1.0/24"
}
resource "aws_security_group" "g" {
  count  = 2
  name   = "web"
  vpc_id = aws_vpc.v[count.index].id
}
