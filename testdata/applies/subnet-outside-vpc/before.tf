resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v1"
}
resource "aws_vpc" "v" {
  cidr_block = "10.0.0.0/16"
}
