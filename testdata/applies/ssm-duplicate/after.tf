resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v2"
}
resource "aws_ssm_parameter" "a" {
  name  = "/app/url"
  type  = "String"
  value = "x"
}
resource "aws_ssm_parameter" "b" {
  name  = "/app/url"
  type  = "String"
  value = "x"
}
