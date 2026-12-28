resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v1"
}
resource "aws_ssm_parameter" "a" {
  name  = "/app/url"
  type  = "String"
  value = "x"
}
