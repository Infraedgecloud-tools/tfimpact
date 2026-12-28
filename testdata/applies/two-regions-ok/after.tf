resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v2"
}
resource "aws_cloudwatch_log_group" "a" {
  name = "/app/api"
}
resource "aws_cloudwatch_log_group" "b" {
  name   = "/app/api"
  region = "eu-west-1"
}
