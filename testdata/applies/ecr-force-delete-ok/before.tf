resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v1"
}
resource "aws_ecr_repository" "r" {
  name         = "api"
  force_delete = true
}
