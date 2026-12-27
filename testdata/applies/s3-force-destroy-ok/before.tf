resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v1"
}
resource "aws_s3_bucket" "logs" {
  bucket        = "fixture-logs"
  force_destroy = true
}
