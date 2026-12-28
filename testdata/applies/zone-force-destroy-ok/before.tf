resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v1"
}
resource "aws_route53_zone" "z" {
  name          = "fixture.example"
  force_destroy = true
}
