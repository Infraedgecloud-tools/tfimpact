resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v1"
}

resource "aws_ssm_parameter" "team" {
  name        = "/team"
  type        = "String"
  value       = "data"
  description = "v1"
}

resource "aws_s3_bucket" "logs" {
  bucket = "fixture-logs"
  tags   = { team = aws_ssm_parameter.team.name }

  lifecycle {
    create_before_destroy = true
  }
}
