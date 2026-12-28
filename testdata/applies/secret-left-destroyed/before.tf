resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v1"
}
resource "terraform_data" "v" {
  input = 1
}
resource "aws_secretsmanager_secret" "s" {
  name = "app/db"
  lifecycle {
    replace_triggered_by = [terraform_data.v]
  }
}
resource "aws_secretsmanager_secret_version" "v" {
  secret_id     = aws_secretsmanager_secret.s.id
  secret_string = "fixture"
}
