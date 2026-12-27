resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v2"
}
resource "terraform_data" "v" {
  input = 2
}
resource "aws_secretsmanager_secret" "s" {
  name                    = "app/db"
  recovery_window_in_days = 0
  lifecycle {
    replace_triggered_by = [terraform_data.v]
  }
}
