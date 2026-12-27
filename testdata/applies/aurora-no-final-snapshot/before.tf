resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v1"
}
resource "aws_rds_cluster" "c" {
  cluster_identifier = "ledger"
  engine             = "aurora-postgresql"
  master_username    = "app"
  master_password    = "fixture-only-1"
}
