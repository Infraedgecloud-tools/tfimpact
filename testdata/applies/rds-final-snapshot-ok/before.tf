resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v1"
}
resource "aws_db_instance" "db" {
  identifier                = "orders"
  engine                    = "postgres"
  instance_class            = "db.t3.micro"
  allocated_storage         = 20
  username                  = "app"
  password                  = "fixture-only-1"
  final_snapshot_identifier = "orders-final"
}
