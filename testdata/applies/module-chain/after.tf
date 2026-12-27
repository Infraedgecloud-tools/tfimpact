resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v2"
}
resource "aws_iam_role" "legacy" {
  name               = "shared"
  path               = "/"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }] })
}
module "identity" {
  source = "./modules/identity"
}
module "host" {
  source = "./modules/host"
  role   = module.identity.role
}
