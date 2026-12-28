resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v2"
}
module "net" {
  for_each = toset(["blue", "green"])
  source   = "./modules/net"
}
module "extra" {
  source = "./modules/net"
}
