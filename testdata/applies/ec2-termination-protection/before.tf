resource "aws_ssm_parameter" "bystander" {
  name        = "/bystander"
  type        = "String"
  value       = "x"
  description = "v1"
}
resource "aws_instance" "i" {
  ami                     = "ami-12c6146b"
  instance_type           = "t3.micro"
  disable_api_termination = true
}
