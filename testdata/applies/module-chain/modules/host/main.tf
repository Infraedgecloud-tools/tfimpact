variable "role" {
  type = string
}
resource "aws_iam_instance_profile" "this" {
  name = "host"
  role = var.role
}
resource "aws_ssm_parameter" "unrelated" {
  name  = "/host/note"
  type  = "String"
  value = "x"
}
