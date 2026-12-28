data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "fn" {
  name               = "fixture-fn"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_lambda_function" "fn" {
  function_name = "fixture-fn"
  role          = aws_iam_role.fn.arn
  package_type  = "Image"
  image_uri     = "123456789012.dkr.ecr.eu-west-2.amazonaws.com/fn:1"
}

resource "aws_lambda_function_url" "fn" {
  function_name      = aws_lambda_function.fn.function_name
  authorization_type = "AWS_IAM"
}

resource "aws_apigatewayv2_api" "api" {
  name          = "fixture-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_route" "admin" {
  api_id             = aws_apigatewayv2_api.api.id
  route_key          = "GET /admin"
  authorization_type = "AWS_IAM"
}

resource "aws_ecs_task_definition" "web" {
  family                = "fixture-web"
  container_definitions = jsonencode([{ name = "web", image = "web:1", memory = 128, essential = true }])
}

resource "aws_cloudwatch_metric_alarm" "errors" {
  alarm_name          = "fixture-errors"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
}

resource "aws_cloudwatch_metric_alarm" "slow" {
  alarm_name          = "fixture-slow"
  namespace           = "AWS/Lambda"
  metric_name         = "Duration"
  statistic           = "Average"
  period              = 60
  evaluation_periods  = 1
  threshold           = 1000
  comparison_operator = "GreaterThanOrEqualToThreshold"
}

resource "aws_sns_topic" "alerts" {
  name = "fixture-alerts"
}

resource "aws_sqs_queue" "alerts" {
  name = "fixture-alerts"
}

resource "aws_sns_topic_subscription" "alerts" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "sqs"
  endpoint  = aws_sqs_queue.alerts.arn
}
