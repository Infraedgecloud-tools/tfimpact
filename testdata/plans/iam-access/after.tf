data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com", "ecs-tasks.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "trust_ecs" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app" {
  name               = "fixture-app"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_iam_role" "worker" {
  name               = "fixture-worker"
  assume_role_policy = data.aws_iam_policy_document.trust_ecs.json
}

resource "aws_iam_role" "moved" {
  name               = "fixture-moved"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_iam_role" "ci" {
  name               = "fixture-ci"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_iam_role_policy_attachment" "ci" {
  role       = aws_iam_role.ci.id
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_policy" "wide" {
  name   = "fixture-wide"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "dynamodb:*", Resource = "*" }] })
}

resource "aws_iam_role_policy_attachment" "wide" {
  role       = aws_iam_role.app.name
  policy_arn = aws_iam_policy.wide.arn
}

resource "aws_iam_policy" "queue" {
  name = "fixture-queue"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = ["sqs:SendMessage"], Resource = "arn:aws:sqs:eu-west-2:123456789012:jobs"
  }] })
}

resource "aws_iam_role_policy_attachment" "queue" {
  for_each   = { app = aws_iam_role.app.name, worker = aws_iam_role.worker.name }
  role       = each.value
  policy_arn = aws_iam_policy.queue.arn
}

resource "aws_iam_policy" "moved" {
  name   = "fixture-moved"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "arn:aws:s3:::fixture/*" }] })
}

resource "aws_iam_role_policy_attachment" "moved" {
  role       = aws_iam_role.moved.name
  policy_arn = aws_iam_policy.moved.arn
}
