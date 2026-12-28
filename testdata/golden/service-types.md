<!-- tfimpact -->
## tfimpact: 4 changes widen exposure, 1 change interrupts service, 1 minor, 2 routine

**Plan:** 2 to add, 4 to change, 3 to destroy (1 replacement, 4 unchanged) · Terraform/OpenTofu 1.13.3 · 12 resources

### 🟠 High (2)

- **`aws_apigatewayv2_route.admin`: API Gateway no longer checks who calls this route.** `authorization_type` changes &#34;AWS\_IAM&#34; → &#34;NONE&#34;. _Confirm this is intended and recorded in the change; if not, revert it._ `PLAN-EXPOSE-001`
- **`aws_lambda_function_url.fn`: Lambda no longer checks who calls the URL; if the function policy allows public access, anyone on the internet can invoke it.** `authorization_type` changes &#34;AWS\_IAM&#34; → &#34;NONE&#34;. _Confirm this is intended and recorded in the change; if not, revert it._ `PLAN-EXPOSE-001`

### 🟡 Medium (3)

- **`aws_cloudwatch_metric_alarm.errors`: the alarm still changes state but no longer notifies anyone.** `actions_enabled` changes true → false. _Confirm this is intended and recorded in the change; if not, revert it._ `PLAN-EXPOSE-001`
- **`aws_cloudwatch_metric_alarm.slow` will be destroyed.** The CloudWatch alarm is destroyed because it is no longer in the configuration. Nobody is told any more when this metric crosses its threshold. _This removes a control. If that is intended, say who approved it in the change; otherwise keep the resource or move it with a moved block._ `PLAN-DELETE-001`
- **`aws_sns_topic_subscription.alerts` will be destroyed.** The SNS subscription is destroyed because it is no longer in the configuration. Messages are no longer delivered to this endpoint. _Confirm nothing outside this configuration still depends on it._ `PLAN-DELETE-001`

### ⚪ Low (1)

- **`aws_apigatewayv2_route.health` is created with `authorization_type` = &#34;NONE&#34;.** `authorization_type` is set to &#34;NONE&#34; on creation; on an existing API route this is what the flag means: API Gateway no longer checks who calls this route. _Confirm this is intended and recorded in the change; if not, revert it._ `PLAN-EXPOSE-001`

### Routine changes (2)

- `aws_ecs_task_definition.web`: replaced; no additional consequence identified by supported rules
- `aws_lambda_function.fn`: `image_config`

<sub>tfimpact test by [InfraEdge](https://infraedgecloud.com) · deterministic, runs on the runner, sends nothing anywhere · sensitive values masked</sub>
