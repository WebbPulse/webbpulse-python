"""A status page generator Lambda, deployed by the `status-page` Terraform module.

One function serves three kinds of invoke. A CloudWatch alarm state change and the scheduled
`{"status_page": "refresh"}` input both regenerate the page from the current state of every
configured alarm. A Lambda Function URL request, signed with IAM, lists incidents or records
an operator's incident and its updates, then regenerates the page.

The page is two objects in S3, `index.html` and `status.json`, served through CloudFront.
Incidents, their updates and each component's status transitions live in one DynamoDB table.
The handler is `webbpulse.status_page.handler.handler`; this package imports nothing heavier
than pydantic until an invoke builds its AWS clients.
"""
