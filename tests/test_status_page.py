"""Behaviour tests for the status page Lambda, driven through its handler against moto.

The `status_page` fixture creates the table, bucket, distribution and alarms, sets the
`STATUS_PAGE_*` environment the Terraform module sets, and clears the handler's cached
runtime on both sides so each test reads its own environment.
"""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

import boto3
import pytest
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError
from pydantic import ValidationError

from webbpulse.dynamodb import Page, Repository, TransactionCanceled
from webbpulse.status_page import service as service_module
from webbpulse.status_page import store as store_module
from webbpulse.status_page.config import MAX_COMPONENTS
from webbpulse.status_page.handler import FunctionUrlResponse, UnsupportedEvent, handler, reset_runtime
from webbpulse.status_page.models import ComponentStatus, Incident
from webbpulse.status_page.service import MAX_PUBLISH_ATTEMPTS, PUBLISH_SAFETY_MARGIN_MS, PublishSuperseded
from webbpulse.status_page.store import PublishPointer, StatusPageStore
from webbpulse.testing import create_table

REGION: Final = "us-west-2"
TABLE = "status-page"
BUCKET = "status-page-bucket"
CALLER = "arn:aws:sts::123456789012:assumed-role/Operator/tyler"
HISTORY_DAYS = 30
MAX_AGE = 60


@dataclass(frozen=True, slots=True)
class StatusPageWorld:
    """Handles on the moto resources a status page test inspects."""

    s3: Any
    cloudwatch: Any
    cloudfront: Any
    table: Any
    distribution_id: str
    alarm_arns: dict[str, str]

    def set_alarm(self, name: str, state: str) -> None:
        """Move one alarm to `state`.

        Args:
            name: The alarm name.
            state: `OK`, `ALARM` or `INSUFFICIENT_DATA`.
        """
        self.cloudwatch.set_alarm_state(AlarmName=name, StateValue=state, StateReason="test")

    def status_json(self) -> dict[str, Any]:
        """The published `status.json`, decoded.

        Returns:
            The document.
        """
        body = self.s3.get_object(Bucket=BUCKET, Key="status.json")["Body"].read()
        decoded: dict[str, Any] = json.loads(body)
        return decoded

    def index_html(self) -> str:
        """The published `index.html`.

        Returns:
            The page.
        """
        body: bytes = self.s3.get_object(Bucket=BUCKET, Key="index.html")["Body"].read()
        return body.decode("utf-8")

    def statuses(self) -> dict[str, str]:
        """Each published component's status, by key.

        Returns:
            The statuses.
        """
        return {component["key"]: component["status"] for component in self.status_json()["components"]}

    def invalidation_count(self) -> int:
        """How many invalidations the distribution has had.

        Returns:
            The count.
        """
        listing = self.cloudfront.list_invalidations(DistributionId=self.distribution_id)["InvalidationList"]
        return int(listing.get("Quantity", 0))

    def transitions(self, key: str) -> list[dict[str, Any]]:
        """Every recorded transition for one component, oldest first.

        Args:
            key: The component key.

        Returns:
            The transition items.
        """
        response = self.table.query(
            KeyConditionExpression=Key("pk").eq(f"COMPONENT#{key}") & Key("sk").begins_with("TRANSITION#")
        )
        items: list[dict[str, Any]] = response["Items"]
        return items


def refresh() -> Any:
    """Invoke the handler with the scheduled refresh input.

    Returns:
        The handler's result.
    """
    return handler({"status_page": "refresh"}, None)


def alarm_event(arn: str, state: str) -> dict[str, Any]:
    """An EventBridge alarm state change naming one alarm.

    Args:
        arn: The alarm ARN.
        state: The state the event reports.

    Returns:
        The event.
    """
    return {
        "version": "0",
        "source": "aws.cloudwatch",
        "detail-type": "CloudWatch Alarm State Change",
        "resources": [arn],
        "detail": {"alarmName": arn.rsplit(":", 1)[1], "state": {"value": state}},
    }


def request(
    method: str,
    path: str,
    body: Mapping[str, Any] | str | None = None,
    *,
    caller: str | None = CALLER,
    base64_body: bool = False,
) -> FunctionUrlResponse:
    """Invoke the handler with a Function URL payload 2.0 request.

    Args:
        method: The HTTP method.
        path: The request path.
        body: A JSON object, a raw string, or no body.
        caller: The IAM caller ARN, or `None` for an event without one.
        base64_body: Whether to send the body base64 encoded.

    Returns:
        The handler's response.
    """
    raw = body if isinstance(body, str) or body is None else json.dumps(body)
    if raw is not None and base64_body:
        raw = base64.b64encode(raw.encode("utf-8")).decode("ascii")
    authorizer = {"iam": {"userArn": caller}} if caller is not None else None
    request_context: dict[str, Any] = {"http": {"method": method, "path": path}, "requestId": "req-1"}
    if authorizer is not None:
        request_context["authorizer"] = authorizer
    event = {
        "version": "2.0",
        "rawPath": path,
        "requestContext": request_context,
        "body": raw,
        "isBase64Encoded": base64_body,
    }
    response = handler(event, None)
    assert "statusCode" in response, f"a Function URL request must get an HTTP response, got {response!r}"
    return response


def json_body(response: FunctionUrlResponse) -> dict[str, Any]:
    """The decoded JSON body of a response.

    Args:
        response: A handler response.

    Returns:
        The body.
    """
    decoded: dict[str, Any] = json.loads(response["body"])
    return decoded


def _put_alarm(cloudwatch: Any, name: str) -> str:
    """Create one metric alarm and return its ARN.

    Args:
        cloudwatch: A moto CloudWatch client.
        name: The alarm name.

    Returns:
        The alarm ARN.
    """
    cloudwatch.put_metric_alarm(
        AlarmName=name,
        MetricName="Errors",
        Namespace="Test",
        Statistic="Sum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=1,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
    )
    arn: str = cloudwatch.describe_alarms(AlarmNames=[name])["MetricAlarms"][0]["AlarmArn"]
    cloudwatch.set_alarm_state(AlarmName=name, StateValue="OK", StateReason="setup")
    return arn


def _create_distribution(cloudfront: Any) -> str:
    """Create a minimal distribution in front of the bucket.

    Args:
        cloudfront: A moto CloudFront client.

    Returns:
        The distribution id.
    """
    origin_id = "status-page-origin"
    response = cloudfront.create_distribution(
        DistributionConfig={
            "CallerReference": "status-page-test",
            "Comment": "status page",
            "Enabled": True,
            "Origins": {
                "Quantity": 1,
                "Items": [
                    {
                        "Id": origin_id,
                        "DomainName": f"{BUCKET}.s3.amazonaws.com",
                        "S3OriginConfig": {"OriginAccessIdentity": ""},
                    }
                ],
            },
            "DefaultCacheBehavior": {
                "TargetOriginId": origin_id,
                "ViewerProtocolPolicy": "redirect-to-https",
                "MinTTL": 0,
                "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
                "TrustedSigners": {"Enabled": False, "Quantity": 0},
            },
        }
    )
    distribution_id: str = response["Distribution"]["Id"]
    return distribution_id


def components_env(alarm_arns: Mapping[str, str], *, api_name: str = "API") -> str:
    """The `STATUS_PAGE_COMPONENTS` value for the test page.

    `api` watches `api-errors` and `api-latency`; `web` watches `web-errors` and an alarm that
    does not exist.

    Args:
        alarm_arns: The created alarms' ARNs by name.
        api_name: The `api` component's display name.

    Returns:
        The JSON array.
    """
    missing = alarm_arns["web-errors"].replace("web-errors", "deleted-alarm")
    return json.dumps(
        [
            {
                "key": "api",
                "name": api_name,
                "description": "The public API",
                "alarm_arns": [alarm_arns["api-errors"], alarm_arns["api-latency"]],
            },
            {"key": "web", "name": "Web app", "description": None, "alarm_arns": [alarm_arns["web-errors"], missing]},
        ]
    )


@pytest.fixture
def status_page(dynamodb_resource: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[StatusPageWorld]:
    """A deployed status page inside moto, with the environment the module sets.

    Args:
        dynamodb_resource: The moto DynamoDB resource; it also opens the moto account.
        monkeypatch: Sets the environment for the test.

    Yields:
        Handles on the moto resources.
    """
    table = create_table(
        dynamodb_resource,
        TABLE,
        range_key="sk",
        ttl_attribute="expires_at",
        attribute_definitions=[
            {"AttributeName": "gsi1pk", "AttributeType": "S"},
            {"AttributeName": "gsi1sk", "AttributeType": "S"},
        ],
        global_secondary_indexes=[
            {
                "IndexName": "gsi1",
                "KeySchema": [
                    {"AttributeName": "gsi1pk", "KeyType": "HASH"},
                    {"AttributeName": "gsi1sk", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "KEYS_ONLY"},
            }
        ],
    )
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": REGION})
    cloudwatch = boto3.client("cloudwatch", region_name=REGION)
    alarm_arns = {name: _put_alarm(cloudwatch, name) for name in ("api-errors", "api-latency", "web-errors")}
    cloudfront = boto3.client("cloudfront", region_name=REGION)
    distribution_id = _create_distribution(cloudfront)

    environment = {
        "STATUS_PAGE_NAME": "webbpulse",
        "STATUS_PAGE_TITLE": "WebbPulse status",
        "STATUS_PAGE_URL": "https://status.example.com/",
        "STATUS_PAGE_BUCKET": BUCKET,
        "STATUS_PAGE_DISTRIBUTION_ID": distribution_id,
        "STATUS_PAGE_INVALIDATE_ON_CHANGE": "true",
        "STATUS_PAGE_CACHE_MAX_AGE_SECONDS": str(MAX_AGE),
        "STATUS_PAGE_TABLE_NAME": TABLE,
        "STATUS_PAGE_HISTORY_DAYS": str(HISTORY_DAYS),
        "STATUS_PAGE_COMPONENTS": components_env(alarm_arns),
    }
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    reset_runtime()
    yield StatusPageWorld(
        s3=s3,
        cloudwatch=cloudwatch,
        cloudfront=cloudfront,
        table=table,
        distribution_id=distribution_id,
        alarm_arns=alarm_arns,
    )
    reset_runtime()


def _open_incident(impact: str, component_keys: list[str], title: str = "Elevated errors") -> dict[str, Any]:
    """Open an incident through the API and return it.

    Args:
        impact: The incident impact.
        component_keys: The components it names.
        title: The incident title.

    Returns:
        The created incident.
    """
    response = request(
        "POST",
        "/incidents",
        {"title": title, "impact": impact, "component_keys": component_keys, "message": "Looking into it."},
    )
    assert response["statusCode"] == 201, f"creating an incident must answer 201, got {response!r}"
    incident: dict[str, Any] = json_body(response)["incident"]
    return incident


def test_a_component_is_degraded_when_any_alarm_fires(status_page: StatusPageWorld) -> None:
    """One alarm in ALARM degrades its component; the others stay operational."""
    status_page.set_alarm("api-latency", "ALARM")

    result = refresh()

    assert status_page.statuses() == {"api": "degraded", "web": "operational"}
    assert result["overall"] == "degraded", f"the overall status is the worst component's, got {result!r}"
    assert status_page.status_json()["overall"] == "degraded"


def test_insufficient_data_and_missing_alarms_count_as_operational(status_page: StatusPageWorld) -> None:
    """INSUFFICIENT_DATA and a configured alarm CloudWatch no longer has both read as operational."""
    status_page.set_alarm("web-errors", "INSUFFICIENT_DATA")

    refresh()

    assert status_page.statuses() == {"api": "operational", "web": "operational"}
    assert status_page.status_json()["overall"] == "operational"


def test_an_open_incident_overrides_the_alarms_of_the_components_it_names(status_page: StatusPageWorld) -> None:
    """An open incident's impact wins over alarm state, both up and down, until it resolves."""
    status_page.set_alarm("api-errors", "ALARM")
    _open_incident("maintenance", ["api"])
    _open_incident("major_outage", ["web"])

    assert status_page.statuses() == {"api": "maintenance", "web": "major_outage"}
    assert status_page.status_json()["overall"] == "major_outage"


def test_the_worst_of_several_open_incidents_wins(status_page: StatusPageWorld) -> None:
    """Two open incidents naming one component publish the more severe impact."""
    _open_incident("degraded", ["web"])
    _open_incident("partial_outage", ["web", "api"])

    assert status_page.statuses() == {"api": "partial_outage", "web": "partial_outage"}


def test_resolving_an_incident_returns_the_component_to_its_alarm_status(status_page: StatusPageWorld) -> None:
    """Once the incident resolves, the component falls back to what its alarms say."""
    status_page.set_alarm("api-errors", "ALARM")
    incident = _open_incident("major_outage", ["api"])

    response = request("POST", f"/incidents/{incident['id']}/updates", {"message": "Fixed.", "status": "resolved"})

    assert response["statusCode"] == 200, response
    assert status_page.statuses() == {"api": "degraded", "web": "operational"}
    published = status_page.status_json()["incidents"]
    assert [item["status"] for item in published] == ["resolved"], "a recently resolved incident stays listed"


def test_an_alarm_event_rereads_every_alarm_so_invocations_converge(status_page: StatusPageWorld) -> None:
    """An event naming one alarm still publishes the state of every alarm, including ones it did not name."""
    status_page.set_alarm("api-errors", "ALARM")
    status_page.set_alarm("web-errors", "ALARM")

    handler(alarm_event(status_page.alarm_arns["api-errors"], "ALARM"), None)

    assert status_page.statuses() == {"api": "degraded", "web": "degraded"}

    status_page.set_alarm("api-errors", "OK")
    handler(alarm_event(status_page.alarm_arns["web-errors"], "ALARM"), None)

    assert status_page.statuses() == {"api": "operational", "web": "degraded"}, (
        "a late event for another alarm must still publish api's recovery"
    )


def test_the_distribution_is_invalidated_only_when_a_status_changes(status_page: StatusPageWorld) -> None:
    """A refresh that changes nothing writes the page but creates no invalidation."""
    refresh()
    assert status_page.invalidation_count() == 0, "a first refresh with every component operational changes nothing"

    status_page.set_alarm("api-errors", "ALARM")
    first = refresh()
    assert first["invalidated"] is True
    assert first["changed_components"] == ["api"]
    assert status_page.invalidation_count() == 1

    second = refresh()
    assert second["invalidated"] is False
    assert status_page.invalidation_count() == 1, "an unchanged refresh must not invalidate"

    status_page.set_alarm("api-errors", "OK")
    refresh()
    assert status_page.invalidation_count() == 2


def test_an_invalidation_covers_the_page_paths(status_page: StatusPageWorld) -> None:
    """The invalidation names `/`, `/index.html` and `/status.json`."""
    status_page.set_alarm("web-errors", "ALARM")
    refresh()

    summary = status_page.cloudfront.list_invalidations(DistributionId=status_page.distribution_id)
    invalidation_id = summary["InvalidationList"]["Items"][0]["Id"]
    detail = status_page.cloudfront.get_invalidation(DistributionId=status_page.distribution_id, Id=invalidation_id)
    paths = detail["Invalidation"]["InvalidationBatch"]["Paths"]["Items"]
    assert sorted(paths) == ["/", "/index.html", "/status.json"]


def test_an_incident_change_invalidates_even_when_no_status_changes(status_page: StatusPageWorld) -> None:
    """Posting an update that leaves every status as it was still invalidates, since the incident changed."""
    incident = _open_incident("degraded", ["web"])
    assert status_page.invalidation_count() == 1

    request("POST", f"/incidents/{incident['id']}/updates", {"message": "Still digging.", "status": "identified"})

    assert status_page.invalidation_count() == 2


def test_invalidation_can_be_turned_off(status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch) -> None:
    """With STATUS_PAGE_INVALIDATE_ON_CHANGE=false a change still publishes but never invalidates."""
    monkeypatch.setenv("STATUS_PAGE_INVALIDATE_ON_CHANGE", "false")
    reset_runtime()
    status_page.set_alarm("api-errors", "ALARM")

    result = refresh()

    assert result["changed_components"] == ["api"]
    assert result["invalidated"] is False
    assert status_page.invalidation_count() == 0
    assert status_page.statuses()["api"] == "degraded"


@pytest.mark.parametrize(
    ("key", "content_type"),
    [("index.html", "text/html; charset=utf-8"), ("status.json", "application/json")],
)
def test_objects_carry_content_type_and_cache_control(
    status_page: StatusPageWorld, key: str, content_type: str
) -> None:
    """Both objects are written with their Content-Type and the configured max-age."""
    refresh()

    head = status_page.s3.head_object(Bucket=BUCKET, Key=key)

    assert head["ContentType"] == content_type
    assert head["CacheControl"] == f"public, max-age={MAX_AGE}"


def test_status_json_has_the_contract_shape(status_page: StatusPageWorld) -> None:
    """status.json holds generated_at, overall, components in display order and public incidents."""
    _open_incident("partial_outage", ["api"])

    document = status_page.status_json()

    assert set(document) == {"generated_at", "overall", "components", "incidents"}
    assert document["generated_at"].endswith("Z")
    assert document["components"] == [
        {"key": "api", "name": "API", "description": "The public API", "status": "partial_outage"},
        {"key": "web", "name": "Web app", "description": None, "status": "operational"},
    ]
    incident = document["incidents"][0]
    assert incident["impact"] == "partial_outage"
    assert incident["updates"][0]["message"] == "Looking into it."
    assert "created_by" not in incident, "the operator's IAM ARN must not be published"
    assert "author" not in incident["updates"][0], "an update's author must not be published"
    assert CALLER not in json.dumps(document)


def test_a_transition_is_recorded_once_per_change_with_a_ttl(status_page: StatusPageWorld) -> None:
    """Each status change writes one transition that expires after the history window; no change writes none."""
    status_page.set_alarm("api-errors", "ALARM")
    before = int(time.time())
    refresh()
    refresh()
    after = int(time.time())

    transitions = status_page.transitions("api")
    assert len(transitions) == 1, f"an unchanged status must not record a transition, got {transitions!r}"
    transition = transitions[0]
    assert transition["from_status"] == "operational"
    assert transition["to_status"] == "degraded"
    assert transition["gsi1pk"] == "TRANSITION"
    assert transition["sk"] == f"TRANSITION#{transition['gsi1sk']}"
    window = HISTORY_DAYS * 86_400
    assert before + window <= int(transition["expires_at"]) <= after + window
    assert status_page.transitions("web") == [], "a component that never changed records nothing"

    status_page.set_alarm("api-errors", "OK")
    refresh()

    recovered = status_page.transitions("api")[-1]
    assert (recovered["from_status"], recovered["to_status"]) == ("degraded", "operational")


def test_user_and_configured_text_is_html_escaped(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Markup in an incident title, an update and a component name is escaped, and the page has no script."""
    monkeypatch.setenv("STATUS_PAGE_COMPONENTS", components_env(status_page.alarm_arns, api_name="API <b>&</b>"))
    reset_runtime()
    response = request(
        "POST",
        "/incidents",
        {
            "title": "<script>alert('x')</script>",
            "impact": "degraded",
            "component_keys": ["api"],
            "message": '"><img src=x onerror=alert(1)>',
        },
    )
    assert response["statusCode"] == 201, response

    page = status_page.index_html()

    assert "<script" not in page.lower(), "the page must never carry a script element"
    assert "<img" not in page
    assert "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;" in page
    assert "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;" in page
    assert "API &lt;b&gt;&amp;&lt;/b&gt;" in page
    assert page.startswith("<!DOCTYPE html>")


def test_get_incidents_lists_newest_first_with_authors(status_page: StatusPageWorld) -> None:
    """GET /incidents answers every incident, newest first, with its updates and the operator ARN."""
    assert json_body(request("GET", "/incidents")) == {"incidents": [], "page_regenerated": True}
    first = _open_incident("degraded", ["api"], title="First")
    second = _open_incident("maintenance", ["web"], title="Second")
    request("POST", f"/incidents/{first['id']}/updates", {"message": "Found it.", "status": "identified"})

    response = request("GET", "/incidents")

    assert response["statusCode"] == 200
    assert response["headers"]["Content-Type"] == "application/json"
    incidents = json_body(response)["incidents"]
    assert [item["id"] for item in incidents] == [second["id"], first["id"]]
    assert incidents[1]["status"] == "identified"
    assert [update["status"] for update in incidents[1]["updates"]] == ["identified", "investigating"]
    assert incidents[1]["created_by"] == CALLER
    assert incidents[1]["updates"][0]["author"] == CALLER


def test_create_incident_answers_the_stored_incident(status_page: StatusPageWorld) -> None:
    """POST /incidents answers 201 with the incident and reports that the page was regenerated."""
    response = request(
        "POST",
        "/incidents",
        {"title": "  Slow  ", "impact": "degraded", "component_keys": ["api", "api"], "message": "Watching."},
    )

    assert response["statusCode"] == 201
    body = json_body(response)
    assert body["page_regenerated"] is True
    incident = body["incident"]
    assert incident["title"] == "Slow", "titles are trimmed"
    assert incident["component_keys"] == ["api"], "repeated keys are collapsed"
    assert incident["status"] == "investigating"
    assert incident["resolved_at"] is None
    assert status_page.statuses()["api"] == "degraded"


def test_a_base64_body_is_accepted(status_page: StatusPageWorld) -> None:
    """A Function URL may deliver the body base64 encoded."""
    response = request(
        "POST",
        "/incidents",
        {"title": "Encoded", "impact": "degraded", "component_keys": ["web"], "message": "Hi."},
        base64_body=True,
    )

    assert response["statusCode"] == 201, response


@pytest.mark.parametrize(
    ("body", "field"),
    [
        ({"title": "x", "impact": "on_fire", "component_keys": ["api"], "message": "m"}, "impact"),
        ({"title": "", "impact": "degraded", "component_keys": ["api"], "message": "m"}, "title"),
        ({"title": "x", "impact": "degraded", "component_keys": [], "message": "m"}, "component_keys"),
        ({"title": "x", "impact": "degraded", "component_keys": ["api"]}, "message"),
        ({"title": "x", "impact": "degraded", "component_keys": ["api"], "message": "m", "extra": 1}, "extra"),
        ({"title": "x", "impact": "degraded", "component_keys": ["nope"], "message": "m"}, "component_keys"),
    ],
)
def test_create_incident_rejects_an_invalid_body(
    status_page: StatusPageWorld, body: dict[str, Any], field: str
) -> None:
    """A body that breaks the contract answers 422 naming the field, and stores nothing."""
    response = request("POST", "/incidents", body)

    assert response["statusCode"] == 422, response
    payload = json_body(response)
    assert payload["error"] == "validation_error"
    assert any(field in [str(part) for part in error["loc"]] for error in payload["detail"]), payload
    assert json_body(request("GET", "/incidents"))["incidents"] == []


def test_a_body_that_is_not_json_answers_400(status_page: StatusPageWorld) -> None:
    """Malformed JSON is a 400, distinct from a well-formed body that fails validation."""
    response = request("POST", "/incidents", "{not json")

    assert response["statusCode"] == 400
    assert json_body(response)["error"] == "invalid_json"


def test_add_update_rejects_an_invalid_status(status_page: StatusPageWorld) -> None:
    """An update with a status outside the lifecycle answers 422."""
    incident = _open_incident("degraded", ["api"])

    response = request("POST", f"/incidents/{incident['id']}/updates", {"message": "m", "status": "done"})

    assert response["statusCode"] == 422
    assert json_body(response)["detail"][0]["loc"] == ["status"]


def test_add_update_to_an_unknown_incident_answers_404(status_page: StatusPageWorld) -> None:
    """A well-formed id with no incident behind it is a 404."""
    response = request(
        "POST", "/incidents/01ARZ3NDEKTSV4RRFFQ69G5FAV/updates", {"message": "m", "status": "monitoring"}
    )

    assert response["statusCode"] == 404


def test_a_resolved_incident_takes_no_more_updates(status_page: StatusPageWorld) -> None:
    """Updating a resolved incident is a 409 and leaves it resolved."""
    incident = _open_incident("degraded", ["api"])
    path = f"/incidents/{incident['id']}/updates"
    resolved = json_body(request("POST", path, {"message": "Done.", "status": "resolved"}))["incident"]
    assert resolved["resolved_at"] is not None

    response = request("POST", path, {"message": "Again.", "status": "monitoring"})

    assert response["statusCode"] == 409
    listed = json_body(request("GET", "/incidents"))["incidents"][0]
    assert listed["status"] == "resolved"
    assert len(listed["updates"]) == 2


def test_a_request_without_an_iam_caller_is_refused(status_page: StatusPageWorld) -> None:
    """A request the IAM authorizer did not sign is a 403 and changes nothing."""
    response = request(
        "POST",
        "/incidents",
        {"title": "x", "impact": "degraded", "component_keys": ["api"], "message": "m"},
        caller=None,
    )

    assert response["statusCode"] == 403


@pytest.mark.parametrize(
    ("method", "path", "status"),
    [
        ("DELETE", "/incidents", 405),
        ("GET", "/incidents/01ARZ3NDEKTSV4RRFFQ69G5FAV/updates", 405),
        ("GET", "/", 404),
        ("POST", "/incidents/not-a-ulid/updates", 404),
    ],
)
def test_unknown_routes_and_methods(status_page: StatusPageWorld, method: str, path: str, status: int) -> None:
    """Unrouted paths are 404 and unsupported methods 405 with an Allow header."""
    response = request(method, path)

    assert response["statusCode"] == status
    if status == 405:
        assert "Allow" in response["headers"]


def test_listing_incidents_republishes_the_page_without_invalidating(status_page: StatusPageWorld) -> None:
    """GET /incidents re-renders the page from current alarms, as every event does, but is not a change."""
    _open_incident("degraded", ["web"])
    status_page.s3.delete_object(Bucket=BUCKET, Key="status.json")
    invalidations = status_page.invalidation_count()

    response = request("GET", "/incidents")

    assert json_body(response)["page_regenerated"] is True
    assert status_page.statuses() == {"api": "operational", "web": "degraded"}
    assert status_page.invalidation_count() == invalidations


def test_a_failed_regeneration_does_not_fail_the_incident_write(status_page: StatusPageWorld) -> None:
    """When the page cannot be written the incident is still stored and the answer says the page is stale."""
    status_page.s3.delete_bucket(Bucket=BUCKET)

    response = request(
        "POST",
        "/incidents",
        {"title": "Bucket gone", "impact": "degraded", "component_keys": ["api"], "message": "m"},
    )

    assert response["statusCode"] == 201
    assert json_body(response)["page_regenerated"] is False
    assert [item["title"] for item in json_body(request("GET", "/incidents"))["incidents"]] == ["Bucket gone"]


def test_an_unsupported_event_raises(status_page: StatusPageWorld) -> None:
    """An invoke that is none of the three event kinds fails loudly."""
    with pytest.raises(UnsupportedEvent):
        handler({"source": "aws.s3"}, None)


def test_a_malformed_environment_fails_the_invoke(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bad flag or a repeated component key refuses to publish rather than guessing."""
    monkeypatch.setenv("STATUS_PAGE_INVALIDATE_ON_CHANGE", "yes")
    reset_runtime()
    with pytest.raises(ValidationError, match="invalidate_on_change"):
        refresh()

    monkeypatch.setenv("STATUS_PAGE_INVALIDATE_ON_CHANGE", "true")
    components = json.loads(components_env(status_page.alarm_arns))
    monkeypatch.setenv("STATUS_PAGE_COMPONENTS", json.dumps([components[0], components[0]]))
    reset_runtime()
    with pytest.raises(ValidationError, match="repeats the keys"):
        refresh()


def _claim_version(table: Any, version: int) -> None:
    """Advance the publish pointer as a competing run that claimed `version` would.

    Args:
        table: The moto table.
        version: The version the competing run claimed.
    """
    table.put_item(Item={"pk": "PAGE", "sk": "META", "version": version, "invalidation_pending": False})


@dataclass(frozen=True, slots=True)
class FakeLambdaContext:
    """The parts of a Lambda context the handler reads, with a fixed remaining time."""

    remaining_ms: int
    aws_request_id: str = "req-1"

    def get_remaining_time_in_millis(self) -> int:
        """The invocation's remaining time.

        Returns:
            `remaining_ms`.
        """
        return self.remaining_ms


def _stale_pointer_for(monkeypatch: pytest.MonkeyPatch, *, calls: int) -> list[int]:
    """Make the first `calls` pointer reads return version 0, as runs that keep losing the claim.

    Args:
        monkeypatch: Patches the store.
        calls: How many reads come back stale before the real pointer is read.

    Returns:
        A list that grows by one per pointer read, for counting them.
    """
    real = StatusPageStore.read_pointer
    reads: list[int] = []

    def read_pointer(self: StatusPageStore) -> PublishPointer:
        reads.append(1)
        if len(reads) <= calls:
            return PublishPointer(version=0, invalidation_pending=False)
        return real(self)

    monkeypatch.setattr(StatusPageStore, "read_pointer", read_pointer)
    return reads


def _conflicting_transactions(monkeypatch: pytest.MonkeyPatch, *, conflicts: int) -> list[int]:
    """Make the next `conflicts` transactions fail with `TransactionConflict`, then run for real.

    Args:
        monkeypatch: Patches the store.
        conflicts: How many transactions are cancelled before the real one runs.

    Returns:
        A list that grows by one per transaction sent, for counting them.
    """
    real = StatusPageStore.transact_write
    calls: list[int] = []

    def transact_write(self: StatusPageStore, actions: Any, **kwargs: Any) -> None:
        calls.append(1)
        if len(calls) <= conflicts:
            raise TransactionCanceled([{"Code": "None"}, {"Code": "TransactionConflict"}])
        real(self, actions, **kwargs)

    monkeypatch.setattr(StatusPageStore, "transact_write", transact_write)
    return calls


def _stale_pointer_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the first pointer read return version 0, as a run that read before a competitor claimed.

    Args:
        monkeypatch: Patches the store.
    """
    real = StatusPageStore.read_pointer
    calls: list[int] = []

    def read_pointer(self: StatusPageStore) -> PublishPointer:
        calls.append(1)
        if len(calls) == 1:
            return PublishPointer(version=0, invalidation_pending=False)
        return real(self)

    monkeypatch.setattr(StatusPageStore, "read_pointer", read_pointer)


def test_a_new_incident_is_published_even_when_the_index_has_not_caught_up(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rebuild after a write merges the written incident in, so a lagging index cannot hide it."""
    monkeypatch.setattr(StatusPageStore, "list_incidents", lambda self, **kwargs: [])

    response = request(
        "POST",
        "/incidents",
        {"title": "Lagging index", "impact": "major_outage", "component_keys": ["web"], "message": "m"},
    )

    assert json_body(response)["page_regenerated"] is True
    assert status_page.statuses() == {"api": "operational", "web": "major_outage"}
    assert [item["title"] for item in status_page.status_json()["incidents"]] == ["Lagging index"]
    assert status_page.invalidation_count() == 1


def test_a_resolve_is_published_even_when_the_index_still_lists_the_open_incident(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The written incident replaces the stale copy the listing returns, by id."""
    incident = _open_incident("major_outage", ["api"])
    stale = [Incident.model_validate(json_body(request("GET", "/incidents"))["incidents"][0])]
    monkeypatch.setattr(StatusPageStore, "list_incidents", lambda self, **kwargs: stale)

    request("POST", f"/incidents/{incident['id']}/updates", {"message": "Fixed.", "status": "resolved"})

    assert status_page.statuses() == {"api": "operational", "web": "operational"}
    assert [item["status"] for item in status_page.status_json()["incidents"]] == ["resolved"]


def test_a_run_that_cannot_claim_the_publish_writes_nothing(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run that never wins the pointer records no change, writes no object, and fails so it is retried."""
    _claim_version(status_page.table, 7)
    _stale_pointer_for(monkeypatch, calls=MAX_PUBLISH_ATTEMPTS)
    status_page.set_alarm("api-errors", "ALARM")

    with pytest.raises(PublishSuperseded) as raised:
        refresh()

    assert raised.value.attempts == MAX_PUBLISH_ATTEMPTS
    assert status_page.s3.list_objects_v2(Bucket=BUCKET).get("KeyCount") == 0
    assert status_page.transitions("api") == []
    assert status_page.invalidation_count() == 0


def test_a_run_that_loses_the_claim_starts_over_against_fresh_state(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Losing the claim once is a retry, not a lost update: the run publishes on its next pass."""
    _claim_version(status_page.table, 1)
    _stale_pointer_once(monkeypatch)
    status_page.set_alarm("api-errors", "ALARM")

    result = refresh()

    assert result["changed_components"] == ["api"]
    assert status_page.statuses()["api"] == "degraded"
    assert len(status_page.transitions("api")) == 1


def test_two_runs_cannot_record_conflicting_transitions(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run that diffed against a status another run already replaced records nothing for it."""
    status_page.set_alarm("api-errors", "ALARM")
    refresh()
    real = StatusPageStore.current_statuses
    calls: list[int] = []

    def current_statuses(self: StatusPageStore, keys: list[str]) -> dict[str, ComponentStatus]:
        calls.append(1)
        return {} if len(calls) == 1 else real(self, keys)

    monkeypatch.setattr(StatusPageStore, "current_statuses", current_statuses)

    result = refresh()

    assert result["changed_components"] == []
    assert len(status_page.transitions("api")) == 1, "the stale diff must not record a second transition"


def test_a_run_overtaken_after_writing_republishes_the_newer_state(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When a newer run claims a version while this one writes, this run's late objects are replaced."""
    real = StatusPageStore.read_pointer
    calls: list[int] = []

    def read_pointer(self: StatusPageStore) -> PublishPointer:
        calls.append(1)
        if len(calls) == 2:
            status_page.set_alarm("api-errors", "ALARM")
            _claim_version(status_page.table, 2)
        return real(self)

    monkeypatch.setattr(StatusPageStore, "read_pointer", read_pointer)

    result = refresh()

    assert status_page.statuses()["api"] == "degraded", "the stale operational page must not be left in the bucket"
    assert result["invalidated"] is True


def test_a_persistent_transaction_conflict_is_a_retryable_503_not_a_resolved_incident(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A write that conflicts on its retry too is answered 503 with Retry-After, never 409."""
    incident = _open_incident("degraded", ["api"])
    calls = _conflicting_transactions(monkeypatch, conflicts=2)

    response = request("POST", f"/incidents/{incident['id']}/updates", {"message": "m", "status": "monitoring"})

    assert len(calls) == 2
    assert response["statusCode"] == 503
    assert response["headers"]["Retry-After"] == "1"
    assert json_body(response)["error"] == "write_conflict"


def test_any_other_cancellation_of_an_incident_write_is_still_a_fault(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a conflict is retried; a throttled transaction is raised at once."""
    incident = _open_incident("degraded", ["api"])
    calls: list[int] = []

    def throttled(self: StatusPageStore, actions: Any, **kwargs: Any) -> None:
        calls.append(1)
        raise TransactionCanceled([{"Code": "None"}, {"Code": "ThrottlingError"}])

    monkeypatch.setattr(StatusPageStore, "transact_write", throttled)

    with pytest.raises(TransactionCanceled):
        request("POST", f"/incidents/{incident['id']}/updates", {"message": "m", "status": "monitoring"})
    assert len(calls) == 1


def test_updates_in_the_same_millisecond_are_all_kept(status_page: StatusPageWorld) -> None:
    """Two updates stamped with one time keep distinct keys rather than overwriting each other."""
    store = StatusPageStore(TABLE, region_name=REGION)
    at = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
    store.create_incident(
        incident_id="01KCA0000000000000000000AA",
        title="t",
        impact="degraded",
        component_keys=["api"],
        message="first",
        author=CALLER,
        at=at,
    )

    store.add_update("01KCA0000000000000000000AA", status="identified", message="second", author=CALLER, at=at)
    incident = store.add_update(
        "01KCA0000000000000000000AA", status="monitoring", message="third", author=CALLER, at=at
    )

    assert sorted(update.message for update in incident.updates) == ["first", "second", "third"]


def test_the_previous_status_survives_the_expiry_of_every_transition(status_page: StatusPageWorld) -> None:
    """With the transitions expired, an unchanged status still records nothing and invalidates nothing."""
    status_page.set_alarm("api-errors", "ALARM")
    refresh()
    for transition in status_page.transitions("api"):
        status_page.table.delete_item(Key={"pk": transition["pk"], "sk": transition["sk"]})
    invalidations = status_page.invalidation_count()

    result = refresh()

    assert result["changed_components"] == []
    assert status_page.transitions("api") == []
    assert status_page.invalidation_count() == invalidations


def test_an_open_incident_never_drops_off_behind_the_resolved_history(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the resolved history is capped; the oldest open incident still shows and still overrides."""
    monkeypatch.setattr(store_module, "MAX_RESOLVED_INCIDENTS", 2)
    _open_incident("major_outage", ["api"], title="Still open")
    for number in range(3):
        resolved = _open_incident("degraded", ["web"], title=f"Resolved {number}")
        request("POST", f"/incidents/{resolved['id']}/updates", {"message": "Done.", "status": "resolved"})

    refresh()

    incidents = status_page.status_json()["incidents"]
    assert "Still open" in [item["title"] for item in incidents]
    assert len([item for item in incidents if item["status"] == "resolved"]) == 2
    assert status_page.statuses() == {"api": "major_outage", "web": "operational"}


def test_a_page_with_more_components_than_one_publish_can_record_is_refused(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every publish records its changes in one transaction, so the component count is capped."""
    components: list[dict[str, object]] = [
        {"key": f"c{index}", "name": f"C{index}", "description": None, "alarm_arns": []}
        for index in range(MAX_COMPONENTS + 1)
    ]
    monkeypatch.setenv("STATUS_PAGE_COMPONENTS", json.dumps(components))
    reset_runtime()

    with pytest.raises(ValidationError, match="components"):
        refresh()


def test_a_transaction_conflict_on_the_pointer_is_a_lost_claim_not_a_crash(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DynamoDB usually cancels one of two overlapping claims as a conflict; that run starts over."""
    real = StatusPageStore.transact_write
    calls: list[int] = []

    def transact_write(self: StatusPageStore, actions: Any, **kwargs: Any) -> None:
        calls.append(1)
        if len(calls) == 1:
            raise TransactionCanceled([{"Code": "TransactionConflict"}, {"Code": "None"}])
        real(self, actions, **kwargs)

    monkeypatch.setattr(StatusPageStore, "transact_write", transact_write)
    status_page.set_alarm("api-errors", "ALARM")

    result = refresh()

    assert len(calls) == 2, "the conflicted claim must be retried once"
    assert result["changed_components"] == ["api"]
    assert status_page.statuses()["api"] == "degraded"


def test_a_superseded_run_keeps_starting_over_while_the_invocation_has_time(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With a Lambda deadline, a run is bounded by its remaining time rather than a fixed count."""
    _claim_version(status_page.table, 1)
    reads = _stale_pointer_for(monkeypatch, calls=MAX_PUBLISH_ATTEMPTS + 1)
    status_page.set_alarm("api-errors", "ALARM")

    result = handler({"status_page": "refresh"}, FakeLambdaContext(remaining_ms=60_000))

    assert "statusCode" not in result
    assert result["changed_components"] == ["api"]
    assert len(reads) > MAX_PUBLISH_ATTEMPTS + 1
    assert status_page.statuses()["api"] == "degraded"


def test_a_superseded_run_out_of_time_fails_instead_of_leaving_a_stale_page(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Inside the safety margin a superseded run raises after one pass, so Lambda retries it."""
    _claim_version(status_page.table, 1)
    reads = _stale_pointer_for(monkeypatch, calls=100)

    with pytest.raises(PublishSuperseded):
        handler({"status_page": "refresh"}, FakeLambdaContext(remaining_ms=PUBLISH_SAFETY_MARGIN_MS))

    assert len(reads) == 1


def test_a_superseded_request_reports_the_page_as_not_regenerated(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The incident is stored either way, but the answer must not claim the page is current."""
    _claim_version(status_page.table, 1)
    _stale_pointer_for(monkeypatch, calls=100)

    response = request(
        "POST", "/incidents", {"title": "t", "impact": "degraded", "component_keys": ["api"], "message": "m"}
    )

    assert response["statusCode"] == 201
    assert json_body(response)["page_regenerated"] is False


def test_an_open_incident_the_index_does_not_show_still_overrides_its_component(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run that did not write the incident reads open incidents consistently, not from the index."""
    _open_incident("major_outage", ["web"], title="Unindexed")
    real = Repository.query

    def query(self: Repository, key_condition: Any, **kwargs: Any) -> Page:
        if kwargs.get("index_name") == "gsi1":
            return Page(items=[], last_evaluated_key=None, count=0, scanned_count=0)
        return real(self, key_condition, **kwargs)

    monkeypatch.setattr(Repository, "query", query)

    result = refresh()

    assert result["changed_components"] == []
    assert status_page.statuses() == {"api": "operational", "web": "major_outage"}
    assert [item["title"] for item in status_page.status_json()["incidents"]] == ["Unindexed"]
    assert len(status_page.transitions("web")) == 1, "the lagging index must not record a false recovery"


def test_incidents_resolved_before_the_history_window_are_not_read(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only incidents the page will publish are read in full, so old history costs nothing per run."""
    old = "2020-01-01T00:00:00.000Z"
    status_page.table.put_item(
        Item={
            "pk": "INCIDENT#01DXF6DT000000000000000000",
            "sk": "META",
            "gsi1pk": "INCIDENT",
            "gsi1sk": old,
            "id": "01DXF6DT000000000000000000",
            "title": "Ancient",
            "impact": "degraded",
            "status": "resolved",
            "component_keys": ["api"],
            "started_at": old,
            "resolved_at": old,
            "created_by": CALLER,
        }
    )
    real = StatusPageStore.get_incident
    read: list[str] = []

    def get_incident(self: StatusPageStore, incident_id: str) -> Incident | None:
        read.append(incident_id)
        return real(self, incident_id)

    monkeypatch.setattr(StatusPageStore, "get_incident", get_incident)

    refresh()

    assert read == []
    assert status_page.status_json()["incidents"] == []


def test_a_conflicting_incident_create_is_retried_once_and_succeeds(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two operators writing incidents at once share PAGE/OPEN; one conflict is absorbed."""
    calls = _conflicting_transactions(monkeypatch, conflicts=1)

    response = request(
        "POST", "/incidents", {"title": "t", "impact": "degraded", "component_keys": ["api"], "message": "m"}
    )

    assert response["statusCode"] == 201
    assert len(calls) >= 2
    assert status_page.statuses()["api"] == "degraded"


def test_a_slow_pass_stops_the_retries_before_the_invocation_runs_out(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pass that took 40s is not started again with 60s left, though 60s clears the fixed margin."""
    _claim_version(status_page.table, 1)
    reads = _stale_pointer_for(monkeypatch, calls=100)
    ticks = iter(range(0, 10_000, 40))
    monkeypatch.setattr(service_module, "monotonic", lambda: float(next(ticks)))

    with pytest.raises(PublishSuperseded):
        handler({"status_page": "refresh"}, FakeLambdaContext(remaining_ms=60_000))

    assert len(reads) == 1


def test_a_transaction_conflict_clearing_the_invalidation_flag_is_left_to_the_newer_run(
    status_page: StatusPageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """UpdateItem raises TransactionConflictException while a newer claim holds the pointer; that is not a fault."""

    def conflicted(self: StatusPageStore, *args: Any, **kwargs: Any) -> None:
        raise ClientError(
            {"Error": {"Code": "TransactionConflictException", "Message": "ongoing transaction"}}, "UpdateItem"
        )

    monkeypatch.setattr(StatusPageStore, "update", conflicted)
    status_page.set_alarm("api-errors", "ALARM")

    result = refresh()

    assert result["invalidated"] is True
    assert status_page.statuses()["api"] == "degraded"


def test_the_open_set_empties_when_the_last_open_incident_resolves(status_page: StatusPageWorld) -> None:
    """A leaked id in PAGE/OPEN would be invisible on the page, so the store must remove every one."""
    store = StatusPageStore(TABLE, region_name=REGION)
    at = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
    for incident_id in ("01KCA0000000000000000000AA", "01KCA0000000000000000000AB"):
        store.create_incident(
            incident_id=incident_id,
            title="t",
            impact="degraded",
            component_keys=["api"],
            message="m",
            author=CALLER,
            at=at,
        )
    assert store.open_incident_ids() == ["01KCA0000000000000000000AB", "01KCA0000000000000000000AA"]

    for incident_id in ("01KCA0000000000000000000AA", "01KCA0000000000000000000AB"):
        store.add_update(incident_id, status="resolved", message="fixed", author=CALLER, at=at)

    assert store.open_incident_ids() == []
    item = status_page.table.get_item(Key={"pk": "PAGE", "sk": "OPEN"}, ConsistentRead=True).get("Item", {})
    assert not item.get("incident_ids")
