"""Resource identity: names and tags recorded during the scan, joined onto findings.

Analyzers call `record_identity()` while they hold the describe or list object. After the
scan, `join_identity()` adds the name and tags to each finding, fills misses from the
Resource Groups Tagging API, and drops resources tagged `CostOptimization=disabled`.
"""

from __future__ import annotations

import logging
import threading
import weakref
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeVar

from aws_finops_agent.aws.context import GLOBAL_REGION
from aws_finops_agent.aws.scan_scope import maybe_scan_context
from aws_finops_agent.models import (
    RightSizingRecommendation,
    ServiceAnalysisResult,
    WasteDetectionResult,
)

if TYPE_CHECKING:
    from aws_finops_agent.aws.context import ScanContext

logger = logging.getLogger(__name__)

# Tag values that opt a resource out of the scan. The single source of truth for them.
EXCLUSION_TAGS: Mapping[str, str] = {"CostOptimization": "disabled"}

# Region key for resources of global services (CloudFront, Route 53, S3 without a region).
GLOBAL = "global"

TagInput = Iterable[Mapping[str, Any]] | Mapping[str, Any] | None


def is_excluded(tags: Mapping[str, str] | None) -> bool:
    """True when the tags opt the resource out (`CostOptimization=disabled`)."""
    if not tags:
        return False
    return any(tags.get(key) == value for key, value in EXCLUSION_TAGS.items())


def tag_map(tags: TagInput) -> dict[str, str] | None:
    """Normalise SDK tags (`[{Key, Value}]`, `[{key, value}]` or a map) to a map.

    None stays None (tags unknown); an empty list or map is `{}` (no tags).
    """
    if tags is None:
        return None
    out: dict[str, str] = {}
    if isinstance(tags, Mapping):
        for key, value in tags.items():
            out[key] = "" if value is None else value
        return out
    for tag in tags:
        if "Key" in tag:
            key, value = tag.get("Key"), tag.get("Value")
        else:
            key, value = tag.get("key"), tag.get("value")
        if key:
            out[key] = "" if value is None else value
    return out


@dataclass(frozen=True)
class ResourceIdentity:
    id: str
    region: str
    # The `Name` tag, else the API's name attribute; None when neither exists.
    name: str | None = None
    # Every tag; `{}` when the resource has none, None when they are unknown.
    tags: dict[str, str] | None = None


class IdentityIndex:
    """Resource identity recorded by analyzers while they hold the describe or list object.

    Thread-safe: analyzers record from worker threads.
    """

    def __init__(self) -> None:
        self._by_key: dict[str, ResourceIdentity] = {}
        self._lock = threading.Lock()

    def record(
        self, region: str, *, id: str, tags: TagInput = None, name: str | None = None
    ) -> ResourceIdentity:
        tag_values = tag_map(tags)
        recorded_name = (tag_values or {}).get("Name") or name or None
        recorded = ResourceIdentity(id=id, region=region, name=recorded_name, tags=tag_values)

        key = f"{region}|{id}"
        with self._lock:
            previous = self._by_key.get(key)
            if previous is None:
                merged = recorded
            else:
                # A later record never forgets tags or a name an earlier one knew. The tags
                # merge, so a later call that saw no tags cannot erase an exclusion tag.
                merged_tags = (
                    {**(previous.tags or {}), **(recorded.tags or {})}
                    if recorded.tags is not None or previous.tags is not None
                    else None
                )
                merged = ResourceIdentity(
                    id=recorded.id,
                    region=recorded.region,
                    name=recorded.name if recorded.name is not None else previous.name,
                    tags=merged_tags,
                )
            self._by_key[key] = merged
        return merged

    def get(self, region: str, id: str) -> ResourceIdentity | None:
        with self._lock:
            return self._by_key.get(f"{region}|{id}")

    def find(self, id: str) -> ResourceIdentity | None:
        """The record for `id` of a global analyzer's finding, which carries no region: the
        GLOBAL record, else the only regional one. An id seen in several regions is ambiguous.
        """
        found = self.get(GLOBAL, id)
        if found is not None:
            return found
        with self._lock:
            matches = [identity for identity in self._by_key.values() if identity.id == id]
        return matches[0] if len(matches) == 1 else None

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._by_key)

    def __len__(self) -> int:
        return self.size


_indexes: weakref.WeakKeyDictionary[ScanContext, IdentityIndex] = weakref.WeakKeyDictionary()
_indexes_lock = threading.Lock()


def identity_index(ctx: ScanContext) -> IdentityIndex:
    """The identity index owned by one scan."""
    with _indexes_lock:
        index = _indexes.get(ctx)
        if index is None:
            index = IdentityIndex()
            _indexes[ctx] = index
        return index


def record_identity(
    *,
    id: str | None,
    tags: TagInput = None,
    name: str | None = None,
    region: str | None = None,
) -> None:
    """Record a resource for the current scan, where the describe or list object is in hand.

    `region` defaults to the scan's active region; pass `GLOBAL` for global services. Does
    nothing outside a scan or without an id.
    """
    ctx = maybe_scan_context()
    if ctx is None or not id:
        return
    identity_index(ctx).record(region or ctx.region, id=id, tags=tags, name=name)


# Resource types for the `GetResources` fallback, keyed by the analyzer's service_name.
# Specific types where known, else the service prefix.
TAGGING_RESOURCE_TYPES: Mapping[str, tuple[str, ...]] = {
    "EC2": ("ec2:instance",),
    "EBS": ("ec2:volume",),
    "NAT Gateway": ("ec2:natgateway", "ec2:vpc-endpoint"),
    "VPC": ("ec2",),
    "Transit Gateway": ("ec2", "route53"),
    "S3": ("s3",),
    "RDS": ("rds:db",),
    "Database": ("rds", "neptune-db"),
    "DocumentDB": ("rds:cluster", "rds:db"),
    "ELB": ("elasticloadbalancing:loadbalancer",),
    "ElastiCache": ("elasticache",),
    "Lambda": ("lambda:function",),
    "OpenSearch": ("es:domain",),
    "SageMaker": ("sagemaker",),
    "ECS": ("ecs",),
    "Fargate": ("ecs:task",),
    "EKS": ("eks",),
    "Redshift": ("redshift:cluster",),
    "ECR": ("ecr:repository",),
    "API Gateway": ("apigateway",),
    "SQS": ("sqs",),
    "Workflow": ("states", "events"),
    "Storage": ("elasticfilesystem", "fsx", "glacier"),
    "Direct Connect": ("directconnect",),
    "Analytics": ("elasticmapreduce", "glue", "kinesis"),
    "CloudWatch": ("cloudwatch", "logs"),
    "Backup": ("backup",),
    "MSK": ("kafka",),
    "MQ": ("mq",),
    "CloudTrail": ("cloudtrail",),
    "Bedrock": ("bedrock",),
    "WAF": ("wafv2",),
    "Config": ("config",),
    "GuardDuty": ("guardduty",),
    "Macie": ("macie2",),
    "CodeBuild": ("codebuild",),
    "Connect": ("connect",),
    "WorkSpaces": ("workspaces",),
    "KMS": ("kms",),
    "Inspector": ("inspector2",),
    "Timestream": ("timestream",),
    "X-Ray": ("xray",),
    "Transfer": ("transfer",),
    "Outposts": ("outposts",),
    "Amazon Q": ("qbusiness",),
    "CloudFront": ("cloudfront",),
    "Route 53": ("route53",),
}

Finding = TypeVar("Finding", RightSizingRecommendation, WasteDetectionResult)


def join_identity(
    ctx: ScanContext, results: list[ServiceAnalysisResult]
) -> list[ServiceAnalysisResult]:
    """Join findings to the scan's identity index by resource id and region.

    Misses are filled from one `GetResources` pagination per service and region; findings
    for resources tagged `CostOptimization=disabled` are dropped.
    """
    index = identity_index(ctx)
    pages: dict[str, list[dict[str, Any]]] = {}
    failed_regions: list[str] = []

    def lookup(resource_id: str, region: str | None) -> ResourceIdentity | None:
        return index.get(region, resource_id) if region else index.find(resource_id)

    def fallback(service_name: str, region: str | None) -> list[dict[str, Any]] | None:
        types = TAGGING_RESOURCE_TYPES.get(service_name)
        if types is None:
            return None
        api_region = region if region is not None else GLOBAL_REGION
        key = f"{service_name}|{api_region}"
        if key not in pages:
            pages[key] = _list_tagged_resources(ctx, api_region, types, failed_regions)
        return pages[key]

    def join(finding: Finding, result: ServiceAnalysisResult) -> Finding | None:
        region = finding.region if finding.region is not None else result.region
        identity = lookup(finding.resource_id, region)
        if identity is None or identity.tags is None:
            # Tags unknown: look in the finding's region, else the region recorded for it
            # (an S3 bucket's).
            known_region = (
                identity.region if identity is not None and identity.region != GLOBAL else None
            )
            resources = fallback(
                result.service_name, region if region is not None else known_region
            )
            match = _match_arn(resources, finding.resource_id) if resources else None
            if match is not None:
                tags = tag_map(match.get("Tags") or []) or {}
                name = tags.get("Name") or (identity.name if identity is not None else None)
                if region is not None:
                    joined_region = region
                elif identity is not None:
                    joined_region = identity.region
                else:
                    joined_region = GLOBAL
                identity = ResourceIdentity(
                    id=finding.resource_id,
                    region=joined_region,
                    name=name or None,
                    tags=tags,
                )
        if identity is None:
            return finding
        if is_excluded(identity.tags):
            return None
        update: dict[str, Any] = {}
        if identity.name is not None and finding.name is None:
            update["name"] = identity.name
        if identity.tags is not None:
            update["tags"] = dict(identity.tags)
        # Global analyzers' findings carry no region; take the recorded one (an S3 bucket's).
        if finding.region is None and identity.region != GLOBAL:
            update["region"] = identity.region
        return finding.model_copy(update=update)

    joined: list[ServiceAnalysisResult] = []
    for result in results:
        recommendations = [join(f, result) for f in result.recommendations]
        waste = [join(f, result) for f in result.waste_detected]
        joined.append(
            result.model_copy(
                update={
                    "recommendations": [f for f in recommendations if f is not None],
                    "waste_detected": [f for f in waste if f is not None],
                }
            )
        )
    # One warning per region: warnings_from copies result.warnings into the report.
    seen: set[str] = set()
    region_warnings: list[str] = []
    for region in failed_regions:
        if region in seen:
            continue
        seen.add(region)
        region_warnings.append(
            f"tag:GetResources failed in {region}; exclusion tags may not be applied"
        )
    if region_warnings and joined:
        first = joined[0]
        joined[0] = first.model_copy(update={"warnings": [*first.warnings, *region_warnings]})
    return joined


def _arn_resource_matches(arn: str, id: str) -> bool:
    """True when `arn` identifies `id` (full ARN, exact resource part, or final segment)."""
    if arn == id:
        return True
    parts = arn.split(":", 5)
    if len(parts) < 6:
        return False
    resource = parts[5]
    if resource == id:
        return True
    if "/" in resource and resource.rsplit("/", 1)[1] == id:
        return True
    if ":" in resource and resource.rsplit(":", 1)[1] == id:
        return True
    return False


def _match_arn(resources: list[dict[str, Any]], id: str) -> dict[str, Any] | None:
    """The resource whose ARN identifies `id`. ARNs are only read, never built."""
    for resource in resources:
        arn = resource.get("ResourceARN")
        if arn is not None and _arn_resource_matches(arn, id):
            return resource
    return None


def _list_tagged_resources(
    ctx: ScanContext,
    region: str,
    types: tuple[str, ...],
    failed_regions: list[str] | None = None,
) -> list[dict[str, Any]]:
    # Pinned per region: the join runs after the scan, so it must not switch ctx.use().
    client = ctx.global_client("resourcegroupstaggingapi", region)
    out: list[dict[str, Any]] = []
    token: str | None = None
    try:
        while True:
            params: dict[str, Any] = {"ResourceTypeFilters": list(types)}
            if token:
                params["PaginationToken"] = token
            page = client.get_resources(**params)
            out.extend(page.get("ResourceTagMappingList") or [])
            token = page.get("PaginationToken") or None
            if not token:
                break
    except Exception as error:
        # Without tag:GetResources the misses keep no identity; say so rather than drop
        # tags silently. The report warning is attached by join_identity.
        logger.warning(
            "[identity] GetResources failed in %s; %d resources read before the error: %r",
            region,
            len(out),
            error,
        )
        if failed_regions is not None:
            failed_regions.append(region)
    return out


__all__ = [
    "EXCLUSION_TAGS",
    "GLOBAL",
    "TAGGING_RESOURCE_TYPES",
    "IdentityIndex",
    "ResourceIdentity",
    "identity_index",
    "is_excluded",
    "join_identity",
    "record_identity",
    "tag_map",
]
