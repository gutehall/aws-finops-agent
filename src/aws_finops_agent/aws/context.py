"""The boto3 session and clients for one scan.

This is the only module that builds boto3 sessions or clients. Analyzers get clients from
a `ScanContext`, or through the handles in `aws_finops_agent.aws.scan_scope`.
"""

from __future__ import annotations

import os
import threading
from typing import Any

import boto3
from botocore.configloader import load_config
from botocore.exceptions import ConfigNotFound

# Cost Explorer, Price List, and the global services are served from us-east-1.
GLOBAL_REGION = "us-east-1"
FALLBACK_REGION = "eu-west-1"


class ScanContext:
    """Holds the profile session and the active region for one scan.

    Analyzers ask it for clients instead of constructing them at import time. With a
    profile the session reads that profile from the shared config (SSO, assume-role with
    its MFA prompt, and credential_process included); without one it uses the default
    credential chain (environment, AWS_PROFILE, container or instance role).
    Client creation is serialised, so analyzers on worker threads can share one context.
    """

    def __init__(self, *, profile: str | None = None, region: str) -> None:
        self.profile = profile
        self.session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        self._region = region
        self._regional: dict[str, Any] = {}
        self._global: dict[tuple[str, str], Any] = {}
        self._lock = threading.RLock()

    @property
    def region(self) -> str:
        return self._region

    def use(self, region: str) -> None:
        """Switch the active region and drop the clients bound to the previous one."""
        with self._lock:
            if region == self._region:
                return
            for client in self._regional.values():
                client.close()
            self._regional.clear()
            self._region = region

    def regional_client(self, service: str) -> Any:
        """A client bound to the active region, cached until `use()` switches region."""
        with self._lock:
            client = self._regional.get(service)
            if client is None:
                client = self._create(service, self._region)
                self._regional[service] = client
            return client

    def global_client(self, service: str, region: str = GLOBAL_REGION) -> Any:
        """A client pinned to one region (us-east-1 unless given), created once and kept across
        `use()`. Cost Explorer, Price List, S3, CloudFront, Route 53 and Savings Plans live here.
        """
        with self._lock:
            key = (service, region)
            client = self._global.get(key)
            if client is None:
                client = self._create(service, region)
                self._global[key] = client
            return client

    def ec2(self) -> Any:
        return self.regional_client("ec2")

    def cloudwatch(self) -> Any:
        return self.regional_client("cloudwatch")

    def cost_explorer(self) -> Any:
        return self.global_client("ce")

    def pricing(self) -> Any:
        return self.global_client("pricing")

    def s3(self) -> Any:
        return self.global_client("s3")

    def cloudfront(self) -> Any:
        return self.global_client("cloudfront")

    def route53(self) -> Any:
        return self.global_client("route53")

    def savings_plans(self) -> Any:
        return self.global_client("savingsplans")

    def destroy(self) -> None:
        """Release every client this context created."""
        with self._lock:
            for client in [*self._regional.values(), *self._global.values()]:
                client.close()
            self._regional.clear()
            self._global.clear()

    def _create(self, service: str, region: str) -> Any:
        # S3 buckets live in many regions; botocore's S3 client follows the region redirect
        # on its own, so no extra setting is needed for it.
        return self.session.client(service, region_name=region)


def default_regions(profile: str | None = None) -> list[str]:
    """Regions to scan when `--regions` is not given: the profile's region in the shared
    config file, otherwise eu-west-1.
    """
    name = profile if profile is not None else os.environ.get("AWS_PROFILE", "default")
    path = os.path.expanduser(os.environ.get("AWS_CONFIG_FILE") or "~/.aws/config")
    try:
        profiles = load_config(path).get("profiles", {})
    except ConfigNotFound:
        profiles = {}
    region = profiles.get(name, {}).get("region")
    return [region or FALLBACK_REGION]
