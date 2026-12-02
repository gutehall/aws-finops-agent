import threading
import time

from aws_finops_agent.analyze import analyze_services
from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_region
from aws_finops_agent.models import ActiveService, ServiceAnalysisResult, ServiceMetrics, WasteDetectionResult
from aws_finops_agent.services.analyzer_registry import AnalyzerCatalog, AnalyzerEntry

EC2 = "Amazon Elastic Compute Cloud - Compute"
CLOUDFRONT = "Amazon CloudFront"
RDS = "Amazon Relational Database Service"


def service(name, monthly_cost):
    return ActiveService(
        service_name=name, aws_service_code="", monthly_cost=monthly_cost, usage_quantity=0,
        currency="USD", has_analyzer=True,
    )


class RecordingAnalyzer:
    """Records where it ran and fails if the region changes mid-run."""

    def __init__(self, name, runs, lock):
        self.service_name = name
        self.version = "test"
        self.enabled = True
        self.priority = 1
        self._runs = runs
        self._lock = lock

    def analyze(self, ctx=None):
        region = ctx.region
        time.sleep(0.02)
        if scan_region() != region or ctx.region != region:
            raise RuntimeError("region switched while in flight")
        with self._lock:
            self._runs.append(f"{self.service_name}@{region}")
        return ServiceAnalysisResult(
            service_name=self.service_name, analyzed=True, resource_count=1, total_monthly_cost=0,
            recommendations=[],
            waste_detected=[
                WasteDetectionResult(
                    resource_id=f"{self.service_name}-1", resource_type=self.service_name,
                    waste_type="idle", severity="low", estimated_monthly_cost=1, description="",
                    recommendation="", auto_remediable=False,
                )
            ],
            metrics=ServiceMetrics(), analysis_time=0,
        )

    def detect_waste(self):
        return []

    def get_right_sizing_recommendations(self):
        return []


def catalog(runs, lock):
    def entry(scope, name):
        return AnalyzerEntry(scope=scope, load=lambda: RecordingAnalyzer(name, runs, lock))

    return AnalyzerCatalog(
        analyzers={
            "ec2": entry("regional", "ec2"),
            "rds": entry("regional", "rds"),
            "cloudfront": entry("global", "cloudfront"),
        },
        services={"EC2": "ec2", "RDS": "rds", "CloudFront": "cloudfront"},
    )


def test_runs_global_analyzers_once_and_regional_analyzers_once_per_region(aws_env):
    runs, lock = [], threading.Lock()
    ctx = ScanContext(region="eu-west-1")
    results = analyze_services(
        ctx, [service(RDS, 5), service(CLOUDFRONT, 1), service(EC2, 10)],
        regions=["eu-west-1", "eu-north-1"], concurrency=2, catalog=catalog(runs, lock),
    )

    assert len([r for r in runs if r.startswith("cloudfront")]) == 1
    assert sorted(r for r in runs if not r.startswith("cloudfront")) == [
        "ec2@eu-north-1", "ec2@eu-west-1", "rds@eu-north-1", "rds@eu-west-1",
    ]
    assert [f"{r.service_name}@{r.region or 'global'}" for r in results] == [
        "cloudfront@global", "ec2@eu-west-1", "rds@eu-west-1", "ec2@eu-north-1", "rds@eu-north-1",
    ]
    north = next(r for r in results if r.service_name == "ec2" and r.region == "eu-north-1")
    assert north.waste_detected[0].region == "eu-north-1"
    assert results[0].waste_detected[0].region is None


def test_regions_run_one_at_a_time_and_report_on_analyzer_region(aws_env):
    runs, lock = [], threading.Lock()
    events = []
    ctx = ScanContext(region="eu-west-1")

    def on_analyzer(name, region):
        with lock:
            events.append(("start", name, region))
        return lambda: events.append(("end", name, region))

    analyze_services(
        ctx, [service(RDS, 5), service(CLOUDFRONT, 1), service(EC2, 10)],
        regions=["eu-west-1", "eu-north-1"], concurrency=4, catalog=catalog(runs, lock),
        on_analyzer=on_analyzer,
    )
    # Every analyzer of a pass ends before the next pass starts.
    passes = [None, "eu-west-1", "eu-north-1"]
    positions = {p: [i for i, e in enumerate(events) if e[2] == p] for p in passes}
    for earlier, later in zip(passes, passes[1:]):
        assert max(positions[earlier]) < min(positions[later])
    assert {e[1] for e in events if e[2] is None} == {CLOUDFRONT}
    assert {e[1] for e in events if e[2] == "eu-north-1"} == {EC2, RDS}
    assert ctx.region == "eu-north-1"
