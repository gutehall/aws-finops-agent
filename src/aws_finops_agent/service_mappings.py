"""Cost Explorer service names mapped to service codes, categories, and analyzer coverage."""

from __future__ import annotations

from aws_finops_agent.models import ServiceCategory, ServiceMapping


def _m(
    cost_explorer_name: str,
    friendly_name: str,
    aws_service_code: str,
    category: ServiceCategory,
    has_analyzer: bool,
) -> ServiceMapping:
    return ServiceMapping(
        cost_explorer_name=cost_explorer_name,
        friendly_name=friendly_name,
        aws_service_code=aws_service_code,
        category=category,
        has_analyzer=has_analyzer,
    )


# Cost Explorer returns its own service names; this maps them to service codes.
SERVICE_MAPPINGS: tuple[ServiceMapping, ...] = (
    _m("Amazon Elastic Compute Cloud - Compute", "EC2", "ec2", "compute", True),
    _m("Amazon Relational Database Service", "RDS", "rds", "database", True),
    _m("AWS Lambda", "Lambda", "lambda", "compute", True),
    _m("Amazon Simple Storage Service", "S3", "s3", "storage", True),
    _m("Amazon Elastic Block Store", "EBS", "ebs", "storage", True),
    _m("Amazon DynamoDB", "DynamoDB", "dynamodb", "database", False),
    _m("Amazon Elastic Container Service", "ECS", "ecs", "compute", True),
    _m("AWS Fargate", "Fargate", "fargate", "compute", True),
    _m("Amazon API Gateway", "API Gateway", "apigateway", "networking", True),
    _m("Amazon Simple Queue Service", "SQS", "sqs", "other", True),
    _m("Amazon Simple Notification Service", "SNS", "sns", "other", False),
    _m("AWS Step Functions", "Step Functions", "stepfunctions", "other", True),
    _m("Amazon EventBridge", "EventBridge", "eventbridge", "other", True),
    _m("Amazon ElastiCache", "ElastiCache", "elasticache", "database", True),
    _m("Amazon CloudFront", "CloudFront", "cloudfront", "networking", True),
    _m("Elastic Load Balancing", "ELB", "elb", "networking", True),
    _m("Amazon Virtual Private Cloud", "VPC", "vpc", "networking", True),
    _m("EC2-Other", "Network Routing", "ec2-other", "networking", True),
    _m("Amazon EC2 - Other", "Network Routing", "ec2-other", "networking", True),
    # Names Cost Explorer actually returns (the entries around them use older spellings).
    _m("EC2 - Other", "Network Routing", "ec2-other", "networking", True),
    _m("Amazon Elastic Load Balancing", "ELB", "elb", "networking", True),
    _m("Amazon Elastic Kubernetes Service", "EKS", "eks", "compute", True),
    _m("Amazon Redshift", "Redshift", "redshift", "analytics", True),
    _m("Amazon SageMaker", "SageMaker", "sagemaker", "analytics", True),
    _m("Amazon Elastic Container Registry (ECR)", "ECR", "ecr", "storage", True),
    _m("Amazon EC2 Container Registry (ECR)", "ECR", "ecr", "storage", True),
    _m("Amazon Elastic File System", "EFS", "efs", "storage", True),
    _m("Amazon FSx", "FSx", "fsx", "storage", True),
    _m("Amazon Glacier", "Glacier", "glacier", "storage", True),
    _m("Amazon Aurora", "Aurora", "aurora", "database", True),
    _m("Amazon OpenSearch Service", "OpenSearch", "opensearch", "database", True),
    _m("Amazon Neptune", "Neptune", "neptune", "database", True),
    _m("Amazon Route 53", "Route 53", "route53", "networking", True),
    _m("AWS Direct Connect", "Direct Connect", "directconnect", "networking", True),
    _m("AWS Transit Gateway", "Transit Gateway", "transitgateway", "networking", True),
    _m("Amazon Athena", "Athena", "athena", "analytics", False),
    _m("Amazon EMR", "EMR", "emr", "analytics", True),
    _m("AWS Glue", "Glue", "glue", "analytics", True),
    _m("Amazon Kinesis", "Kinesis", "kinesis", "analytics", True),
    _m("AmazonCloudWatch", "CloudWatch", "cloudwatch", "other", True),
    _m("Amazon CloudWatch", "CloudWatch", "cloudwatch", "other", True),
    _m("AWS Backup", "Backup", "backup", "storage", True),
    _m("Amazon MSK", "MSK", "msk", "analytics", True),
    _m("Amazon MQ", "MQ", "mq", "other", True),
    _m("AWS CloudTrail", "CloudTrail", "cloudtrail", "other", True),
    _m("Amazon DocumentDB", "DocumentDB", "documentdb", "database", True),
    _m("Amazon Bedrock", "Bedrock", "bedrock", "analytics", True),
    _m("AWS WAF", "WAF", "waf", "other", True),
    _m("AWS Config", "Config", "config", "other", True),
    _m("Amazon GuardDuty", "GuardDuty", "guardduty", "other", True),
    _m("AWS Security Hub", "Security Hub", "securityhub", "other", True),
    _m("Amazon Macie", "Macie", "macie", "other", True),
    _m("AWS CodeBuild", "CodeBuild", "codebuild", "other", True),
    _m("Amazon Connect", "Connect", "connect", "other", True),
    _m("Amazon WorkSpaces", "WorkSpaces", "workspaces", "compute", True),
    _m("AWS Key Management Service", "KMS", "kms", "other", True),
    _m("Amazon Inspector", "Inspector", "inspector2", "other", True),
    _m("Amazon Timestream", "Timestream", "timestream", "database", True),
    _m("AWS X-Ray", "X-Ray", "xray", "other", True),
    _m("AWS Secrets Manager", "Secrets Manager", "secretsmanager", "other", False),
    _m("AWS Transfer for SFTP", "Transfer", "transfer", "networking", True),
    _m("AWS Transfer Family", "Transfer", "transfer", "networking", True),
    _m("AWS Outposts", "Outposts", "outposts", "compute", True),
    _m("AWS Support (Business)", "Support", "support", "other", True),
    _m("AWS Support (Enterprise)", "Support", "support", "other", True),
    _m("Amazon Q", "Amazon Q", "qbusiness", "analytics", True),
    _m("Amazon Q Business", "Amazon Q", "qbusiness", "analytics", True),
)


# Cost Explorer bills Bedrock Marketplace models under their own names, e.g.
# "Claude Sonnet 4.5 (Amazon Bedrock Edition)". The Bedrock analyzer covers them.
BEDROCK_EDITION_SUFFIX = " (Amazon Bedrock Edition)"


def get_service_mapping(cost_explorer_name: str) -> ServiceMapping | None:
    """The mapping for a Cost Explorer service name, or None.

    An exact name match, or the Bedrock mapping for a "... (Amazon Bedrock Edition)" name.
    """
    mapping = next(
        (m for m in SERVICE_MAPPINGS if m.cost_explorer_name == cost_explorer_name), None
    )
    if mapping is None and cost_explorer_name.endswith(BEDROCK_EDITION_SUFFIX):
        bedrock = get_service_mapping("Amazon Bedrock")
        if bedrock is not None:
            return bedrock.model_copy(update={"cost_explorer_name": cost_explorer_name})
    return mapping


def has_analyzer_for_service(service_name: str) -> bool:
    """Whether an analyzer covers the service, by Cost Explorer or friendly name."""
    mapping = get_service_mapping(service_name) or next(
        (m for m in SERVICE_MAPPINGS if m.friendly_name == service_name), None
    )
    return mapping.has_analyzer if mapping else False
