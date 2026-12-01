import type { ScanContext } from '../aws/context.js';

/**
 * Types and interfaces for dynamic AWS service discovery and analysis
 */

export interface ActiveService {
  serviceName: string;
  awsServiceCode: string;
  monthlyCost: number;
  usageQuantity: number;
  currency: string;
  hasAnalyzer: boolean;
}

export interface ResourceInfo {
  resourceArn: string;
  resourceType: string;
  serviceName: string;
  region: string;
  tags: Record<string, string>;
  metadata?: Record<string, any>;
}

export interface WasteDetectionResult {
  resourceId: string;
  resourceType: string;
  wasteType: 'orphaned' | 'idle' | 'oversized' | 'unused' | 'duplicate';
  severity: 'low' | 'medium' | 'high' | 'critical';
  estimatedMonthlyCost: number;
  description: string;
  recommendation: string;
  autoRemediable: boolean;
  /** Display name of the resource (e.g. the Name tag), when known. */
  name?: string;
  tags?: Record<string, string>;
  /** AWS region the resource lives in; unset for global services. */
  region?: string;
  /** Where the price behind the estimate came from. */
  priceSource?: "price-list" | "legacy-table";
}

export interface RightSizingRecommendation {
  resourceId: string;
  resourceType: string;
  currentConfiguration: string;
  recommendedConfiguration: string;
  estimatedMonthlySavings: number;
  confidence: 'low' | 'medium' | 'high';
  reasoning: string;
  metrics?: Record<string, number>;
  /** Display name of the resource (e.g. the Name tag), when known. */
  name?: string;
  tags?: Record<string, string>;
  /** AWS region the resource lives in; unset for global services. */
  region?: string;
  /** Where the price behind the estimate came from. */
  priceSource?: "price-list" | "legacy-table";
  /** A reservation or Savings Plan purchase; totalled apart from waste and right-sizing. */
  commitment?: boolean;
}

export interface CapacityReservation {
  reservationId: string;
  instanceType: string;
  availabilityZone: string;
  totalInstanceCount: number;
  availableInstanceCount: number;
  utilizationPercentage: number;
  state: 'active' | 'expired' | 'cancelled' | 'pending';
  startDate?: Date;
  endDate?: Date;
  estimatedMonthlyCost: number;
  unusedCapacityCost: number;
}

export interface SpotInstanceMetrics {
  instanceType: string;
  availabilityZone: string;
  interruptionRate: number; // percentage
  avgPriceSavings: number; // percentage vs on-demand
  totalSpotInstances: number;
  interruptionsLast30Days: number;
  recommendedForWorkload: boolean;
}

export interface CapacityUsageBreakdown {
  onDemandUsage: number; // vCPU hours or instance hours
  reservedUsage: number;
  spotUsage: number;
  totalUsage: number;
  estimatedOnDemandCost: number;
  actualCost: number;
  savingsFromReservations: number;
  savingsFromSpot: number;
}

export interface ServiceAnalysisResult {
  serviceName: string;
  analyzed: boolean;
  resourceCount: number;
  totalMonthlyCost: number;
  recommendations: RightSizingRecommendation[];
  wasteDetected: WasteDetectionResult[];
  metrics: {
    avgCpuUtilization?: number;
    avgMemoryUtilization?: number;
    idleResources?: number;
    oversizedResources?: number;
    capacityReservations?: CapacityReservation[];
    spotMetrics?: SpotInstanceMetrics[];
    capacityUsage?: CapacityUsageBreakdown;
  };
  analysisTime: number; // milliseconds
  error?: string;
  /** Region the analyzer ran in; unset for global analyzers. */
  region?: string;
}

export interface DynamicAnalysisResult {
  accountId: string;
  analysisTimestamp: string;
  totalServicesDiscovered: number;
  servicesAnalyzed: number;
  totalResourcesFound: number;
  totalMonthlyCost: number;
  potentialMonthlySavings: number;
  serviceResults: ServiceAnalysisResult[];
  topRecommendations: RightSizingRecommendation[];
  topWasteItems: WasteDetectionResult[];
  executionTimeMs: number;
}

export interface ServiceAnalyzer {
  serviceName: string;
  version: string;
  enabled: boolean;
  priority: number; // Lower number = higher priority

  // Core analysis methods. The registry runs analyze() inside withScanContext(ctx),
  // so the copied analyzers' client handles resolve to ctx's clients.
  analyze(ctx?: ScanContext): Promise<ServiceAnalysisResult>;
  detectWaste(): Promise<WasteDetectionResult[]>;
  getRightSizingRecommendations(): Promise<RightSizingRecommendation[]>;

  // Optional methods
  getCostBreakdown?(): Promise<any>;
  getUtilizationMetrics?(): Promise<any>;
  getSecurityIssues?(): Promise<any>;
}

export interface AnalyzerPlugin extends ServiceAnalyzer {
  pluginName: string;
  author: string;
  description: string;
  supportedRegions?: string[];
  requiredPermissions: string[];
}

export interface AnalyzerConfig {
  enabled: boolean;
  scanIntervalMinutes: number;
  maxConcurrentAnalyzers: number;
  includeServices: string[]; // Empty = all services
  excludeServices: string[];
  minCostThreshold: number; // Only analyze services > $X/month
  enableWasteDetection: boolean;
  enableRightSizing: boolean;
  enablePlugins: boolean;
  enableLazyLoad?: boolean; // Only load analyzers for discovered services (default: true)
  useComprehensiveECSAnalyzer?: boolean; // Use the comprehensive ECS analyzer instead of basic (default: false)
}

export const DEFAULT_ANALYZER_CONFIG: AnalyzerConfig = {
  enabled: true,
  scanIntervalMinutes: 60,
  maxConcurrentAnalyzers: 100, // Increased for full parallelization
  includeServices: [],
  excludeServices: [],
  minCostThreshold: 0,
  enableWasteDetection: true,
  enableRightSizing: true,
  enablePlugins: true,
  enableLazyLoad: true, // Default to lazy loading for performance
};

export interface ServiceMapping {
  costExplorerName: string; // Name from Cost Explorer API
  friendlyName: string;      // User-friendly name
  awsServiceCode: string;    // AWS service code (e.g., 'ec2', 'rds')
  category: 'compute' | 'storage' | 'database' | 'networking' | 'analytics' | 'other';
  hasAnalyzer: boolean;
}

// AWS Service name mappings (Cost Explorer returns different names)
export const SERVICE_MAPPINGS: ServiceMapping[] = [
  {
    costExplorerName: 'Amazon Elastic Compute Cloud - Compute',
    friendlyName: 'EC2',
    awsServiceCode: 'ec2',
    category: 'compute',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Relational Database Service',
    friendlyName: 'RDS',
    awsServiceCode: 'rds',
    category: 'database',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Lambda',
    friendlyName: 'Lambda',
    awsServiceCode: 'lambda',
    category: 'compute',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Simple Storage Service',
    friendlyName: 'S3',
    awsServiceCode: 's3',
    category: 'storage',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Elastic Block Store',
    friendlyName: 'EBS',
    awsServiceCode: 'ebs',
    category: 'storage',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon DynamoDB',
    friendlyName: 'DynamoDB',
    awsServiceCode: 'dynamodb',
    category: 'database',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Elastic Container Service',
    friendlyName: 'ECS',
    awsServiceCode: 'ecs',
    category: 'compute',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Fargate',
    friendlyName: 'Fargate',
    awsServiceCode: 'fargate',
    category: 'compute',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon API Gateway',
    friendlyName: 'API Gateway',
    awsServiceCode: 'apigateway',
    category: 'networking',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Simple Queue Service',
    friendlyName: 'SQS',
    awsServiceCode: 'sqs',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Simple Notification Service',
    friendlyName: 'SNS',
    awsServiceCode: 'sns',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Step Functions',
    friendlyName: 'Step Functions',
    awsServiceCode: 'stepfunctions',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon EventBridge',
    friendlyName: 'EventBridge',
    awsServiceCode: 'eventbridge',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon ElastiCache',
    friendlyName: 'ElastiCache',
    awsServiceCode: 'elasticache',
    category: 'database',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon CloudFront',
    friendlyName: 'CloudFront',
    awsServiceCode: 'cloudfront',
    category: 'networking',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Elastic Load Balancing',
    friendlyName: 'ELB',
    awsServiceCode: 'elb',
    category: 'networking',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Virtual Private Cloud',
    friendlyName: 'VPC',
    awsServiceCode: 'vpc',
    category: 'networking',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'EC2-Other',
    friendlyName: 'Network Routing',
    awsServiceCode: 'ec2-other',
    category: 'networking',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon EC2 - Other',
    friendlyName: 'Network Routing',
    awsServiceCode: 'ec2-other',
    category: 'networking',
    hasAnalyzer: true
  },
  // Names Cost Explorer actually returns (the entries above/below use older spellings).
  {
    costExplorerName: 'EC2 - Other',
    friendlyName: 'Network Routing',
    awsServiceCode: 'ec2-other',
    category: 'networking',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Elastic Load Balancing',
    friendlyName: 'ELB',
    awsServiceCode: 'elb',
    category: 'networking',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Elastic Kubernetes Service',
    friendlyName: 'EKS',
    awsServiceCode: 'eks',
    category: 'compute',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Redshift',
    friendlyName: 'Redshift',
    awsServiceCode: 'redshift',
    category: 'analytics',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon SageMaker',
    friendlyName: 'SageMaker',
    awsServiceCode: 'sagemaker',
    category: 'analytics',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Elastic Container Registry (ECR)',
    friendlyName: 'ECR',
    awsServiceCode: 'ecr',
    category: 'storage',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon EC2 Container Registry (ECR)',
    friendlyName: 'ECR',
    awsServiceCode: 'ecr',
    category: 'storage',
    hasAnalyzer: true
  },
  // Storage Services
  {
    costExplorerName: 'Amazon Elastic File System',
    friendlyName: 'EFS',
    awsServiceCode: 'efs',
    category: 'storage',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon FSx',
    friendlyName: 'FSx',
    awsServiceCode: 'fsx',
    category: 'storage',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Glacier',
    friendlyName: 'Glacier',
    awsServiceCode: 'glacier',
    category: 'storage',
    hasAnalyzer: true
  },
  // Database Services
  {
    costExplorerName: 'Amazon Aurora',
    friendlyName: 'Aurora',
    awsServiceCode: 'aurora',
    category: 'database',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon OpenSearch Service',
    friendlyName: 'OpenSearch',
    awsServiceCode: 'opensearch',
    category: 'database',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Neptune',
    friendlyName: 'Neptune',
    awsServiceCode: 'neptune',
    category: 'database',
    hasAnalyzer: true
  },
  // Networking Services
  {
    costExplorerName: 'Amazon Route 53',
    friendlyName: 'Route 53',
    awsServiceCode: 'route53',
    category: 'networking',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Direct Connect',
    friendlyName: 'Direct Connect',
    awsServiceCode: 'directconnect',
    category: 'networking',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Transit Gateway',
    friendlyName: 'Transit Gateway',
    awsServiceCode: 'transitgateway',
    category: 'networking',
    hasAnalyzer: true
  },
  // Analytics Services
  {
    costExplorerName: 'Amazon Athena',
    friendlyName: 'Athena',
    awsServiceCode: 'athena',
    category: 'analytics',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon EMR',
    friendlyName: 'EMR',
    awsServiceCode: 'emr',
    category: 'analytics',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Glue',
    friendlyName: 'Glue',
    awsServiceCode: 'glue',
    category: 'analytics',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Kinesis',
    friendlyName: 'Kinesis',
    awsServiceCode: 'kinesis',
    category: 'analytics',
    hasAnalyzer: true
  },
  // Monitoring Services
  {
    costExplorerName: 'AmazonCloudWatch',
    friendlyName: 'CloudWatch',
    awsServiceCode: 'cloudwatch',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon CloudWatch',
    friendlyName: 'CloudWatch',
    awsServiceCode: 'cloudwatch',
    category: 'other',
    hasAnalyzer: true
  },
  // Backup & Recovery Services
  {
    costExplorerName: 'AWS Backup',
    friendlyName: 'Backup',
    awsServiceCode: 'backup',
    category: 'storage',
    hasAnalyzer: true
  },
  // Messaging Services
  {
    costExplorerName: 'Amazon MSK',
    friendlyName: 'MSK',
    awsServiceCode: 'msk',
    category: 'analytics',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon MQ',
    friendlyName: 'MQ',
    awsServiceCode: 'mq',
    category: 'other',
    hasAnalyzer: true
  },
  // Management & Governance Services
  {
    costExplorerName: 'AWS CloudTrail',
    friendlyName: 'CloudTrail',
    awsServiceCode: 'cloudtrail',
    category: 'other',
    hasAnalyzer: true
  },
  // Database Services
  {
    costExplorerName: 'Amazon DocumentDB',
    friendlyName: 'DocumentDB',
    awsServiceCode: 'documentdb',
    category: 'database',
    hasAnalyzer: true
  },
  // AI/ML Services
  {
    costExplorerName: 'Amazon Bedrock',
    friendlyName: 'Bedrock',
    awsServiceCode: 'bedrock',
    category: 'analytics',
    hasAnalyzer: true
  },
  // Security Services
  {
    costExplorerName: 'AWS WAF',
    friendlyName: 'WAF',
    awsServiceCode: 'waf',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Config',
    friendlyName: 'Config',
    awsServiceCode: 'config',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon GuardDuty',
    friendlyName: 'GuardDuty',
    awsServiceCode: 'guardduty',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Macie',
    friendlyName: 'Macie',
    awsServiceCode: 'macie',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS CodeBuild',
    friendlyName: 'CodeBuild',
    awsServiceCode: 'codebuild',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Connect',
    friendlyName: 'Connect',
    awsServiceCode: 'connect',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon WorkSpaces',
    friendlyName: 'WorkSpaces',
    awsServiceCode: 'workspaces',
    category: 'compute',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Key Management Service',
    friendlyName: 'KMS',
    awsServiceCode: 'kms',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Inspector',
    friendlyName: 'Inspector',
    awsServiceCode: 'inspector2',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Timestream',
    friendlyName: 'Timestream',
    awsServiceCode: 'timestream',
    category: 'database',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS X-Ray',
    friendlyName: 'X-Ray',
    awsServiceCode: 'xray',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Secrets Manager',
    friendlyName: 'Secrets Manager',
    awsServiceCode: 'secretsmanager',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Transfer for SFTP',
    friendlyName: 'Transfer',
    awsServiceCode: 'transfer',
    category: 'networking',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Transfer Family',
    friendlyName: 'Transfer',
    awsServiceCode: 'transfer',
    category: 'networking',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Outposts',
    friendlyName: 'Outposts',
    awsServiceCode: 'outposts',
    category: 'compute',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Support (Business)',
    friendlyName: 'Support',
    awsServiceCode: 'support',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'AWS Support (Enterprise)',
    friendlyName: 'Support',
    awsServiceCode: 'support',
    category: 'other',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Q',
    friendlyName: 'Amazon Q',
    awsServiceCode: 'qbusiness',
    category: 'analytics',
    hasAnalyzer: true
  },
  {
    costExplorerName: 'Amazon Q Business',
    friendlyName: 'Amazon Q',
    awsServiceCode: 'qbusiness',
    category: 'analytics',
    hasAnalyzer: true
  },
];

export function getServiceMapping(costExplorerName: string): ServiceMapping | undefined {
  return SERVICE_MAPPINGS.find(m => m.costExplorerName === costExplorerName);
}

export function hasAnalyzerForService(serviceName: string): boolean {
  const mapping = SERVICE_MAPPINGS.find(
    m => m.costExplorerName === serviceName || m.friendlyName === serviceName
  );
  return mapping?.hasAnalyzer ?? false;
}
