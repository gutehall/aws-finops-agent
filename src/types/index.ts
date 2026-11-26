/**
 * Shared analyzer types.
 */

export interface OptimizationRecommendation {
  resourceId: string;
  resourceType: 'EC2' | 'RDS' | 'ECS' | 'FARGATE' | 'EKS' | 'CLOUDFRONT' | 'REDSHIFT' | 'SAGEMAKER' | 'ELASTICACHE' | 'ELB' | 'EBS' | 'EIP' | 'ALB' | 'LAMBDA' | 'API_GATEWAY' | 'SQS' | 'SNS' | 'STEP_FUNCTIONS' | 'EVENTBRIDGE' | 'NAT_GATEWAY' | 'VPC_ENDPOINT' | 'VPC_PEERING' | 'NETWORK_ROUTING' | 'DATA_TRANSFER' | 'EFS' | 'FSX' | 'GLACIER' | 'ECR' | 'AURORA' | 'OPENSEARCH' | 'NEPTUNE' | 'ROUTE53' | 'DIRECT_CONNECT' | 'TRANSIT_GATEWAY' | 'ATHENA' | 'EMR' | 'GLUE' | 'KINESIS' | 'CLOUDWATCH' | 'BACKUP' | 'MSK' | 'MQ' | 'CLOUDTRAIL' | 'DOCUMENTDB' | 'BEDROCK' | 'WAF' | 'CONFIG' | 'GUARDDUTY' | 'MACIE' | 'ASG' | 'CODEBUILD' | 'CONNECT' | 'WORKSPACES' | 'KMS' | 'INSPECTOR' | 'TIMESTREAM' | 'XRAY' | 'SECRETS_MANAGER' | 'TRANSFER' | 'OUTPOSTS' | 'SUPPORT' | 'AMAZON_Q' | 'APPRUNNER' | 'LIGHTSAIL' | 'GLOBAL_ACCELERATOR' | 'MWAA' | 'MEDIACONVERT' | 'DATASYNC' | 'APP_MESH' | 'COMPUTE_OPTIMIZER';
  currentConfiguration: Record<string, any>;
  recommendedConfiguration: Record<string, any>;
  estimatedMonthlySavings: number;
  confidence: 'high' | 'medium' | 'low' | 'HIGH' | 'MEDIUM' | 'LOW';
  actionType: 'RESIZE' | 'TERMINATE' | 'SCHEDULE' | 'MODIFY' | 'SCALE' | 'OPTIMIZE_MEMORY' | 'REDUCE_TIMEOUT' | 'BATCH_PROCESSING' | 'ADJUST_CAPACITY' | 'SCHEDULE_SCALING' | 'OPTIMIZE_BOUNDS';
  reasoning: string;
  autoExecutable: boolean;
  tags: Record<string, string>;
  /** Where the price behind estimatedMonthlySavings came from. */
  priceSource?: 'price-list' | 'legacy-table';
}


export interface LambdaFunctionMetrics {
  functionName: string;
  functionArn: string;
  runtime: string;
  memorySize: number;
  timeout: number;
  codeSize: number;
  lastModified: string;
  averageDuration: number;
  averageMemoryUtilized: number;
  invocationCount: number;
  errorCount: number;
  throttleCount: number;
  concurrentExecutions: number;
  deadLetterErrors: number;
  tags: Record<string, string>;
  monthlyCost: number;
  /** Where the price behind monthlyCost came from. */
  priceSource?: 'price-list' | 'legacy-table';
  analysisDate: string;
}

export interface ApiGatewayMetrics {
  apiId: string;
  apiName: string;
  apiType: 'REST' | 'HTTP' | 'WEBSOCKET';
  stage: string;
  requestCount: number;
  cacheHitCount?: number;
  cacheMissCount?: number;
  integrationLatency: number;
  latency: number;
  errorCount: number;
  clientErrorCount: number;
  serverErrorCount: number;
  dataProcessed: number; // bytes
  tags: Record<string, string>;
  monthlyCost: number;
  /** Where the price behind monthlyCost came from. */
  priceSource?: 'price-list' | 'legacy-table';
  analysisDate: string;
}

export interface SqsQueueMetrics {
  queueName: string;
  queueUrl: string;
  queueType: 'Standard' | 'FIFO';
  messagesReceived: number;
  messagesSent: number;
  messagesDeleted: number;
  approximateNumberOfMessages: number;
  approximateNumberOfMessagesNotVisible: number;
  approximateAgeOfOldestMessage: number;
  numberOfEmptyReceives: number;
  sentMessageSize: number;
  receivedMessageSize: number;
  tags: Record<string, string>;
  monthlyCost: number;
  /** Where the price behind monthlyCost came from. */
  priceSource?: 'price-list' | 'legacy-table';
  analysisDate: string;
}

export interface SnsTopicMetrics {
  topicArn: string;
  topicName: string;
  subscriptionCount: number;
  messagesPublished: number;
  deliveryAttempts: number;
  deliverySuccesses: number;
  deliveryFailures: number;
  dataTransferOut: number; // bytes
  smsDeliveries: number;
  emailDeliveries: number;
  httpDeliveries: number;
  tags: Record<string, string>;
  monthlyCost: number;
  /** Where the price behind monthlyCost came from. */
  priceSource?: 'price-list' | 'legacy-table';
  analysisDate: string;
}

export interface StepFunctionMetrics {
  stateMachineArn: string;
  stateMachineName: string;
  stateMachineType: 'STANDARD' | 'EXPRESS';
  executionsStarted: number;
  executionsSucceeded: number;
  executionsFailed: number;
  executionsAborted: number;
  executionsTimedOut: number;
  averageExecutionTime: number;
  stateTransitions: number;
  tags: Record<string, string>;
  monthlyCost: number;
  /** Where the price behind monthlyCost came from. */
  priceSource?: 'price-list' | 'legacy-table';
  analysisDate: string;
}

export interface EventBridgeMetrics {
  ruleName: string;
  ruleArn: string;
  eventBusName: string;
  state: 'ENABLED' | 'DISABLED';
  invocations: number;
  matchedEvents: number;
  failedInvocations: number;
  targetsCount: number;
  averageProcessingTime: number;
  tags: Record<string, string>;
  monthlyCost: number;
  /** Where the price behind monthlyCost came from. */
  priceSource?: 'price-list' | 'legacy-table';
  analysisDate: string;
}

