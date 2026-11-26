/** Embedded fallback prices, used when the Price List API is unavailable. */
export const fallbackPricing: {
  lastUpdated: string;
  version: string;
  regions: Record<string, Record<string, Record<string, number>>>;
} & Record<string, unknown> = {
  "lastUpdated": "2025-11-14",
  "version": "1.0.0",
  "regions": {
    "us-east-1": {
      "ec2": {
        "t3.nano": 3.796,
        "t3.micro": 7.592,
        "t3.small": 15.184,
        "t3.medium": 30.368,
        "t3.large": 60.736,
        "t3.xlarge": 121.472,
        "t3.2xlarge": 242.944,
        "t4g.nano": 3.066,
        "t4g.micro": 6.132,
        "t4g.small": 12.264,
        "t4g.medium": 24.528,
        "t4g.large": 49.056,
        "m5.large": 70.08,
        "m5.xlarge": 140.16,
        "m5.2xlarge": 280.32,
        "m5.4xlarge": 560.64,
        "m5.8xlarge": 1121.28,
        "m6i.large": 69.35,
        "m6i.xlarge": 138.7,
        "m6i.2xlarge": 277.4,
        "c5.large": 62.05,
        "c5.xlarge": 124.1,
        "c5.2xlarge": 248.2,
        "c5.4xlarge": 496.4,
        "r5.large": 91.98,
        "r5.xlarge": 183.96,
        "r5.2xlarge": 367.92,
        "r5.4xlarge": 735.84
      },
      "rds": {
        "db.t3.micro": 11.315,
        "db.t3.small": 22.63,
        "db.t3.medium": 45.26,
        "db.t3.large": 90.52,
        "db.m5.large": 131.4,
        "db.m5.xlarge": 262.8,
        "db.r5.large": 175.2,
        "db.r5.xlarge": 350.4
      },
      "ebs": {
        "gp3": 0.08,
        "gp2": 0.10,
        "io1": 0.125,
        "io2": 0.125,
        "st1": 0.045,
        "sc1": 0.015
      },
      "lambda": {
        "requestPricePer1M": 0.20,
        "durationPricePerGBSecond": 0.0000166667
      },
      "s3": {
        "standard": 0.023,
        "standardIA": 0.0125,
        "intelligentTiering": 0.023,
        "oneZoneIA": 0.01,
        "glacier": 0.004,
        "glacierDeepArchive": 0.00099
      }
    },
    "us-east-2": {
      "ec2": {
        "t3.nano": 3.796,
        "t3.micro": 7.592,
        "t3.small": 15.184,
        "t3.medium": 30.368,
        "t3.large": 60.736,
        "t3.xlarge": 121.472,
        "t3.2xlarge": 242.944,
        "m5.large": 70.08,
        "m5.xlarge": 140.16,
        "m5.2xlarge": 280.32,
        "c5.large": 62.05,
        "c5.xlarge": 124.1,
        "c5.2xlarge": 248.2,
        "r5.large": 91.98,
        "r5.xlarge": 183.96,
        "r5.2xlarge": 367.92
      }
    },
    "us-west-1": {
      "ec2": {
        "t3.nano": 4.233,
        "t3.micro": 8.467,
        "t3.small": 16.934,
        "t3.medium": 33.868,
        "t3.large": 67.736,
        "m5.large": 78.11,
        "m5.xlarge": 156.22,
        "c5.large": 69.2,
        "c5.xlarge": 138.4,
        "r5.large": 102.56,
        "r5.xlarge": 205.12
      }
    },
    "us-west-2": {
      "ec2": {
        "t3.nano": 3.796,
        "t3.micro": 7.592,
        "t3.small": 15.184,
        "t3.medium": 30.368,
        "t3.large": 60.736,
        "t3.xlarge": 121.472,
        "t3.2xlarge": 242.944,
        "m5.large": 70.08,
        "m5.xlarge": 140.16,
        "m5.2xlarge": 280.32,
        "c5.large": 62.05,
        "c5.xlarge": 124.1,
        "c5.2xlarge": 248.2,
        "r5.large": 91.98,
        "r5.xlarge": 183.96,
        "r5.2xlarge": 367.92
      }
    },
    "eu-west-1": {
      "ec2": {
        "t3.nano": 4.088,
        "t3.micro": 8.176,
        "t3.small": 16.352,
        "t3.medium": 32.704,
        "t3.large": 65.408,
        "t3.xlarge": 130.816,
        "t3.2xlarge": 261.632,
        "m5.large": 75.19,
        "m5.xlarge": 150.38,
        "m5.2xlarge": 300.76,
        "c5.large": 66.65,
        "c5.xlarge": 133.3,
        "c5.2xlarge": 266.6,
        "r5.large": 98.91,
        "r5.xlarge": 197.82,
        "r5.2xlarge": 395.64
      }
    },
    "eu-central-1": {
      "ec2": {
        "t3.nano": 4.233,
        "t3.micro": 8.467,
        "t3.small": 16.934,
        "t3.medium": 33.868,
        "t3.large": 67.736,
        "m5.large": 78.11,
        "m5.xlarge": 156.22,
        "c5.large": 69.2,
        "c5.xlarge": 138.4,
        "r5.large": 102.56,
        "r5.xlarge": 205.12
      }
    },
    "ap-southeast-1": {
      "ec2": {
        "t3.nano": 4.233,
        "t3.micro": 8.467,
        "t3.small": 16.934,
        "t3.medium": 33.868,
        "t3.large": 67.736,
        "m5.large": 78.11,
        "m5.xlarge": 156.22,
        "c5.large": 69.2,
        "c5.xlarge": 138.4,
        "r5.large": 102.56,
        "r5.xlarge": 205.12
      }
    },
    "ap-northeast-1": {
      "ec2": {
        "t3.nano": 4.233,
        "t3.micro": 8.467,
        "t3.small": 16.934,
        "t3.medium": 33.868,
        "t3.large": 67.736,
        "m5.large": 78.84,
        "m5.xlarge": 157.68,
        "c5.large": 69.93,
        "c5.xlarge": 139.86,
        "r5.large": 103.66,
        "r5.xlarge": 207.32
      }
    }
  },
  "fargate": {
    "us-east-1":     { "vcpuPerHour": 0.04048, "memoryGBPerHour": 0.004445, "vcpuPerHourArm64": 0.03238, "memoryGBPerHourArm64": 0.003560 },
    "us-east-2":     { "vcpuPerHour": 0.04048, "memoryGBPerHour": 0.004445, "vcpuPerHourArm64": 0.03238, "memoryGBPerHourArm64": 0.003560 },
    "us-west-1":     { "vcpuPerHour": 0.04335, "memoryGBPerHour": 0.004769, "vcpuPerHourArm64": 0.03471, "memoryGBPerHourArm64": 0.003815 },
    "us-west-2":     { "vcpuPerHour": 0.04048, "memoryGBPerHour": 0.004445, "vcpuPerHourArm64": 0.03238, "memoryGBPerHourArm64": 0.003560 },
    "eu-west-1":     { "vcpuPerHour": 0.04452, "memoryGBPerHour": 0.004899, "vcpuPerHourArm64": 0.03565, "memoryGBPerHourArm64": 0.003920 },
    "eu-central-1":  { "vcpuPerHour": 0.04543, "memoryGBPerHour": 0.004997, "vcpuPerHourArm64": 0.03638, "memoryGBPerHourArm64": 0.003999 },
    "ap-southeast-1":{ "vcpuPerHour": 0.04543, "memoryGBPerHour": 0.004997, "vcpuPerHourArm64": 0.03638, "memoryGBPerHourArm64": 0.003999 },
    "ap-northeast-1":{ "vcpuPerHour": 0.04543, "memoryGBPerHour": 0.004997, "vcpuPerHourArm64": 0.03638, "memoryGBPerHourArm64": 0.003999 }
  },
  "notes": {
    "prices": "All prices in USD per month (730 hours)",
    "ec2": "Linux on-demand pricing, shared tenancy",
    "ebs": "Price per GB-month",
    "lambda": "Pricing for x86 architecture",
    "s3": "Price per GB-month for storage",
    "lastVerified": "2025-11-14",
    "updateFrequency": "Quarterly"
  }
}
;
