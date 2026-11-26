import { CloudFrontClient } from "@aws-sdk/client-cloudfront";
import { CloudWatchClient } from "@aws-sdk/client-cloudwatch";
import { CostExplorerClient } from "@aws-sdk/client-cost-explorer";
import { EC2Client } from "@aws-sdk/client-ec2";
import { PricingClient } from "@aws-sdk/client-pricing";
import { Route53Client } from "@aws-sdk/client-route-53";
import { S3Client } from "@aws-sdk/client-s3";
import { SavingsplansClient } from "@aws-sdk/client-savingsplans";
import { fromIni, fromNodeProviderChain } from "@aws-sdk/credential-providers";
import { loadSharedConfigFiles } from "@smithy/core/config";

type AwsCredentialIdentityProvider = ReturnType<typeof fromIni>;

/** Cost Explorer, Price List, and the global services are served from us-east-1. */
export const GLOBAL_REGION = "us-east-1";
export const FALLBACK_REGION = "eu-west-1";

interface ClientConfig {
  region: string;
  credentials: AwsCredentialIdentityProvider;
}

interface Destroyable {
  destroy(): void;
}

/** Any AWS SDK v3 client constructor. Clients are cached per constructor. */
export type ClientConstructor<T extends Destroyable> = new (config: ClientConfig) => T;

/**
 * Holds the profile credentials and the active region for one scan.
 * Analyzers ask it for clients instead of constructing them at import time.
 */
export class ScanContext {
  readonly profile: string | undefined;
  readonly credentials: AwsCredentialIdentityProvider;
  #region: string;
  #regional = new Map<ClientConstructor<Destroyable>, Destroyable>();
  #global = new Map<string, Destroyable>();
  #globalIds = new Map<ClientConstructor<Destroyable>, number>();

  constructor(options: { profile?: string; region: string }) {
    this.profile = options.profile;
    this.#region = options.region;
    this.credentials = options.profile
      ? fromIni({ profile: options.profile })
      : fromNodeProviderChain();
  }

  get region(): string {
    return this.#region;
  }

  /** Switch the active region and drop the clients bound to the previous one. */
  use(region: string): void {
    if (region === this.#region) return;
    for (const client of this.#regional.values()) client.destroy();
    this.#regional.clear();
    this.#region = region;
  }

  /** A client bound to the active region, cached until `use()` switches region. */
  regional<T extends Destroyable>(Client: ClientConstructor<T>): T {
    return cached(this.#regional, Client, () => create(Client, this.#region, this.credentials));
  }

  /**
   * A client pinned to one region (us-east-1 unless given), created once and kept across `use()`.
   * Cost Explorer, Price List, S3, CloudFront, Route 53 and Savings Plans live here.
   */
  global<T extends Destroyable>(Client: ClientConstructor<T>, region: string = GLOBAL_REGION): T {
    let id = this.#globalIds.get(Client);
    if (id === undefined) {
      id = this.#globalIds.size;
      this.#globalIds.set(Client, id);
    }
    return cached(this.#global, `${id}@${region}`, () => create(Client, region, this.credentials));
  }

  ec2(): EC2Client {
    return this.regional(EC2Client);
  }

  cloudwatch(): CloudWatchClient {
    return this.regional(CloudWatchClient);
  }

  costExplorer(): CostExplorerClient {
    return this.global(CostExplorerClient);
  }

  pricing(): PricingClient {
    return this.global(PricingClient);
  }

  s3(): S3Client {
    return this.global(S3Client);
  }

  cloudfront(): CloudFrontClient {
    return this.global(CloudFrontClient);
  }

  route53(): Route53Client {
    return this.global(Route53Client);
  }

  savingsPlans(): SavingsplansClient {
    return this.global(SavingsplansClient);
  }

  /** Release every client this context created. */
  destroy(): void {
    for (const client of [...this.#regional.values(), ...this.#global.values()]) client.destroy();
    this.#regional.clear();
    this.#global.clear();
  }
}

function create<T extends Destroyable>(
  Client: ClientConstructor<T>,
  region: string,
  credentials: AwsCredentialIdentityProvider,
): T {
  const config: ClientConfig = { region, credentials };
  // S3 buckets live in many regions; let the client follow the redirect.
  if ((Client as unknown) === S3Client) Object.assign(config, { followRegionRedirects: true });
  return new Client(config);
}

function cached<K, T extends Destroyable>(cache: Map<K, Destroyable>, key: K, make: () => T): T {
  let client = cache.get(key) as T | undefined;
  if (!client) {
    client = make();
    cache.set(key, client);
  }
  return client;
}

/**
 * Regions to scan when `--regions` is not given: the profile's region in the
 * shared config file, otherwise eu-west-1.
 */
export async function defaultRegions(profile?: string): Promise<string[]> {
  const name = profile ?? process.env.AWS_PROFILE ?? "default";
  const { configFile } = await loadSharedConfigFiles();
  const region = configFile[name]?.region;
  return [region || FALLBACK_REGION];
}
