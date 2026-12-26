export type VendorMode =
  | 'v1'
  | 'v2_structural'
  | 'v2_semantic'
  | 'v2_epoch_ms'
  | 'v2_error_200'
  | 'v2_ambiguous'
  | 'v1_jpy';

export interface ProxyEvent {
  id: string;
  timestamp: string;
  level: 'INFO' | 'SHIM' | 'WARN' | 'BLOCK' | 'SURGERY' | 'DRAIN';
  stage: string;
  message: string;
  metadata?: Record<string, unknown>;
}

export interface CompiledShimRule {
  rule_id: string;
  version: number;
  endpoint: string;
  route_rewrite?: { to_path: string; allowlisted_host_only: true };
  capability_header: string;
  response_ops: Array<Record<string, unknown>>;
  bigint_safe: true;
  expires_after_zero_v1_days: number;
  verified_samples: number;
  rationale: string[];
  active: boolean;
  pending_retirement?: boolean;
}

export interface EscalationIssue {
  issueId: string;
  number: number;
  title: string;
  reason: string;
  severity: 'WARNING' | 'CRITICAL';
  occurrences: number;
  mode: 'github' | 'local';
  url: string;
  bodyMarkdown: string;
}

export interface PullRequestRecord {
  prId: string;
  phase: 'pr1_migrate' | 'pr2_delete_shim';
  number: number;
  title: string;
  branch: string;
  url: string;
  mode: 'github' | 'local';
  status: 'open' | 'merged' | 'rejected';
  bodyMarkdown: string;
  diff: string;
  filesChanged: string[];
  checks: {
    typecheckPassed: boolean;
    typecheckOutput: string;
    antiGamingPassed: boolean;
    v2ContractPassed: boolean;
    v2ContractOutput: string;
  };
  rollbackUntil?: string;
}

export interface ControlPlaneSnapshot {
  act:
    | 'ACT_0_BASELINE'
    | 'ACT_1_SHIM_ACTIVE'
    | 'ACT_2_SEMANTIC_BLOCKED'
    | 'ACT_3_PR1_OPEN'
    | 'ACT_3_PR2_OPEN'
    | 'ACT_3_SHIM_RETIRED';
  vendorMode: VendorMode;
  proxyMode: 'enforce' | 'shadow';
  githubConnected: boolean;
  openaiConnected: boolean;
  publicDemoReadonlyPolicy?: boolean;
  adminAuthRequired?: boolean;
  policySummary: {
    defaultAction: string;
    safeToAutoShim: string[];
    criticalNeverAutoHeal: string[];
    knownRouteAliases: string[];
    capabilityHeader: string;
    zeroV1DaysBeforePr2: number;
  };
  trafficStats: {
    totalRequests: number;
    v1Requests: number;
    v2HeaderRequests: number;
    shimmedRequests: number;
    blockedRequests: number;
    llmCallsInHotPath: 0;
    lastOverheadMs: number;
    p99OverheadMs: number;
  };
  drainState: {
    v1Count: number;
    v2Count: number;
    drainDays: number;
    eligibleForPr2: boolean;
    v1Percent: number;
    v2Percent: number;
    reason: string;
  };
  baselineCohort: { cohortId: string; sampleCount: number; leaves: Record<string, { type: string; format: string; sampleValue: unknown }> } | null;
  cohorts: unknown[];
  activeRules: CompiledShimRule[];
  stagedRules: CompiledShimRule[];
  retiredRules: Array<{ rule: CompiledShimRule; retiredAt: string; rollbackUntil: string }>;
  issues: EscalationIssue[];
  deadLetters: Array<{ id: string; reason: string; timestamp: string; noRetryHeaderSent: true }>;
  pullRequests: PullRequestRecord[];
  events: ProxyEvent[];
  lastResponse: {
    status: number;
    callerVersion: 'v1' | 'v2';
    shimmed: boolean;
    blocked: boolean;
    ruleId: string | null;
    overheadMs: number;
    headers: Record<string, string>;
    body: unknown;
  } | null;
  proofChecklist: {
    noOpenApiRequired: boolean;
    sixOpDslActive: boolean;
    transformHeaderEmitted: boolean;
    semantic100xBlocked: boolean;
    noRetryHeaderSent: boolean;
    deduplicatedIssueCreated: boolean;
    pr1TscAndAntiGamingPassed: boolean;
    pr2ShimDeleted: boolean;
  };
}
