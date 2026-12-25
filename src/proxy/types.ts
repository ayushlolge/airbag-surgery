import type { DriftEvent } from '../drift/types.js';
import type { SynthesisResult } from '../shim/synthesizer.js';

export interface ProxyEvent {
  id: string;
  timestamp: string;
  level: 'INFO' | 'SHIM' | 'WARN' | 'BLOCK' | 'SURGERY' | 'DRAIN';
  stage: 'proxy' | 'tokenizer' | 'detector' | 'policy' | 'shim' | 'escalation' | 'surgery' | 'drain';
  message: string;
  metadata?: Record<string, unknown>;
}

export interface TrafficStats {
  totalRequests: number;
  v1Requests: number;
  v2HeaderRequests: number;
  shimmedRequests: number;
  blockedRequests: number;
  llmCallsInHotPath: 0; // Structural invariant — ALWAYS 0!
  lastOverheadMs: number;
  p99OverheadMs: number;
  recentV1Timestamp: string | null;
}

export interface DeadLetterRecord {
  id: string;
  endpointKey: string;
  timestamp: string;
  reason: string;
  originalHash: string;
  sanitizedPayload: Record<string, unknown>;
  idempotencyKeyPresent: boolean;
  noRetryHeaderSent: true;
}

export interface ProxyForwardResult {
  status: number;
  headers: Record<string, string>;
  body: string;
  rawBodyBuffer?: Buffer;
  shimmed: boolean;
  blocked: boolean;
  ruleId: string | null;
  overheadMs: number;
  callerVersion: 'v1' | 'v2';
  driftEvents: DriftEvent[];
  synthesisResult?: SynthesisResult;
}
