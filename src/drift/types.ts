export type JsonLeafType = 'string' | 'number' | 'boolean' | 'null' | 'array' | 'object';

export type LeafFormat =
  | 'e164_phone'
  | 'email'
  | 'iso_date'
  | 'epoch_s'
  | 'epoch_ms'
  | 'epoch_us'
  | 'epoch_ns'
  | 'numeric_str'
  | 'uuid'
  | 'id_prefix'
  | 'plain';

export interface LeafSchema {
  path: string; // ALWAYS post-unwrap relative path (e.g. "customer_mobile")
  type: JsonLeafType;
  format: LeafFormat;
  sampleValue: unknown;
}

export interface SchemaCohort {
  cohortId: string;
  endpointKey: string;
  fingerprint: string;
  envelopePath: string | null;
  leaves: Record<string, LeafSchema>;
  sampleCount: number;
  createdAt: string;
  frozen: boolean;
}

export type DriftSeverity = 'INFO' | 'WARNING' | 'CRITICAL';

export type DriftEventKind =
  | 'structural_drift'
  | 'semantic_magnitude'
  | 'semantic_epoch'
  | 'semantic_error_envelope'
  | 'semantic_enum'
  | 'route_moved';

export interface SemanticDriftDetails {
  field: string;
  stratum?: string;
  baselineMedian?: number;
  observedValue?: number;
  ratio?: number;
  decimalFractionBefore?: number;
  decimalFractionAfter?: number;
  impliedYearBefore?: number;
  impliedYearAfter?: number;
  errorValueSummary?: string;
  expectedEnumValues?: string[];
  observedEnumValue?: string;
  sampleCount: number;
  belowSampleFloor: boolean;
}

export interface DriftEvent {
  eventId: string;
  signature: string;
  endpointKey: string;
  kind: DriftEventKind;
  severity: DriftSeverity;
  timestamp: string;
  baselineCohortId: string;
  observedCohortId: string;
  envelopeDetected: string | null;
  envelopeChain?: string[];
  routeMovedTo: string | null;
  removedPaths: LeafSchema[];
  addedPaths: LeafSchema[];
  typeChanges: Array<{ path: string; from: JsonLeafType; to: JsonLeafType }>;
  semanticDetails?: SemanticDriftDetails;
  sanitizedSample: Record<string, unknown>;
}
