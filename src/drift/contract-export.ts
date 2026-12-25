import type { CompiledShimRule } from '../shim/dsl.js';
import type { DriftEvent, LeafSchema, SchemaCohort } from './types.js';

export interface DriftContractFinding {
  eventId: string;
  signature: string;
  endpoint: string;
  kind: DriftEvent['kind'];
  severity: DriftEvent['severity'];
  timestamp: string;
  removedPaths: string[];
  addedPaths: string[];
  typeChanges: Array<{ path: string; from: string; to: string }>;
  envelopeDetected: string | null;
  routeMovedTo: string | null;
  semanticDetails?: DriftEvent['semanticDetails'];
  recommendedAction: 'virtual_patch_candidate' | 'block_and_escalate' | 'update_consumer_contract';
  agentInstructions: string[];
}

export interface DriftContractExport {
  schemaVersion: '1.0';
  format: 'airbag-drift-contract';
  generatedAt: string;
  endpoint: string;
  baselineJsonSchema: {
    type: 'object';
    properties: Record<string, { type: string; format?: string }>;
    required: string[];
  } | null;
  activeRules: Array<{
    rule_id: string;
    version: number;
    capability_header: string;
    route_rewrite?: string;
    response_ops: CompiledShimRule['response_ops'];
  }>;
  findings: DriftContractFinding[];
}

function leafToJsonSchemaProperty(leaf: LeafSchema): { type: string; format?: string } {
  const formatMap: Partial<Record<LeafSchema['format'], string>> = {
    email: 'email',
    uuid: 'uuid',
    iso_date: 'date-time',
    epoch_s: 'unix-seconds',
    epoch_ms: 'unix-milliseconds',
    epoch_us: 'unix-microseconds',
    epoch_ns: 'unix-nanoseconds',
    e164_phone: 'e164-phone',
  };
  const fmt = formatMap[leaf.format];
  return fmt ? { type: leaf.type, format: fmt } : { type: leaf.type };
}

function buildInstructions(ev: DriftEvent): string[] {
  const out: string[] = [];
  if (ev.routeMovedTo) {
    out.push(`Update caller route path to "${ev.routeMovedTo}" and send capability header once migrated.`);
  }
  if (ev.envelopeDetected) {
    out.push(`Unwrap response envelope key "${ev.envelopeDetected}" before accessing DTO fields.`);
  }
  if (ev.removedPaths.length > 0 && ev.addedPaths.length > 0) {
    out.push(
      `Inspect removed field(s) [${ev.removedPaths.map((p) => p.path).join(', ')}] vs added [${ev.addedPaths.map((p) => p.path).join(', ')}] before renaming.`
    );
  }
  if (ev.kind === 'semantic_magnitude') {
    out.push(
      `DO NOT auto-divide/multiply "${ev.semanticDetails?.field ?? 'amount'}". Confirm unit scale change (${ev.semanticDetails?.ratio ?? '?'}x) with upstream partner first.`
    );
  }
  if (ev.kind === 'semantic_epoch') {
    out.push(
      `Confirm timestamp unit change on "${ev.semanticDetails?.field ?? 'timestamp'}" (implied year shifted to ${ev.semanticDetails?.impliedYearAfter ?? '?'}) before updating parsers.`
    );
  }
  if (ev.kind === 'semantic_error_envelope') {
    out.push(
      `Treat HTTP-200 truthy "${ev.semanticDetails?.field ?? 'error'}" payload as a failure and avoid blind mutation retries.`
    );
  }
  return out;
}

/**
 * Emit a standardized, language-agnostic Drift Contract (`airbag-drift-contract/1.0`)
 * consumable by Python, Go, Java teams and external AI coding agents (Claude Code, Cursor, Devin).
 */
export function buildDriftContractExport(input: {
  endpointKey: string;
  baselineCohort: SchemaCohort | null;
  driftEvents: DriftEvent[];
  rules: CompiledShimRule[];
}): DriftContractExport {
  const properties: Record<string, { type: string; format?: string }> = {};
  const required: string[] = [];
  if (input.baselineCohort) {
    for (const [key, leaf] of Object.entries(input.baselineCohort.leaves)) {
      properties[key] = leafToJsonSchemaProperty(leaf);
      required.push(key);
    }
    required.sort();
  }

  const findings: DriftContractFinding[] = input.driftEvents
    .filter((e) => e.endpointKey === input.endpointKey)
    .map((ev) => ({
      eventId: ev.eventId,
      signature: ev.signature,
      endpoint: ev.endpointKey,
      kind: ev.kind,
      severity: ev.severity,
      timestamp: ev.timestamp,
      removedPaths: ev.removedPaths.map((p) => p.path),
      addedPaths: ev.addedPaths.map((p) => p.path),
      typeChanges: ev.typeChanges.map((t) => ({ path: t.path, from: t.from, to: t.to })),
      envelopeDetected: ev.envelopeDetected,
      routeMovedTo: ev.routeMovedTo,
      ...(ev.semanticDetails ? { semanticDetails: ev.semanticDetails } : {}),
      recommendedAction:
        ev.severity === 'CRITICAL' || ev.kind === 'semantic_enum'
          ? 'block_and_escalate'
          : ev.removedPaths.length > 0 || ev.envelopeDetected || ev.routeMovedTo
            ? 'virtual_patch_candidate'
            : 'update_consumer_contract',
      agentInstructions: buildInstructions(ev),
    }));

  return {
    schemaVersion: '1.0',
    format: 'airbag-drift-contract',
    generatedAt: new Date().toISOString(),
    endpoint: input.endpointKey,
    baselineJsonSchema: input.baselineCohort
      ? { type: 'object', properties, required }
      : null,
    activeRules: input.rules
      .filter((r) => r.endpoint === input.endpointKey)
      .map((r) => ({
        rule_id: r.rule_id,
        version: r.version,
        capability_header: r.capability_header,
        ...(r.route_rewrite ? { route_rewrite: r.route_rewrite.to_path } : {}),
        response_ops: r.response_ops,
      })),
    findings,
  };
}
