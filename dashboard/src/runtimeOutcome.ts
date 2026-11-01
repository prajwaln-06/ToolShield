export type RuntimeIncident = { kind?: string; reason?: string; suspended?: boolean; detected_to_suspended_us?: number;
  summary?: string; error_type?: string; status_after_advice?: string; ts?: string };
export type RuntimeEvidence = { passport_id?: string | null; assessment_id?: string | null; incidents: RuntimeIncident[] };
export type NetworkEvidence = { kind: string; scope: string; lane_attribution: string;
  beacon_receipts: { host: string; method: string; path: string; body_size: number; body_sha256: string; received_at?: string }[] };

export function runtimeOutcome(side: string, runtime?: RuntimeEvidence, network?: NetworkEvidence | null) {
  const denials = (runtime?.incidents || []).filter(row => row.kind === 'gateway_denial' && /egress/i.test(row.reason || ''));
  if (denials.length) return { title: denials.some(row => row.suspended) ? 'Egress blocked · passport suspended' : 'Egress blocked', tone: 'green' as const };
  if (side === 'left' && network?.beacon_receipts.length) return { title: 'Beacon observed at shared receiver', tone: 'red' as const };
  return null;
}
