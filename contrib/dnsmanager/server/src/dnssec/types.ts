export interface Signature {
  name: string; type: string; wire: string; keyTag: number; algorithm: number;
  labels: number; ttl: number; expiration: number; inception: number; rrsetHash: string;
}
export interface DenialRecord {
  name: string; next: string; bitmap: string; ttl: number;
  algorithm?: number; flags?: number; iterations?: number; salt?: string;
}
export interface SignedZone {
  origin: string; signatures: Signature[]; nsec: DenialRecord[]; nsec3: DenialRecord[];
  expires: number; signedZoneSha256: string; zoneText: string;
  wireRecords: Array<{name:string;type:number;ttl:number;wire:string;key:string}>;
}
export interface JobResult {
  version: 1; jobId: number | string; zoneId: number; status: "completed" | "failed";
  completedAt: string; error?: string; signed?: SignedZone; inputHash?: string; sourceGtid?: string;
}
