export interface PipelineEvent {
  event_type: 'start' | 'progress' | 'complete' | 'error' | 'pipeline_complete' | 'ping';
  stage: string | null;
  message: string;
  data?: Record<string, unknown>;
  timestamp?: string;
}

export interface Incident {
  incident_id: string;
  window_ids: string[] | null;
  entity_overlap: {
    users: string[];
    ips: string[];
    hosts: string[];
  } | null;
  temporal_score: number;
  entity_score: number;
  kill_chain_score: number;
  composite_score: number;
  mitre_techniques: string[] | null;
  mitre_tactic: string | null;
  kill_chain_phase: string | null;
  severity: number;
  attack_mitigations: string[] | null;
  d3fend_coverage: Record<string, unknown> | null;
  created_at: string | null;
}

export interface Playbook {
  playbook_id: string;
  incident_id: string;
  content: string | null;
  revision: number;
  grounding_notes: string | null;
  accepted: boolean;
  event_citations: string[] | null;
  created_at: string | null;
}

export interface PipelineStatus {
  run_id: string | null;
  status: 'started' | 'running' | 'completed' | 'failed' | 'unknown';
  current_stage: string | null;
  progress: Record<string, unknown>;
  completed_at: string | null;
}

export interface PipelineRunResponse {
  run_id: string;
  status: string;
  message: string;
}
