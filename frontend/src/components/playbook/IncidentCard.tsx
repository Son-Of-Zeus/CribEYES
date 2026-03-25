'use client';

import { Incident } from '@/types';

interface IncidentCardProps {
  incident: Incident;
}

function getSeverityColor(severity: number): string {
  if (severity >= 80) return 'border-l-red-500 bg-red-950/20';
  if (severity >= 60) return 'border-l-orange-500 bg-orange-950/20';
  if (severity >= 40) return 'border-l-yellow-500 bg-yellow-950/20';
  return 'border-l-blue-500 bg-blue-950/20';
}

function getSeverityBadgeColor(severity: number): string {
  if (severity >= 80) return 'bg-red-500/20 text-red-400 border-red-500/50';
  if (severity >= 60) return 'bg-orange-500/20 text-orange-400 border-orange-500/50';
  if (severity >= 40) return 'bg-yellow-500/20 text-yellow-400 border-yellow-500/50';
  return 'bg-blue-500/20 text-blue-400 border-blue-500/50';
}

export default function IncidentCard({ incident }: IncidentCardProps) {
  const entityCount =
    (incident.entity_overlap?.users?.length || 0) +
    (incident.entity_overlap?.ips?.length || 0) +
    (incident.entity_overlap?.hosts?.length || 0);

  return (
    <div
      className={`
        w-full text-left p-3 rounded border-l-4
        ${getSeverityColor(incident.severity)}
        bg-slate-900/50 border border-slate-700
      `}
    >
      <div className="flex items-start justify-between mb-2">
        <span className="text-white font-mono text-sm font-semibold truncate max-w-[120px]" title={incident.incident_id}>
          #{incident.incident_id.substring(0, 8)}
        </span>
        <span className={`
          px-2 py-0.5 rounded text-xs font-semibold border
          ${getSeverityBadgeColor(incident.severity)}
        `}>
          {incident.severity}
        </span>
      </div>

      <div className="space-y-1.5">
        {incident.mitre_techniques && incident.mitre_techniques.length > 0 && (
          <div className="flex flex-wrap gap-1">
            {incident.mitre_techniques.slice(0, 3).map((tech) => (
              <span
                key={tech}
                className="px-1.5 py-0.5 bg-purple-900/30 text-purple-300 rounded text-xs font-mono border border-purple-800"
              >
                {tech}
              </span>
            ))}
            {incident.mitre_techniques.length > 3 && (
              <span className="px-1.5 py-0.5 text-gray-500 text-xs">
                +{incident.mitre_techniques.length - 3}
              </span>
            )}
          </div>
        )}

        <div className="flex items-center gap-3 text-xs text-gray-400">
          <span className="flex items-center gap-1">
            <span className="text-gray-500">Entities:</span>
            <span className="text-gray-300">{entityCount}</span>
          </span>
          <span className="flex items-center gap-1">
            <span className="text-gray-500">Score:</span>
            <span className="text-green-400 font-mono">{(incident.composite_score * 100).toFixed(0)}%</span>
          </span>
        </div>

        {incident.mitre_tactic && (
          <div className="text-xs text-gray-500">
            {incident.mitre_tactic}
          </div>
        )}
      </div>
    </div>
  );
}
