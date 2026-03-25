'use client';

import { useRef, useEffect } from 'react';
import { PipelineEvent } from '@/types';

interface ActivityFeedProps {
  events: PipelineEvent[];
}

function getStageColor(stage: string | null): string {
  switch ((stage || '').toLowerCase()) {
    case 'ingestion':
      return 'bg-blue-500';
    case 'detection':
      return 'bg-amber-500';
    case 'correlation':
      return 'bg-orange-500';
    case 'classification':
      return 'bg-purple-500';
    case 'playbook':
      return 'bg-green-500';
    default:
      return 'bg-gray-500';
  }
}

function getStageTextColor(stage: string | null): string {
  switch ((stage || '').toLowerCase()) {
    case 'ingestion':
      return 'text-blue-400';
    case 'detection':
      return 'text-amber-400';
    case 'correlation':
      return 'text-orange-400';
    case 'classification':
      return 'text-purple-400';
    case 'playbook':
      return 'text-green-400';
    default:
      return 'text-gray-400';
  }
}

function getStatusIcon(eventType: string): string {
  switch (eventType) {
    case 'start':
      return '\u25B6';
    case 'progress':
      return '\u25D0';
    case 'complete':
      return '\u2713';
    case 'error':
      return '\u2717';
    case 'pipeline_complete':
      return '\u2713';
    default:
      return '\u2022';
  }
}

export default function ActivityFeed({ events }: ActivityFeedProps) {
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [events]);

  return (
    <div
      ref={scrollRef}
      className="flex-1 overflow-y-auto p-4 space-y-2 font-mono text-sm"
    >
      {events.length === 0 && (
        <div className="text-gray-500 text-center py-8">
          No pipeline events yet. Click &quot;Run Pipeline&quot; to start.
        </div>
      )}

      {events.map((event, index) => (
        <div
          key={index}
          className="flex items-start gap-3 p-2 rounded bg-slate-800/50 border border-slate-700"
        >
          <span className={`font-bold ${getStageTextColor(event.stage)}`}>
            {getStatusIcon(event.event_type)}
          </span>

          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 mb-1">
              <span className={`inline-block w-2 h-2 rounded-full ${getStageColor(event.stage)}`} />
              <span className={`text-xs font-semibold uppercase ${getStageTextColor(event.stage)}`}>
                {event.stage || 'system'}
              </span>
              {event.timestamp && (
                <span className="text-gray-500 text-xs">
                  {new Date(event.timestamp).toLocaleTimeString()}
                </span>
              )}
            </div>

            <div className="text-gray-300 break-words">
              {event.message}
            </div>

            {event.data && Object.keys(event.data).length > 0 && (
              <pre className="mt-2 p-2 bg-slate-900 rounded text-xs text-gray-400 overflow-x-auto">
                {JSON.stringify(event.data, null, 2)}
              </pre>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}
