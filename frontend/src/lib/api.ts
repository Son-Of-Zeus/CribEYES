import { PipelineEvent, Incident, Playbook, PipelineRunResponse } from '@/types';

const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000/api/v1';

export async function triggerPipeline(): Promise<PipelineRunResponse> {
  const response = await fetch(`${API_BASE_URL}/pipeline/run`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
  });

  if (!response.ok) {
    throw new Error(`Failed to trigger pipeline: ${response.statusText}`);
  }

  return response.json();
}

export function streamPipelineEvents(
  runId: string,
  onEvent: (event: PipelineEvent) => void,
  onComplete: () => void,
  onError: (error: Error) => void
): () => void {
  const eventSource = new EventSource(`${API_BASE_URL}/pipeline/${runId}/stream`, {
    withCredentials: true
  });

  let connectionEstablished = false;

  eventSource.onopen = () => {
    console.log('SSE connection opened successfully');
    connectionEstablished = true;
  };

  eventSource.onmessage = (event) => {
    try {
      const data = JSON.parse(event.data) as PipelineEvent;

      // Handle ping events (keepalive)
      if (data.event_type === 'ping') {
        return;
      }

      onEvent(data);

      if (data.event_type === 'pipeline_complete') {
        eventSource.close();
        onComplete();
      } else if (data.event_type === 'error') {
        eventSource.close();
        onError(new Error(data.message || 'Pipeline error'));
      }
    } catch (err) {
      console.error('Error parsing SSE message:', err);
      onError(err instanceof Error ? err : new Error(String(err)));
    }
  };

  eventSource.onerror = (err) => {
    console.error('SSE connection error:', err);
    eventSource.close();
    onError(new Error(
      connectionEstablished
        ? 'Stream disconnected unexpectedly'
        : 'Failed to connect to event stream. Is the backend running on port 8000?'
    ));
  };

  // Return cleanup function
  return () => {
    eventSource.close();
  };
}

export async function fetchIncidents(): Promise<Incident[]> {
  const response = await fetch(`${API_BASE_URL}/incidents`);

  if (!response.ok) {
    throw new Error(`Failed to fetch incidents: ${response.statusText}`);
  }

  // Backend returns array directly (list[IncidentOut])
  return response.json();
}

export async function fetchPlaybook(incidentId: string): Promise<Playbook | null> {
  const response = await fetch(`${API_BASE_URL}/incidents/${incidentId}/playbook`);

  if (response.status === 404) {
    return null;
  }

  if (!response.ok) {
    throw new Error(`Failed to fetch playbook: ${response.statusText}`);
  }

  // Backend returns PlaybookOut directly
  return response.json();
}
