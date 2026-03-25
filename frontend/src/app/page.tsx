'use client';

import { useState, useCallback, useRef, useEffect } from 'react';
import { PipelineEvent, Incident } from '@/types';
import { triggerPipeline, streamPipelineEvents, fetchIncidents, fetchPlaybook } from '@/lib/api';
import { generatePlaybookPdf } from '@/lib/pdf';
import ActivityFeed from '@/components/stream/ActivityFeed';
import StageProgress from '@/components/stream/StageProgress';
import IncidentCard from '@/components/playbook/IncidentCard';

const STAGE_ORDER = ['ingestion', 'detection', 'correlation', 'classification', 'playbook'];

export default function Home() {
  const [events, setEvents] = useState<PipelineEvent[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [isRunning, setIsRunning] = useState(false);
  const [currentStage, setCurrentStage] = useState(-1);
  const [stageStatus, setStageStatus] = useState<('pending' | 'active' | 'complete' | 'error')[]>(
    Array(5).fill('pending')
  );
  const [pdfStatus, setPdfStatus] = useState<'idle' | 'generating' | 'done' | 'error'>('idle');

  const cleanupRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    return () => { cleanupRef.current?.(); };
  }, []);

  /** Fetch all playbooks for given incidents and trigger PDF download */
  const generateReport = useCallback(async (incidentList: Incident[]) => {
    if (incidentList.length === 0) return;

    setPdfStatus('generating');
    try {
      const entries = await Promise.all(
        incidentList.map(async (incident) => {
          const playbook = await fetchPlaybook(incident.incident_id).catch(() => null);
          return { incident, playbook };
        })
      );
      generatePlaybookPdf(entries);
      setPdfStatus('done');
    } catch (err) {
      console.error('Failed to generate PDF report:', err);
      setPdfStatus('error');
    }
  }, []);

  const handleRunPipeline = useCallback(async () => {
    setIsRunning(true);
    setEvents([]);
    setIncidents([]);
    setCurrentStage(-1);
    setStageStatus(Array(5).fill('pending'));
    setPdfStatus('idle');

    cleanupRef.current?.();
    cleanupRef.current = null;

    try {
      const { run_id } = await triggerPipeline();

      cleanupRef.current = streamPipelineEvents(
        run_id,
        (event) => {
          setEvents((prev) => [...prev, event]);

          const stageName = event.stage?.toLowerCase() || '';
          const stageIndex = STAGE_ORDER.indexOf(stageName);
          if (stageIndex >= 0) {
            setCurrentStage(stageIndex);
            setStageStatus((prev) => {
              const newStatus = [...prev];
              if (event.event_type === 'start' || event.event_type === 'progress') {
                newStatus[stageIndex] = 'active';
              } else if (event.event_type === 'complete') {
                newStatus[stageIndex] = 'complete';
              } else if (event.event_type === 'error') {
                newStatus[stageIndex] = 'error';
              }
              return newStatus;
            });
          }
        },
        async () => {
          setIsRunning(false);
          try {
            const fetchedIncidents = await fetchIncidents();
            setIncidents(fetchedIncidents);
            // Auto-generate and download PDF report
            await generateReport(fetchedIncidents);
          } catch (err) {
            console.error('Failed to fetch incidents:', err);
          }
        },
        (error) => {
          console.error('Pipeline error:', error);
          setIsRunning(false);
          setEvents((prev) => [
            ...prev,
            {
              event_type: 'error',
              stage: null,
              message: `Pipeline error: ${error.message}`,
              timestamp: new Date().toISOString(),
            },
          ]);
        }
      );
    } catch (err) {
      console.error('Failed to start pipeline:', err);
      setIsRunning(false);
      setEvents((prev) => [
        ...prev,
        {
          event_type: 'error',
          stage: null,
          message: `Failed to start pipeline: ${err instanceof Error ? err.message : String(err)}`,
          timestamp: new Date().toISOString(),
        },
      ]);
    }
  }, [generateReport]);

  return (
    <main className="h-screen flex flex-col bg-slate-950 text-gray-100">
      {/* Header */}
      <header className="px-6 py-4 border-b border-slate-800 bg-slate-900">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-gradient-to-br from-blue-500 to-purple-600 rounded-lg flex items-center justify-center font-bold text-white">
              CR
            </div>
            <div>
              <h1 className="text-xl font-bold text-white">CRIBEyes</h1>
              <p className="text-xs text-gray-500">Autonomous Cyber Incident Response</p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {/* PDF status indicator */}
            {pdfStatus === 'generating' && (
              <span className="flex items-center gap-2 text-sm text-yellow-400">
                <span className="w-3 h-3 border-2 border-yellow-400 border-t-transparent rounded-full animate-spin" />
                Generating report...
              </span>
            )}
            {pdfStatus === 'done' && (
              <span className="text-sm text-green-400">Report downloaded</span>
            )}
            {pdfStatus === 'error' && (
              <span className="text-sm text-red-400">Report failed</span>
            )}

            <button
              onClick={handleRunPipeline}
              disabled={isRunning}
              className={`
                px-6 py-2 rounded font-semibold transition-all duration-200
                ${isRunning
                  ? 'bg-slate-700 text-gray-400 cursor-not-allowed'
                  : 'bg-blue-600 hover:bg-blue-500 text-white shadow-lg shadow-blue-500/25'
                }
              `}
            >
              {isRunning ? (
                <span className="flex items-center gap-2">
                  <span className="w-4 h-4 border-2 border-gray-400 border-t-white rounded-full animate-spin" />
                  Running...
                </span>
              ) : (
                'Run Pipeline'
              )}
            </button>
          </div>
        </div>
      </header>

      {/* Stage Progress */}
      <StageProgress
        stages={STAGE_ORDER}
        currentStage={currentStage}
        stageStatus={stageStatus}
      />

      {/* Main Content - 2 Panel Layout */}
      <div className="flex-1 flex overflow-hidden">
        {/* Left Panel - Incident List */}
        <div className="w-80 border-r border-slate-800 bg-slate-900/50 flex flex-col">
          <div className="p-4 border-b border-slate-800">
            <h2 className="text-sm font-semibold text-gray-400 uppercase tracking-wider">
              Incidents ({incidents.length})
            </h2>
          </div>

          <div className="flex-1 overflow-y-auto p-3 space-y-2">
            {incidents.length === 0 && !isRunning && (
              <div className="text-center py-8 text-gray-500 text-sm">
                No incidents detected yet.
                <br />
                Run the pipeline to analyze logs.
              </div>
            )}

            {incidents.map((incident) => (
              <IncidentCard
                key={incident.incident_id}
                incident={incident}
              />
            ))}
          </div>
        </div>

        {/* Right Panel - Activity Feed */}
        <div className="flex-1 flex flex-col bg-slate-950">
          <div className="p-4 border-b border-slate-800">
            <h2 className="text-sm font-semibold text-gray-400 uppercase tracking-wider">
              Activity Feed
            </h2>
          </div>

          <ActivityFeed events={events} />
        </div>
      </div>
    </main>
  );
}
