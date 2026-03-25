'use client';

interface StageProgressProps {
  stages: string[];
  currentStage: number;
  stageStatus: ('pending' | 'active' | 'complete' | 'error')[];
}

const STAGE_NAMES = [
  'Ingestion',
  'Detection', 
  'Correlation',
  'Classification',
  'Playbook'
];

function getStatusColor(status: string): string {
  switch (status) {
    case 'complete':
      return 'bg-green-500 border-green-500';
    case 'active':
      return 'bg-blue-500 border-blue-500 animate-pulse';
    case 'error':
      return 'bg-red-500 border-red-500';
    default:
      return 'bg-slate-700 border-slate-600';
  }
}

function getTextColor(status: string): string {
  switch (status) {
    case 'complete':
      return 'text-green-400';
    case 'active':
      return 'text-blue-400';
    case 'error':
      return 'text-red-400';
    default:
      return 'text-gray-500';
  }
}

function getConnectorColor(currentStatus: string, nextStatus: string): string {
  if (currentStatus === 'complete' && (nextStatus === 'complete' || nextStatus === 'active' || nextStatus === 'error')) {
    return 'bg-green-500';
  }
  return 'bg-slate-700';
}

export default function StageProgress({ stages, currentStage, stageStatus }: StageProgressProps) {
  return (
    <div className="p-4 border-b border-slate-700">
      <div className="flex items-center justify-between">
        {STAGE_NAMES.map((name, index) => (
          <div key={name} className="flex items-center flex-1">
            <div className="flex flex-col items-center">
              <div 
                className={`
                  w-8 h-8 rounded-full border-2 flex items-center justify-center
                  text-sm font-bold transition-all duration-300
                  ${getStatusColor(stageStatus[index] || 'pending')}
                  ${stageStatus[index] === 'pending' ? 'text-gray-400' : 'text-white'}
                `}
              >
                {stageStatus[index] === 'complete' ? '✓' : 
                 stageStatus[index] === 'error' ? '✗' : 
                 index + 1}
              </div>
              <span className={`mt-2 text-xs font-mono ${getTextColor(stageStatus[index] || 'pending')}`}>
                {name}
              </span>
            </div>
            
            {index < STAGE_NAMES.length - 1 && (
              <div 
                className={`
                  flex-1 h-1 mx-2 transition-all duration-500
                  ${getConnectorColor(stageStatus[index] || 'pending', stageStatus[index + 1] || 'pending')}
                `}
              />
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
