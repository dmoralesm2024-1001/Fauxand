import { useQuery } from '@tanstack/react-query'
import { emailApi } from '../services/api'
import { CheckCircle, Loader, Circle } from 'lucide-react'

const STEP_NAMES = [
  'Parseando correo',
  'Calculando hash',
  'Extrayendo campos básicos',
  'Extrayendo IPs, URLs, dominios',
  'Analizando headers',
  'Procesando adjuntos',
  'VirusTotal + OTX adjuntos',
  'Reputación de IPs (Shodan, AbuseIPDB, OTX)',
  'OTX para dominios',
  'VirusTotal para URLs',
  'URLScan.io capturas',
  'Análisis ortográfico',
  'Análisis de amenazas final',
]

interface Props {
  analysisId: number
  status: string
  staticMode?: boolean // show all as completed
}

export default function AnalysisTimeline({ analysisId, status, staticMode = false }: Props) {
  const isProcessing = status === 'processing' || status === 'pending'

  const { data: progress } = useQuery({
    queryKey: ['progress', analysisId],
    queryFn: () => emailApi.getAnalysisProgress(analysisId),
    refetchInterval: isProcessing && !staticMode ? 1500 : false,
    enabled: !staticMode,
  })

  const completedSteps = staticMode
    ? STEP_NAMES.map((_, i) => i)
    : (progress?.steps_completed ?? [])
  const currentStep = staticMode ? -1 : (progress?.current_step ?? -1)

  return (
    <div className="space-y-1">
      {STEP_NAMES.map((name, i) => {
        const isDone = completedSteps.includes(i)
        const isCurrent = !staticMode && !isDone && i === currentStep

        return (
          <div key={i} className={`flex items-center gap-3 px-3 py-2 rounded-lg text-xs ${
            isDone ? 'bg-accent-green/10' :
            isCurrent ? 'bg-accent-blue/10' :
            'opacity-50'
          }`}>
            {isDone ? (
              <CheckCircle size={14} className="text-accent-green flex-shrink-0" />
            ) : isCurrent ? (
              <Loader size={14} className="text-accent-blue animate-spin flex-shrink-0" />
            ) : (
              <Circle size={14} className="text-ink-muted flex-shrink-0" />
            )}
            <span className={
              isDone ? 'text-accent-green' :
              isCurrent ? 'text-accent-blue font-semibold' :
              'text-ink-muted'
            }>
              {i + 1}. {name}
            </span>
          </div>
        )
      })}
    </div>
  )
}
