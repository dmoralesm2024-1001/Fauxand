import { AnalysisStatus } from '../types/analysis'

const config: Record<AnalysisStatus, {
  label: string
  color: string
  dot: string
  pulse: boolean
}> = {
  [AnalysisStatus.PENDING]:    { label: 'PENDIENTE',  color: 'bg-surface-secondary text-ink-secondary border border-surface-border', dot: 'bg-ink-muted',     pulse: false },
  [AnalysisStatus.PROCESSING]: { label: 'PROCESANDO', color: 'bg-accent-cyan/15 text-accent-cyan border border-accent-cyan/40',       dot: 'bg-accent-cyan',   pulse: true  },
  [AnalysisStatus.COMPLETED]:  { label: 'COMPLETADO', color: 'bg-accent-green/15 text-accent-green border border-accent-green/40',    dot: 'bg-accent-green',  pulse: false },
  [AnalysisStatus.FAILED]:     { label: 'FALLIDO',    color: 'bg-accent-red/15 text-accent-red border border-accent-red/40',          dot: 'bg-accent-red',    pulse: false },
}

export default function StatusBadge({ status }: { status: AnalysisStatus }) {
  const c = config[status] || config[AnalysisStatus.PENDING]
  return (
    <span className={`inline-flex items-center gap-1.5 px-2 py-1 rounded text-xs font-bold tracking-wider ${c.color}`}>
      <span className={`w-1.5 h-1.5 rounded-full flex-shrink-0 ${c.dot} ${c.pulse ? 'pulse-dot' : ''}`} />
      {c.label}
    </span>
  )
}
