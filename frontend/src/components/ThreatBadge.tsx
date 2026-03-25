import { ThreatType } from '../types/analysis'

const config: Record<ThreatType, {
  label: string
  color: string
  dot: string
  glow: boolean
}> = {
  [ThreatType.MALWARE]:   { label: 'MALWARE',     color: 'bg-accent-red/15 text-accent-red border border-accent-red/50',         dot: 'bg-accent-red glow-critical',    glow: true },
  [ThreatType.PHISHING]:  { label: 'PHISHING',    color: 'bg-accent-orange/15 text-accent-orange border border-accent-orange/50', dot: 'bg-accent-orange',               glow: true },
  [ThreatType.SPAM]:      { label: 'SPAM',        color: 'bg-accent-yellow/15 text-accent-yellow border border-accent-yellow/40', dot: 'bg-accent-yellow',               glow: false },
  [ThreatType.MARKETING]: { label: 'MARKETING',   color: 'bg-accent-blue/15 text-accent-blue border border-accent-blue/40',       dot: 'bg-accent-blue',                 glow: false },
  [ThreatType.CLEAN]:     { label: 'LIMPIO',      color: 'bg-accent-green/15 text-accent-green border border-accent-green/40',    dot: 'bg-accent-green',                glow: false },
  [ThreatType.UNKNOWN]:   { label: 'DESCONOCIDO', color: 'bg-surface-secondary text-ink-secondary border border-surface-border',  dot: 'bg-ink-muted',                   glow: false },
}

export default function ThreatBadge({ type }: { type: ThreatType }) {
  const c = config[type] || config[ThreatType.UNKNOWN]
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-bold tracking-widest ${c.color} ${c.glow ? 'shadow-glow-red' : ''}`}>
      <span className={`w-1.5 h-1.5 rounded-full flex-shrink-0 ${c.dot}`} />
      {c.label}
    </span>
  )
}
