import type { ThreatEvidence } from '../types/analysis'

interface MitreTag {
  id: string
  name: string
}

const MITRE_MAP: Record<string, MitreTag[]> = {
  AUTH:      [{ id: 'T1036',     name: 'Masquerading' }],
  ADJUNTO:   [{ id: 'T1566.001', name: 'Spear Phishing Attachment' }, { id: 'T1204', name: 'User Execution' }],
  URL:       [{ id: 'T1566.002', name: 'Spear Phishing Link' }, { id: 'T1027', name: 'Obfuscated Files/Info' }],
  DOMINIO:   [{ id: 'T1583.001', name: 'Domains' }],
  REMITENTE: [{ id: 'T1036.005', name: 'Match Legitimate Name' }],
  HEADER:    [{ id: 'T1036',     name: 'Masquerading' }],
  CUERPO:    [{ id: 'T1598',     name: 'Phishing for Information' }],
  IP:        [{ id: 'T1071',     name: 'App Layer Protocol' }],
}

interface Props {
  evidence: ThreatEvidence[]
}

export default function MitreTags({ evidence }: Props) {
  if (!evidence || evidence.length === 0) return null

  const hasCritical = evidence.some(e => e.severity === 'critical')

  const seen = new Set<string>()
  const tags: (MitreTag & { severity: string })[] = []

  // Add top-level phishing if there's a critical indicator
  if (hasCritical) {
    const id = 'T1566'
    if (!seen.has(id)) {
      seen.add(id)
      tags.push({ id, name: 'Phishing', severity: 'critical' })
    }
  }

  for (const ev of evidence) {
    const mapped = MITRE_MAP[ev.type] ?? []
    for (const tag of mapped) {
      if (!seen.has(tag.id)) {
        seen.add(tag.id)
        tags.push({ ...tag, severity: ev.severity })
      }
    }
  }

  if (tags.length === 0) return null

  const severityColor: Record<string, string> = {
    critical: 'border-accent-red/50 text-accent-red bg-accent-red/10',
    high:     'border-accent-orange/50 text-accent-orange bg-accent-orange/10',
    medium:   'border-accent-yellow/50 text-accent-yellow bg-accent-yellow/10',
    low:      'border-accent-blue/50 text-accent-blue bg-accent-blue/10',
  }

  return (
    <div className="mb-4">
      <p className="text-xs font-semibold text-ink-muted uppercase tracking-wider mb-2">
        Técnicas MITRE ATT&CK detectadas
      </p>
      <div className="flex flex-wrap gap-2">
        {tags.map(tag => (
          <a
            key={tag.id}
            href={`https://attack.mitre.org/techniques/${tag.id.replace('.', '/')}/`}
            target="_blank"
            rel="noopener noreferrer"
            title={`Ver ${tag.id} en MITRE ATT&CK`}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-mono font-bold transition-opacity hover:opacity-80 ${severityColor[tag.severity] ?? severityColor.low}`}
          >
            [{tag.id}]
            <span className="font-sans font-medium">{tag.name}</span>
          </a>
        ))}
      </div>
    </div>
  )
}
