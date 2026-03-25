import { useState } from 'react'
import type { EmailAnalysis } from '../types/analysis'
import { emailApi } from '../services/api'
import {
  Globe, Link as LinkIcon, Hash, Server,
  Copy, CheckCircle, ExternalLink, AlertTriangle, Flag, X,
} from 'lucide-react'

interface Props {
  analysis: EmailAnalysis
  onUpdate?: (updated: EmailAnalysis) => void
}

type TabKey = 'urls' | 'ips' | 'dominios' | 'hashes'

function CopyBtn({ value }: { value: string }) {
  const [copied, setCopied] = useState(false)
  const copy = () => {
    navigator.clipboard.writeText(value).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    })
  }
  return (
    <button
      onClick={copy}
      title="Copiar"
      className="flex-shrink-0 p-1 rounded hover:bg-surface-secondary text-ink-muted hover:text-ink-primary transition-colors"
    >
      {copied
        ? <CheckCircle size={13} className="text-accent-green" />
        : <Copy size={13} />}
    </button>
  )
}

export default function IocPanel({ analysis, onUpdate }: Props) {
  const [activeTab, setActiveTab] = useState<TabKey>('urls')
  const [pending, setPending] = useState<string | null>(null)       // valor en proceso
  const [reasonInput, setReasonInput] = useState<string | null>(null) // valor esperando razón
  const [reasonText, setReasonText] = useState('')

  const manualIocs = analysis.manual_iocs ?? {}
  const markedUrls = new Set<string>((manualIocs.urls ?? []).map((e: any) => e.value))
  const markedIps  = new Set<string>((manualIocs.ips  ?? []).map((e: any) => e.value))
  const markedDoms = new Set<string>((manualIocs.domains ?? []).map((e: any) => e.value))

  const allIps = [
    ...(analysis.source_ips ?? []),
    ...(analysis.destination_ips ?? []),
  ].filter((ip, i, arr) => arr.indexOf(ip) === i)

  const domains = analysis.domains ?? []
  const urls = analysis.urls ?? []
  const hashes: { filename: string; hash: string; vt?: any }[] = (analysis.attachments_info ?? [])
    .filter((att: any) => !!att.hash)
    .map((att: any) => ({ filename: att.filename, hash: att.hash!, vt: att.virustotal }))

  const counts: Record<TabKey, number> = {
    urls:     urls.length,
    ips:      allIps.length,
    dominios: domains.length,
    hashes:   hashes.length,
  }

  const tabs: { key: TabKey; label: string; icon: React.ElementType }[] = [
    { key: 'urls',     label: 'URLs',     icon: LinkIcon },
    { key: 'ips',      label: 'IPs',      icon: Server },
    { key: 'dominios', label: 'Dominios', icon: Globe },
    { key: 'hashes',   label: 'Hashes',   icon: Hash },
  ]

  const isMarked = (type: 'url' | 'ip' | 'domain', value: string) => {
    if (type === 'url')    return markedUrls.has(value)
    if (type === 'ip')     return markedIps.has(value)
    if (type === 'domain') return markedDoms.has(value)
    return false
  }

  const handleFlag = async (type: 'url' | 'ip' | 'domain', value: string) => {
    if (isMarked(type, value)) {
      // Desmarcar directamente
      setPending(value)
      try {
        const updated = await emailApi.markIoc(analysis.id, type, value, '', 'remove')
        onUpdate?.(updated)
      } catch { /* silenciar */ }
      finally { setPending(null) }
    } else {
      // Mostrar campo de razón antes de marcar
      setReasonInput(value)
      setReasonText('')
    }
  }

  const confirmFlag = async (type: 'url' | 'ip' | 'domain', value: string) => {
    setPending(value)
    setReasonInput(null)
    try {
      const updated = await emailApi.markIoc(analysis.id, type, value, reasonText.trim(), 'add')
      onUpdate?.(updated)
    } catch { /* silenciar */ }
    finally { setPending(null); setReasonText('') }
  }

  const cancelFlag = () => { setReasonInput(null); setReasonText('') }

  function FlagBtn({ type, value }: { type: 'url' | 'ip' | 'domain'; value: string }) {
    const marked = isMarked(type, value)
    const loading = pending === value
    return (
      <button
        onClick={() => handleFlag(type, value)}
        disabled={loading}
        title={marked ? 'Quitar marcado como IOC malicioso' : 'Marcar como IOC malicioso'}
        className={`flex-shrink-0 flex items-center gap-1 px-2 py-1 rounded text-xs font-bold transition-colors disabled:opacity-40 ${
          marked
            ? 'bg-accent-red/20 text-accent-red border border-accent-red/40 hover:bg-accent-red/30'
            : 'bg-surface-secondary text-ink-muted border border-surface-border hover:border-accent-red/50 hover:text-accent-red'
        }`}
      >
        <Flag size={11} fill={marked ? 'currentColor' : 'none'} />
        {marked ? 'IOC' : 'Marcar'}
      </button>
    )
  }

  function ReasonInline({ type, value }: { type: 'url' | 'ip' | 'domain'; value: string }) {
    if (reasonInput !== value) return null
    return (
      <div className="col-span-full flex items-center gap-2 mt-1 px-3 py-2 bg-accent-red/5 border border-accent-red/30 rounded-lg">
        <Flag size={12} className="text-accent-red flex-shrink-0" />
        <input
          autoFocus
          type="text"
          placeholder="Razón (opcional)"
          value={reasonText}
          onChange={e => setReasonText(e.target.value)}
          onKeyDown={e => { if (e.key === 'Enter') confirmFlag(type, value); if (e.key === 'Escape') cancelFlag() }}
          className="flex-1 bg-transparent text-xs text-ink-primary outline-none placeholder-ink-muted"
        />
        <button
          onClick={() => confirmFlag(type, value)}
          className="text-xs font-bold text-accent-red hover:text-accent-red/80 transition-colors px-2 py-0.5 rounded bg-accent-red/10 border border-accent-red/30"
        >
          Confirmar
        </button>
        <button onClick={cancelFlag} className="p-0.5 text-ink-muted hover:text-ink-primary transition-colors">
          <X size={12} />
        </button>
      </div>
    )
  }

  return (
    <div className="bg-surface-panel border border-surface-border rounded-xl overflow-hidden mb-4">
      {/* Cabecera */}
      <div className="px-4 py-3 bg-surface-secondary border-b border-surface-border flex items-center justify-between">
        <div className="flex items-center gap-2">
          <AlertTriangle size={16} className="text-accent-orange" />
          <span className="font-bold text-ink-primary text-sm">IOC Panel — Indicadores de Compromiso</span>
        </div>
        <span className="text-xs text-ink-muted">
          {markedUrls.size + markedIps.size + markedDoms.size > 0 && (
            <span className="text-accent-red font-bold">
              {markedUrls.size + markedIps.size + markedDoms.size} marcado(s) como malicioso(s)
            </span>
          )}
        </span>
      </div>

      {/* Pestañas */}
      <div className="flex border-b border-surface-border">
        {tabs.map(({ key, label, icon: Icon }) => {
          const flagged =
            key === 'urls'     ? markedUrls.size :
            key === 'ips'      ? markedIps.size :
            key === 'dominios' ? markedDoms.size : 0
          return (
            <button
              key={key}
              onClick={() => setActiveTab(key)}
              className={`flex items-center gap-1.5 px-4 py-2.5 text-xs font-semibold transition-colors border-b-2 ${
                activeTab === key
                  ? 'border-accent-blue text-accent-blue'
                  : 'border-transparent text-ink-secondary hover:text-ink-primary'
              }`}
            >
              <Icon size={13} />
              {label}
              {counts[key] > 0 && (
                <span className={`ml-1 px-1.5 py-0.5 rounded-full text-xs font-bold ${
                  activeTab === key ? 'bg-accent-blue/20 text-accent-blue' : 'bg-surface-secondary text-ink-muted'
                }`}>
                  {counts[key]}
                </span>
              )}
              {flagged > 0 && (
                <span className="ml-0.5 px-1.5 py-0.5 rounded-full text-xs font-bold bg-accent-red/20 text-accent-red">
                  {flagged}
                </span>
              )}
            </button>
          )
        })}
      </div>

      {/* Contenido */}
      <div className="p-4 space-y-2 max-h-96 overflow-y-auto">

        {/* ── URLs ── */}
        {activeTab === 'urls' && (
          urls.length === 0
            ? <p className="text-xs text-ink-muted">Sin URLs detectadas</p>
            : urls.map((url, i) => {
                const ss = analysis.url_screenshots?.[url]
                const isMalicious = ss?.is_malicious
                const isSuspicious = ss?.is_suspicious
                const truncated = url.length > 72 ? url.slice(0, 72) + '…' : url
                const marked = markedUrls.has(url)
                return (
                  <div key={i} className="space-y-1">
                    <div className={`flex items-center gap-3 px-3 py-2.5 rounded-lg border ${
                      marked ? 'border-accent-red/50 bg-accent-red/10' :
                      isMalicious ? 'border-accent-red/30 bg-accent-red/10' :
                      isSuspicious ? 'border-accent-orange/30 bg-accent-orange/10' :
                      'border-surface-border bg-surface-secondary'
                    }`}>
                      <LinkIcon size={13} className={
                        (isMalicious || marked) ? 'text-accent-red' :
                        isSuspicious ? 'text-accent-orange' : 'text-ink-muted'
                      } />
                      <div className="flex-1 min-w-0">
                        <p className="font-mono text-xs text-ink-primary" title={url}>{truncated}</p>
                        {ss?.verdict && (
                          <p className="text-xs text-ink-muted mt-0.5">URLScan: {ss.verdict}</p>
                        )}
                      </div>
                      <div className="flex items-center gap-1 flex-shrink-0">
                        {isMalicious && !marked && (
                          <span className="text-xs bg-accent-red/20 text-accent-red border border-accent-red/30 px-1.5 py-0.5 rounded font-bold">
                            MALICIOSA
                          </span>
                        )}
                        {isSuspicious && !isMalicious && !marked && (
                          <span className="text-xs bg-accent-orange/20 text-accent-orange border border-accent-orange/30 px-1.5 py-0.5 rounded font-bold">
                            SOSPECHOSA
                          </span>
                        )}
                        <FlagBtn type="url" value={url} />
                        <CopyBtn value={url} />
                        {ss?.scan_url && (
                          <a href={ss.scan_url} target="_blank" rel="noopener noreferrer"
                            title="Ver en URLScan"
                            className="p-1 rounded text-ink-muted hover:text-accent-cyan transition-colors">
                            <ExternalLink size={12} />
                          </a>
                        )}
                      </div>
                    </div>
                    <ReasonInline type="url" value={url} />
                  </div>
                )
              })
        )}

        {/* ── IPs ── */}
        {activeTab === 'ips' && (
          allIps.length === 0
            ? <p className="text-xs text-ink-muted">Sin IPs detectadas</p>
            : allIps.map(ip => {
                const rep = analysis.ip_reputation?.[ip]
                const isMalicious = rep?.is_malicious || (rep?.abuse_score ?? 0) > 50
                const marked = markedIps.has(ip)
                return (
                  <div key={ip} className="space-y-1">
                    <div className={`flex items-center gap-3 px-3 py-2.5 rounded-lg border ${
                      marked ? 'border-accent-red/50 bg-accent-red/10' :
                      isMalicious ? 'border-accent-red/30 bg-accent-red/10' : 'border-surface-border bg-surface-secondary'
                    }`}>
                      <Server size={13} className={(isMalicious || marked) ? 'text-accent-red' : 'text-ink-muted'} />
                      <div className="flex-1 min-w-0">
                        <p className="font-mono text-xs text-ink-primary">{ip}</p>
                        {rep && (
                          <p className="text-xs text-ink-muted mt-0.5">
                            {[rep.country, rep.city, rep.isp].filter(Boolean).join(' · ')}
                            {rep.abuse_score ? ` · Abuso ${rep.abuse_score}%` : ''}
                          </p>
                        )}
                      </div>
                      <div className="flex items-center gap-1 flex-shrink-0">
                        {rep?.is_proxy   && <span className="text-xs bg-accent-yellow/20 text-accent-yellow border border-accent-yellow/30 px-1.5 py-0.5 rounded font-bold">PROXY</span>}
                        {rep?.is_hosting && <span className="text-xs bg-accent-purple/20 text-accent-purple border border-accent-purple/30 px-1.5 py-0.5 rounded font-bold">HOSTING</span>}
                        <FlagBtn type="ip" value={ip} />
                        <CopyBtn value={ip} />
                        <a href={`https://www.shodan.io/host/${ip}`} target="_blank" rel="noopener noreferrer"
                          title="Ver en Shodan"
                          className="p-1 rounded text-ink-muted hover:text-accent-cyan transition-colors">
                          <ExternalLink size={12} />
                        </a>
                      </div>
                    </div>
                    <ReasonInline type="ip" value={ip} />
                  </div>
                )
              })
        )}

        {/* ── Dominios ── */}
        {activeTab === 'dominios' && (
          domains.length === 0
            ? <p className="text-xs text-ink-muted">Sin dominios detectados</p>
            : domains.map(domain => {
                const rep = analysis.domain_reputation?.[domain]
                const isMalicious = rep?.is_malicious || rep?.is_known_threat
                const marked = markedDoms.has(domain)
                return (
                  <div key={domain} className="space-y-1">
                    <div className={`flex items-center gap-3 px-3 py-2.5 rounded-lg border ${
                      marked ? 'border-accent-red/50 bg-accent-red/10' :
                      isMalicious ? 'border-accent-orange/30 bg-accent-orange/10' : 'border-surface-border bg-surface-secondary'
                    }`}>
                      <Globe size={13} className={(isMalicious || marked) ? 'text-accent-orange' : 'text-ink-muted'} />
                      <div className="flex-1 min-w-0">
                        <p className="font-mono text-xs text-ink-primary truncate">{domain}</p>
                        {rep?.pulse_count && (
                          <p className="text-xs text-ink-muted">OTX: {rep.pulse_count} pulsos</p>
                        )}
                      </div>
                      <div className="flex items-center gap-1 flex-shrink-0">
                        {isMalicious && !marked && <span className="text-xs bg-accent-orange/20 text-accent-orange border border-accent-orange/30 px-1.5 py-0.5 rounded font-bold">MALICIOSO</span>}
                        <FlagBtn type="domain" value={domain} />
                        <CopyBtn value={domain} />
                      </div>
                    </div>
                    <ReasonInline type="domain" value={domain} />
                  </div>
                )
              })
        )}

        {/* ── Hashes ── */}
        {activeTab === 'hashes' && (
          hashes.length === 0
            ? <p className="text-xs text-ink-muted">Sin adjuntos con hash disponible</p>
            : hashes.map(({ filename, hash, vt }, i) => {
                const hasDetections = (vt?.malicious ?? 0) > 0 || vt?.is_malicious
                const vtUrl = `https://www.virustotal.com/gui/file/${hash}`
                return (
                  <div key={i} className={`flex items-center gap-3 px-3 py-2.5 rounded-lg border ${
                    hasDetections ? 'border-accent-red/30 bg-accent-red/10' : 'border-surface-border bg-surface-secondary'
                  }`}>
                    <Hash size={13} className={hasDetections ? 'text-accent-red' : 'text-ink-muted'} />
                    <div className="flex-1 min-w-0">
                      <p className="text-xs text-ink-secondary truncate mb-0.5">{filename}</p>
                      <p className="font-mono text-xs text-ink-muted">{hash.slice(0, 32)}…</p>
                      {vt?.found && (
                        <p className={`text-xs font-semibold mt-0.5 ${hasDetections ? 'text-accent-red' : 'text-accent-green'}`}>
                          VT: {vt.malicious ?? 0}/{vt.total_engines ?? 0} detecciones
                        </p>
                      )}
                    </div>
                    <div className="flex items-center gap-1 flex-shrink-0">
                      <CopyBtn value={hash} />
                      <a href={vtUrl} target="_blank" rel="noopener noreferrer"
                        title="Ver en VirusTotal"
                        className="p-1 rounded text-ink-muted hover:text-accent-cyan transition-colors">
                        <ExternalLink size={12} />
                      </a>
                    </div>
                  </div>
                )
              })
        )}
      </div>
    </div>
  )
}
