import { useState, useCallback, useRef } from 'react'
import { useDropzone } from 'react-dropzone'
import { useNavigate, Link } from 'react-router-dom'
import { emailApi } from '../services/api'
import { Upload, FileText, Loader2, AlertCircle, ArrowRight, Shield, CheckCircle, RefreshCw, X, CheckCircle2 } from 'lucide-react'

interface DuplicateInfo {
  existing_id: number
  threat_type: string
  subject: string
  created_at: string
}

type FileStatus = 'pending' | 'uploading' | 'done' | 'error' | 'duplicate'

interface FileEntry {
  file: File
  status: FileStatus
  analysisId?: number
  error?: string
  duplicate?: DuplicateInfo
}

const THREAT_LABELS: Record<string, string> = {
  malware: 'Malware', phishing: 'Phishing', spam: 'Spam',
  marketing: 'Marketing', clean: 'Limpio', unknown: 'Desconocido',
}
const THREAT_COLORS: Record<string, string> = {
  malware:   'text-accent-red border-accent-red/30 bg-accent-red/10',
  phishing:  'text-accent-orange border-accent-orange/30 bg-accent-orange/10',
  spam:      'text-accent-yellow border-accent-yellow/30 bg-accent-yellow/10',
  marketing: 'text-accent-blue border-accent-blue/30 bg-accent-blue/10',
  clean:     'text-accent-green border-accent-green/30 bg-accent-green/10',
  unknown:   'text-ink-secondary border-surface-border bg-surface-secondary',
}

const SCAN_CHECKS = [
  'Cabeceras y autenticación (SPF, DKIM, DMARC)',
  'IPs de origen y reputación (AbuseIPDB, Shodan)',
  'URLs y dominios sospechosos',
  'Adjuntos y extensiones peligrosas',
  'Indicadores de phishing, malware y spam',
]

const MAX_FILES = 5

export default function UploadPage() {
  const navigate = useNavigate()
  const [entries, setEntries] = useState<FileEntry[]>([])
  const [globalError, setGlobalError] = useState('')
  const processingRef = useRef(false)

  const allDone  = entries.length > 0 && entries.every(e => e.status === 'done' || e.status === 'error' || e.status === 'duplicate')
  const anyBusy  = entries.some(e => e.status === 'uploading' || e.status === 'pending')
  const doneOk   = entries.filter(e => e.status === 'done')

  const uploadOne = async (entry: FileEntry, force = false): Promise<FileEntry> => {
    try {
      const data = await emailApi.upload(entry.file, force)
      return { ...entry, status: 'done', analysisId: data.id }
    } catch (err: any) {
      if (err.response?.status === 409) {
        return { ...entry, status: 'duplicate', duplicate: err.response.data.detail as DuplicateInfo }
      }
      const detail = err.response?.data?.detail
      return { ...entry, status: 'error', error: typeof detail === 'string' ? detail : 'Error al analizar' }
    }
  }

  const runUploads = useCallback(async (files: File[]) => {
    if (processingRef.current) return
    processingRef.current = true
    setGlobalError('')

    const initial: FileEntry[] = files.map(f => ({ file: f, status: 'pending' }))
    setEntries(initial)

    // Upload all in parallel, updating status as each resolves
    const promises = initial.map(async (entry, idx) => {
      // Mark as uploading
      setEntries(prev => prev.map((e, i) => i === idx ? { ...e, status: 'uploading' } : e))
      const result = await uploadOne(entry)
      setEntries(prev => prev.map((e, i) => i === idx ? result : e))
      return result
    })

    await Promise.all(promises)
    processingRef.current = false
  }, [])

  const onDrop = useCallback((accepted: File[]) => {
    if (accepted.length === 0) return
    const limited = accepted.slice(0, MAX_FILES)
    runUploads(limited)
  }, [runUploads])

  const handleForceReanalyze = async (idx: number) => {
    const entry = entries[idx]
    if (!entry) return
    setEntries(prev => prev.map((e, i) => i === idx ? { ...e, status: 'uploading', duplicate: undefined, error: undefined } : e))
    const result = await uploadOne(entry, true)
    setEntries(prev => prev.map((e, i) => i === idx ? result : e))
  }

  const handleRemove = (idx: number) => {
    setEntries(prev => prev.filter((_, i) => i !== idx))
  }

  const handleReset = () => {
    setEntries([])
    setGlobalError('')
    processingRef.current = false
  }

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    accept: {
      'message/rfc822': ['.eml'],
      'application/vnd.ms-outlook': ['.msg'],
    },
    maxFiles: MAX_FILES,
    disabled: anyBusy,
    onDropRejected: (rejected) => {
      if (rejected.length > MAX_FILES) {
        setGlobalError(`Máximo ${MAX_FILES} correos por vez.`)
      }
    },
  })

  return (
    <div className="max-w-2xl mx-auto">
      <div className="mb-6">
        <h1 className="text-xl font-bold text-ink-primary tracking-wide">Analizar Correo</h1>
        <p className="text-sm text-ink-muted mt-1">
          Sube hasta <span className="font-bold text-accent-cyan">{MAX_FILES}</span> archivos .EML o .MSG simultáneamente
        </p>
      </div>

      {/* Drop zone */}
      <div
        {...getRootProps()}
        className={`relative border-2 border-dashed rounded-xl p-14 text-center cursor-pointer transition-all duration-200 overflow-hidden ${
          isDragActive
            ? 'border-accent-cyan bg-accent-cyan/5 shadow-glow-cyan'
            : anyBusy
            ? 'border-surface-border opacity-50 cursor-not-allowed'
            : 'border-surface-border hover:border-accent-cyan/50 hover:bg-surface-secondary/50'
        }`}
      >
        <input {...getInputProps()} />
        <div className="absolute inset-0 cyber-grid opacity-40 pointer-events-none" />

        {isDragActive ? (
          <div className="relative flex flex-col items-center gap-3">
            <Upload className="text-accent-cyan" size={44} />
            <p className="text-lg font-bold text-accent-cyan tracking-wide">SUELTA LOS ARCHIVOS</p>
          </div>
        ) : (
          <div className="relative flex flex-col items-center gap-3">
            <FileText className="text-ink-muted" size={44} />
            <div>
              <p className="text-base font-semibold text-ink-primary">Arrastra tus correos aquí</p>
              <p className="text-sm text-ink-secondary mt-1">o haz clic para seleccionar (máx. {MAX_FILES})</p>
            </div>
            <div className="flex items-center gap-2 mt-2">
              <span className="text-xs font-bold tracking-widest text-accent-cyan/70 border border-accent-cyan/20 bg-accent-cyan/5 px-2 py-0.5 rounded">.EML</span>
              <span className="text-xs font-bold tracking-widest text-accent-cyan/70 border border-accent-cyan/20 bg-accent-cyan/5 px-2 py-0.5 rounded">.MSG</span>
            </div>
          </div>
        )}
      </div>

      {globalError && (
        <div className="mt-3 p-3 bg-accent-red/10 border border-accent-red/30 rounded-lg text-accent-red text-sm">
          {globalError}
        </div>
      )}

      {/* File list */}
      {entries.length > 0 && (
        <div className="mt-4 space-y-2">
          {entries.map((entry, idx) => (
            <div key={idx} className="bg-surface-panel border border-surface-border rounded-xl p-3">
              <div className="flex items-center gap-3">
                {/* Status icon */}
                <div className="flex-shrink-0">
                  {entry.status === 'uploading' || entry.status === 'pending' ? (
                    <Loader2 size={16} className="animate-spin text-accent-cyan" />
                  ) : entry.status === 'done' ? (
                    <CheckCircle2 size={16} className="text-accent-green" />
                  ) : entry.status === 'duplicate' ? (
                    <AlertCircle size={16} className="text-accent-yellow" />
                  ) : (
                    <AlertCircle size={16} className="text-accent-red" />
                  )}
                </div>

                {/* Filename + status */}
                <div className="flex-1 min-w-0">
                  <p className="text-sm font-medium text-ink-primary truncate">{entry.file.name}</p>
                  <p className="text-xs text-ink-muted mt-0.5">
                    {entry.status === 'pending'   && 'En cola…'}
                    {entry.status === 'uploading' && 'Analizando…'}
                    {entry.status === 'done'      && 'Análisis completado'}
                    {entry.status === 'error'     && (entry.error || 'Error al procesar')}
                    {entry.status === 'duplicate' && (
                      <>
                        Ya analizado ·{' '}
                        <span className={`font-bold ${THREAT_COLORS[entry.duplicate?.threat_type || '']?.split(' ')[0] || ''}`}>
                          {THREAT_LABELS[entry.duplicate?.threat_type || ''] || entry.duplicate?.threat_type}
                        </span>
                      </>
                    )}
                  </p>
                </div>

                {/* Actions */}
                <div className="flex items-center gap-1.5 flex-shrink-0">
                  {entry.status === 'done' && entry.analysisId && (
                    <Link
                      to={`/analysis/${entry.analysisId}`}
                      className="flex items-center gap-1 text-xs font-semibold text-accent-cyan hover:underline"
                    >
                      Ver <ArrowRight size={11} />
                    </Link>
                  )}
                  {entry.status === 'duplicate' && entry.duplicate && (
                    <>
                      <Link
                        to={`/analysis/${entry.duplicate.existing_id}`}
                        className="flex items-center gap-1 text-xs font-semibold text-accent-cyan hover:underline"
                      >
                        Ver <ArrowRight size={11} />
                      </Link>
                      <button
                        onClick={() => handleForceReanalyze(idx)}
                        className="flex items-center gap-1 text-xs text-ink-muted hover:text-ink-primary"
                        title="Re-analizar con nueva versión"
                      >
                        <RefreshCw size={11} /> Re-analizar
                      </button>
                    </>
                  )}
                  {(entry.status === 'done' || entry.status === 'error' || entry.status === 'duplicate') && (
                    <button onClick={() => handleRemove(idx)} className="text-ink-muted hover:text-ink-primary p-0.5">
                      <X size={13} />
                    </button>
                  )}
                </div>
              </div>
            </div>
          ))}

          {/* Actions row */}
          {allDone && (
            <div className="flex items-center justify-between pt-1">
              {doneOk.length === 1 && doneOk[0].analysisId ? (
                <button
                  onClick={() => navigate(`/analysis/${doneOk[0].analysisId}`)}
                  className="flex items-center gap-2 text-sm font-semibold text-accent-cyan hover:underline"
                >
                  Ir al análisis <ArrowRight size={14} />
                </button>
              ) : doneOk.length > 1 ? (
                <Link to="/analyses" className="flex items-center gap-2 text-sm font-semibold text-accent-cyan hover:underline">
                  Ver todos los análisis <ArrowRight size={14} />
                </Link>
              ) : <span />}
              <button
                onClick={handleReset}
                className="text-xs text-ink-muted hover:text-ink-primary flex items-center gap-1"
              >
                <RefreshCw size={11} /> Analizar más
              </button>
            </div>
          )}
        </div>
      )}

      {/* What gets scanned */}
      <div className="mt-5 bg-surface-panel border border-surface-border rounded-xl overflow-hidden">
        <div className="flex items-center gap-2 px-4 py-3 border-b border-surface-border bg-surface-secondary/50">
          <Shield size={14} className="text-accent-cyan" />
          <span className="text-xs font-bold text-ink-secondary tracking-widest uppercase">Análisis incluido</span>
        </div>
        <ul className="px-4 py-3 space-y-2">
          {SCAN_CHECKS.map((check, i) => (
            <li key={i} className="flex items-center gap-2.5 text-xs text-ink-secondary">
              <CheckCircle size={12} className="text-accent-cyan flex-shrink-0" />
              {check}
            </li>
          ))}
        </ul>
      </div>
    </div>
  )
}
