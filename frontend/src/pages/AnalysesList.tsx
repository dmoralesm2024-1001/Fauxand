import { useState, useMemo } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { emailApi } from '../services/api'
import ThreatBadge from '../components/ThreatBadge'
import StatusBadge from '../components/StatusBadge'
import { Eye, Upload, Trash2, Search, X, Download, AlertTriangle, ShieldCheck, Mail, Activity, Calendar, Filter, FileText, RefreshCw, CheckSquare, Square } from 'lucide-react'
import { ThreatType, AnalysisStatus } from '../types/analysis'
import { useAuth } from '../contexts/AuthContext'
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, Legend,
  ResponsiveContainer, PieChart, Pie, Cell,
} from 'recharts'

const THREAT_COLORS: Record<string, string> = {
  malware: '#ff4545', phishing: '#ff7c2a', spam: '#f5c42a',
  marketing: '#4db3ff', clean: '#2ecc71', unknown: '#8892a4',
}
const THREAT_LABELS: Record<string, string> = {
  malware: 'Malware', phishing: 'Phishing', spam: 'Spam',
  marketing: 'Marketing', clean: 'Limpio', unknown: 'Desconocido',
}
const THREAT_KEYS = ['malware', 'phishing', 'spam', 'marketing', 'clean', 'unknown']

function PeriodStats({ dateFrom, dateTo, client }: { dateFrom: string; dateTo: string; client: string }) {
  const [downloading, setDownloading] = useState(false)
  const [pptxDownloading, setPptxDownloading] = useState(false)

  const { data: stats, isFetching } = useQuery({
    queryKey: ['period-stats', dateFrom, dateTo],
    queryFn: () => emailApi.getStats(dateFrom, dateTo),
    enabled: !!(dateFrom && dateTo),
    staleTime: 30_000,
  })

  const chartData = (stats?.daily_counts || []).map((d: any) => ({
    label: new Date(d.date + 'T12:00:00').toLocaleDateString('es', { day: '2-digit', month: 'short' }),
    malware: d.malware || 0, phishing: d.phishing || 0, spam: d.spam || 0,
    marketing: d.marketing || 0, clean: d.clean || 0, unknown: d.unknown || 0,
    total: d.count || 0,
  }))

  const pieData = Object.entries(stats?.threat_distribution || {}).map(([k, v]) => ({
    name: THREAT_LABELS[k] || k, value: v as number, fill: THREAT_COLORS[k] || '#8892a4',
  })).sort((a, b) => b.value - a.value)

  const activeBars = THREAT_KEYS.filter(k => chartData.some((d: any) => d[k] > 0))

  const handlePdf = async () => {
    setDownloading(true)
    try { await emailApi.downloadPeriodReport(dateFrom, dateTo, client) }
    catch { alert('Error al generar el PDF') }
    finally { setDownloading(false) }
  }

  const handlePptx = async () => {
    setPptxDownloading(true)
    try { await emailApi.downloadPeriodPresentation(dateFrom, dateTo, client) }
    catch { alert('Error al generar la presentación SONDA') }
    finally { setPptxDownloading(false) }
  }

  if (isFetching) return (
    <div className="flex items-center gap-2 text-xs text-ink-muted py-4">
      <RefreshCw size={13} className="animate-spin" /> Cargando estadísticas del período...
    </div>
  )

  if (!stats) return null

  const total = stats.total_analyses || 0
  const avgTime = stats.average_processing_time ?? 0

  return (
    <div className="mt-4 border-t border-surface-border pt-4 space-y-4">
      {/* Header con botón PDF */}
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div className="flex items-center gap-4">
          <span className="text-xs font-bold text-ink-secondary tracking-widest uppercase flex items-center gap-2">
            <Activity size={13} className="text-accent-cyan" />
            Estadísticas del período — {total} análisis
          </span>
          {total > 0 && (
            <span className="text-xs text-ink-muted flex items-center gap-1">
              <span className="text-accent-cyan font-bold">{avgTime.toFixed(1)}s</span>
              {' '}tiempo promedio de análisis
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={handlePdf}
            disabled={downloading || pptxDownloading || total === 0}
            className="flex items-center gap-1.5 bg-accent-blue/10 text-accent-blue border border-accent-blue/30 px-3 py-1.5 rounded-lg hover:bg-accent-blue/20 text-xs font-bold tracking-wider uppercase transition-colors disabled:opacity-40"
          >
            {downloading ? <RefreshCw size={12} className="animate-spin" /> : <Download size={12} />}
            Reporte PDF
          </button>
          <button
            onClick={handlePptx}
            disabled={pptxDownloading || downloading || total === 0}
            className="flex items-center gap-1.5 bg-accent-cyan/10 text-accent-cyan border border-accent-cyan/30 px-3 py-1.5 rounded-lg hover:bg-accent-cyan/20 text-xs font-bold tracking-wider uppercase transition-colors disabled:opacity-40"
          >
            {pptxDownloading ? <RefreshCw size={12} className="animate-spin" /> : <Download size={12} />}
            Presentación SONDA
          </button>
        </div>
      </div>

      {total === 0 ? (
        <p className="text-xs text-ink-muted">Sin análisis en el período seleccionado.</p>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {/* Gráfica barras apiladas — estilo Excel */}
          {chartData.length > 0 && (
            <div className="lg:col-span-2 rounded-lg p-3" style={{ background: '#f8fafc', border: '1px solid #e2e8f0' }}>
              <p className="text-xs font-bold text-slate-500 mb-2 uppercase tracking-wider">Amenazas por día</p>
              <ResponsiveContainer width="100%" height={200}>
                <LineChart data={chartData} margin={{ top: 4, right: 8, left: -20, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#cbd5e1" vertical={false} />
                  <XAxis dataKey="label" tick={{ fill: '#475569', fontSize: 10 }} tickLine={false} axisLine={{ stroke: '#cbd5e1' }} />
                  <YAxis tick={{ fill: '#475569', fontSize: 10 }} tickLine={false} axisLine={false} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ background: '#1e2533', border: '1px solid #2d3a4f', borderRadius: 8, fontSize: 11 }}
                    labelStyle={{ color: '#e2e8f0', fontWeight: 'bold' }}
                    formatter={(v: any, name: string) => [v, THREAT_LABELS[name] || name]}
                  />
                  <Legend formatter={(v) => <span style={{ color: '#334155', fontSize: 11 }}>{THREAT_LABELS[v] || v}</span>} iconSize={9} />
                  {activeBars.map(k => (
                    <Line key={k} type="monotone" dataKey={k} stroke={THREAT_COLORS[k]}
                      strokeWidth={2} dot={{ r: 3 }} activeDot={{ r: 5 }} name={k} />
                  ))}
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}

          {/* Distribución donut */}
          {pieData.length > 0 && (
            <div className="rounded-lg p-3" style={{ background: '#f8fafc', border: '1px solid #e2e8f0' }}>
              <p className="text-xs font-bold text-slate-500 mb-2 uppercase tracking-wider">Distribución</p>
              <ResponsiveContainer width="100%" height={200}>
                <PieChart>
                  <Pie data={pieData} cx="50%" cy="50%" innerRadius={45} outerRadius={75}
                    paddingAngle={2} dataKey="value"
                    label={({ name, percent }) => percent > 0.08 ? `${(percent * 100).toFixed(0)}%` : ''}
                    labelLine={false}>
                    {pieData.map((e, i) => <Cell key={i} fill={e.fill} />)}
                  </Pie>
                  <Tooltip formatter={(v: any, name: string) => [v, name]}
                    contentStyle={{ background: '#1e2533', border: '1px solid #2d3a4f', borderRadius: 8, fontSize: 11 }}
                    labelStyle={{ color: '#e2e8f0' }} />
                  <Legend formatter={(v) => <span style={{ color: '#334155', fontSize: 10 }}>{v}</span>} iconSize={8} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

type RangeKey = 'today' | '24h' | '7d' | '30d' | 'month' | '90d' | 'custom' | 'all'

const RANGES: { key: RangeKey; label: string }[] = [
  { key: 'all',    label: 'Todo el tiempo' },
  { key: 'today',  label: 'Hoy' },
  { key: '24h',    label: 'Últimas 24 h' },
  { key: '7d',     label: 'Últimos 7 días' },
  { key: '30d',    label: 'Últimos 30 días' },
  { key: 'month',  label: 'Este mes' },
  { key: '90d',    label: 'Últimos 3 meses' },
  { key: 'custom', label: 'Personalizado...' },
]

const THREAT_ROW_COLOR: Record<string, string> = {
  malware:   '#ff4545',
  phishing:  '#ff7c2a',
  spam:      '#f5c42a',
  marketing: '#4db3ff',
  clean:     '#2ecc71',
  unknown:   '#1e2d42',
}

function getRangeDates(key: RangeKey): { from: string; to: string } | null {
  const now = new Date()
  // Usar fecha LOCAL (no UTC) para que "Hoy" signifique hoy en la zona horaria del usuario
  const fmtLocal = (d: Date) => {
    const y = d.getFullYear()
    const m = String(d.getMonth() + 1).padStart(2, '0')
    const day = String(d.getDate()).padStart(2, '0')
    return `${y}-${m}-${day}`
  }
  switch (key) {
    case 'all': return null
    case 'today': { const s = fmtLocal(now); return { from: s, to: s } }
    case '24h': return { from: fmtLocal(new Date(now.getTime() - 24 * 3600_000)), to: fmtLocal(now) }
    case '7d':  return { from: fmtLocal(new Date(now.getTime() - 7  * 86400_000)), to: fmtLocal(now) }
    case '30d': return { from: fmtLocal(new Date(now.getTime() - 30 * 86400_000)), to: fmtLocal(now) }
    case 'month': return { from: fmtLocal(new Date(now.getFullYear(), now.getMonth(), 1)), to: fmtLocal(now) }
    case '90d': return { from: fmtLocal(new Date(now.getTime() - 90 * 86400_000)), to: fmtLocal(now) }
    default: return null
  }
}

function exportCSV(items: any[]) {
  const headers = ['ID', 'Archivo', 'Asunto', 'Remitente', 'Destinatario', 'Amenaza', 'Subtipo', 'Score', 'Estado', 'Adjuntos', 'SPF', 'DKIM', 'DMARC', 'Fecha']
  const escape = (v: any) => {
    const s = String(v ?? '').replace(/"/g, '""')
    return s.includes(',') || s.includes('"') || s.includes('\n') ? `"${s}"` : s
  }
  const rows = items.map(a => [
    a.id, a.filename, a.subject ?? '', a.sender ?? '', a.recipient ?? '',
    a.threat_type ?? '', a.threat_subtype ?? '', a.threat_score ?? '',
    a.status ?? '', a.attachment_count ?? 0,
    a.spf_result ?? '', a.dkim_result ?? '', a.dmarc_result ?? '',
    a.created_at ? new Date(a.created_at).toLocaleString('es') : '',
  ].map(escape).join(','))

  const csv = [headers.join(','), ...rows].join('\n')
  const blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `email-analyses-${new Date().toISOString().slice(0, 10)}.csv`
  a.click()
  URL.revokeObjectURL(url)
}

const inputCls = 'px-3 py-2 bg-surface-secondary border border-surface-border rounded-lg text-ink-primary text-sm focus:ring-1 focus:ring-accent-cyan focus:border-accent-cyan outline-none transition-colors'

export default function AnalysesList() {
  const queryClient = useQueryClient()
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const [searchTerm, setSearchTerm] = useState('')
  const [filterThreat, setFilterThreat] = useState<string>('all')
  const [filterStatus, setFilterStatus] = useState<string>('all')
  const [filterDateRange, setFilterDateRange] = useState<RangeKey>('all')
  const [customDateFrom, setCustomDateFrom] = useState('')
  const [customDateTo, setCustomDateTo] = useState('')
  const [showDateFilter, setShowDateFilter] = useState(false)
  const [pdfClient, setPdfClient] = useState('')
  // Selección múltiple para reporte batch
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set())
  const [batchClient, setBatchClient] = useState('')
  const [batchDownloading, setBatchDownloading] = useState(false)
  const [pptxDownloading, setPptxDownloading] = useState(false)

  const effectiveDates = useMemo(() => {
    if (filterDateRange === 'custom') {
      if (customDateFrom && customDateTo) return { from: customDateFrom, to: customDateTo }
      return null
    }
    return getRangeDates(filterDateRange)
  }, [filterDateRange, customDateFrom, customDateTo])

  const { data, isLoading } = useQuery({
    queryKey: ['analyses'],
    queryFn: () => emailApi.listAnalyses(0, 100),
    refetchInterval: 5000,
  })

  const deleteMutation = useMutation({
    mutationFn: emailApi.deleteAnalysis,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['analyses'] }),
  })

  const items = data?.items || []

  const filteredItems = useMemo(() => items.filter((a: any) => {
    const searchLower = searchTerm.toLowerCase()
    const matchesSearch =
      !searchTerm ||
      a.filename?.toLowerCase().includes(searchLower) ||
      a.subject?.toLowerCase().includes(searchLower) ||
      a.sender?.toLowerCase().includes(searchLower) ||
      a.id.toString().includes(searchTerm)

    const matchesThreat = filterThreat === 'all' || a.threat_type === filterThreat
    const matchesStatus = filterStatus === 'all' || a.status === filterStatus

    let matchesDate = true
    if (effectiveDates) {
      const created = new Date(a.created_at)
      // Parsear como LOCAL midnight/end-of-day (sin sufijo Z = hora local)
      const from = new Date(effectiveDates.from + 'T00:00:00')
      const to   = new Date(effectiveDates.to   + 'T23:59:59.999')
      matchesDate = created >= from && created <= to
    }

    return matchesSearch && matchesThreat && matchesStatus && matchesDate
  }), [items, searchTerm, filterThreat, filterStatus, effectiveDates])

  const hasFilters = !!(searchTerm || filterThreat !== 'all' || filterStatus !== 'all' || filterDateRange !== 'all')
  const dateRangeLabel = RANGES.find(r => r.key === filterDateRange)?.label ?? 'Todo el tiempo'

  const listStats = useMemo(() => {
    const completed = filteredItems.filter((a: any) => a.status === AnalysisStatus.COMPLETED)
    const threats   = filteredItems.filter((a: any) =>
      a.threat_type === ThreatType.MALWARE || a.threat_type === ThreatType.PHISHING,
    )
    const spam      = filteredItems.filter((a: any) =>
      a.threat_type === ThreatType.SPAM || a.threat_type === 'marketing',
    )
    const clean     = filteredItems.filter((a: any) => a.threat_type === ThreatType.CLEAN)
    const avgScore  = completed.length > 0
      ? completed.reduce((s: number, a: any) => s + (a.threat_score ?? 0), 0) / completed.length
      : 0
    return { total: filteredItems.length, threats: threats.length, spam: spam.length, clean: clean.length, avgScore }
  }, [filteredItems])

  const handleDelete = (id: number, filename: string) => {
    if (window.confirm(`¿Eliminar "${filename}"?`)) deleteMutation.mutate(id)
  }

  const clearFilters = () => {
    setSearchTerm(''); setFilterThreat('all'); setFilterStatus('all')
    setFilterDateRange('all'); setCustomDateFrom(''); setCustomDateTo('')
  }

  const completedFiltered = filteredItems.filter((a: any) => a.status === 'completed')

  const toggleSelect = (id: number) => {
    setSelectedIds(prev => {
      const next = new Set(prev)
      next.has(id) ? next.delete(id) : next.add(id)
      return next
    })
  }

  const toggleSelectAll = () => {
    if (selectedIds.size === completedFiltered.length && completedFiltered.length > 0) {
      setSelectedIds(new Set())
    } else {
      setSelectedIds(new Set(completedFiltered.map((a: any) => a.id)))
    }
  }

  const handleBatchReport = async () => {
    if (selectedIds.size === 0) return
    setBatchDownloading(true)
    try {
      await emailApi.downloadBatchReport(Array.from(selectedIds), batchClient)
    } catch {
      alert('Error al generar el reporte múltiple')
    } finally {
      setBatchDownloading(false)
    }
  }

  const handleBatchPptx = async () => {
    if (selectedIds.size === 0) return
    setPptxDownloading(true)
    try {
      await emailApi.downloadBatchPresentation(Array.from(selectedIds), batchClient)
    } catch {
      alert('Error al generar la presentación SONDA')
    } finally {
      setPptxDownloading(false)
    }
  }

  if (isLoading)
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-accent-cyan" />
      </div>
    )

  return (
    <div>
      <div className="flex justify-between items-center mb-5 flex-wrap gap-3">
        <div>
          <h1 className="text-xl font-bold text-ink-primary tracking-wide">Historial</h1>
          <p className="text-sm text-ink-muted mt-0.5">{items.length} análisis en total</p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {filteredItems.length > 0 && (
            <button
              onClick={() => exportCSV(filteredItems)}
              className="flex items-center gap-1.5 bg-accent-green/10 text-accent-green border border-accent-green/30 px-3 py-2 rounded-lg hover:bg-accent-green/20 text-xs font-bold tracking-wider uppercase transition-colors"
            >
              <Download size={13} /> CSV
            </button>
          )}
          <Link
            to="/upload"
            className="flex items-center gap-1.5 bg-accent-cyan/10 text-accent-cyan border border-accent-cyan/30 px-3 py-2 rounded-lg hover:bg-accent-cyan/20 text-xs font-bold tracking-wider uppercase transition-colors"
          >
            <Upload size={13} /> Nuevo
          </Link>
        </div>
      </div>

      {/* Mini stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
        {[
          { icon: <Activity size={16} />, label: 'En vista', val: listStats.total, sub: hasFilters && items.length !== listStats.total ? `de ${items.length}` : '', color: '#4db3ff' },
          { icon: <AlertTriangle size={16} />, label: 'Malware / Phishing', val: listStats.threats, sub: listStats.total > 0 ? `${((listStats.threats/listStats.total)*100).toFixed(0)}%` : '', color: '#ff4545' },
          { icon: <Mail size={16} />, label: 'Spam / Marketing', val: listStats.spam, sub: listStats.total > 0 ? `${((listStats.spam/listStats.total)*100).toFixed(0)}%` : '', color: '#f5c42a' },
          { icon: <ShieldCheck size={16} />, label: 'Limpios', val: `${listStats.clean} · ${listStats.avgScore.toFixed(0)} avg`, sub: '', color: '#2ecc71' },
        ].map(({ icon, label, val, sub, color }) => (
          <div key={label} className="bg-surface-panel border border-surface-border rounded-xl p-3.5 flex items-center gap-3" style={{ borderLeft: `2px solid ${color}` }}>
            <div className="flex-shrink-0" style={{ color }}>{icon}</div>
            <div className="min-w-0">
              <p className="text-xs text-ink-muted font-medium truncate">{label}</p>
              <p className="text-lg font-bold" style={{ color }}>{val}</p>
              {sub && <p className="text-xs text-ink-muted">{sub}</p>}
            </div>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className="bg-surface-panel border border-surface-border rounded-xl p-4 mb-4">
        <div className="flex items-center gap-2 mb-3">
          <Search size={14} className="text-ink-secondary" />
          <span className="text-xs font-bold text-ink-secondary tracking-widest uppercase">Filtros</span>
          {hasFilters && (
            <button onClick={clearFilters} className="ml-auto text-xs text-accent-red hover:text-red-400 flex items-center gap-1 transition-colors font-medium">
              <X size={12} /> Limpiar
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="relative">
            <Search size={12} className="absolute left-3 top-1/2 -translate-y-1/2 text-ink-muted" />
            <input
              type="text"
              placeholder="Buscar..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className={`${inputCls} pl-8 w-full`}
            />
          </div>
          <select value={filterThreat} onChange={(e) => setFilterThreat(e.target.value)} className={inputCls}>
            <option value="all">Todas las amenazas</option>
            <option value={ThreatType.MALWARE}>Malware</option>
            <option value={ThreatType.PHISHING}>Phishing</option>
            <option value={ThreatType.SPAM}>Spam</option>
            <option value={ThreatType.CLEAN}>Limpio</option>
          </select>
          <select value={filterStatus} onChange={(e) => setFilterStatus(e.target.value)} className={inputCls}>
            <option value="all">Todos los estados</option>
            <option value={AnalysisStatus.COMPLETED}>Completado</option>
            <option value={AnalysisStatus.PROCESSING}>Procesando</option>
            <option value={AnalysisStatus.PENDING}>Pendiente</option>
          </select>
        </div>

        <div className="mt-3 border-t border-surface-border pt-3">
          <button
            onClick={() => setShowDateFilter(v => !v)}
            className={`flex items-center gap-2 text-xs font-bold px-3 py-1.5 rounded-lg transition tracking-wider ${
              filterDateRange !== 'all'
                ? 'bg-accent-cyan/10 text-accent-cyan border border-accent-cyan/30'
                : 'bg-surface-secondary text-ink-secondary hover:bg-surface-border'
            }`}
          >
            <Calendar size={12} />
            {dateRangeLabel.toUpperCase()}
            <Filter size={10} className="opacity-60" />
          </button>

          {showDateFilter && (
            <div className="mt-3 bg-surface-secondary rounded-xl p-4 border border-surface-border">
              <div className="flex flex-wrap gap-2 mb-3">
                {RANGES.map(r => (
                  <button
                    key={r.key}
                    onClick={() => setFilterDateRange(r.key)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-bold tracking-wider transition ${
                      filterDateRange === r.key
                        ? 'bg-accent-cyan/10 text-accent-cyan border border-accent-cyan/30'
                        : 'bg-surface-panel text-ink-secondary hover:bg-surface-border border border-surface-border'
                    }`}
                  >
                    {r.label.toUpperCase()}
                  </button>
                ))}
              </div>

              {filterDateRange === 'custom' && (
                <div className="flex items-center gap-3 flex-wrap">
                  {[['Desde', customDateFrom, setCustomDateFrom], ['Hasta', customDateTo, setCustomDateTo]].map(([label, val, setter]: any) => (
                    <div key={label} className="flex flex-col gap-1">
                      <label className="text-xs text-ink-muted font-bold tracking-wider">{label.toUpperCase()}</label>
                      <input
                        type="date"
                        value={val}
                        onChange={e => setter(e.target.value)}
                        className="border border-surface-border bg-surface-panel text-ink-primary rounded-lg px-3 py-1.5 text-sm outline-none focus:ring-1 focus:ring-accent-cyan"
                      />
                    </div>
                  ))}
                </div>
              )}

              {effectiveDates && (
                <p className="text-xs text-accent-cyan mt-2">
                  Del <strong>{effectiveDates.from}</strong> al <strong>{effectiveDates.to}</strong>
                </p>
              )}

              {/* Cliente para el PDF — solo visible si hay filtro de fecha activo */}
              {effectiveDates && (
                <div className="mt-3 flex items-center gap-2">
                  <label className="text-xs text-ink-muted font-semibold whitespace-nowrap">Cliente PDF:</label>
                  <input
                    type="text"
                    value={pdfClient}
                    onChange={e => setPdfClient(e.target.value)}
                    placeholder="Nombre del cliente (opcional)"
                    className="border border-surface-border bg-surface-panel text-ink-primary rounded-lg px-3 py-1.5 text-xs outline-none focus:ring-1 focus:ring-accent-cyan flex-1 max-w-xs"
                  />
                </div>
              )}

              {/* Estadísticas y gráfica del período */}
              {effectiveDates && (
                <PeriodStats
                  dateFrom={effectiveDates.from}
                  dateTo={effectiveDates.to}
                  client={pdfClient}
                />
              )}
            </div>
          )}
        </div>

        <div className="mt-2 flex items-center gap-3 text-xs text-ink-muted">
          <span>{filteredItems.length} de {items.length} análisis</span>
          {hasFilters && filteredItems.length !== items.length && (
            <span className="text-accent-cyan font-bold bg-accent-cyan/10 px-2 py-0.5 rounded border border-accent-cyan/20 tracking-wider">
              FILTROS ACTIVOS
            </span>
          )}
        </div>
      </div>

      {/* Barra de exportación — siempre visible cuando hay completados */}
      {completedFiltered.length > 0 && selectedIds.size === 0 && (
        <div className="bg-surface-panel border border-surface-border rounded-xl px-4 py-3 mb-4 flex flex-wrap items-center gap-3 text-xs text-ink-muted">
          <Square size={14} className="text-accent-blue flex-shrink-0" />
          <span>
            Marca análisis con <span className="text-accent-blue font-bold">☑</span> (columna izquierda de la tabla)
            para generar un <span className="text-accent-blue font-semibold">Reporte PDF múltiple</span> o una{' '}
            <span className="text-accent-cyan font-semibold">Presentación SONDA (.pptx)</span>.
          </span>
          <button
            onClick={toggleSelectAll}
            className="ml-auto flex items-center gap-1.5 bg-accent-blue/10 text-accent-blue border border-accent-blue/30 px-3 py-1.5 rounded-lg hover:bg-accent-blue/20 font-bold tracking-wider uppercase transition-colors"
          >
            <CheckSquare size={12} /> Seleccionar todos
          </button>
        </div>
      )}

      {/* Panel de reporte múltiple — visible cuando hay selección */}
      {selectedIds.size > 0 && (
        <div className="bg-surface-panel border border-accent-blue/40 rounded-xl p-4 mb-4 flex flex-wrap items-center gap-3">
          <FileText size={16} className="text-accent-blue flex-shrink-0" />
          <span className="text-sm font-bold text-ink-primary">
            {selectedIds.size} análisis seleccionado{selectedIds.size !== 1 ? 's' : ''}
          </span>
          <input
            type="text"
            value={batchClient}
            onChange={e => setBatchClient(e.target.value)}
            placeholder="Cliente (opcional)"
            className="border border-surface-border bg-surface-secondary text-ink-primary rounded-lg px-3 py-1.5 text-xs outline-none focus:ring-1 focus:ring-accent-blue flex-1 min-w-[160px] max-w-xs"
          />
          <button
            onClick={handleBatchReport}
            disabled={batchDownloading || pptxDownloading}
            className="flex items-center gap-1.5 bg-accent-blue/10 text-accent-blue border border-accent-blue/30 px-4 py-1.5 rounded-lg hover:bg-accent-blue/20 text-xs font-bold tracking-wider uppercase transition-colors disabled:opacity-40"
          >
            {batchDownloading
              ? <RefreshCw size={12} className="animate-spin" />
              : <Download size={12} />}
            Reporte PDF
          </button>
          <button
            onClick={handleBatchPptx}
            disabled={pptxDownloading || batchDownloading}
            className="flex items-center gap-1.5 bg-accent-cyan/10 text-accent-cyan border border-accent-cyan/30 px-4 py-1.5 rounded-lg hover:bg-accent-cyan/20 text-xs font-bold tracking-wider uppercase transition-colors disabled:opacity-40"
          >
            {pptxDownloading
              ? <RefreshCw size={12} className="animate-spin" />
              : <Download size={12} />}
            Presentación SONDA
          </button>
          <button
            onClick={() => setSelectedIds(new Set())}
            className="text-xs text-ink-muted hover:text-accent-red transition-colors flex items-center gap-1"
          >
            <X size={12} /> Limpiar selección
          </button>
        </div>
      )}

      {/* Table */}
      {filteredItems.length === 0 ? (
        <div className="bg-surface-panel border border-surface-border rounded-xl p-12 text-center text-ink-muted">
          <p className="text-base">{items.length === 0 ? 'Sin análisis' : 'Sin resultados'}</p>
        </div>
      ) : (
        <div className="bg-surface-panel border border-surface-border rounded-xl overflow-x-auto">
          <table className="w-full text-sm" style={{ minWidth: '780px' }}>
            <thead className="bg-surface-secondary border-b border-surface-border">
              <tr>
                {/* Indicador de color */}
                <th className="w-1 p-0" />
                {/* Checkbox selección */}
                <th className="px-2 py-3 w-8">
                  <button
                    onClick={toggleSelectAll}
                    title={selectedIds.size === completedFiltered.length && completedFiltered.length > 0 ? 'Deseleccionar todos' : 'Seleccionar todos'}
                    className="text-ink-muted hover:text-accent-blue transition-colors"
                  >
                    {selectedIds.size === completedFiltered.length && completedFiltered.length > 0
                      ? <CheckSquare size={15} className="text-accent-blue" />
                      : <Square size={15} />}
                  </button>
                </th>
                <th className="px-3 py-3 text-left text-xs font-bold text-ink-muted tracking-widest uppercase">#</th>
                <th className="px-3 py-3 text-left text-xs font-bold text-ink-muted tracking-widest uppercase">Archivo</th>
                <th className="px-3 py-3 text-left text-xs font-bold text-ink-muted tracking-widest uppercase hidden md:table-cell">Asunto</th>
                <th className="px-3 py-3 text-left text-xs font-bold text-ink-muted tracking-widest uppercase hidden lg:table-cell">Remitente</th>
                <th className="px-3 py-3 text-left text-xs font-bold text-ink-muted tracking-widest uppercase">Amenaza</th>
                <th className="px-3 py-3 text-left text-xs font-bold text-ink-muted tracking-widest uppercase">Score</th>
                <th className="px-3 py-3 text-left text-xs font-bold text-ink-muted tracking-widest uppercase hidden sm:table-cell">Estado</th>
                <th className="px-3 py-3 text-left text-xs font-bold text-ink-muted tracking-widest uppercase hidden sm:table-cell">Fecha</th>
                <th className="px-3 py-3 text-left text-xs font-bold text-ink-muted tracking-widest uppercase">Acciones</th>
              </tr>
            </thead>
            <tbody>
              {filteredItems.map((a: any) => {
                const score = a.threat_score ?? 0
                const scoreColor =
                  score >= 80 ? '#ff4545' :
                  score >= 60 ? '#ff7c2a' :
                  score >= 40 ? '#f5c42a' :
                  '#2ecc71'
                const indicatorColor = THREAT_ROW_COLOR[a.threat_type] ?? THREAT_ROW_COLOR.unknown
                return (
                  <tr
                    key={a.id}
                    className={`border-b border-surface-border hover:bg-surface-secondary/50 transition-colors ${selectedIds.has(a.id) ? 'bg-accent-blue/5' : ''}`}
                  >
                    {/* Barra de color lateral */}
                    <td className="p-0 w-1" style={{ backgroundColor: indicatorColor }} />
                    {/* Checkbox */}
                    <td className="px-2 py-3 w-8">
                      {a.status === 'completed' && (
                        <button
                          onClick={() => toggleSelect(a.id)}
                          className="text-ink-muted hover:text-accent-blue transition-colors"
                        >
                          {selectedIds.has(a.id)
                            ? <CheckSquare size={15} className="text-accent-blue" />
                            : <Square size={15} />}
                        </button>
                      )}
                    </td>
                    <td className="px-3 py-3 text-ink-muted font-mono text-xs">{a.id}</td>
                    <td className="px-3 py-3 font-medium text-ink-primary text-xs max-w-[8rem] truncate" title={a.filename}>{a.filename}</td>
                    <td className="px-3 py-3 text-ink-secondary text-xs max-w-[14rem] truncate hidden md:table-cell" title={a.subject ?? ''}>{a.subject || '—'}</td>
                    <td className="px-3 py-3 text-ink-secondary text-xs font-mono max-w-[10rem] truncate hidden lg:table-cell" title={a.sender ?? ''}>{a.sender || '—'}</td>
                    <td className="px-3 py-3"><ThreatBadge type={a.threat_type} /></td>
                    <td className="px-3 py-3">
                      {a.status === 'completed' ? (
                        <span className="font-mono text-sm font-bold" style={{ color: scoreColor }}>{score.toFixed(0)}</span>
                      ) : (
                        <span className="text-ink-muted">—</span>
                      )}
                    </td>
                    <td className="px-3 py-3 hidden sm:table-cell"><StatusBadge status={a.status} /></td>
                    <td className="px-3 py-3 text-xs text-ink-muted whitespace-nowrap hidden sm:table-cell">
                      <div className="font-medium text-ink-secondary">
                        {new Date(a.created_at).toLocaleDateString('es', { day: '2-digit', month: 'short', year: 'numeric' })}
                      </div>
                      <div className="text-ink-muted font-mono">
                        {new Date(a.created_at).toLocaleTimeString('es', { hour: '2-digit', minute: '2-digit' })}
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex gap-1 items-center">
                        <Link
                          to={`/analysis/${a.id}`}
                          className="text-accent-cyan hover:text-cyan-300 p-1.5 rounded hover:bg-accent-cyan/10 transition-colors"
                          title="Ver análisis"
                        >
                          <Eye size={14} />
                        </Link>
                        {a.status === 'completed' && (
                          <Link
                            to={`/analysis/${a.id}?pdf=1`}
                            className="text-ink-secondary hover:text-accent-blue p-1.5 rounded hover:bg-accent-blue/10 transition-colors"
                            title="Generar informe PDF"
                          >
                            <FileText size={14} />
                          </Link>
                        )}
                        {isAdmin && (
                          <button
                            onClick={() => handleDelete(a.id, a.filename)}
                            className="text-ink-muted hover:text-accent-red p-1.5 rounded hover:bg-accent-red/10 transition-colors"
                            title="Eliminar"
                          >
                            <Trash2 size={14} />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
