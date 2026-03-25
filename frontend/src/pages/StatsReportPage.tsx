import { useState, useEffect } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend,
  ResponsiveContainer, LineChart, Line,
  PieChart, Pie, Cell,
} from 'recharts'
import { emailApi } from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import {
  FileText, Calendar, Download, RefreshCw, AlertTriangle,
  Shield, Activity, Clock, TrendingUp, X as XIcon,
} from 'lucide-react'

const THREAT_COLORS: Record<string, string> = {
  malware:   '#ff4545',
  phishing:  '#ff7c2a',
  spam:      '#f5c42a',
  marketing: '#4db3ff',
  clean:     '#2ecc71',
  unknown:   '#8892a4',
}

const THREAT_LABELS: Record<string, string> = {
  malware:   'Malware',
  phishing:  'Phishing',
  spam:      'Spam',
  marketing: 'Marketing',
  clean:     'Limpio',
  unknown:   'Desconocido',
}

const THREAT_KEYS = ['malware', 'phishing', 'spam', 'marketing', 'clean', 'unknown']

const SUBTYPE_COLORS = [
  '#ff4545', '#ff7c2a', '#f5c42a', '#00d4c8', '#4db3ff',
  '#b47aff', '#2ecc71', '#ff7c2a', '#8892a4', '#ff4545',
]

function StatCard({ label, value, sub, icon, color }: {
  label: string; value: string | number; sub?: string
  icon: React.ReactNode; color: string
}) {
  return (
    <div className={`bg-surface-panel border border-surface-border rounded-xl p-5 flex items-center gap-4 border-l-2 ${color}`}>
      <div className="flex-shrink-0">{icon}</div>
      <div>
        <p className="text-xs text-ink-muted font-medium tracking-wider uppercase">{label}</p>
        <p className="text-2xl font-bold text-ink-primary mt-0.5">{value}</p>
        {sub && <p className="text-xs text-ink-muted mt-0.5">{sub}</p>}
      </div>
    </div>
  )
}

// Custom tooltip para la gráfica estilo Excel
function ChartTooltip({ active, payload, label }: any) {
  if (!active || !payload?.length) return null
  const total = payload.reduce((s: number, p: any) => s + (p.value || 0), 0)
  return (
    <div className="bg-surface-panel border border-surface-border rounded-lg p-3 shadow-xl text-xs min-w-[160px]">
      <p className="font-bold text-ink-primary mb-2 border-b border-surface-border pb-1">{label}</p>
      {payload.map((p: any) => (
        p.value > 0 && (
          <div key={p.dataKey} className="flex justify-between gap-4 mb-1">
            <span className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full flex-shrink-0" style={{ background: p.fill || p.color }} />
              <span className="text-ink-secondary">{THREAT_LABELS[p.dataKey] || p.dataKey}</span>
            </span>
            <span className="font-bold text-ink-primary">{p.value}</span>
          </div>
        )
      ))}
      <div className="border-t border-surface-border pt-1 mt-1 flex justify-between">
        <span className="text-ink-muted">Total</span>
        <span className="font-bold text-accent-cyan">{total}</span>
      </div>
    </div>
  )
}

function PieTooltip({ active, payload }: any) {
  if (!active || !payload?.length) return null
  const p = payload[0]
  return (
    <div className="bg-surface-panel border border-surface-border rounded-lg p-2.5 shadow-xl text-xs">
      <p className="font-bold" style={{ color: p.payload.fill }}>{p.name}</p>
      <p className="text-ink-primary">{p.value} análisis</p>
    </div>
  )
}

export default function StatsReportPage() {
  const { user } = useAuth()

  const today = new Date().toISOString().split('T')[0]
  const thirtyDaysAgo = new Date(Date.now() - 30 * 86400000).toISOString().split('T')[0]

  const [dateFrom, setDateFrom] = useState(thirtyDaysAgo)
  const [dateTo, setDateTo]     = useState(today)
  const [client, setClient]     = useState('')
  const [downloading, setDownloading] = useState(false)
  const [dlElapsed, setDlElapsed] = useState(0)
  const [fetched, setFetched]   = useState(false)

  useEffect(() => {
    if (!downloading) { setDlElapsed(0); return }
    const iv = setInterval(() => setDlElapsed(s => s + 1), 1000)
    return () => clearInterval(iv)
  }, [downloading])

  const { data: stats, refetch, isFetching } = useQuery({
    queryKey: ['stats-period', dateFrom, dateTo],
    queryFn: () => emailApi.getStats(dateFrom, dateTo),
    enabled: false,
  })

  const handleGenerate = async () => {
    await refetch()
    setFetched(true)
  }

  const handleDownloadPdf = async () => {
    setDownloading(true)
    try {
      await emailApi.downloadPeriodReport(dateFrom, dateTo, client)
    } catch (e) {
      alert('Error al generar el PDF. Intente de nuevo.')
    } finally {
      setDownloading(false)
    }
  }

  // Build chart data from daily_counts
  const chartData = (stats?.daily_counts || []).map((d: any) => ({
    date: d.date,
    label: new Date(d.date + 'T12:00:00').toLocaleDateString('es', { day: '2-digit', month: 'short' }),
    malware:   d.malware   || 0,
    phishing:  d.phishing  || 0,
    spam:      d.spam      || 0,
    marketing: d.marketing || 0,
    clean:     d.clean     || 0,
    unknown:   d.unknown   || 0,
    total:     d.count     || 0,
  }))

  // Pie data
  const pieData = Object.entries(stats?.threat_distribution || {}).map(([k, v]) => ({
    name: THREAT_LABELS[k] || k,
    value: v as number,
    fill: THREAT_COLORS[k] || '#8892a4',
  }))

  // Top subtypes
  const subtypeData = Object.entries(stats?.subtype_distribution || {})
    .filter(([k]) => k && k !== 'Email legítimo' && k !== 'No clasificado')
    .sort((a, b) => (b[1] as number) - (a[1] as number))
    .slice(0, 8)
    .map(([k, v], i) => ({ name: k.length > 28 ? k.slice(0, 27) + '…' : k, value: v as number, fill: SUBTYPE_COLORS[i % SUBTYPE_COLORS.length] }))

  const total    = stats?.total_analyses || 0
  const recent   = stats?.recent_threats || 0
  const avgTime  = stats?.average_processing_time || 0
  const dominant = pieData.sort((a, b) => b.value - a.value)[0]?.name || '—'

  const activeBars = THREAT_KEYS.filter(k =>
    chartData.some(d => (d as any)[k] > 0)
  )

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-ink-primary flex items-center gap-2">
            <FileText size={22} className="text-accent-cyan" />
            Reportes de Período
          </h1>
          <p className="text-sm text-ink-muted mt-0.5">
            Genera estadísticas y reportes PDF del período de tiempo que necesites
          </p>
        </div>
      </div>

      {/* Controls */}
      <div className="bg-surface-panel border border-surface-border rounded-xl p-5">
        <h2 className="text-sm font-bold text-ink-secondary tracking-wider uppercase mb-4 flex items-center gap-2">
          <Calendar size={14} className="text-accent-cyan" />
          Configurar período
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 items-end">
          <div>
            <label className="block text-xs font-semibold text-ink-muted mb-1.5 tracking-wider uppercase">
              Fecha inicio
            </label>
            <input
              type="date"
              value={dateFrom}
              max={dateTo}
              onChange={e => setDateFrom(e.target.value)}
              className="w-full bg-surface-secondary border border-surface-border rounded-lg px-3 py-2 text-sm text-ink-primary focus:outline-none focus:border-accent-cyan"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-ink-muted mb-1.5 tracking-wider uppercase">
              Fecha fin
            </label>
            <input
              type="date"
              value={dateTo}
              min={dateFrom}
              max={today}
              onChange={e => setDateTo(e.target.value)}
              className="w-full bg-surface-secondary border border-surface-border rounded-lg px-3 py-2 text-sm text-ink-primary focus:outline-none focus:border-accent-cyan"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-ink-muted mb-1.5 tracking-wider uppercase">
              Cliente (para el PDF)
            </label>
            <input
              type="text"
              value={client}
              onChange={e => setClient(e.target.value)}
              placeholder="Nombre del cliente"
              className="w-full bg-surface-secondary border border-surface-border rounded-lg px-3 py-2 text-sm text-ink-primary placeholder-ink-muted focus:outline-none focus:border-accent-cyan"
            />
          </div>
          <div className="flex gap-2">
            <button
              onClick={handleGenerate}
              disabled={isFetching}
              className="flex-1 flex items-center justify-center gap-2 px-4 py-2 bg-accent-cyan text-surface-bg text-sm font-bold rounded-lg hover:bg-accent-cyan/90 disabled:opacity-50 transition-colors"
            >
              {isFetching
                ? <><RefreshCw size={14} className="animate-spin" /> Cargando...</>
                : <><Activity size={14} /> Generar</>
              }
            </button>
            {fetched && stats && (
              <button
                onClick={handleDownloadPdf}
                disabled={downloading}
                title="Descargar PDF con plantilla SONDA"
                className="flex items-center justify-center gap-2 px-4 py-2 bg-accent-blue text-white text-sm font-bold rounded-lg hover:bg-accent-blue/90 disabled:opacity-50 transition-colors"
              >
                {downloading
                  ? <><RefreshCw size={14} className="animate-spin" /> Generando… {dlElapsed > 0 ? `(${dlElapsed}s)` : ''}</>
                  : <><Download size={14} /> PDF</>
                }
              </button>
            )}

            {/* Overlay carga PDF */}
            {downloading && (
              <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm" onClick={() => setDownloading(false)}>
                <div className="bg-surface-panel border border-surface-border rounded-2xl p-8 flex flex-col items-center gap-4 max-w-sm mx-4 shadow-2xl" onClick={e => e.stopPropagation()}>
                  <div className="w-full flex justify-end -mt-2 -mr-2">
                    <button onClick={() => setDownloading(false)} className="text-ink-muted hover:text-ink-primary p-1 rounded transition-colors" title="Cerrar">
                      <XIcon size={16} />
                    </button>
                  </div>
                  <RefreshCw size={36} className="animate-spin text-accent-cyan" />
                  <div className="text-center">
                    <p className="font-bold text-ink-primary mb-1">Generando reporte PDF…</p>
                    <p className="text-xs text-ink-muted leading-relaxed">
                      LibreOffice está procesando la plantilla SONDA.<br />
                      Esto puede tardar entre 20 y 60 segundos.
                    </p>
                  </div>
                  <div className="flex items-center gap-2 text-sm text-ink-secondary">
                    <span className="font-mono text-accent-cyan font-bold">{dlElapsed}s</span>
                    <span className="text-ink-muted">transcurridos</span>
                  </div>
                  <div className="w-full bg-surface-secondary rounded-full h-1.5 overflow-hidden">
                    <div
                      className="h-full bg-accent-cyan rounded-full transition-all duration-1000"
                      style={{ width: `${Math.min((dlElapsed / 60) * 100, 95)}%` }}
                    />
                  </div>
                  <p className="text-xs text-ink-muted/60">Haz clic fuera o en ✕ para cerrar este aviso</p>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Results */}
      {fetched && stats && (
        <>
          {/* Summary cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard
              label="Total análisis"
              value={total}
              icon={<Shield size={22} className="text-accent-cyan" />}
              color="border-l-accent-cyan"
            />
            <StatCard
              label="Amenaza dominante"
              value={dominant}
              icon={<AlertTriangle size={22} className="text-accent-red" />}
              color="border-l-accent-red"
            />
            <StatCard
              label="Amenazas (24h)"
              value={recent}
              sub="en las últimas 24 horas"
              icon={<TrendingUp size={22} className="text-accent-orange" />}
              color="border-l-accent-orange"
            />
            <StatCard
              label="Tiempo promedio"
              value={`${avgTime.toFixed(1)}s`}
              sub="por análisis"
              icon={<Clock size={22} className="text-accent-blue" />}
              color="border-l-accent-blue"
            />
          </div>

          {/* Main chart — Excel style stacked bar */}
          {chartData.length > 0 && (
            <div className="bg-surface-panel border border-surface-border rounded-xl p-5">
              <h2 className="text-sm font-bold text-ink-secondary tracking-wider uppercase mb-1 flex items-center gap-2">
                <Activity size={14} className="text-accent-cyan" />
                Amenazas por día
              </h2>
              <p className="text-xs text-ink-muted mb-4">
                Distribución diaria de correos analizados por tipo de amenaza
              </p>

              {/* Chart with light background — Excel style */}
              <div
                className="rounded-lg p-4"
                style={{ background: '#f8fafc', border: '1px solid #e2e8f0' }}
              >
                <ResponsiveContainer width="100%" height={360}>
                  <LineChart data={chartData} margin={{ top: 16, right: 24, left: 0, bottom: 8 }}>
                    <CartesianGrid strokeDasharray="4 4" stroke="#cbd5e1" vertical={false} />
                    <XAxis
                      dataKey="label"
                      tick={{ fill: '#475569', fontSize: 11, fontFamily: 'sans-serif' }}
                      tickLine={false}
                      axisLine={{ stroke: '#cbd5e1' }}
                      padding={{ left: 16, right: 16 }}
                    />
                    <YAxis
                      tick={{ fill: '#475569', fontSize: 11, fontFamily: 'sans-serif' }}
                      tickLine={false}
                      axisLine={false}
                      width={28}
                      allowDecimals={false}
                    />
                    <Tooltip content={<ChartTooltip />} />
                    <Legend
                      wrapperStyle={{ paddingTop: 16 }}
                      formatter={(value) => (
                        <span style={{ color: '#334155', fontSize: 12, fontWeight: 500 }}>
                          {THREAT_LABELS[value] || value}
                        </span>
                      )}
                      iconType="plainline"
                      iconSize={24}
                    />
                    {activeBars.map(key => (
                      <Line
                        key={key}
                        type="monotone"
                        dataKey={key}
                        name={key}
                        stroke={THREAT_COLORS[key]}
                        strokeWidth={3}
                        connectNulls={true}
                        dot={{ r: 5, fill: THREAT_COLORS[key], stroke: '#fff', strokeWidth: 2 }}
                        activeDot={{ r: 7, fill: THREAT_COLORS[key], stroke: '#fff', strokeWidth: 2 }}
                      />
                    ))}
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {/* Pie + Subtypes */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Distribution pie */}
            {pieData.length > 0 && (
              <div className="bg-surface-panel border border-surface-border rounded-xl p-5">
                <h2 className="text-sm font-bold text-ink-secondary tracking-wider uppercase mb-4 flex items-center gap-2">
                  <Shield size={14} className="text-accent-cyan" />
                  Distribución por tipo
                </h2>
                <div
                  className="rounded-lg p-4"
                  style={{ background: '#f8fafc', border: '1px solid #e2e8f0' }}
                >
                  <ResponsiveContainer width="100%" height={240}>
                    <PieChart>
                      <Pie
                        data={pieData}
                        cx="50%"
                        cy="50%"
                        innerRadius={55}
                        outerRadius={90}
                        paddingAngle={2}
                        dataKey="value"
                        label={({ name, percent }) =>
                          percent > 0.05 ? `${name} ${(percent * 100).toFixed(0)}%` : ''
                        }
                        labelLine={false}
                      >
                        {pieData.map((entry, i) => (
                          <Cell key={i} fill={entry.fill} />
                        ))}
                      </Pie>
                      <Tooltip content={<PieTooltip />} />
                      <Legend
                        formatter={(value) => (
                          <span style={{ color: '#334155', fontSize: 12 }}>{value}</span>
                        )}
                        iconType="square"
                        iconSize={10}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </div>
            )}

            {/* Top subtypes */}
            {subtypeData.length > 0 && (
              <div className="bg-surface-panel border border-surface-border rounded-xl p-5">
                <h2 className="text-sm font-bold text-ink-secondary tracking-wider uppercase mb-4 flex items-center gap-2">
                  <AlertTriangle size={14} className="text-accent-orange" />
                  Subtipos detectados
                </h2>
                <div
                  className="rounded-lg p-4"
                  style={{ background: '#f8fafc', border: '1px solid #e2e8f0' }}
                >
                  <ResponsiveContainer width="100%" height={240}>
                    <BarChart
                      data={subtypeData}
                      layout="vertical"
                      margin={{ top: 0, right: 20, left: 0, bottom: 0 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#cbd5e1" horizontal={false} />
                      <XAxis
                        type="number"
                        tick={{ fill: '#475569', fontSize: 10 }}
                        tickLine={false}
                        axisLine={{ stroke: '#cbd5e1' }}
                        allowDecimals={false}
                      />
                      <YAxis
                        type="category"
                        dataKey="name"
                        width={130}
                        tick={{ fill: '#475569', fontSize: 10 }}
                        tickLine={false}
                        axisLine={false}
                      />
                      <Tooltip
                        formatter={(v: any) => [v, 'Análisis']}
                        contentStyle={{ background: '#1e2533', border: '1px solid #2d3a4f', borderRadius: 8, fontSize: 12 }}
                        labelStyle={{ color: '#e2e8f0' }}
                      />
                      <Bar dataKey="value" radius={[0, 3, 3, 0]} maxBarSize={18}>
                        {subtypeData.map((entry, i) => (
                          <Cell key={i} fill={entry.fill} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            )}
          </div>

          {/* No data */}
          {total === 0 && (
            <div className="bg-surface-panel border border-surface-border rounded-xl p-10 text-center">
              <Shield size={36} className="text-ink-muted mx-auto mb-3" />
              <p className="text-ink-secondary font-semibold">Sin análisis en el período seleccionado</p>
              <p className="text-ink-muted text-sm mt-1">
                Prueba con un rango de fechas diferente
              </p>
            </div>
          )}
        </>
      )}

      {/* Empty state */}
      {!fetched && (
        <div className="bg-surface-panel border border-surface-border rounded-xl p-12 text-center">
          <FileText size={40} className="text-ink-muted mx-auto mb-3" />
          <p className="text-ink-secondary font-semibold text-base">Selecciona el período y haz clic en Generar</p>
          <p className="text-ink-muted text-sm mt-1">
            Verás la gráfica de amenazas por día y podrás descargar el reporte PDF con la plantilla SONDA
          </p>
        </div>
      )}
    </div>
  )
}
