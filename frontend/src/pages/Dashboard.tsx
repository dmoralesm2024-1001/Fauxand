import { useState, useMemo, useRef } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ComposableMap, Geographies, Geography, Marker } from 'react-simple-maps'
import { emailApi, type GeoMarker } from '../services/api'
import {
  PieChart, Pie, Cell, Tooltip, ResponsiveContainer, Legend,
  LineChart, Line, XAxis, YAxis, CartesianGrid,
} from 'recharts'
import { Shield, AlertTriangle, Activity, MapPin, ExternalLink } from 'lucide-react'

const GEO_URL = 'https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json'

const COUNTRY_COORDS: Record<string, [number, number]> = {
  AF:[65,33],AL:[20,41],DZ:[3,28],AO:[18,-12],AR:[-64,-34],AM:[45,40],AU:[133,-27],AT:[14,47],
  AZ:[47,40],BD:[90,24],BY:[28,53],BE:[4,50],BO:[-65,-17],BA:[18,44],BR:[-55,-10],BG:[25,43],
  KH:[105,12],CM:[12,6],CA:[-96,60],CL:[-71,-30],CN:[105,35],CO:[-74,4],CD:[25,0],CR:[-84,10],
  HR:[15,45],CU:[-79,22],CZ:[15,50],DK:[10,56],DO:[-70,19],EC:[-77,-2],EG:[30,27],ET:[40,8],
  FI:[26,64],FR:[2,46],DE:[10,51],GH:[-2,8],GT:[-90,15],HT:[-73,19],HN:[-87,15],HK:[114,22],
  HU:[19,47],IN:[78,20],ID:[120,-5],IR:[53,32],IQ:[44,33],IE:[-8,53],IL:[35,31],IT:[12,42],
  JP:[138,36],JO:[37,31],KZ:[68,48],KE:[38,1],KW:[48,29],LB:[35,34],LY:[17,25],LT:[24,56],
  MY:[112,2],MX:[-102,24],MA:[-5,32],MZ:[35,-18],MM:[96,17],NP:[84,28],NL:[5,52],NZ:[174,-41],
  NG:[8,10],NO:[8,62],PK:[70,30],PA:[-80,9],PY:[-58,-23],PE:[-75,-10],PH:[122,13],PL:[20,52],
  PT:[-8,39],RO:[25,46],RU:[100,60],SA:[45,24],RS:[21,44],SN:[-14,14],SO:[46,6],ZA:[25,-29],
  KR:[128,37],ES:[-3,40],LK:[81,7],SD:[30,15],SE:[15,62],CH:[8,47],SY:[38,35],TW:[121,24],
  TZ:[35,-6],TH:[101,15],TN:[9,34],TR:[35,39],UG:[32,1],UA:[32,49],AE:[54,24],GB:[-3,54],
  US:[-95,38],UY:[-56,-33],UZ:[64,41],VE:[-66,8],VN:[108,16],YE:[48,15],ZM:[30,-15],ZW:[30,-20],
}

const THREAT_COLORS: Record<string, string> = {
  malware:   '#ff4545',
  phishing:  '#ff7c2a',
  spam:      '#f5c42a',
  marketing: '#4db3ff',
  clean:     '#2ecc71',
  unknown:   '#44566e',
}

const THREAT_LABELS: Record<string, string> = {
  malware:   'Malware',
  phishing:  'Phishing',
  spam:      'Spam',
  marketing: 'Marketing',
  clean:     'Limpio',
  unknown:   'Desconocido',
}

const SUBTYPE_COLORS = [
  '#b47aff', '#ff4545', '#00d4c8', '#2ecc71', '#ff7c2a',
  '#ff4545', '#4db3ff', '#f5c42a', '#b47aff', '#ff7c2a',
  '#00d4c8', '#2ecc71',
]

function StatCard({
  label, value, icon, accent,
}: {
  label: string
  value: string | number
  icon: React.ReactNode
  accent: string
}) {
  return (
    <div className={`bg-surface-panel border border-surface-border rounded-xl p-5 flex items-center gap-4 relative overflow-hidden border-l-2 ${accent}`}>
      <div className="absolute inset-0 opacity-[0.03] pointer-events-none bg-gradient-to-br from-white to-transparent" />
      <div className="relative">{icon}</div>
      <div className="relative min-w-0">
        <p className="text-xs text-ink-muted font-medium tracking-wider uppercase truncate">{label}</p>
        <p className="text-2xl font-bold text-ink-primary mt-0.5">{value}</p>
      </div>
    </div>
  )
}

interface MapTooltip {
  x: number
  y: number
  marker: GeoMarker & { coords: [number, number] }
}

export default function Dashboard() {
  const [mapTooltip, setMapTooltip] = useState<MapTooltip | null>(null)
  const tooltipTimeout = useRef<ReturnType<typeof setTimeout> | null>(null)

  const { data: stats, isLoading } = useQuery({
    queryKey: ['stats'],
    queryFn: () => emailApi.getStats(),
    refetchInterval: 10000,
  })

  const { data: geoRaw } = useQuery({
    queryKey: ['geo'],
    queryFn: emailApi.getGeoData,
    refetchInterval: 30000,
    staleTime: 20000,
  })

  const geoMarkers = useMemo(() => {
    return (geoRaw ?? []).flatMap(m => {
      let coords: [number, number] | null = null
      if (m.lon != null && m.lat != null) {
        coords = [m.lon, m.lat]
      } else if (m.country && COUNTRY_COORDS[m.country]) {
        coords = COUNTRY_COORDS[m.country]
      }
      if (!coords) return []
      return [{ ...m, coords }]
    })
  }, [geoRaw])

  const pieData = Object.entries(stats?.threat_distribution || {}).map(([name, value]) => ({
    name: THREAT_LABELS[name] || name,
    rawName: name,
    value,
  }))

  const subtypeData = Object.entries(stats?.subtype_distribution || {})
    .filter(([, v]) => v > 0)
    .sort(([, a], [, b]) => b - a)
    .map(([name, value]) => ({ name, value }))

  const dailyData = (stats?.daily_counts || []).map((d: Record<string, unknown>) => ({
    date: (d.date as string).slice(5),
    malware:   (d.malware   as number) || 0,
    phishing:  (d.phishing  as number) || 0,
    spam:      (d.spam      as number) || 0,
    marketing: (d.marketing as number) || 0,
    clean:     (d.clean     as number) || 0,
    unknown:   (d.unknown   as number) || 0,
  }))

  if (isLoading)
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-accent-cyan" />
      </div>
    )

  const totalInRange  = stats?.total_analyses ?? 0
  const recentThreats = stats?.recent_threats ?? 0
  const activeThreats =
    (stats?.threat_distribution?.['malware'] || 0) +
    (stats?.threat_distribution?.['phishing'] || 0)

  return (
    <div>
      <div className="mb-6">
        <h1 className="text-xl font-bold text-ink-primary tracking-wide">Dashboard</h1>
        <p className="text-sm text-ink-muted mt-0.5">Resumen de actividad de amenazas detectadas</p>
      </div>

      {/* Stat cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-6">
        <StatCard
          label="Total analizados"
          value={totalInRange}
          icon={<Shield size={22} className="text-accent-blue" />}
          accent="border-l-accent-blue"
        />
        <StatCard
          label="Amenazas (24 h)"
          value={recentThreats}
          icon={<AlertTriangle size={22} className="text-accent-red" />}
          accent="border-l-accent-red"
        />
        <StatCard
          label="Malware + Phishing"
          value={activeThreats}
          icon={<Activity size={22} className="text-accent-orange" />}
          accent="border-l-accent-orange"
        />
      </div>

      {pieData.length > 0 ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-4">
          {/* Pie chart */}
          <div className="bg-surface-panel border border-surface-border rounded-xl p-5">
            <h2 className="text-sm font-bold text-ink-secondary tracking-widest uppercase mb-4">
              Distribución de amenazas
            </h2>
            <ResponsiveContainer width="100%" height={240}>
              <PieChart>
                <Pie
                  data={pieData}
                  cx="50%"
                  cy="50%"
                  outerRadius={85}
                  dataKey="value"
                  label={({ name, percent }) =>
                    percent > 0.04 ? `${name} ${(percent * 100).toFixed(0)}%` : ''
                  }
                >
                  {pieData.map(entry => (
                    <Cell key={entry.rawName} fill={THREAT_COLORS[entry.rawName] || '#44566e'} />
                  ))}
                </Pie>
                <Tooltip
                  formatter={(value: number) => [value, 'Análisis']}
                  contentStyle={{ background: '#0e1320', border: '1px solid #1e2d42', color: '#e0e8f5', borderRadius: '8px' }}
                />
                <Legend wrapperStyle={{ color: '#8899b8', fontSize: '12px' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>

          {/* Subtypes */}
          {subtypeData.length > 0 ? (
            <div className="bg-surface-panel border border-surface-border rounded-xl p-5">
              <h2 className="text-sm font-bold text-ink-secondary tracking-widest uppercase mb-4">
                Tipos de amenaza identificados
              </h2>
              <div className="space-y-2.5 max-h-60 overflow-y-auto pr-1">
                {subtypeData.map((item, i) => {
                  const total = subtypeData.reduce((s, d) => s + d.value, 0)
                  const pct = total > 0 ? (item.value / total) * 100 : 0
                  const color = SUBTYPE_COLORS[i % SUBTYPE_COLORS.length]
                  return (
                    <div key={item.name}>
                      <div className="flex justify-between text-xs mb-1">
                        <span className="text-ink-primary font-medium truncate pr-2">{item.name}</span>
                        <span className="font-bold text-ink-secondary flex-shrink-0">
                          {item.value} ({pct.toFixed(0)}%)
                        </span>
                      </div>
                      <div className="w-full bg-surface-secondary rounded-full h-1.5">
                        <div
                          className="h-1.5 rounded-full transition-all"
                          style={{ width: `${pct}%`, backgroundColor: color }}
                        />
                      </div>
                    </div>
                  )
                })}
              </div>
            </div>
          ) : (
            <div className="bg-surface-panel border border-surface-border rounded-xl p-5 flex items-center justify-center">
              <p className="text-sm text-ink-muted">Sin subtipos registrados en el período</p>
            </div>
          )}
        </div>
      ) : (
        <div className="bg-surface-panel border border-surface-border rounded-xl p-12 text-center text-ink-muted mb-4">
          <Shield size={44} className="mx-auto mb-4 opacity-20" />
          <p className="text-base text-ink-secondary">No hay análisis todavía.</p>
          <p className="text-sm mt-2">Ve a <strong>Analizar</strong> para subir tu primer correo.</p>
        </div>
      )}

      {/* Daily bar chart */}
      {dailyData.length > 1 && (
        <div className="bg-surface-panel border border-surface-border rounded-xl p-5 mb-4">
          <h2 className="text-sm font-bold text-ink-secondary tracking-widests uppercase mb-1">
            Amenazas por día (líneas)
          </h2>
          <p className="text-xs text-ink-muted mb-4">Distribución de amenazas en el tiempo</p>
          <ResponsiveContainer width="100%" height={210}>
            <LineChart data={dailyData} margin={{ top: 5, right: 10, left: -10, bottom: 5 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e2d42" />
              <XAxis dataKey="date" tick={{ fontSize: 11, fill: '#8899b8' }} />
              <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#8899b8' }} />
              <Tooltip
                formatter={(value: number, name: string) => [value, THREAT_LABELS[name] || name]}
                labelFormatter={l => `Fecha: ${l}`}
                contentStyle={{ background: '#0e1320', border: '1px solid #1e2d42', color: '#e0e8f5', borderRadius: '8px' }}
              />
              <Legend formatter={(v) => THREAT_LABELS[v] || v} wrapperStyle={{ color: '#8899b8', fontSize: '12px' }} />
              <Line type="monotone" dataKey="malware"   stroke={THREAT_COLORS.malware}   strokeWidth={2} dot={{ r: 3 }} activeDot={{ r: 5 }} name="malware" />
              <Line type="monotone" dataKey="phishing"  stroke={THREAT_COLORS.phishing}  strokeWidth={2} dot={{ r: 3 }} activeDot={{ r: 5 }} name="phishing" />
              <Line type="monotone" dataKey="spam"      stroke={THREAT_COLORS.spam}      strokeWidth={2} dot={{ r: 3 }} activeDot={{ r: 5 }} name="spam" />
              <Line type="monotone" dataKey="marketing" stroke={THREAT_COLORS.marketing} strokeWidth={2} dot={{ r: 3 }} activeDot={{ r: 5 }} name="marketing" />
              <Line type="monotone" dataKey="clean"     stroke={THREAT_COLORS.clean}     strokeWidth={2} dot={{ r: 3 }} activeDot={{ r: 5 }} name="clean" />
              <Line type="monotone" dataKey="unknown"   stroke={THREAT_COLORS.unknown}   strokeWidth={2} dot={{ r: 3 }} activeDot={{ r: 5 }} name="unknown" />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* World map */}
      <div className="bg-surface-panel border border-surface-border rounded-xl p-5">
        <div className="flex items-center justify-between mb-3 flex-wrap gap-2">
          <div>
            <h2 className="text-sm font-bold text-ink-secondary tracking-widest uppercase flex items-center gap-2">
              <MapPin size={14} className="text-accent-red" />
              Origen geográfico
            </h2>
            <p className="text-xs text-ink-muted mt-0.5">
              IPs únicas detectadas en todos los análisis
              {geoMarkers.length > 0 && ` · ${geoMarkers.length} origen${geoMarkers.length !== 1 ? 'es' : ''}`}
              {geoMarkers.length > 0 && <span className="ml-2 text-accent-cyan/70">· Pasa el cursor sobre un punto para detalles</span>}
            </p>
          </div>
          <div className="flex items-center gap-3 text-xs text-ink-secondary flex-wrap justify-end">
            {Object.entries({ malware: 'Malware', phishing: 'Phishing', spam: 'Spam', marketing: 'Marketing', clean: 'Limpio', unknown: 'Otro' }).map(([k, label]) => (
              <span key={k} className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-full inline-block" style={{ backgroundColor: THREAT_COLORS[k] }} />
                {label}
              </span>
            ))}
          </div>
        </div>

        <div className="rounded-xl overflow-hidden border border-surface-border relative" style={{ background: '#080b14', height: '400px' }}>
          <ComposableMap
            projection="geoMercator"
            projectionConfig={{ scale: 140, center: [10, 20] }}
            width={800}
            height={380}
            style={{ width: '100%', height: '100%', display: 'block' }}
          >
            <Geographies geography={GEO_URL}>
              {({ geographies }) =>
                geographies.map(geo => (
                  <Geography
                    key={geo.rsmKey}
                    geography={geo}
                    fill="#131d2e"
                    stroke="#1e2d42"
                    strokeWidth={0.5}
                    style={{ default: { outline: 'none' }, hover: { outline: 'none' }, pressed: { outline: 'none' } }}
                  />
                ))
              }
            </Geographies>
            {geoMarkers.map((m, i) => {
              const color = THREAT_COLORS[m.threat_type] || THREAT_COLORS.unknown
              const isBad = m.is_malicious || (m.abuse_score ?? 0) > 50
              return (
                <Marker
                  key={i}
                  coordinates={m.coords}
                  onMouseEnter={(evt: React.MouseEvent) => {
                    if (tooltipTimeout.current) clearTimeout(tooltipTimeout.current)
                    setMapTooltip({ x: evt.clientX, y: evt.clientY, marker: m })
                  }}
                  onMouseMove={(evt: React.MouseEvent) => {
                    setMapTooltip(prev => prev ? { ...prev, x: evt.clientX, y: evt.clientY } : null)
                  }}
                  onMouseLeave={() => {
                    tooltipTimeout.current = setTimeout(() => setMapTooltip(null), 120)
                  }}
                  style={{ cursor: 'pointer' }}
                >
                  {isBad && <circle r={14} fill={color} fillOpacity={0.12} />}
                  <circle r={isBad ? 10 : 8} fill={color} fillOpacity={0.2} />
                  <circle r={isBad ? 5 : 4} fill={color} stroke="#080b14" strokeWidth={1.5} />
                  {isBad && <circle r={7} fill="none" stroke={color} strokeWidth={1} strokeOpacity={0.5} />}
                </Marker>
              )
            })}
          </ComposableMap>
        </div>

        {mapTooltip && (
          <div
            style={{
              position: 'fixed',
              left: mapTooltip.x + 16,
              top: mapTooltip.y - 10,
              zIndex: 9999,
              pointerEvents: 'none',
            }}
            className="bg-surface-panel border border-surface-border text-ink-primary rounded-xl shadow-2xl p-3 min-w-52 max-w-72"
          >
            <div className="flex items-center gap-2 mb-2">
              <span className="font-mono text-sm font-bold text-accent-cyan">{mapTooltip.marker.ip}</span>
              {mapTooltip.marker.is_malicious && (
                <span className="text-xs bg-accent-red/15 text-accent-red px-1.5 py-0.5 rounded font-bold border border-accent-red/30">MALICIOSA</span>
              )}
              {mapTooltip.marker.is_proxy && (
                <span className="text-xs bg-accent-yellow/15 text-accent-yellow px-1.5 py-0.5 rounded font-bold border border-accent-yellow/30">PROXY</span>
              )}
              {mapTooltip.marker.is_hosting && (
                <span className="text-xs bg-accent-purple/15 text-accent-purple px-1.5 py-0.5 rounded font-bold border border-accent-purple/30">HOSTING</span>
              )}
            </div>

            {(mapTooltip.marker.city || mapTooltip.marker.country) && (
              <p className="text-xs text-ink-secondary mb-1 flex items-center gap-1">
                <MapPin size={10} className="text-ink-muted" />
                {[mapTooltip.marker.city, mapTooltip.marker.region, mapTooltip.marker.country]
                  .filter(Boolean).join(', ')}
              </p>
            )}

            {mapTooltip.marker.isp && (
              <p className="text-xs text-ink-muted mb-2 truncate">{mapTooltip.marker.isp}</p>
            )}

            <div className="border-t border-surface-border pt-2 mt-1 flex items-center justify-between gap-2">
              <span
                className="text-xs font-bold px-2 py-0.5 rounded-full"
                style={{
                  backgroundColor: THREAT_COLORS[mapTooltip.marker.threat_type] + '25',
                  color: THREAT_COLORS[mapTooltip.marker.threat_type],
                  border: `1px solid ${THREAT_COLORS[mapTooltip.marker.threat_type]}50`,
                }}
              >
                {THREAT_LABELS[mapTooltip.marker.threat_type] || mapTooltip.marker.threat_type}
              </span>
              {(mapTooltip.marker.abuse_score ?? 0) > 0 && (
                <span className={`text-xs font-semibold ${
                  (mapTooltip.marker.abuse_score ?? 0) > 50 ? 'text-accent-red' :
                  (mapTooltip.marker.abuse_score ?? 0) > 20 ? 'text-accent-yellow' : 'text-ink-muted'
                }`}>
                  Abuso: {mapTooltip.marker.abuse_score}%
                </span>
              )}
            </div>

            {mapTooltip.marker.threat_score != null && (
              <p className="text-xs text-ink-muted mt-1">
                Score: <span className="font-bold text-ink-primary">{mapTooltip.marker.threat_score.toFixed(0)}/100</span>
              </p>
            )}
            {mapTooltip.marker.subject && (
              <p className="text-xs text-ink-muted mt-1 truncate" title={mapTooltip.marker.subject}>
                {mapTooltip.marker.subject}
              </p>
            )}
            {mapTooltip.marker.analysis_id && (
              <p className="text-xs text-accent-cyan mt-1.5 flex items-center gap-1">
                <ExternalLink size={10} />
                Ver análisis #{mapTooltip.marker.analysis_id}
              </p>
            )}
          </div>
        )}

        {geoMarkers.length === 0 && (
          <p className="text-xs text-ink-muted mt-3">
            No hay datos de geolocalización disponibles. Los orígenes aparecerán tras analizar correos con IPs detectadas.
          </p>
        )}
      </div>
    </div>
  )
}
