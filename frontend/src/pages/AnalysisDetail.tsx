import React, { useState, useRef, useEffect } from 'react'
import { useParams, useSearchParams, Link } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import html2canvas from 'html2canvas'
import jsPDF from 'jspdf'
import { ComposableMap, Geographies, Geography, Marker } from 'react-simple-maps'
import { emailApi } from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { AnalysisStatus, ThreatType, type UrlScreenshot, type AttachmentInfo, type EmailAnalysis, type ThreatEvidence, type SpellingAnalysis, type ManualIoc } from '../types/analysis'
import ThreatBadge from '../components/ThreatBadge'
import StatusBadge from '../components/StatusBadge'
import ThreatGauge from '../components/ThreatGauge'
import AnalysisTimeline from '../components/AnalysisTimeline'
import MitreTags from '../components/MitreTags'
import IocPanel from '../components/IocPanel'
import {
  ArrowLeft, Shield, Paperclip, Globe, Wifi,
  Mail, FileText, AlertTriangle, CheckCircle, XCircle, MinusCircle,
  Archive, Search, Tag, BookOpen, ExternalLink, Eye, EyeOff,
  Info, ChevronDown, ChevronUp, Copy, MapPin, Download, Loader2,
  Flag, X as XIcon,
} from 'lucide-react'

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

// ── Subtype styles (dark theme) ────────────────────────────────────────────
const SUBTYPE_STYLES: Record<string, { bg: string; text: string; border: string; desc: string }> = {
  'Phishing genérico':                    { bg: 'bg-accent-orange/10', text: 'text-accent-orange', border: 'border-accent-orange/30', desc: 'Intento de phishing sin objetivo específico, usa tácticas genéricas de engaño.' },
  'Spear phishing':                       { bg: 'bg-accent-red/10',    text: 'text-accent-red',    border: 'border-accent-red/30',    desc: 'Phishing dirigido a una persona u organización específica con información personalizada.' },
  'Facturas o confirmaciones falsas':     { bg: 'bg-accent-yellow/10', text: 'text-accent-yellow', border: 'border-accent-yellow/30', desc: 'Simula facturas, recibos o confirmaciones de pago para robar dinero o datos.' },
  'Actualización de cuenta':              { bg: 'bg-accent-yellow/10', text: 'text-accent-yellow', border: 'border-accent-yellow/30', desc: 'Solicita actualizar, verificar o confirmar credenciales bajo pretexto de seguridad.' },
  'Spoofing de remitente':                { bg: 'bg-accent-purple/10', text: 'text-accent-purple', border: 'border-accent-purple/30', desc: 'Falsifica la identidad del remitente haciéndose pasar por una marca o persona conocida.' },
  'BEC (Compromiso de email empresarial)':{ bg: 'bg-accent-red/10',    text: 'text-accent-red',    border: 'border-accent-red/30',    desc: 'Ataque dirigido a empresas para autorizar transferencias bancarias fraudulentas.' },
  'Estafa nigeriana o de herencia':       { bg: 'bg-accent-orange/10', text: 'text-accent-orange', border: 'border-accent-orange/30', desc: 'Scam clásico de adelanto de fondos: herencias, príncipes, dinero bloqueado.' },
  'Estafa común (premio / lotería)':      { bg: 'bg-accent-purple/10', text: 'text-accent-purple', border: 'border-accent-purple/30', desc: 'Notifica premios, loterías o sorteos falsos para obtener datos o dinero.' },
  'Malware por adjunto':                  { bg: 'bg-accent-red/10',    text: 'text-accent-red',    border: 'border-accent-red/30',    desc: 'Distribuye software malicioso a través de archivos adjuntos ejecutables o comprimidos.' },
  'Malware por enlace':                   { bg: 'bg-accent-red/10',    text: 'text-accent-red',    border: 'border-accent-red/30',    desc: 'Enlace que descarga malware o redirige a sitios de distribución de software malicioso.' },
  'Ransomware':                           { bg: 'bg-surface-secondary', text: 'text-ink-primary',  border: 'border-surface-border',   desc: 'Exige rescate económico para descifrar archivos o restaurar acceso al sistema.' },
  'Spam publicitario':                    { bg: 'bg-accent-blue/10',   text: 'text-accent-blue',   border: 'border-accent-blue/30',   desc: 'Publicidad no solicitada. Generalmente molesto pero no directamente malicioso.' },
  'Email legítimo':                       { bg: 'bg-accent-green/10',  text: 'text-accent-green',  border: 'border-accent-green/30',  desc: 'No se detectaron indicadores de amenaza significativos.' },
  'No clasificado':                       { bg: 'bg-surface-secondary', text: 'text-ink-secondary', border: 'border-surface-border',  desc: 'No se pudo determinar el subtipo de amenaza.' },
}

// ── Score bar component ───────────────────────────────────────────────────
function Score({ label, score, color, sublabel, factors }: { label: string; score: number; color: string; sublabel?: string; factors?: string[] }) {
  const pct = Math.min(Math.round(score), 100)
  const riskLabel = pct >= 80 ? 'Crítico' : pct >= 60 ? 'Alto' : pct >= 40 ? 'Medio' : pct >= 20 ? 'Bajo' : 'Mínimo'
  const riskColor = pct >= 80 ? 'text-accent-red' : pct >= 60 ? 'text-accent-orange' : pct >= 40 ? 'text-accent-yellow' : 'text-accent-green'
  return (
    <div className="mb-4">
      <div className="flex justify-between items-center text-sm mb-1">
        <span className="font-semibold text-ink-secondary">{label}</span>
        <div className="flex items-center gap-2">
          <span className={`text-xs font-bold ${riskColor}`}>{riskLabel}</span>
          <span className="font-bold text-ink-primary">{pct}/100</span>
        </div>
      </div>
      {sublabel && <p className="text-xs text-ink-muted mb-1">{sublabel}</p>}
      <div className="w-full bg-surface-secondary rounded-full h-3 overflow-hidden">
        <div
          className={`h-3 rounded-full transition-all ${color}`}
          style={{ width: `${pct}%` }}
        />
      </div>
      {factors && factors.length > 0 && (
        <ul className="mt-1.5 space-y-0.5 pl-1">
          {factors.map((f, i) => (
            <li key={i} className="text-xs text-ink-muted flex items-start gap-1.5">
              <span className="mt-0.5 flex-shrink-0 text-ink-muted/60">›</span>
              <span>{f}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

// ── Auth badge ────────────────────────────────────────────────────────────
function AuthBadge({ label, value, description }: { label: string; value?: string; description?: string }) {
  const v = value || 'none'
  const cls = v === 'pass' ? 'bg-accent-green/20 text-accent-green border-accent-green/40' :
              v === 'fail' ? 'bg-accent-red/20 text-accent-red border-accent-red/40' :
              'bg-surface-secondary text-ink-secondary border-surface-border'
  const Icon = v === 'pass' ? CheckCircle : v === 'fail' ? XCircle : MinusCircle
  return (
    <div className="flex justify-between items-center py-2 border-b border-surface-border last:border-0">
      <div>
        <span className="font-semibold text-ink-secondary text-sm">{label}</span>
        {description && <p className="text-xs text-ink-muted">{description}</p>}
      </div>
      <span className={`flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-bold border ${cls}`}>
        <Icon size={12} /> {v.toUpperCase()}
      </span>
    </div>
  )
}

// ── Findings list ─────────────────────────────────────────────────────────
function FindingsList({ findings, severity = 'warning' }: { findings?: string[]; severity?: 'warning' | 'danger' | 'info' }) {
  if (!findings || findings.length === 0)
    return <p className="text-xs text-ink-muted italic">Sin hallazgos</p>
  const colors = {
    warning: { bg: 'bg-accent-yellow/10 border-accent-yellow/30', icon: 'text-accent-yellow', text: 'text-accent-yellow' },
    danger:  { bg: 'bg-accent-red/10 border-accent-red/30',       icon: 'text-accent-red',    text: 'text-accent-red' },
    info:    { bg: 'bg-accent-blue/10 border-accent-blue/30',     icon: 'text-accent-blue',   text: 'text-accent-blue' },
  }[severity]
  const IconComp = severity === 'danger' ? XCircle : severity === 'info' ? Info : AlertTriangle
  return (
    <div className={`rounded-lg border p-3 ${colors.bg}`}>
      <ul className="space-y-1.5">
        {findings.map((f, i) => (
          <li key={i} className={`text-xs flex items-start gap-1.5 ${colors.text}`}>
            <IconComp size={11} className={`mt-0.5 flex-shrink-0 ${colors.icon}`} />
            <span>{f}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

// ── Section card (collapsible) ────────────────────────────────────────────
function SectionCard({ title, icon: Icon, children, defaultOpen = true, badge }: {
  title: string
  icon: React.ElementType
  children: React.ReactNode
  defaultOpen?: boolean
  badge?: React.ReactNode
}) {
  const [open, setOpen] = useState(defaultOpen)
  return (
    <div className="bg-surface-panel border border-surface-border rounded-xl mb-4 overflow-hidden">
      <button
        onClick={() => setOpen(v => !v)}
        className="w-full flex items-center justify-between p-4 hover:bg-surface-secondary transition"
      >
        <div className="flex items-center gap-2">
          <Icon size={16} className="text-ink-secondary" />
          <span className="font-bold text-ink-primary text-sm">{title}</span>
          {badge}
        </div>
        {open ? <ChevronUp size={14} className="text-ink-muted" /> : <ChevronDown size={14} className="text-ink-muted" />}
      </button>
      {open && <div className="px-4 pb-4">{children}</div>}
    </div>
  )
}

// ── URL verdict helpers ────────────────────────────────────────────────────
type UrlVerdict = 'malicious' | 'suspicious' | 'clean' | 'unscanned'

function getUrlVerdict(
  screenshot?: UrlScreenshot,
  vt?: { is_malicious?: boolean; malicious?: number; suspicious?: number; found?: boolean },
  isManualIoc?: boolean,
): UrlVerdict {
  if (isManualIoc) return 'malicious'
  if (screenshot?.is_malicious || vt?.is_malicious || (vt?.malicious ?? 0) > 0) return 'malicious'
  if (screenshot?.is_suspicious || (vt?.suspicious ?? 0) > 0) return 'suspicious'
  if ((screenshot?.available && !screenshot.error) || vt?.found) return 'clean'
  return 'unscanned'
}

const VERDICT_STYLE: Record<UrlVerdict, { border: string; bg: string; text: string; badgeBg: string; badgeText: string; badgeBorder: string; label: string }> = {
  malicious: {
    border: 'border-accent-red/40', bg: 'bg-accent-red/10', text: 'text-accent-red',
    badgeBg: 'bg-accent-red/20', badgeText: 'text-accent-red', badgeBorder: 'border-accent-red/40',
    label: 'MALICIOSA',
  },
  suspicious: {
    border: 'border-accent-orange/40', bg: 'bg-accent-orange/10', text: 'text-accent-orange',
    badgeBg: 'bg-accent-orange/20', badgeText: 'text-accent-orange', badgeBorder: 'border-accent-orange/40',
    label: 'SOSPECHOSA',
  },
  clean: {
    border: 'border-accent-green/30', bg: 'bg-accent-green/5', text: 'text-accent-green',
    badgeBg: 'bg-accent-green/20', badgeText: 'text-accent-green', badgeBorder: 'border-accent-green/30',
    label: 'LIMPIA',
  },
  unscanned: {
    border: 'border-surface-border', bg: 'bg-surface-secondary', text: 'text-ink-muted',
    badgeBg: 'bg-surface-secondary', badgeText: 'text-ink-muted', badgeBorder: 'border-surface-border',
    label: 'SIN ANALIZAR',
  },
}

// ── URL with screenshot ───────────────────────────────────────────────────
function UrlCard({ url, screenshot, vtResult, isManualIoc }: {
  url: string
  screenshot?: UrlScreenshot
  vtResult?: { is_malicious?: boolean; malicious?: number; suspicious?: number; total_engines?: number; threat_names?: string[]; found?: boolean; redirect_detected?: boolean; redirect_url?: string }
  isManualIoc?: boolean
}) {
  const [showScreenshot, setShowScreenshot] = useState(false)

  const verdict = getUrlVerdict(screenshot, vtResult, isManualIoc)
  const style = VERDICT_STYLE[verdict]
  const isScanned = screenshot && screenshot.available && !screenshot.error

  // Sources that contributed to the verdict
  const sources: string[] = []
  if (isManualIoc) sources.push('IOC Manual')
  if (screenshot?.available && !screenshot.error) sources.push('URLScan.io')
  if (vtResult?.found) sources.push(`VT: ${vtResult.malicious ?? 0}/${vtResult.total_engines ?? '?'} det.`)

  return (
    <div className={`rounded-lg border p-3 mb-2 ${style.border} ${style.bg}`}>
      {/* Header row: URL + verdict badge */}
      <div className="flex items-start justify-between gap-2 flex-wrap">
        <span className={`font-mono text-xs break-all flex-1 ${verdict === 'malicious' ? 'text-accent-red' : verdict === 'suspicious' ? 'text-accent-orange' : verdict === 'clean' ? 'text-ink-primary' : 'text-ink-muted'}`}>
          {url}
        </span>
        <div className="flex gap-1.5 flex-shrink-0 flex-wrap items-center">
          {/* Unified verdict badge — always shown */}
          <span className={`text-xs px-2 py-0.5 rounded font-bold border ${style.badgeBg} ${style.badgeText} ${style.badgeBorder} tracking-wider`}>
            {style.label}
          </span>
          {screenshot?.scan_url && (
            <a href={screenshot.scan_url} target="_blank" rel="noopener noreferrer"
              className="text-xs bg-accent-blue/15 text-accent-blue border border-accent-blue/30 px-2 py-0.5 rounded font-medium hover:bg-accent-blue/30 flex items-center gap-1">
              <ExternalLink size={10} /> URLScan
            </a>
          )}
        </div>
      </div>

      {/* Source info row */}
      {sources.length > 0 && (
        <div className="mt-1.5 flex items-center gap-2 flex-wrap">
          <span className="text-xs text-ink-muted">Fuentes:</span>
          {sources.map(s => (
            <span key={s} className="text-xs bg-surface-secondary border border-surface-border px-1.5 py-0.5 rounded text-ink-secondary font-mono">{s}</span>
          ))}
          {vtResult?.threat_names && vtResult.threat_names.length > 0 && (
            <span className="text-xs text-accent-red font-semibold">— {vtResult.threat_names.slice(0, 2).join(', ')}</span>
          )}
        </div>
      )}

      {/* URLScan detail */}
      {isScanned && (
        <div className="mt-2 flex items-center gap-3 flex-wrap text-xs">
          {screenshot?.page_title && (
            <span className={`font-medium ${verdict === 'malicious' ? 'text-accent-red' : 'text-ink-secondary'}`}>
              Título: <strong>{screenshot.page_title}</strong>
            </span>
          )}
          {screenshot?.page_domain && (
            <span className="text-ink-muted">Dominio: {screenshot.page_domain}</span>
          )}
          {screenshot?.page_country && (
            <span className="text-ink-muted">País: {screenshot.page_country}</span>
          )}
          {screenshot?.brands && screenshot.brands.length > 0 && (
            <span className="text-accent-red font-bold">
              Suplanta: {screenshot.brands.join(', ')}
            </span>
          )}
        </div>
      )}

      {isScanned && screenshot?.screenshot_url && (
        <div className="mt-2">
          <button
            onClick={() => setShowScreenshot(v => !v)}
            className={`flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg transition ${
              verdict === 'malicious'
                ? 'bg-accent-red/20 text-accent-red hover:bg-accent-red/30'
                : 'bg-accent-blue/20 text-accent-blue hover:bg-accent-blue/30'
            }`}
          >
            {showScreenshot ? <EyeOff size={12} /> : <Eye size={12} />}
            {showScreenshot ? 'Ocultar captura' : 'Ver captura de pantalla'}
          </button>

          {showScreenshot && (
            <div className={`mt-2 rounded-lg overflow-hidden border-2 ${verdict === 'malicious' ? 'border-accent-red' : verdict === 'suspicious' ? 'border-accent-orange' : 'border-surface-border'}`}>
              {verdict === 'malicious' && (
                <div className="bg-accent-red/20 text-accent-red text-xs font-bold px-3 py-1.5 flex items-center gap-1 border-b border-accent-red/30">
                  <AlertTriangle size={12} /> URL MALICIOSA — URLSCAN.IO
                </div>
              )}
              {verdict === 'suspicious' && (
                <div className="bg-accent-orange/20 text-accent-orange text-xs font-bold px-3 py-1.5 flex items-center gap-1 border-b border-accent-orange/30">
                  <AlertTriangle size={12} /> URL SOSPECHOSA — URLSCAN.IO
                </div>
              )}
              <img
                src={screenshot.screenshot_url}
                alt={`Captura de ${url}`}
                className="w-full max-h-80 object-cover object-top"
                onError={(e) => { (e.target as HTMLImageElement).style.display = 'none' }}
              />
              {screenshot.pending && (
                <div className="bg-accent-yellow/10 text-accent-yellow text-xs px-3 py-1.5 border-t border-accent-yellow/30">
                  Escaneo en progreso — la imagen puede tardar unos segundos
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

// ── Threat evidence panel ─────────────────────────────────────────────────
const SEV_CONFIG = {
  critical: {
    label: 'CRÍTICO',
    bar: 'bg-accent-red',
    badge: 'bg-accent-red/20 text-accent-red border-accent-red/40',
    border: 'border-accent-red/30',
    bg: 'bg-accent-red/10',
    text: 'text-accent-red',
    dot: 'bg-accent-red',
  },
  high: {
    label: 'ALTO',
    bar: 'bg-accent-orange',
    badge: 'bg-accent-orange/20 text-accent-orange border-accent-orange/40',
    border: 'border-accent-orange/30',
    bg: 'bg-accent-orange/10',
    text: 'text-accent-orange',
    dot: 'bg-accent-orange',
  },
  medium: {
    label: 'MEDIO',
    bar: 'bg-accent-yellow',
    badge: 'bg-accent-yellow/20 text-accent-yellow border-accent-yellow/40',
    border: 'border-accent-yellow/30',
    bg: 'bg-accent-yellow/10',
    text: 'text-accent-yellow',
    dot: 'bg-accent-yellow',
  },
  low: {
    label: 'BAJO',
    bar: 'bg-accent-blue',
    badge: 'bg-accent-blue/20 text-accent-blue border-accent-blue/40',
    border: 'border-accent-blue/30',
    bg: 'bg-accent-blue/10',
    text: 'text-accent-blue',
    dot: 'bg-accent-blue',
  },
}

const TYPE_CONFIG: Record<string, { label: string; color: string }> = {
  AUTH:      { label: 'AUTENTICACIÓN', color: 'bg-accent-purple/20 text-accent-purple border-accent-purple/40' },
  ADJUNTO:   { label: 'ADJUNTO',       color: 'bg-accent-red/20 text-accent-red border-accent-red/40' },
  URL:       { label: 'URL',           color: 'bg-accent-orange/20 text-accent-orange border-accent-orange/40' },
  DOMINIO:   { label: 'DOMINIO',       color: 'bg-accent-cyan/20 text-accent-cyan border-accent-cyan/40' },
  IP:        { label: 'IP',            color: 'bg-accent-blue/20 text-accent-blue border-accent-blue/40' },
  REMITENTE: { label: 'REMITENTE',     color: 'bg-accent-yellow/20 text-accent-yellow border-accent-yellow/40' },
  HEADER:    { label: 'HEADER',        color: 'bg-surface-secondary text-ink-secondary border-surface-border' },
  CUERPO:    { label: 'CUERPO',        color: 'bg-accent-cyan/20 text-accent-cyan border-accent-cyan/40' },
}

function ThreatEvidencePanel({ evidence }: { evidence?: ThreatEvidence[] }) {
  const [expanded, setExpanded] = useState(true)
  if (!evidence || evidence.length === 0) return null

  const critical = evidence.filter(e => e.severity === 'critical').length
  const high     = evidence.filter(e => e.severity === 'high').length

  return (
    <div className="bg-surface-panel border border-accent-red/30 rounded-xl mb-4 overflow-hidden">
      <button
        onClick={() => setExpanded(v => !v)}
        className="w-full flex items-center justify-between px-4 py-3 bg-accent-red/10 hover:bg-accent-red/20 transition border-b border-accent-red/30"
      >
        <div className="flex items-center gap-2">
          <AlertTriangle size={16} className="text-accent-red flex-shrink-0" />
          <span className="font-bold text-accent-red text-sm">
            Análisis de amenazas — {evidence.length} indicador{evidence.length !== 1 ? 'es' : ''} detectado{evidence.length !== 1 ? 's' : ''}
          </span>
          {critical > 0 && (
            <span className="text-xs bg-accent-red/20 text-accent-red border border-accent-red/40 px-2 py-0.5 rounded-full font-bold">
              {critical} crítico{critical !== 1 ? 's' : ''}
            </span>
          )}
          {high > 0 && (
            <span className="text-xs bg-accent-orange/20 text-accent-orange border border-accent-orange/40 px-2 py-0.5 rounded-full font-bold">
              {high} alto{high !== 1 ? 's' : ''}
            </span>
          )}
        </div>
        {expanded ? <ChevronUp size={14} className="text-accent-red/60" /> : <ChevronDown size={14} className="text-accent-red/60" />}
      </button>

      {expanded && (
        <div className="divide-y divide-surface-border">
          {evidence.map((item, i) => {
            const sev  = SEV_CONFIG[item.severity as keyof typeof SEV_CONFIG] ?? SEV_CONFIG.low
            const type = TYPE_CONFIG[item.type] ?? { label: item.type, color: 'bg-surface-secondary text-ink-secondary border-surface-border' }
            return (
              <div key={i} className="flex gap-0">
                <div className={`w-1 flex-shrink-0 ${sev.bar}`} />
                <div className={`flex-1 px-4 py-3 ${sev.bg}`}>
                  <div className="flex items-center gap-2 mb-1.5 flex-wrap">
                    <span className={`text-xs font-bold px-1.5 py-0.5 rounded border ${sev.badge}`}>
                      {sev.label}
                    </span>
                    <span className={`text-xs font-bold px-1.5 py-0.5 rounded border ${type.color}`}>
                      {type.label}
                    </span>
                    <span className={`font-mono text-xs font-semibold ${sev.text} truncate max-w-xs`} title={item.value}>
                      {item.value.length > 70 ? item.value.slice(0, 70) + '…' : item.value}
                    </span>
                  </div>
                  <p className={`text-xs leading-relaxed ${sev.text} opacity-90`}>
                    {item.reason}
                  </p>
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

// ── Email preview panel ───────────────────────────────────────────────────
function EmailPreviewPanel({
  html, text, sender, recipient, subject, date,
}: {
  html?: string; text?: string
  sender?: string; recipient?: string; subject?: string; date?: string
}) {
  const [show, setShow] = useState(true)
  const iframeRef = useRef<HTMLIFrameElement>(null)
  const [iframeHeight, setIframeHeight] = useState(520)

  const hasHtml = !!html && html.trim().length > 0
  const hasText = !!text && text.trim().length > 0

  // Escuchar mensajes de altura del iframe (debe ir antes de cualquier return condicional)
  React.useEffect(() => {
    const handler = (e: MessageEvent) => {
      if (e.data?.type === 'emailHeight' && e.data.height > 0) {
        setIframeHeight(Math.min(Math.max(e.data.height + 20, 300), 3000))
      }
    }
    window.addEventListener('message', handler)
    return () => window.removeEventListener('message', handler)
  }, [])

  if (!hasHtml && !hasText) return null

  const headerBlock = `
    <div style="font-family:sans-serif;font-size:13px;color:#374151;background:#f9fafb;
                border-bottom:1px solid #e5e7eb;padding:14px 16px 12px;line-height:1.6">
      <table style="width:100%;border-collapse:collapse">
        ${sender   ? `<tr><td style="color:#6b7280;white-space:nowrap;padding-right:12px;vertical-align:top;padding-bottom:3px"><b>De:</b></td><td style="word-break:break-all">${sender}</td></tr>` : ''}
        ${recipient ? `<tr><td style="color:#6b7280;white-space:nowrap;padding-right:12px;vertical-align:top;padding-bottom:3px"><b>Para:</b></td><td style="word-break:break-all">${recipient}</td></tr>` : ''}
        ${subject   ? `<tr><td style="color:#6b7280;white-space:nowrap;padding-right:12px;vertical-align:top;padding-bottom:3px"><b>Asunto:</b></td><td><b>${subject}</b></td></tr>` : ''}
        ${date      ? `<tr><td style="color:#6b7280;white-space:nowrap;padding-right:12px;vertical-align:top"><b>Fecha:</b></td><td>${new Date(date).toLocaleString('es', { dateStyle: 'full', timeStyle: 'short' })}</td></tr>` : ''}
      </table>
    </div>`

  const textBody = `<div style="font-family:sans-serif;font-size:13px;color:#1f2937;padding:16px;white-space:pre-wrap;line-height:1.6">${(text ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}</div>`

  // Script que notifica la altura real del contenido al padre
  const resizeScript = `<script>
    function notifyHeight() {
      var h = document.body ? document.body.scrollHeight : 0;
      window.parent.postMessage({ type: 'emailHeight', height: h }, '*');
    }
    window.addEventListener('load', notifyHeight);
    // Re-notificar al cargar imágenes
    document.querySelectorAll('img').forEach(function(img) {
      img.addEventListener('load', notifyHeight);
    });
    setTimeout(notifyHeight, 800);
  </script>`

  const srcDoc = `<!DOCTYPE html><html><head><meta charset="utf-8">
    <style>*{box-sizing:border-box}body{margin:0;padding:0;min-width:0}</style>
    ${resizeScript}</head>
    <body>${headerBlock}${hasHtml ? html : textBody}</body></html>`


  return (
    <div className="bg-surface-panel border border-surface-border rounded-xl mb-4 overflow-hidden">
      <div className="flex items-center justify-between px-4 py-3 border-b border-surface-border">
        <div className="flex items-center gap-2">
          <Mail size={16} className="text-accent-blue" />
          <span className="font-bold text-ink-primary text-sm">Vista previa del correo</span>
          <span className={`text-xs px-2 py-0.5 rounded-full font-medium ${
            hasHtml ? 'bg-accent-blue/20 text-accent-blue' : 'bg-surface-secondary text-ink-muted'
          }`}>
            {hasHtml ? 'HTML' : 'Texto plano'}
          </span>
        </div>
        <button
          onClick={() => setShow(v => !v)}
          className="flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border border-surface-border hover:bg-surface-secondary text-ink-secondary transition-colors"
        >
          {show ? <EyeOff size={13} /> : <Eye size={13} />}
          {show ? 'Ocultar' : 'Mostrar'}
        </button>
      </div>

      {show && (
        <iframe
          ref={iframeRef}
          srcDoc={srcDoc}
          className="w-full bg-white"
          style={{ height: `${iframeHeight}px`, border: 'none', display: 'block' }}
          title="Vista previa del correo"
          referrerPolicy="no-referrer"
        />
      )}
    </div>
  )
}

// ── Origin map ────────────────────────────────────────────────────────────
interface OriginMarker {
  ip: string
  coords: [number, number]
  isBad: boolean
  country?: string
  city?: string
  region?: string
  isp?: string
  org?: string
  abuse_score: number
  is_proxy?: boolean
  is_hosting?: boolean
}

interface MapTip {
  x: number
  y: number
  marker: OriginMarker
}

function OriginMap({ sourceIps, ipReputation }: {
  sourceIps?: string[]
  ipReputation?: Record<string, any>
}) {
  const [tooltip, setTooltip] = useState<MapTip | null>(null)
  const tooltipTimeout = useRef<ReturnType<typeof setTimeout> | null>(null)

  const markers: OriginMarker[] = (sourceIps ?? []).flatMap(ip => {
    const rep = ipReputation?.[ip]
    if (!rep) return []
    let coords: [number, number] | null = null
    if (rep.lon != null && rep.lat != null) {
      coords = [rep.lon, rep.lat]
    } else if (rep.country && COUNTRY_COORDS[rep.country]) {
      coords = COUNTRY_COORDS[rep.country]
    }
    if (!coords) return []
    return [{
      ip,
      coords,
      isBad: !!(rep.is_malicious || rep.otx?.is_known_threat || (rep.abuse_score ?? 0) > 50),
      country: rep.country,
      city: rep.city,
      region: rep.region,
      isp: rep.isp || rep.org,
      abuse_score: rep.abuse_score ?? 0,
      is_proxy: rep.is_proxy,
      is_hosting: rep.is_hosting,
    }]
  })

  return (
    <SectionCard title="Origen geográfico" icon={MapPin} defaultOpen={true}>
      <div className="no-pdf rounded-xl overflow-hidden border border-surface-border relative" style={{ background: '#0D1117', height: '320px' }}>
        <ComposableMap
          projection="geoMercator"
          projectionConfig={{ scale: 140, center: [10, 20] }}
          width={800}
          height={300}
          style={{ width: '100%', height: '100%', display: 'block' }}
        >
          <Geographies geography={GEO_URL}>
            {({ geographies }) =>
              geographies.map(geo => (
                <Geography
                  key={geo.rsmKey}
                  geography={geo}
                  fill="#21262D"
                  stroke="#30363D"
                  strokeWidth={0.5}
                  style={{ default: { outline: 'none' }, hover: { outline: 'none' }, pressed: { outline: 'none' } }}
                />
              ))
            }
          </Geographies>
          {markers.map((m, i) => {
            const color = m.isBad ? '#FF4545' : '#FF8C00'
            return (
              <Marker
                key={i}
                coordinates={m.coords}
                onMouseEnter={(evt: React.MouseEvent) => {
                  if (tooltipTimeout.current) clearTimeout(tooltipTimeout.current)
                  setTooltip({ x: evt.clientX, y: evt.clientY, marker: m })
                }}
                onMouseMove={(evt: React.MouseEvent) => {
                  setTooltip(prev => prev ? { ...prev, x: evt.clientX, y: evt.clientY } : null)
                }}
                onMouseLeave={() => {
                  tooltipTimeout.current = setTimeout(() => setTooltip(null), 120)
                }}
                style={{ cursor: 'pointer' }}
              >
                {m.isBad && <circle r={14} fill={color} fillOpacity={0.12} />}
                <circle r={10} fill={color} fillOpacity={0.22} />
                <circle r={5} fill={color} stroke="white" strokeWidth={1.5} />
                {m.isBad && <circle r={8} fill="none" stroke={color} strokeWidth={1} strokeOpacity={0.5} />}
              </Marker>
            )
          })}
        </ComposableMap>
      </div>

      {tooltip && (
        <div
          style={{ position: 'fixed', left: tooltip.x + 16, top: tooltip.y - 10, zIndex: 9999, pointerEvents: 'none' }}
          className="bg-surface-panel border border-surface-border text-ink-primary rounded-xl shadow-2xl p-3 min-w-48 max-w-64"
        >
          <div className="flex items-center gap-2 mb-2 flex-wrap">
            <span className="font-mono text-sm font-bold text-accent-blue">{tooltip.marker.ip}</span>
            {tooltip.marker.isBad && (
              <span className="text-xs bg-accent-red/20 text-accent-red border border-accent-red/30 px-1.5 py-0.5 rounded font-bold">MALICIOSA</span>
            )}
            {tooltip.marker.is_proxy && (
              <span className="text-xs bg-accent-yellow/20 text-accent-yellow border border-accent-yellow/30 px-1.5 py-0.5 rounded font-bold">PROXY</span>
            )}
            {tooltip.marker.is_hosting && (
              <span className="text-xs bg-accent-purple/20 text-accent-purple border border-accent-purple/30 px-1.5 py-0.5 rounded font-bold">HOSTING</span>
            )}
          </div>
          {(tooltip.marker.city || tooltip.marker.country) && (
            <p className="text-xs text-ink-secondary mb-1 flex items-center gap-1">
              <MapPin size={11} className="text-ink-muted" />
              {[tooltip.marker.city, tooltip.marker.region, tooltip.marker.country].filter(Boolean).join(', ')}
            </p>
          )}
          {tooltip.marker.isp && (
            <p className="text-xs text-ink-muted mb-2 truncate">{tooltip.marker.isp}</p>
          )}
          {tooltip.marker.abuse_score > 0 && (
            <div className="border-t border-surface-border pt-2">
              <span className={`text-xs font-semibold ${
                tooltip.marker.abuse_score > 50 ? 'text-accent-red' : 'text-accent-yellow'
              }`}>
                Score abuso: {tooltip.marker.abuse_score}%
              </span>
            </div>
          )}
        </div>
      )}

      {markers.length > 0 ? (
        <div className="mt-3 space-y-2">
          {markers.map((m, i) => (
            <div key={i} className="flex items-center gap-2 text-xs bg-surface-secondary rounded-lg px-3 py-2">
              <span className={`w-2.5 h-2.5 rounded-full flex-shrink-0 ${m.isBad ? 'bg-accent-red' : 'bg-accent-orange'}`} />
              <span className="font-mono font-semibold text-ink-primary">{m.ip}</span>
              {(m.city || m.country) && (
                <span className="text-ink-secondary">
                  {[m.city, m.region, m.country].filter(Boolean).join(', ')}
                </span>
              )}
              {m.isp && <span className="text-ink-muted truncate max-w-32">{m.isp}</span>}
              <div className="ml-auto flex items-center gap-2">
                {m.is_proxy && <span className="text-accent-yellow font-bold">PROXY</span>}
                {m.is_hosting && <span className="text-accent-purple font-bold">HOSTING</span>}
                {m.abuse_score > 0 && (
                  <span className={`font-bold ${m.abuse_score > 50 ? 'text-accent-red' : 'text-accent-orange'}`}>
                    Abuso {m.abuse_score}%
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      ) : (
        <p className="text-xs text-ink-muted mt-3">No se dispone de datos de geolocalización para las IPs detectadas.</p>
      )}
    </SectionCard>
  )
}

// ── Spelling panel ────────────────────────────────────────────────────────
const RISK_CFG = {
  high:   { label: 'Alto',   bg: 'bg-accent-red/10',    text: 'text-accent-red',    border: 'border-accent-red/30',    bar: 'bg-accent-red' },
  medium: { label: 'Medio',  bg: 'bg-accent-orange/10', text: 'text-accent-orange', border: 'border-accent-orange/30', bar: 'bg-accent-orange' },
  low:    { label: 'Bajo',   bg: 'bg-accent-green/10',  text: 'text-accent-green',  border: 'border-accent-green/30',  bar: 'bg-accent-green' },
}

const SOURCE_LABELS: Record<string, string> = {
  subject: 'Asunto',
  body:    'Cuerpo del correo',
}

function SpellingPanel({ spelling }: { spelling: SpellingAnalysis }) {
  const [expanded, setExpanded] = useState(false)

  if (!spelling?.available) return null

  const risk    = spelling.risk_level ?? 'low'
  const cfg     = RISK_CFG[risk as keyof typeof RISK_CFG] ?? RISK_CFG.low
  const rate    = spelling.global_error_rate_pct ?? 0
  const total   = spelling.total_misspelled ?? 0
  const langMap: Record<string, string> = { es: 'Español', en: 'Inglés', fr: 'Francés', de: 'Alemán', pt: 'Portugués' }
  const langLabel = langMap[spelling.language_detected ?? ''] ?? spelling.language_detected ?? '?'

  return (
    <SectionCard
      title="Análisis ortográfico y de redacción"
      icon={BookOpen}
      defaultOpen={risk !== 'low'}
      badge={
        <span className={`ml-2 text-xs px-2 py-0.5 rounded-full font-bold border ${cfg.bg} ${cfg.text} ${cfg.border}`}>
          {cfg.label}
        </span>
      }
    >
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-4">
        {[
          { label: 'Idioma detectado', val: langLabel },
          { label: 'Palabras analizadas', val: spelling.total_words_analyzed ?? 0 },
          { label: 'Errores ortográficos', val: total },
          { label: 'Tasa de error', val: `${rate.toFixed(1)}%` },
        ].map(({ label, val }) => (
          <div key={label} className="bg-surface-secondary rounded-lg p-3 text-center">
            <p className="text-xs text-ink-muted mb-1">{label}</p>
            <p className={`text-lg font-bold ${
              label === 'Tasa de error' && rate > 8 ? 'text-accent-red' :
              label === 'Errores ortográficos' && total > 3 ? 'text-accent-orange' :
              'text-ink-primary'
            }`}>{val}</p>
          </div>
        ))}
      </div>

      <div className="mb-4">
        <div className="flex justify-between text-xs text-ink-muted mb-1">
          <span>Tasa de error global</span>
          <span className={`font-bold ${cfg.text}`}>{rate.toFixed(1)}% — Riesgo {cfg.label}</span>
        </div>
        <div className="w-full bg-surface-secondary rounded-full h-2.5">
          <div
            className={`h-2.5 rounded-full transition-all ${cfg.bar}`}
            style={{ width: `${Math.min(rate * 3, 100)}%` }}
          />
        </div>
        <div className="flex justify-between text-xs text-ink-muted mt-0.5">
          <span>0%</span><span>5%</span><span>10%</span><span>15%+</span>
        </div>
      </div>

      {(spelling.analyses ?? []).map((a, i) => {
        const aRisk = RISK_CFG[a.risk_level as keyof typeof RISK_CFG] ?? RISK_CFG.low
        const srcLabel = a.source.startsWith('adjunto:')
          ? `Adjunto: ${a.source.replace('adjunto:', '')}`
          : (SOURCE_LABELS[a.source] ?? a.source)
        const wq = a.writing_quality

        return (
          <div key={i} className={`rounded-xl border mb-3 overflow-hidden ${aRisk.border} ${aRisk.bg}`}>
            <div className="flex items-center justify-between px-4 py-2.5">
              <div className="flex items-center gap-2">
                <FileText size={14} className={aRisk.text} />
                <span className={`text-sm font-semibold ${aRisk.text}`}>{srcLabel}</span>
              </div>
              <div className="flex items-center gap-3 text-xs">
                <span className="text-ink-muted">{a.words_checked} palabras</span>
                <span className={`font-bold ${aRisk.text}`}>
                  {a.misspelled_count} error{a.misspelled_count !== 1 ? 'es' : ''} ({a.error_rate_pct.toFixed(1)}%)
                </span>
              </div>
            </div>

            {a.misspelled_words.length > 0 && (
              <div className="px-4 pb-3">
                <p className="text-xs font-semibold text-ink-secondary mb-2">Palabras con posibles errores:</p>
                <div className="flex flex-wrap gap-1.5">
                  {a.misspelled_words.map(w => (
                    <span key={w} className="group relative">
                      <span className="inline-flex items-center bg-surface-panel border border-accent-red/30 text-accent-red text-xs font-mono px-2 py-0.5 rounded-lg cursor-default">
                        {w}
                        {a.suggestions[w] && (
                          <span className="ml-1 text-ink-muted text-xs">→ {a.suggestions[w][0]}</span>
                        )}
                      </span>
                    </span>
                  ))}
                </div>
              </div>
            )}

            <div className="px-4 pb-3 grid grid-cols-2 sm:grid-cols-4 gap-2">
              {wq.avg_sentence_length > 0 && (
                <div className="bg-surface-panel/50 rounded p-2 text-center">
                  <p className="text-xs text-ink-muted">Long. media oración</p>
                  <p className={`font-bold text-sm ${wq.avg_sentence_length > 40 ? 'text-accent-orange' : 'text-ink-primary'}`}>
                    {wq.avg_sentence_length} palabras
                  </p>
                </div>
              )}
              <div className="bg-surface-panel/50 rounded p-2 text-center">
                <p className="text-xs text-ink-muted">Mayúsculas</p>
                <p className={`font-bold text-sm ${wq.caps_ratio > 0.10 ? 'text-accent-red' : 'text-ink-primary'}`}>
                  {(wq.caps_ratio * 100).toFixed(0)}%
                </p>
              </div>
              {wq.exclamation_count > 0 && (
                <div className="bg-surface-panel/50 rounded p-2 text-center">
                  <p className="text-xs text-ink-muted">Exclamaciones</p>
                  <p className={`font-bold text-sm ${wq.exclamation_count >= 3 ? 'text-accent-orange' : 'text-ink-primary'}`}>
                    {wq.exclamation_count}
                  </p>
                </div>
              )}
              {(wq.language_mixing || wq.weird_punctuation) && (
                <div className="bg-surface-panel/50 rounded p-2 text-center col-span-2 sm:col-span-1">
                  <p className="text-xs text-ink-muted">Anomalías</p>
                  <div className="flex flex-wrap gap-1 justify-center mt-1">
                    {wq.language_mixing && (
                      <span className="text-xs bg-accent-yellow/20 text-accent-yellow border border-accent-yellow/30 px-1.5 rounded font-medium">Mezcla idiomas</span>
                    )}
                    {wq.weird_punctuation && (
                      <span className="text-xs bg-accent-orange/20 text-accent-orange border border-accent-orange/30 px-1.5 rounded font-medium">Puntuación rara</span>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        )
      })}
    </SectionCard>
  )
}

// ── Attachment card ───────────────────────────────────────────────────────
function AttachmentCard({ att }: { att: AttachmentInfo }) {
  const [showDetails, setShowDetails] = useState(false)
  const vt = att.virustotal
  const hasVTDetections = vt?.found && (vt.malicious ?? 0) > 0
  const forensics = att.forensics
  const evidenceCount = forensics?.evidence?.length ?? 0
  const hasMacros = forensics?.macros?.has_macros
  const hasPdfJs = forensics?.pdf_analysis?.has_javascript || forensics?.pdf_analysis?.has_auto_action
  const hasTypeMismatch = forensics?.extension_mismatch

  const riskLevel = hasVTDetections || att.otx?.is_known_threat ? 'critical' :
                    att.is_suspicious || hasMacros || hasPdfJs || hasTypeMismatch ? 'high' :
                    evidenceCount > 0 ? 'medium' : 'low'

  const riskColors = {
    critical: 'border-accent-red/50 bg-accent-red/10',
    high:     'border-accent-orange/50 bg-accent-orange/10',
    medium:   'border-accent-yellow/50 bg-accent-yellow/10',
    low:      'border-surface-border bg-surface-secondary',
  }[riskLevel]

  const riskBadge = {
    critical: <span className="text-xs bg-accent-red/20 text-accent-red border border-accent-red/40 px-2 py-0.5 rounded-full font-bold">MALICIOSO</span>,
    high:     <span className="text-xs bg-accent-orange/20 text-accent-orange border border-accent-orange/40 px-2 py-0.5 rounded-full font-bold">SOSPECHOSO</span>,
    medium:   <span className="text-xs bg-accent-yellow/20 text-accent-yellow border border-accent-yellow/40 px-2 py-0.5 rounded-full font-bold">REVISAR</span>,
    low:      null,
  }[riskLevel]

  return (
    <div className={`rounded-lg border-2 mb-3 overflow-hidden ${riskColors}`}>
      <div className="p-3">
        {att.preview_b64 && (
          <div className="mb-4 rounded-lg overflow-hidden border border-surface-border bg-surface-secondary flex justify-center">
            <img
              src={`data:${att.preview_type || 'image/jpeg'};base64,${att.preview_b64}`}
              alt={`Vista previa de ${att.filename}`}
              className="max-h-64 object-contain"
            />
          </div>
        )}
        <div className="flex items-start justify-between gap-2 flex-wrap">
          <div className="flex-1 min-w-0">
            <p className="font-semibold text-ink-primary text-sm break-all">{att.filename}</p>
            <div className="flex items-center gap-3 mt-1 text-xs text-ink-muted flex-wrap">
              <span className="font-mono bg-surface-secondary border border-surface-border px-1.5 py-0.5 rounded text-ink-secondary">
                .{att.extension || '?'}
              </span>
              {forensics?.file_type_detected && forensics.file_type_detected.toUpperCase() !== att.extension.toUpperCase() && (
                <span className="font-mono bg-accent-red/20 text-accent-red border border-accent-red/30 px-1.5 py-0.5 rounded font-bold">
                  Tipo real: {forensics.file_type_detected}
                </span>
              )}
              <span>{(att.size / 1024).toFixed(1)} KB</span>
              {att.hash && (
                <span className="font-mono text-ink-muted">SHA256: {att.hash.slice(0, 12)}…</span>
              )}
            </div>
          </div>
          <div className="flex gap-1 flex-wrap">
            {riskBadge}
            {hasVTDetections && (
              <span className="text-xs bg-accent-red/20 text-accent-red border border-accent-red/40 px-2 py-0.5 rounded-full font-bold">
                VT: {vt?.malicious}/{vt?.total_engines}
              </span>
            )}
            {att.otx?.is_known_threat && (
              <span className="text-xs bg-accent-purple/20 text-accent-purple border border-accent-purple/40 px-2 py-0.5 rounded-full font-bold">OTX</span>
            )}
            {hasMacros && (
              <span className="text-xs bg-accent-orange/20 text-accent-orange border border-accent-orange/40 px-2 py-0.5 rounded-full font-bold">MACRO VBA</span>
            )}
            {hasPdfJs && (
              <span className="text-xs bg-accent-red/20 text-accent-red border border-accent-red/40 px-2 py-0.5 rounded-full font-bold">PDF+JS</span>
            )}
          </div>
        </div>

        {evidenceCount > 0 && (
          <div className="mt-2">
            <div className={`rounded-lg border p-2.5 space-y-1 ${
              riskLevel === 'critical' ? 'bg-accent-red/20 border-accent-red/30' :
              riskLevel === 'high' ? 'bg-accent-orange/20 border-accent-orange/30' :
              'bg-accent-yellow/20 border-accent-yellow/30'
            }`}>
              <p className="text-xs font-bold text-ink-secondary mb-1 flex items-center gap-1">
                <Search size={11} /> Evidencia forense ({evidenceCount} indicador{evidenceCount !== 1 ? 'es' : ''})
              </p>
              {(forensics?.evidence ?? []).map((ev, i) => (
                <div key={i} className="flex items-start gap-1.5 text-xs">
                  <AlertTriangle size={10} className="mt-0.5 flex-shrink-0 text-accent-red" />
                  <span className="text-ink-secondary">{ev}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {(vt?.found || att.zip_contents?.length || att.otx?.available) && (
          <button
            onClick={() => setShowDetails(v => !v)}
            className="mt-2 flex items-center gap-1 text-xs text-accent-blue hover:text-blue-300 font-medium transition-colors"
          >
            {showDetails ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
            {showDetails ? 'Ocultar detalles' : 'Ver detalles completos'}
          </button>
        )}
      </div>

      {showDetails && (
        <div className="border-t border-surface-border p-3 bg-surface-panel space-y-3">
          {vt && vt.available && (
            <div>
              <p className="text-xs font-bold text-accent-blue mb-1.5 flex items-center gap-1">
                <Search size={11} /> VirusTotal
              </p>
              {!vt.found ? (
                <p className="text-xs text-ink-muted">{vt.error || 'No encontrado en VT (archivo nuevo o limpio)'}</p>
              ) : (
                <div className="text-xs space-y-1">
                  <div className="flex gap-4 flex-wrap">
                    <span className={`font-bold ${(vt.malicious ?? 0) > 0 ? 'text-accent-red' : 'text-accent-green'}`}>
                      Malicioso: {vt.malicious}/{vt.total_engines}
                    </span>
                    <span className="text-accent-orange">Sospechoso: {vt.suspicious}</span>
                    <span className="text-accent-green">Limpio: {vt.harmless}</span>
                  </div>
                  {vt.threat_names && vt.threat_names.length > 0 && (
                    <p className="text-accent-red">
                      <strong>Amenazas:</strong> {vt.threat_names.join(', ')}
                    </p>
                  )}
                  {vt.detected_by && vt.detected_by.length > 0 && (
                    <p className="text-ink-muted">
                      Detectado por: {vt.detected_by.slice(0, 5).join(', ')}
                      {vt.detected_by.length > 5 && ` +${vt.detected_by.length - 5} más`}
                    </p>
                  )}
                  {vt.type_description && <p className="text-ink-muted">Tipo: {vt.type_description}</p>}
                </div>
              )}
            </div>
          )}

          {att.otx?.available && (
            <div>
              <p className="text-xs font-bold text-accent-purple mb-1 flex items-center gap-1">
                <Shield size={11} /> AlienVault OTX
              </p>
              {att.otx.is_known_threat ? (
                <div className="text-xs text-accent-purple">
                  <span className="font-bold">Amenaza conocida</span> — {att.otx.pulse_count} pulso(s) en OTX
                  {att.otx.threat_names && att.otx.threat_names.length > 0 && (
                    <span> ({att.otx.threat_names.join(', ')})</span>
                  )}
                </div>
              ) : (
                <p className="text-xs text-ink-muted">Sin coincidencias en OTX</p>
              )}
            </div>
          )}

          {att.extension === 'zip' && att.zip_contents && att.zip_contents.length > 0 && (
            <div>
              <p className="text-xs font-bold text-ink-secondary mb-1.5 flex items-center gap-1">
                <Archive size={11} /> Contenido del ZIP ({att.zip_contents.length} archivo{att.zip_contents.length !== 1 ? 's' : ''})
              </p>
              <div className="space-y-1 max-h-40 overflow-y-auto rounded border border-surface-border">
                {att.zip_contents.map((zf, j) => (
                  <div
                    key={j}
                    className={`text-xs px-2 py-1.5 ${
                      zf.is_suspicious || zf.virustotal?.is_malicious
                        ? 'bg-accent-red/10 text-accent-red border-l-2 border-accent-red'
                        : 'bg-surface-secondary text-ink-secondary'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono truncate flex-1">{zf.filename}</span>
                      <div className="flex items-center gap-2 ml-2 flex-shrink-0">
                        <span className="text-ink-muted">{(zf.size / 1024).toFixed(1)} KB</span>
                        {zf.detected_as && (
                          <span className="text-accent-red font-bold text-xs">{zf.detected_as}</span>
                        )}
                        {zf.virustotal?.is_malicious && (
                          <span className="text-accent-red font-bold text-xs">VT: {zf.virustotal.malicious} positivo{(zf.virustotal.malicious ?? 0) !== 1 ? 's' : ''}</span>
                        )}
                        {zf.virustotal?.found && !zf.virustotal.is_malicious && (
                          <span className="text-accent-green font-bold text-xs">VT: limpio</span>
                        )}
                        {zf.is_suspicious && !zf.detected_as && !zf.virustotal && (
                          <span className="text-accent-red font-bold">⚠</span>
                        )}
                      </div>
                    </div>
                    {zf.virustotal?.threat_names && zf.virustotal.threat_names.length > 0 && (
                      <p className="text-xs text-accent-red mt-0.5 font-mono">{zf.virustotal.threat_names.slice(0, 2).join(', ')}</p>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {forensics?.macros?.has_macros && (
            <div>
              <p className="text-xs font-bold text-accent-orange mb-1">Macros VBA detectadas</p>
              {forensics.macros.macro_files && (
                <div className="space-y-0.5">
                  {forensics.macros.macro_files.map((f, i) => (
                    <p key={i} className="text-xs font-mono text-accent-orange bg-accent-orange/10 border border-accent-orange/30 px-2 py-1 rounded">{f}</p>
                  ))}
                </div>
              )}
              {forensics.macros.external_links && forensics.macros.external_links.length > 0 && (
                <div className="mt-1">
                  <p className="text-xs text-accent-orange font-medium">Enlaces externos en el documento:</p>
                  {forensics.macros.external_links.map((l, i) => (
                    <p key={i} className="text-xs font-mono text-accent-orange truncate">{l}</p>
                  ))}
                </div>
              )}
            </div>
          )}

          {forensics?.pdf_analysis && (forensics.pdf_analysis.has_javascript || forensics.pdf_analysis.has_auto_action || (forensics.pdf_analysis.pdf_urls?.length ?? 0) > 0) && (
            <div>
              <p className="text-xs font-bold text-accent-red mb-1">Análisis PDF</p>
              {forensics.pdf_analysis.pdf_urls && forensics.pdf_analysis.pdf_urls.length > 0 && (
                <div className="space-y-1">
                  <p className="text-xs text-ink-secondary mb-0.5">URLs embebidas en el PDF:</p>
                  {forensics.pdf_analysis.pdf_urls.map((u, i) => {
                    const urlVt = att.pdf_url_vt?.[u]
                    return (
                      <div key={i} className={`text-xs rounded px-2 py-1 font-mono flex items-center justify-between gap-2 ${
                        urlVt?.is_malicious ? 'bg-accent-red/10 text-accent-red border border-accent-red/30' : 'text-accent-blue'
                      }`}>
                        <span className="truncate">{u}</span>
                        {urlVt?.is_malicious && (
                          <span className="font-bold flex-shrink-0">⚠ MALICIOSA ({urlVt.malicious} VT)</span>
                        )}
                        {urlVt?.found && !urlVt.is_malicious && (
                          <span className="text-accent-green flex-shrink-0 font-bold">✓ limpia</span>
                        )}
                      </div>
                    )
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

// ── Tab types ─────────────────────────────────────────────────────────────
type AnalysisTab = 'RESUMEN' | 'CABECERAS' | 'RED' | 'ADJUNTOS' | 'CUERPO'

// ── Main component ────────────────────────────────────────────────────────
export default function AnalysisDetail() {
  const { user } = useAuth()
  const canViewBody = user?.role === 'admin' || user?.role === 'analyst'
  const { id } = useParams<{ id: string }>()
  const [searchParams] = useSearchParams()
  const contentRef = useRef<HTMLDivElement>(null)
  const [exporting, setExporting] = useState(false)
  const [exportingReport, setExportingReport] = useState(false)
  const [reportElapsed, setReportElapsed] = useState(0)
  const [activeTab, setActiveTab] = useState<AnalysisTab>('RESUMEN')
  // Si viene con ?pdf=1 desde el historial, mostramos todas las secciones para el informe
  const [pdfMode, setPdfMode] = useState(searchParams.get('pdf') === '1')

  // Auto-trigger PDF cuando viene desde historial con ?pdf=1
  useEffect(() => {
    if (pdfMode && !exporting) {
      // Esperamos a que el análisis cargue antes de generar
      const timer = setTimeout(() => exportPDF(), 800)
      return () => clearTimeout(timer)
    }
  }, [pdfMode])

  const exportPDF = async () => {
    if (!contentRef.current || exporting) return
    setExporting(true)
    try {
      const canvas = await html2canvas(contentRef.current, {
        scale: 3,
        useCORS: true,
        logging: false,
        ignoreElements: (el) => el.tagName === 'IFRAME' || el.classList.contains('no-pdf'),
        onclone: (_doc, clone) => {
          // Mostrar todos los paneles de tabs en el PDF
          clone.querySelectorAll<HTMLElement>('[data-tab-panel]').forEach(el => {
            el.style.display = 'block'
          })
          clone.querySelectorAll<HTMLElement>('[data-collapsed="true"]').forEach(el => {
            el.style.display = 'block'
          })
          // Ocultar la barra de tabs en el PDF
          clone.querySelectorAll<HTMLElement>('[data-tab-bar]').forEach(el => {
            el.style.display = 'none'
          })
        },
      })

      const pdf = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' })
      const pageW = pdf.internal.pageSize.getWidth()
      const pageH = pdf.internal.pageSize.getHeight()
      const margin = 8
      const usableW = pageW - margin * 2
      const imgH = (canvas.height * usableW) / canvas.width
      let yRemaining = imgH
      let srcY = 0

      while (yRemaining > 0) {
        const sliceH = Math.min(pageH - margin * 2, yRemaining)
        const sliceCanvas = document.createElement('canvas')
        sliceCanvas.width = canvas.width
        sliceCanvas.height = (sliceH * canvas.width) / usableW
        const ctx = sliceCanvas.getContext('2d')!
        ctx.drawImage(
          canvas,
          0, (srcY * canvas.width) / usableW,
          canvas.width, sliceCanvas.height,
          0, 0,
          canvas.width, sliceCanvas.height,
        )
        pdf.addImage(sliceCanvas.toDataURL('image/png'), 'PNG', margin, margin, usableW, sliceH)
        yRemaining -= sliceH
        srcY += sliceH
        if (yRemaining > 0) pdf.addPage()
      }

      const safeName = (data?.filename ?? `analisis-${id}`).replace(/[^a-zA-Z0-9._-]/g, '_')
      pdf.save(`analisis-${id}-${safeName}-${new Date().toISOString().slice(0, 10)}.pdf`)
    } catch (err) {
      console.error('Error exportando PDF:', err)
      alert('No se pudo generar el PDF. Por favor, inténtalo de nuevo.')
    } finally {
      setExporting(false)
    }
  }

  const queryClient = useQueryClient()

  const { data, isLoading } = useQuery({
    queryKey: ['analysis', id],
    queryFn: () => emailApi.getAnalysis(Number(id)),
    refetchInterval: (d) =>
      d?.state?.data?.status === AnalysisStatus.PROCESSING ||
      d?.state?.data?.status === AnalysisStatus.PENDING
        ? 2000
        : false,
  })

  // ── Marcado manual de IOCs ─────────────────────────────────────────────
  type IocType = 'url' | 'ip' | 'domain'
  const [markTarget, setMarkTarget] = useState<{ type: IocType; value: string } | null>(null)
  const [markReason, setMarkReason] = useState('')

  const markMutation = useMutation({
    mutationFn: ({ ioc_type, value, reason, action }: {
      ioc_type: IocType; value: string; reason: string; action: 'add' | 'remove'
    }) => emailApi.markIoc(Number(id), ioc_type, value, reason, action),
    onSuccess: (updated) => {
      queryClient.setQueryData(['analysis', id], updated)
      setMarkTarget(null)
      setMarkReason('')
    },
  })

  const isMarked = (type: IocType, value: string): ManualIoc | undefined => {
    const key = (type + 's') as 'urls' | 'ips' | 'domains'
    return data?.manual_iocs?.[key]?.find(e => e.value === value)
  }

  const handleMark = (type: IocType, value: string) => {
    const existing = isMarked(type, value)
    if (existing) {
      markMutation.mutate({ ioc_type: type, value, reason: '', action: 'remove' })
    } else {
      setMarkTarget({ type, value })
      setMarkReason('')
    }
  }

  const confirmMark = () => {
    if (!markTarget) return
    markMutation.mutate({ ioc_type: markTarget.type, value: markTarget.value, reason: markReason, action: 'add' })
  }

  if (isLoading || !data)
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-accent-cyan" />
      </div>
    )

  const isPending = data.status === AnalysisStatus.PENDING || data.status === AnalysisStatus.PROCESSING
  const isFailed  = data.status === AnalysisStatus.FAILED

  const phScore = data.phishing_indicators?.score ?? 0
  const mlScore = data.malware_indicators?.score ?? 0
  const spScore = data.spam_indicators?.score ?? 0
  const rwScore = data.malware_indicators?.ransomware_score ?? 0

  const subjectAnalysis   = data.phishing_indicators?.subject_analysis
  const senderAnalysis    = data.phishing_indicators?.sender_analysis
  const signatureAnalysis = data.phishing_indicators?.signature_analysis
  const bodyAnalysis      = data.phishing_indicators?.body_analysis
  const headerFindings    = data.phishing_indicators?.header_findings ?? []
  const typoFindings      = data.phishing_indicators?.typosquatting_findings ?? []
  const headerAnalysis    = data.header_analysis

  const urlScreenshots  = data.url_screenshots ?? {}
  const hasScreenshots  = Object.keys(urlScreenshots).length > 0

  // ── Factores explicativos por puntuación ──────────────────────────────
  const rwFindings: string[] = data.phishing_indicators?.ransomware_findings ?? []
  const isNewsletter: boolean = data.phishing_indicators?.is_newsletter ?? false

  const phishingFactors: string[] = [
    ...(subjectAnalysis?.findings ?? []),
    ...(senderAnalysis?.findings ?? []),
    ...(signatureAnalysis?.findings ?? []),
    ...(bodyAnalysis?.findings ?? []),
    ...headerFindings,
    ...(typoFindings.length > 0 ? [`Dominios sospechosos: ${typoFindings.slice(0, 3).join(', ')}`] : []),
    ...(isNewsletter ? ['Boletín de seguridad detectado (descuento del 65 % aplicado)'] : []),
    ...((data.spf_result === 'fail' || data.dkim_result === 'fail') ? ['Autenticación SPF/DKIM fallida'] : []),
  ]
  // Si no hay factores específicos pero hay puntuación, mostrar desglose parcial
  if (phishingFactors.length === 0 && phScore > 0) {
    const parts: string[] = []
    if ((subjectAnalysis?.score ?? 0) > 0) parts.push(`Asunto (+${subjectAnalysis!.score} pts)`)
    if ((senderAnalysis?.score ?? 0) > 0)   parts.push(`Remitente (+${senderAnalysis!.score} pts)`)
    if ((signatureAnalysis?.score ?? 0) > 0) parts.push(`Firma (+${signatureAnalysis!.score} pts)`)
    if (parts.length > 0) phishingFactors.push(`Contribuciones al score: ${parts.join(', ')}`)
    else phishingFactors.push('Score bajo — sin indicadores de phishing significativos')
  }

  const suspiciousAtts = (data.attachments_info ?? []).filter(
    (a: any) => a.is_suspicious || a.virustotal?.is_malicious || a.otx?.is_known_threat
  )
  const maliciousUrls = Object.entries(data.domain_reputation ?? {})
    .filter(([, v]: any) => v.is_malicious)
    .map(([k]: any) => k as string)
  const malwareFactors: string[] = [
    ...(suspiciousAtts.length > 0
      ? [`Adjuntos sospechosos: ${suspiciousAtts.map((a: any) => a.filename).slice(0, 3).join(', ')}`]
      : []),
    ...(rwFindings.length > 0
      ? [isNewsletter
          ? `Términos ransomware informativos en boletín: ${rwFindings.slice(0, 4).join(', ')}`
          : `Palabras clave ransomware: ${rwFindings.slice(0, 4).join(', ')}`]
      : []),
    ...(maliciousUrls.length > 0 ? [`URLs maliciosas: ${maliciousUrls.slice(0, 2).join(', ')}`] : []),
    ...(isNewsletter ? ['Boletín de seguridad (descuento del 60 % aplicado)'] : []),
  ]

  const ransomwareFactors: string[] = rwFindings.length > 0
    ? [`Términos detectados: ${rwFindings.slice(0, 5).join(', ')}`]
    : rwScore > 0
      ? ['Score bajo — sin palabras clave de ransomware directas']
      : []

  const spamRawFindings: string[] = data.spam_indicators?.spam_findings ?? []
  const spamFactors: string[] = [
    ...(spamRawFindings.length > 0 ? [`Palabras clave: ${spamRawFindings.slice(0, 4).join(', ')}`] : []),
    ...((data.urls?.length ?? 0) > 5 ? [`Exceso de enlaces (${data.urls?.length})`] : []),
  ]
  if (spamFactors.length === 0 && spScore > 0) {
    spamFactors.push('Patrones de correo no solicitado detectados')
  }

  const subtypeStyle = data.threat_subtype
    ? (SUBTYPE_STYLES[data.threat_subtype] ?? { bg: 'bg-surface-secondary', text: 'text-ink-secondary', border: 'border-surface-border', desc: '' })
    : null

  // Badge counts per tab
  const criticalCount   = (data.threat_evidence ?? []).filter(e => e.severity === 'critical').length
  const headerIssues    = headerFindings.length + typoFindings.length
  const networkCount    = (data.source_ips?.length ?? 0) + (data.urls?.length ?? 0)
  const attachmentCount = data.attachment_count ?? 0

  const TABS: { key: AnalysisTab; label: string; badge?: number }[] = [
    { key: 'RESUMEN',   label: 'Resumen',   badge: criticalCount || undefined },
    { key: 'CABECERAS', label: 'Cabeceras', badge: headerIssues || undefined },
    { key: 'RED',       label: 'Red',       badge: networkCount || undefined },
    { key: 'ADJUNTOS',  label: 'Adjuntos',  badge: attachmentCount || undefined },
    ...(canViewBody ? [{ key: 'CUERPO' as AnalysisTab, label: 'Cuerpo' }] : []),
  ]

  // Threat type → accent color for header bar
  const threatAccent: Record<string, string> = {
    malware:   'from-accent-red/60 to-transparent',
    phishing:  'from-accent-orange/60 to-transparent',
    spam:      'from-accent-yellow/60 to-transparent',
    marketing: 'from-accent-blue/60 to-transparent',
    clean:     'from-accent-green/60 to-transparent',
    unknown:   'from-surface-border to-transparent',
  }
  const headerBarGradient = threatAccent[data.threat_type] ?? threatAccent.unknown

  return (
    <div ref={contentRef} className="max-w-5xl mx-auto">
      {/* ── TOP BAR ──────────────────────────────────────────────────── */}
      <div className="flex items-center justify-between mb-4 flex-wrap gap-3">
        <Link to="/analyses" className="flex items-center gap-1.5 text-ink-secondary hover:text-ink-primary text-sm transition-colors">
          <ArrowLeft size={14} /> Historial
        </Link>
        {data.status === 'completed' && (
          <div className="flex items-center gap-2">
            <button
              onClick={exportPDF}
              disabled={exporting}
              className="flex items-center gap-2 bg-surface-secondary border border-surface-border hover:bg-surface-border disabled:opacity-60 disabled:cursor-not-allowed text-ink-secondary hover:text-ink-primary text-xs font-bold px-3 py-2 rounded-lg transition tracking-wider"
            >
              {exporting
                ? <><Loader2 size={13} className="animate-spin" /> Generando…</>
                : <><Download size={13} /> PDF</>}
            </button>
            <button
              onClick={async () => {
                if (exportingReport) return
                setExportingReport(true)
                setReportElapsed(0)
                const interval = setInterval(() => setReportElapsed(s => s + 1), 1000)
                try {
                  await emailApi.downloadReport(Number(id))
                } catch (err: unknown) {
                  const e = err as { response?: { data?: Blob }; code?: string }
                  if (e?.code === 'ECONNABORTED') {
                    alert('La generación tardó demasiado. El servidor sigue procesando — inténtalo en unos segundos.')
                  } else if (e?.response?.data) {
                    // El error puede venir como Blob (responseType: blob)
                    try {
                      const text = await (e.response.data as Blob).text()
                      const parsed = JSON.parse(text)
                      alert(`Error: ${parsed.detail || 'No se pudo generar el reporte.'}`)
                    } catch {
                      alert('No se pudo generar el reporte. Inténtalo de nuevo.')
                    }
                  } else {
                    alert('No se pudo generar el reporte. Inténtalo de nuevo.')
                  }
                } finally {
                  clearInterval(interval)
                  setExportingReport(false)
                  setReportElapsed(0)
                }
              }}
              disabled={exportingReport}
              className="flex items-center gap-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-60 disabled:cursor-not-allowed text-white text-xs font-bold px-3 py-2 rounded-lg transition tracking-wider"
            >
              {exportingReport
                ? <><Loader2 size={13} className="animate-spin" /> Generando… {reportElapsed > 0 ? `(${reportElapsed}s)` : ''}</>
                : <><FileText size={13} /> Reporte SONDA</>}
            </button>

            {/* Overlay de carga del reporte PDF */}
            {exportingReport && (
              <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm" onClick={() => setExportingReport(false)}>
                <div className="bg-surface-panel border border-surface-border rounded-2xl p-8 flex flex-col items-center gap-4 max-w-sm mx-4 shadow-2xl" onClick={e => e.stopPropagation()}>
                  <div className="w-full flex justify-end -mt-2 -mr-2">
                    <button onClick={() => setExportingReport(false)} className="text-ink-muted hover:text-ink-primary p-1 rounded transition-colors" title="Cerrar">
                      <XIcon size={16} />
                    </button>
                  </div>
                  <Loader2 size={36} className="animate-spin text-accent-cyan" />
                  <div className="text-center">
                    <p className="font-bold text-ink-primary mb-1">Generando reporte PDF…</p>
                    <p className="text-xs text-ink-muted leading-relaxed">
                      LibreOffice está procesando la plantilla SONDA.<br />
                      Esto puede tardar entre 20 y 60 segundos.
                    </p>
                  </div>
                  <div className="flex items-center gap-2 text-sm text-ink-secondary">
                    <span className="font-mono text-accent-cyan font-bold">{reportElapsed}s</span>
                    <span className="text-ink-muted">transcurridos</span>
                  </div>
                  <div className="w-full bg-surface-secondary rounded-full h-1.5 overflow-hidden">
                    <div
                      className="h-full bg-accent-cyan rounded-full transition-all duration-1000"
                      style={{ width: `${Math.min((reportElapsed / 60) * 100, 95)}%` }}
                    />
                  </div>
                  <p className="text-xs text-ink-muted/60">Haz clic fuera o en ✕ para cerrar este aviso</p>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Banner modo informe PDF */}
      {pdfMode && !exporting && (
        <div className="flex items-center justify-between gap-3 mb-4 px-4 py-2.5 bg-accent-blue/10 border border-accent-blue/30 rounded-lg text-xs text-accent-blue">
          <span className="font-bold tracking-wider">MODO INFORME — todas las secciones visibles para el PDF</span>
          <div className="flex items-center gap-2">
            <button
              onClick={exportPDF}
              className="flex items-center gap-1.5 bg-accent-blue/20 hover:bg-accent-blue/30 border border-accent-blue/40 px-3 py-1.5 rounded font-bold tracking-wider transition-colors"
            >
              <Download size={12} /> GENERAR PDF
            </button>
            <button
              onClick={() => setPdfMode(false)}
              className="text-ink-muted hover:text-ink-primary px-2 py-1.5 rounded transition-colors"
              title="Salir del modo informe"
            >
              ✕
            </button>
          </div>
        </div>
      )}

      {/* Processing */}
      {isPending && (
        <div className="bg-accent-cyan/5 border border-accent-cyan/20 rounded-xl p-6 mb-4">
          <div className="flex items-center gap-3 mb-4">
            <div className="animate-spin rounded-full h-7 w-7 border-b-2 border-accent-cyan" />
            <div>
              <p className="font-bold text-accent-cyan tracking-wide">Analizando correo...</p>
              <p className="text-xs text-ink-secondary mt-0.5">
                Consultando VirusTotal, Shodan, OTX, URLScan.io y otros servicios...
              </p>
            </div>
          </div>
          <AnalysisTimeline analysisId={Number(id)} status={data.status} />
        </div>
      )}

      {isFailed && (
        <div className="bg-accent-red/10 border border-accent-red/30 rounded-xl p-4 mb-4">
          <p className="font-bold text-accent-red text-sm">Error en el análisis</p>
          {data.verdict_reason && <p className="text-xs text-accent-red/80 mt-1">{data.verdict_reason}</p>}
        </div>
      )}

      {!isPending && (
        <>
          {/* ── HEADER CARD ──────────────────────────────────────────── */}
          <div className="bg-surface-panel border border-surface-border rounded-xl mb-4 overflow-hidden">
            {/* Threat color gradient top bar */}
            <div className={`h-0.5 w-full bg-gradient-to-r ${headerBarGradient}`} />

            <div className="p-5">
              <div className="flex items-start gap-6 flex-wrap">

                {/* Gauge */}
                {data.threat_score != null && (
                  <div className="flex-shrink-0 flex flex-col items-center gap-2">
                    <ThreatGauge score={data.threat_score} threatType={data.threat_type} size={110} />
                    <ThreatBadge type={data.threat_type} />
                    <StatusBadge status={data.status} />
                  </div>
                )}

                {/* Tabla de metadatos */}
                <div className="flex-1 min-w-0">
                  <table className="w-full text-xs border-collapse">
                    <tbody>
                      {[
                        { label: 'Asunto',       val: data.subject || 'Sin asunto',   mono: false, bold: true },
                        { label: 'Remitente',    val: data.sender || '—',             mono: true,  bold: false },
                        { label: 'Destinatario', val: data.recipient || '—',          mono: true,  bold: false },
                        { label: 'Archivo',      val: data.filename || '—',           mono: false, bold: false },
                        { label: 'SHA256',       val: data.file_hash ? data.file_hash.slice(0, 32) + '…' : '—', mono: true, bold: false },
                        { label: 'Fecha',        val: new Date(data.created_at).toLocaleString('es'), mono: false, bold: false },
                        ...(data.processing_time
                          ? [{ label: 'Tiempo análisis', val: `${data.processing_time.toFixed(2)} s`, mono: false, bold: false }]
                          : []),
                      ].map(({ label, val, mono, bold }) => (
                        <tr key={label} className="border-b border-surface-border/50 last:border-0">
                          <td className="py-1.5 pr-4 text-ink-muted font-semibold whitespace-nowrap w-32 align-top">
                            {label}
                          </td>
                          <td className={`py-1.5 text-ink-primary break-all ${mono ? 'font-mono' : ''} ${bold ? 'font-bold text-sm' : ''}`}>
                            {val}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Subtype */}
              {data.threat_subtype && subtypeStyle && (
                <div className={`mt-4 rounded-lg px-4 py-2.5 border flex items-center gap-2 ${subtypeStyle.bg} ${subtypeStyle.border}`}>
                  <Tag size={12} className={subtypeStyle.text} />
                  <span className={`text-xs font-bold tracking-wider ${subtypeStyle.text}`}>{data.threat_subtype}</span>
                  {subtypeStyle.desc && (
                    <span className={`text-xs ${subtypeStyle.text} opacity-60 ml-1`}>— {subtypeStyle.desc}</span>
                  )}
                </div>
              )}

              {/* Verdict */}
              {data.verdict_reason && !isFailed && (() => {
                // Formato: "Label. Score: X/100. factor1; factor2; factor3."
                const raw = data.verdict_reason.replace(/\.$/, '')
                const firstDot = raw.indexOf('. ')
                const label = firstDot !== -1 ? raw.slice(0, firstDot) : raw
                const rest = firstDot !== -1 ? raw.slice(firstDot + 2) : ''
                const secondDot = rest.indexOf('. ')
                const scoreStr = secondDot !== -1 ? rest.slice(0, secondDot) : rest
                const factorsRaw = secondDot !== -1 ? rest.slice(secondDot + 2) : ''
                const factors = factorsRaw ? factorsRaw.split('; ').filter(Boolean) : []
                return (
                  <div className="mt-3 bg-surface-secondary rounded-lg overflow-hidden border border-surface-border/50">
                    {/* Fila de cabecera */}
                    <div className="flex items-center gap-3 px-4 py-2.5 border-b border-surface-border/50 bg-surface-panel">
                      <span className="text-xs font-bold text-ink-muted tracking-widest">VEREDICTO</span>
                      <span className="text-xs font-bold text-ink-primary">{label}</span>
                      {scoreStr && (
                        <span className="ml-auto text-xs font-mono font-bold text-accent-cyan">{scoreStr}</span>
                      )}
                    </div>
                    {/* Factores como tabla */}
                    {factors.length > 0 && (
                      <table className="w-full text-xs border-collapse">
                        <tbody>
                          {factors.map((f, i) => {
                            const colon = f.indexOf(': ')
                            const fLabel = colon !== -1 ? f.slice(0, colon) : `Indicador ${i + 1}`
                            const fVal   = colon !== -1 ? f.slice(colon + 2) : f
                            return (
                              <tr key={i} className="border-b border-surface-border/30 last:border-0">
                                <td className="py-1.5 px-4 text-ink-muted font-semibold whitespace-nowrap w-40 align-top">
                                  {fLabel}
                                </td>
                                <td className="py-1.5 px-4 text-ink-secondary">
                                  {fVal}
                                </td>
                              </tr>
                            )
                          })}
                        </tbody>
                      </table>
                    )}
                  </div>
                )
              })()}
            </div>
          </div>

          {/* ── TABS ─────────────────────────────────────────────────── */}
          <div data-tab-bar className="flex gap-0 border-b border-surface-border mb-4 overflow-x-auto">
            {TABS.map(tab => (
              <button
                key={tab.key}
                onClick={() => setActiveTab(tab.key)}
                className={`relative flex items-center gap-1.5 px-4 py-2.5 text-xs font-bold tracking-widest whitespace-nowrap transition-colors ${
                  activeTab === tab.key
                    ? 'text-accent-cyan border-b-2 border-accent-cyan -mb-px'
                    : 'text-ink-muted hover:text-ink-secondary border-b-2 border-transparent -mb-px'
                }`}
              >
                {tab.label.toUpperCase()}
                {tab.badge !== undefined && tab.badge > 0 && (
                  <span className={`px-1.5 py-0.5 rounded text-xs font-bold leading-none ${
                    activeTab === tab.key
                      ? 'bg-accent-cyan/20 text-accent-cyan'
                      : 'bg-surface-secondary text-ink-muted'
                  }`}>
                    {tab.badge}
                  </span>
                )}
              </button>
            ))}
          </div>

          {/* ── TAB: RESUMEN ─────────────────────────────────────────── */}
          {(activeTab === 'RESUMEN' || pdfMode) && (
            <>
              <ThreatEvidencePanel evidence={data.threat_evidence} />
              {data.threat_evidence && data.threat_evidence.length > 0 && (
                <div className="mb-4">
                  <MitreTags evidence={data.threat_evidence} />
                </div>
              )}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-4">
                <SectionCard title="Puntuaciones de riesgo" icon={Shield}>
                  <Score label="Phishing" score={phScore} color="bg-accent-orange"
                    sublabel="Indicadores de robo de credenciales o identidad"
                    factors={phishingFactors} />
                  <Score label="Malware / Ejecutable" score={mlScore} color="bg-accent-red"
                    sublabel="Archivos o enlaces que distribuyen software malicioso"
                    factors={malwareFactors} />
                  <Score label="Ransomware" score={rwScore} color="bg-surface-border"
                    sublabel="Indicadores de extorsión o cifrado de archivos"
                    factors={ransomwareFactors} />
                  <Score label="Spam" score={spScore} color="bg-accent-yellow"
                    sublabel="Correo no solicitado o publicitario"
                    factors={spamFactors} />
                </SectionCard>
                <SectionCard title="Autenticación del correo" icon={Shield}>
                  <AuthBadge label="SPF" value={data.spf_result}
                    description="Verifica que el servidor envió el correo en nombre del dominio" />
                  <AuthBadge label="DKIM" value={data.dkim_result}
                    description="Firma criptográfica que garantiza integridad del mensaje" />
                  <AuthBadge label="DMARC" value={data.dmarc_result}
                    description="Política de alineación entre SPF, DKIM y el dominio From" />
                  {(data.spf_result === 'fail' || data.dkim_result === 'fail') && (
                    <p className="text-xs text-accent-red mt-2 flex items-center gap-1">
                      <XCircle size={11} /> El correo no superó la validación — el origen declarado puede ser falso
                    </p>
                  )}
                </SectionCard>
              </div>
              {data.recommendations && data.recommendations.length > 0 && (
                <SectionCard title="Acciones recomendadas" icon={BookOpen} badge={
                  <span className="ml-2 text-xs bg-accent-cyan/15 text-accent-cyan border border-accent-cyan/30 px-2 py-0.5 rounded font-bold">
                    {data.recommendations.length}
                  </span>
                }>
                  <div className="space-y-2">
                    {data.recommendations.map((rec, i) => {
                      const isCritical = rec.toLowerCase().includes('alerta') || rec.toLowerCase().includes('crítica') || rec.toLowerCase().includes('crítico')
                      return (
                        <div
                          key={i}
                          className={`flex items-start gap-2.5 p-3 rounded-lg border text-xs ${
                            isCritical
                              ? 'bg-accent-red/10 border-accent-red/30 text-accent-red'
                              : 'bg-accent-cyan/5 border-accent-cyan/20 text-accent-cyan'
                          }`}
                        >
                          <span className={`mt-0.5 flex-shrink-0 font-bold text-xs w-4 h-4 flex items-center justify-center rounded-full ${
                            isCritical ? 'bg-accent-red text-white' : 'bg-accent-cyan text-surface-bg'
                          }`}>
                            {i + 1}
                          </span>
                          {rec}
                        </div>
                      )
                    })}
                  </div>
                </SectionCard>
              )}
              <SectionCard title="Pasos del análisis" icon={Shield} defaultOpen={false}>
                <AnalysisTimeline analysisId={Number(id)} status={data.status} staticMode={true} />
              </SectionCard>
            </>
          )}

          {/* ── TAB: CABECERAS ───────────────────────────────────────── */}
          {(activeTab === 'CABECERAS' || pdfMode) && (
            <>
              {(headerFindings.length > 0 || typoFindings.length > 0 || headerAnalysis?.reply_to_mismatch) && (
                <SectionCard title="Anomalías en headers" icon={Mail} badge={
                  headerIssues > 0
                    ? <span className="ml-2 text-xs bg-accent-red/15 text-accent-red border border-accent-red/30 px-2 py-0.5 rounded font-bold">{headerIssues}</span>
                    : null
                }>
                  {headerAnalysis && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mb-3">
                      {headerAnalysis.reply_to && (
                        <div className={`rounded-lg p-3 text-xs ${headerAnalysis.reply_to_mismatch ? 'bg-accent-red/10 border border-accent-red/30' : 'bg-surface-secondary'}`}>
                          <p className="font-bold text-ink-muted mb-0.5 tracking-wider" style={{ fontSize: '10px' }}>REPLY-TO</p>
                          <p className={`font-mono break-all ${headerAnalysis.reply_to_mismatch ? 'text-accent-red font-bold' : 'text-ink-secondary'}`}>
                            {headerAnalysis.reply_to}
                          </p>
                          {headerAnalysis.reply_to_mismatch && (
                            <p className="text-accent-red mt-0.5 font-bold text-xs">No coincide con el remitente</p>
                          )}
                        </div>
                      )}
                      {headerAnalysis.return_path && (
                        <div className={`rounded-lg p-3 text-xs ${headerAnalysis.return_path_mismatch ? 'bg-accent-orange/10 border border-accent-orange/30' : 'bg-surface-secondary'}`}>
                          <p className="font-bold text-ink-muted mb-0.5 tracking-wider" style={{ fontSize: '10px' }}>RETURN-PATH</p>
                          <p className={`font-mono break-all ${headerAnalysis.return_path_mismatch ? 'text-accent-orange font-bold' : 'text-ink-secondary'}`}>
                            {headerAnalysis.return_path}
                          </p>
                          {headerAnalysis.return_path_mismatch && (
                            <p className="text-accent-orange mt-0.5 font-bold text-xs">No coincide con el remitente</p>
                          )}
                        </div>
                      )}
                      {headerAnalysis.x_mailer && (
                        <div className={`rounded-lg p-3 text-xs ${headerAnalysis.x_mailer_suspicious ? 'bg-accent-yellow/10 border border-accent-yellow/30' : 'bg-surface-secondary'}`}>
                          <p className="font-bold text-ink-muted mb-0.5 tracking-wider" style={{ fontSize: '10px' }}>X-MAILER</p>
                          <p className={`font-mono ${headerAnalysis.x_mailer_suspicious ? 'text-accent-yellow font-bold' : 'text-ink-secondary'}`}>
                            {headerAnalysis.x_mailer}
                          </p>
                        </div>
                      )}
                      {headerAnalysis.x_originating_ip && (
                        <div className="rounded-lg p-3 text-xs bg-surface-secondary">
                          <p className="font-bold text-ink-muted mb-0.5 tracking-wider" style={{ fontSize: '10px' }}>X-ORIGINATING-IP</p>
                          <p className="font-mono text-ink-secondary">{headerAnalysis.x_originating_ip}</p>
                        </div>
                      )}
                    </div>
                  )}
                  {headerFindings.length > 0 && <FindingsList findings={headerFindings} severity="danger" />}
                  {typoFindings.length > 0 && (
                    <div className="mt-2">
                      <p className="text-xs font-bold text-accent-red mb-1 tracking-wider">TYPOSQUATTING — dominios similares a marcas conocidas</p>
                      <FindingsList findings={typoFindings} severity="danger" />
                    </div>
                  )}
                </SectionCard>
              )}

              {data.spelling_analysis?.available && (
                <SpellingPanel spelling={data.spelling_analysis} />
              )}

              {(senderAnalysis || subjectAnalysis) && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4 items-start">
                  {senderAnalysis && (
                    <SectionCard title="Análisis del Remitente" icon={Mail}>
                      <div className="grid grid-cols-1 gap-2 mb-3">
                        {[
                          { label: 'NOMBRE DISPLAY', val: senderAnalysis.display_name },
                          { label: 'EMAIL',          val: senderAnalysis.email },
                          { label: 'DOMINIO',        val: senderAnalysis.domain },
                        ].map(({ label, val }) => (
                          <div key={label} className="bg-surface-secondary rounded-lg p-2.5">
                            <p className="text-ink-muted font-bold mb-0.5 tracking-widest" style={{ fontSize: '10px' }}>{label}</p>
                            <p className="text-xs font-mono text-ink-primary break-all">{val || '—'}</p>
                          </div>
                        ))}
                      </div>
                      {senderAnalysis.is_suspicious
                        ? <FindingsList findings={senderAnalysis.findings} severity="warning" />
                        : <p className="text-xs text-accent-green flex items-center gap-1"><CheckCircle size={12} /> Remitente sin indicadores sospechosos</p>
                      }
                    </SectionCard>
                  )}
                  {subjectAnalysis && (
                    <SectionCard title="Análisis del Asunto" icon={Mail}>
                      <div className="flex items-center gap-3 mb-3">
                        <div className={`px-2.5 py-1 rounded text-xs font-bold tracking-wider ${subjectAnalysis.is_suspicious ? 'bg-accent-yellow/15 text-accent-yellow border border-accent-yellow/30' : 'bg-accent-green/15 text-accent-green border border-accent-green/30'}`}>
                          {subjectAnalysis.score}/50
                        </div>
                        {subjectAnalysis.is_suspicious
                          ? <span className="text-xs text-accent-yellow font-medium">Indicadores sospechosos</span>
                          : <span className="text-xs text-accent-green">Sin anomalías</span>
                        }
                      </div>
                      {subjectAnalysis.findings.length > 0 && (
                        <FindingsList findings={subjectAnalysis.findings} severity="warning" />
                      )}
                    </SectionCard>
                  )}
                </div>
              )}

              {((bodyAnalysis && bodyAnalysis.findings.length > 0) || signatureAnalysis) && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4 items-start">
                  {bodyAnalysis && bodyAnalysis.findings.length > 0 && (
                    <SectionCard title="Análisis del Cuerpo" icon={FileText}>
                      <FindingsList findings={bodyAnalysis.findings} severity="warning" />
                    </SectionCard>
                  )}
                  {signatureAnalysis && (
                    <SectionCard title="Análisis de Firma" icon={FileText} defaultOpen={false}>
                      <div className="flex items-center gap-3 mb-3">
                        {signatureAnalysis.has_signature
                          ? <span className="text-xs bg-accent-green/15 text-accent-green border border-accent-green/30 px-2 py-1 rounded font-bold flex items-center gap-1"><CheckCircle size={11} /> Firma detectada</span>
                          : <span className="text-xs bg-accent-yellow/15 text-accent-yellow border border-accent-yellow/30 px-2 py-1 rounded font-bold flex items-center gap-1"><AlertTriangle size={11} /> Sin firma</span>
                        }
                      </div>
                      {signatureAnalysis.signature_text && (
                        <div className="bg-surface-secondary rounded-lg p-3 mb-3">
                          <p className="text-xs text-ink-muted font-bold mb-1 tracking-wider" style={{ fontSize: '10px' }}>TEXTO DE FIRMA</p>
                          <pre className="text-xs text-ink-secondary whitespace-pre-wrap font-mono">{signatureAnalysis.signature_text}</pre>
                        </div>
                      )}
                      {signatureAnalysis.findings.length > 0 && (
                        <FindingsList findings={signatureAnalysis.findings} severity="info" />
                      )}
                    </SectionCard>
                  )}
                </div>
              )}

              {!headerFindings.length && !typoFindings.length && !senderAnalysis && !subjectAnalysis && !bodyAnalysis && !signatureAnalysis && (
                <div className="bg-surface-panel border border-surface-border rounded-xl p-10 text-center text-ink-muted">
                  <p className="text-sm">Sin análisis de cabeceras disponible</p>
                </div>
              )}
            </>
          )}

          {/* ── TAB: RED ─────────────────────────────────────────────── */}
          {(activeTab === 'RED' || pdfMode) && (
            <>
              {data.source_ips && data.source_ips.length > 0 && (
                <OriginMap sourceIps={data.source_ips} ipReputation={data.ip_reputation} />
              )}
              {data.source_ips && data.source_ips.length > 0 && (
                <SectionCard title={`IPs Detectadas (${data.source_ips.length})`} icon={Wifi}>
                  {data.source_ips.map((ip) => {
                    const rep = data.ip_reputation?.[ip]
                    const shodan = rep?.shodan
                    const otx = rep?.otx
                    const isBad = rep?.is_malicious || otx?.is_known_threat
                    return (
                      <div
                        key={ip}
                        className={`p-4 rounded-xl mb-3 border-l-2 ${isBad ? 'border-l-accent-red bg-accent-red/5 border border-accent-red/20' : rep?.is_proxy ? 'border-l-accent-orange bg-accent-orange/5 border border-accent-orange/20' : 'border-l-surface-border bg-surface-secondary border border-surface-border'}`}
                      >
                        <div className="flex justify-between items-start flex-wrap gap-2">
                          <span className="font-mono font-bold text-ink-primary">{ip}</span>
                          <div className="flex gap-1.5 flex-wrap items-center">
                            {rep?.is_malicious && <span className="text-xs bg-accent-red/15 text-accent-red border border-accent-red/40 px-2 py-0.5 rounded font-bold tracking-wider">MALICIOSA</span>}
                            {otx?.is_known_threat && <span className="text-xs bg-accent-purple/15 text-accent-purple border border-accent-purple/40 px-2 py-0.5 rounded font-bold tracking-wider">OTX</span>}
                            {rep?.is_tor && <span className="text-xs bg-surface-secondary text-ink-secondary border border-surface-border px-2 py-0.5 rounded font-bold tracking-wider">TOR</span>}
                            {rep?.is_vpn && <span className="text-xs bg-accent-yellow/15 text-accent-yellow border border-accent-yellow/40 px-2 py-0.5 rounded font-bold tracking-wider">VPN</span>}
                            {rep?.is_proxy && <span className="text-xs bg-accent-orange/15 text-accent-orange border border-accent-orange/40 px-2 py-0.5 rounded font-bold tracking-wider">PROXY</span>}
                            {rep?.is_hosting && <span className="text-xs bg-accent-blue/15 text-accent-blue border border-accent-blue/40 px-2 py-0.5 rounded font-bold tracking-wider">HOSTING</span>}
                            {isMarked('ip', ip) && (
                              <span className="text-xs bg-accent-red/20 text-accent-red border border-accent-red/50 px-2 py-0.5 rounded font-bold tracking-wider flex items-center gap-1">
                                <Flag size={9} fill="currentColor" /> IOC MANUAL
                              </span>
                            )}
                            <button
                              onClick={() => handleMark('ip', ip)}
                              title={isMarked('ip', ip) ? 'Quitar marca de IOC' : 'Marcar como IOC malicioso'}
                              className={`p-1 rounded transition-colors ${isMarked('ip', ip) ? 'text-accent-red hover:bg-accent-red/20' : 'text-ink-muted hover:text-accent-red hover:bg-accent-red/10'}`}
                            >
                              <Flag size={13} fill={isMarked('ip', ip) ? 'currentColor' : 'none'} />
                            </button>
                          </div>
                        </div>
                        {/* Formulario inline de razón para marcar esta IP */}
                        {markTarget?.type === 'ip' && markTarget.value === ip && (
                          <div className="mt-2 flex items-center gap-2 flex-wrap">
                            <input
                              autoFocus
                              type="text"
                              value={markReason}
                              onChange={e => setMarkReason(e.target.value)}
                              onKeyDown={e => { if (e.key === 'Enter') confirmMark(); if (e.key === 'Escape') setMarkTarget(null) }}
                              placeholder="Razón (OSINT, fuente, campaña...)"
                              className="flex-1 min-w-0 text-xs bg-surface-secondary border border-accent-red/40 rounded px-2 py-1 text-ink-primary placeholder:text-ink-muted focus:outline-none focus:border-accent-red"
                            />
                            <button onClick={confirmMark} disabled={markMutation.isPending} className="text-xs bg-accent-red text-white px-3 py-1 rounded hover:bg-accent-red/80 font-bold disabled:opacity-50">
                              {markMutation.isPending ? '...' : 'Confirmar'}
                            </button>
                            <button onClick={() => setMarkTarget(null)} className="text-xs text-ink-muted hover:text-ink-primary p-1"><XIcon size={13} /></button>
                          </div>
                        )}
                        <div className="text-xs text-ink-secondary mt-2 grid grid-cols-2 sm:grid-cols-4 gap-1.5">
                          <span><strong>Abuso:</strong> <span className={rep?.abuse_score && rep.abuse_score > 50 ? 'text-accent-red font-bold' : ''}>{rep?.abuse_score ?? 0}%</span></span>
                          {rep?.country && <span><strong>País:</strong> {rep.country}</span>}
                          {rep?.city && <span><strong>Ciudad:</strong> {rep.city}</span>}
                          {rep?.isp && <span className="col-span-2 truncate"><strong>ISP:</strong> {rep.isp}</span>}
                        </div>
                        {otx?.is_known_threat && (
                          <div className="mt-2 text-xs text-accent-purple bg-accent-purple/10 border border-accent-purple/20 rounded p-2">
                            <strong>OTX:</strong> {otx.pulse_count} pulso(s) — {otx.threat_names?.join(', ')}
                          </div>
                        )}
                        {shodan && !shodan.error && (
                          <div className="mt-2 pt-2 border-t border-surface-border">
                            <p className="text-xs font-bold text-accent-cyan mb-1 flex items-center gap-1 tracking-wider">
                              <Search size={10} /> SHODAN
                            </p>
                            <div className="text-xs text-ink-secondary grid grid-cols-2 gap-1">
                              {shodan.org && <span><strong>Org:</strong> {shodan.org}</span>}
                              {shodan.os && <span><strong>OS:</strong> {shodan.os}</span>}
                              {shodan.ports && shodan.ports.length > 0 && (
                                <span className="col-span-2">
                                  <strong>Puertos:</strong> {shodan.ports.slice(0, 10).join(', ')}
                                  {shodan.ports.length > 10 && ` +${shodan.ports.length - 10} más`}
                                </span>
                              )}
                              {shodan.vulns && shodan.vulns.length > 0 && (
                                <span className="col-span-2 text-accent-red">
                                  <strong>CVEs:</strong> {shodan.vulns.slice(0, 5).join(', ')}
                                </span>
                              )}
                            </div>
                          </div>
                        )}
                      </div>
                    )
                  })}
                </SectionCard>
              )}

              {data.urls && data.urls.length > 0 && (() => {
                // Pre-compute verdict for each URL to build summary counts
                const urlVerdicts = data.urls.map(url => ({
                  url,
                  screenshot: urlScreenshots[url],
                  vtUrl: data.domain_reputation?.[url],
                  manualIoc: isMarked('url', url),
                  verdict: getUrlVerdict(
                    urlScreenshots[url],
                    data.domain_reputation?.[url],
                    !!isMarked('url', url),
                  ),
                }))
                // Sort: malicious → suspicious → unscanned → clean
                const SORT_ORDER: Record<UrlVerdict, number> = { malicious: 0, suspicious: 1, unscanned: 2, clean: 3 }
                const sorted = [...urlVerdicts].sort((a, b) => SORT_ORDER[a.verdict] - SORT_ORDER[b.verdict])
                const counts = {
                  malicious: urlVerdicts.filter(u => u.verdict === 'malicious').length,
                  suspicious: urlVerdicts.filter(u => u.verdict === 'suspicious').length,
                  clean: urlVerdicts.filter(u => u.verdict === 'clean').length,
                  unscanned: urlVerdicts.filter(u => u.verdict === 'unscanned').length,
                }
                return (
                <SectionCard
                  title={`URLs Detectadas (${data.urls.length})`}
                  icon={Globe}
                  badge={
                    <div className="flex gap-1.5 ml-2 flex-wrap">
                      {counts.malicious > 0 && <span className="text-xs bg-accent-red/15 text-accent-red border border-accent-red/30 px-2 py-0.5 rounded font-bold">{counts.malicious} maliciosa{counts.malicious !== 1 ? 's' : ''}</span>}
                      {counts.suspicious > 0 && <span className="text-xs bg-accent-orange/15 text-accent-orange border border-accent-orange/30 px-2 py-0.5 rounded font-bold">{counts.suspicious} sospechosa{counts.suspicious !== 1 ? 's' : ''}</span>}
                      {counts.clean > 0 && <span className="text-xs bg-accent-green/15 text-accent-green border border-accent-green/30 px-2 py-0.5 rounded font-bold">{counts.clean} limpia{counts.clean !== 1 ? 's' : ''}</span>}
                      {counts.unscanned > 0 && <span className="text-xs bg-surface-secondary text-ink-muted border border-surface-border px-2 py-0.5 rounded font-bold">{counts.unscanned} sin analizar</span>}
                    </div>
                  }
                >
                  <div className="space-y-1">
                    {sorted.map(({ url, screenshot, vtUrl, manualIoc }, i) => {
                      return (
                        <div key={i} className="relative">
                          <UrlCard
                            url={url}
                            screenshot={screenshot}
                            vtResult={vtUrl ?? undefined}
                            isManualIoc={!!manualIoc}
                          />
                          {vtUrl?.redirect_detected && vtUrl.redirect_url && (
                            <p className="text-xs text-ink-muted mt-0.5 ml-2 flex items-center gap-1">
                              <span className="text-ink-muted/60">↳</span>
                              <span>Redirige a: </span>
                              <span className={`font-mono truncate ${vtUrl.is_malicious ? 'text-accent-red' : 'text-accent-cyan'}`}>
                                {vtUrl.redirect_url}
                              </span>
                            </p>
                          )}
                          {/* Fila de marcado manual */}
                          <div className="flex items-center gap-2 mt-1 flex-wrap">
                            {manualIoc && (
                              <span className="text-xs bg-accent-red/20 text-accent-red border border-accent-red/50 px-2 py-0.5 rounded font-bold flex items-center gap-1">
                                <Flag size={9} fill="currentColor" /> IOC MANUAL
                                {manualIoc.reason && <span className="font-normal opacity-75">— {manualIoc.reason}</span>}
                              </span>
                            )}
                            <button
                              onClick={() => handleMark('url', url)}
                              title={manualIoc ? 'Quitar marca de IOC' : 'Marcar como IOC malicioso (OSINT)'}
                              className={`text-xs flex items-center gap-1 px-2 py-0.5 rounded transition-colors ${manualIoc ? 'text-accent-red hover:bg-accent-red/20 border border-accent-red/30' : 'text-ink-muted hover:text-accent-red hover:bg-accent-red/10 border border-transparent'}`}
                            >
                              <Flag size={10} fill={manualIoc ? 'currentColor' : 'none'} />
                              {manualIoc ? 'Quitar IOC' : 'Marcar IOC'}
                            </button>
                          </div>
                          {/* Formulario inline de razón */}
                          {markTarget?.type === 'url' && markTarget.value === url && (
                            <div className="mt-2 flex items-center gap-2 flex-wrap">
                              <input
                                autoFocus
                                type="text"
                                value={markReason}
                                onChange={e => setMarkReason(e.target.value)}
                                onKeyDown={e => { if (e.key === 'Enter') confirmMark(); if (e.key === 'Escape') setMarkTarget(null) }}
                                placeholder="Razón (OSINT, fuente, campaña...)"
                                className="flex-1 min-w-0 text-xs bg-surface-secondary border border-accent-red/40 rounded px-2 py-1 text-ink-primary placeholder:text-ink-muted focus:outline-none focus:border-accent-red"
                              />
                              <button onClick={confirmMark} disabled={markMutation.isPending} className="text-xs bg-accent-red text-white px-3 py-1 rounded hover:bg-accent-red/80 font-bold disabled:opacity-50">
                                {markMutation.isPending ? '...' : 'Confirmar'}
                              </button>
                              <button onClick={() => setMarkTarget(null)} className="text-xs text-ink-muted hover:text-ink-primary p-1"><XIcon size={13} /></button>
                            </div>
                          )}
                        </div>
                      )
                    })}
                  </div>
                  {hasScreenshots && (
                    <p className="text-xs text-ink-muted mt-3 flex items-center gap-1">
                      <Eye size={11} /> Capturas tomadas por URLScan.io en entorno aislado.
                    </p>
                  )}
                </SectionCard>
                )
              })()}

              <IocPanel
                analysis={data}
                onUpdate={(updated) => queryClient.setQueryData(['analysis', id], updated)}
              />

              {!data.source_ips?.length && !data.urls?.length && (
                <div className="bg-surface-panel border border-surface-border rounded-xl p-10 text-center text-ink-muted">
                  <p className="text-sm">No se detectaron IPs ni URLs en este correo</p>
                </div>
              )}
            </>
          )}

          {/* ── TAB: ADJUNTOS ────────────────────────────────────────── */}
          {(activeTab === 'ADJUNTOS' || pdfMode) && (
            <>
              {data.has_attachments ? (
                <SectionCard title={`Adjuntos (${data.attachment_count})`} icon={Paperclip} badge={
                  data.attachments_info?.some(a => a.is_suspicious || a.virustotal?.is_malicious)
                    ? <span className="ml-2 text-xs bg-accent-red/15 text-accent-red border border-accent-red/30 px-2 py-0.5 rounded font-bold">RIESGO</span>
                    : null
                }>
                  {data.attachments_info?.map((att, i) => (
                    <AttachmentCard key={i} att={att} />
                  ))}
                </SectionCard>
              ) : (
                <div className="bg-surface-panel border border-surface-border rounded-xl p-10 text-center text-ink-muted">
                  <p className="text-sm">Este correo no contiene archivos adjuntos</p>
                </div>
              )}
            </>
          )}

          {/* ── TAB: CUERPO ──────────────────────────────────────────── */}
          {canViewBody && (activeTab === 'CUERPO' || pdfMode) && (
            <>
              {/* Alertas de datos sensibles */}
              {bodyAnalysis?.sensitive_keywords && bodyAnalysis.sensitive_keywords.length > 0 && (
                <div className="mb-4 rounded-xl border border-accent-orange/40 bg-accent-orange/10 p-4">
                  <div className="flex items-start gap-3">
                    <AlertTriangle size={18} className="text-accent-orange mt-0.5 shrink-0" />
                    <div className="min-w-0">
                      <p className="text-sm font-semibold text-accent-orange mb-2">
                        Términos sensibles detectados en el cuerpo del correo
                      </p>
                      <p className="text-xs text-ink-secondary mb-3">
                        Se encontraron palabras asociadas a datos confidenciales. Ningún servicio
                        legítimo solicita esta información por correo electrónico.
                      </p>
                      <div className="flex flex-wrap gap-2">
                        {bodyAnalysis.sensitive_keywords.map((kw, i) => (
                          <span
                            key={i}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-mono font-bold
                                       bg-accent-orange/20 text-accent-orange border border-accent-orange/40"
                          >
                            {kw}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>
              )}
              <EmailPreviewPanel
                html={data.body_html}
                text={data.body_text}
                sender={data.sender}
                recipient={data.recipient}
                subject={data.subject}
                date={data.created_at}
              />
            </>
          )}
        </>
      )}
    </div>
  )
}
