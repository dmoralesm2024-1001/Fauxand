import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  Settings, Eye, EyeOff, CheckCircle, XCircle, Clock,
  ExternalLink, RefreshCw, Save, Zap, Globe, Shield,
  PlusCircle, Trash2, X, KeyRound,
} from 'lucide-react'
import { settingsApi, type ApiConfigResponse, type ApiConfigCreate } from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { Navigate } from 'react-router-dom'

// ─── Helper: category badge ─────────────────────────────────────────────────
const CATEGORIES: { value: string; label: string; cls: string }[] = [
  { value: 'threat_intel', label: 'Threat Intel',    cls: 'bg-accent-cyan/10 text-accent-cyan' },
  { value: 'geo',          label: 'Geolocalización', cls: 'bg-accent-blue/10 text-accent-blue' },
  { value: 'reputation',   label: 'Reputación',      cls: 'bg-accent-orange/10 text-accent-orange' },
  { value: 'custom',       label: 'Personalizada',   cls: 'bg-surface-secondary text-ink-muted' },
]

function CategoryBadge({ category }: { category: string }) {
  const entry = CATEGORIES.find(c => c.value === category)
    ?? { label: category, cls: 'bg-surface-secondary text-ink-muted' }
  return (
    <span className={`px-2 py-0.5 rounded-full text-xs font-semibold ${entry.cls}`}>
      {entry.label}
    </span>
  )
}

// ─── Helper: test status icon ───────────────────────────────────────────────
function TestStatusIcon({ status }: { status?: string | null }) {
  if (status === 'ok')    return <CheckCircle size={14} className="text-accent-green" />
  if (status === 'error') return <XCircle     size={14} className="text-accent-red"   />
  return <Clock size={14} className="text-ink-muted" />
}

// ─── Helper: format date ────────────────────────────────────────────────────
function fmtDate(iso?: string | null): string {
  if (!iso) return 'Nunca'
  try {
    return new Date(iso).toLocaleString('es', {
      day: '2-digit', month: '2-digit', year: 'numeric',
      hour: '2-digit', minute: '2-digit',
    })
  } catch { return iso }
}

// ─── Key slot input component ───────────────────────────────────────────────
interface KeySlotProps {
  label: string
  isSet: boolean
  preview: string
  isActive: boolean
  supportsActive?: boolean
  onSetActive?: () => void
  onSave: (value: string) => void
  isSaving: boolean
}

function KeySlotInput({
  label, isSet, preview, isActive, supportsActive, onSetActive, onSave, isSaving,
}: KeySlotProps) {
  const [editing, setEditing] = useState(false)
  const [value, setValue] = useState('')
  const [showValue, setShowValue] = useState(false)

  const handleSave = () => {
    onSave(value)
    setEditing(false)
    setValue('')
    setShowValue(false)
  }

  const handleClear = () => {
    onSave('')
    setEditing(false)
    setValue('')
    setShowValue(false)
  }

  return (
    <div className={`rounded-lg border p-3 ${isActive ? 'border-accent-cyan/40 bg-accent-cyan/5' : 'border-surface-border bg-surface-secondary'}`}>
      <div className="flex items-center justify-between mb-2">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold text-ink-secondary">{label}</span>
          {isSet && (
            <span className="text-xs text-ink-muted font-mono bg-surface-secondary px-2 py-0.5 rounded border border-surface-border">
              ****{preview}
            </span>
          )}
          {!isSet && <span className="text-xs text-ink-muted italic">No configurada</span>}
        </div>
        {supportsActive && (
          <button
            onClick={onSetActive}
            className={`text-xs px-2 py-0.5 rounded-full font-semibold border transition-colors ${
              isActive
                ? 'bg-accent-cyan/15 text-accent-cyan border-accent-cyan/40'
                : 'bg-transparent text-ink-muted border-surface-border hover:border-accent-cyan/40 hover:text-accent-cyan'
            }`}
          >
            {isActive ? 'Activa' : 'Usar esta'}
          </button>
        )}
      </div>

      {!editing ? (
        <div className="flex gap-2">
          <button
            onClick={() => { setEditing(true); setValue('') }}
            className="text-xs px-3 py-1.5 rounded bg-accent-cyan/10 text-accent-cyan hover:bg-accent-cyan/20 transition-colors font-medium"
          >
            {isSet ? 'Cambiar key' : 'Añadir key'}
          </button>
          {isSet && (
            <button
              onClick={handleClear}
              disabled={isSaving}
              className="text-xs px-3 py-1.5 rounded bg-accent-red/10 text-accent-red hover:bg-accent-red/20 transition-colors font-medium disabled:opacity-50"
            >
              Limpiar
            </button>
          )}
        </div>
      ) : (
        <div className="flex gap-2">
          <div className="relative flex-1">
            <input
              type={showValue ? 'text' : 'password'}
              placeholder="Pega la API key aquí..."
              value={value}
              onChange={e => setValue(e.target.value)}
              autoFocus
              className="w-full px-3 py-1.5 pr-8 bg-surface-bg border border-surface-border rounded text-xs text-ink-primary font-mono focus:ring-1 focus:ring-accent-cyan outline-none"
            />
            <button
              type="button"
              onClick={() => setShowValue(v => !v)}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-ink-muted hover:text-ink-secondary"
            >
              {showValue ? <EyeOff size={12} /> : <Eye size={12} />}
            </button>
          </div>
          <button
            onClick={handleSave}
            disabled={isSaving || !value.trim()}
            className="flex items-center gap-1 text-xs px-3 py-1.5 rounded bg-accent-green/15 text-accent-green hover:bg-accent-green/25 transition-colors font-medium disabled:opacity-50"
          >
            <Save size={11} />
            Guardar
          </button>
          <button
            onClick={() => { setEditing(false); setValue(''); setShowValue(false) }}
            className="text-xs px-3 py-1.5 rounded border border-surface-border text-ink-muted hover:bg-surface-secondary transition-colors"
          >
            Cancelar
          </button>
        </div>
      )}
    </div>
  )
}

// ─── API Card ────────────────────────────────────────────────────────────────
interface ApiCardProps {
  config: ApiConfigResponse
  onUpdate: (serviceKey: string, data: Record<string, unknown>) => Promise<void>
  onTest: (serviceKey: string) => Promise<{ ok: boolean; message: string }>
  onDelete: (serviceKey: string) => Promise<void>
}

function ApiCard({ config, onUpdate, onTest, onDelete }: ApiCardProps) {
  const [isSaving, setIsSaving] = useState(false)
  const [isTesting, setIsTesting] = useState(false)
  const [isDeleting, setIsDeleting] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [testResult, setTestResult] = useState<{ ok: boolean; message: string } | null>(null)
  const [saveError, setSaveError] = useState<string | null>(null)

  const handleToggleEnabled = async () => {
    setIsSaving(true)
    setSaveError(null)
    try {
      await onUpdate(config.service_key, { is_enabled: !config.is_enabled })
    } catch (e: unknown) {
      const err = e as { response?: { data?: { detail?: string } }; message?: string }
      setSaveError(err?.response?.data?.detail || err?.message || 'Error al guardar')
    } finally {
      setIsSaving(false)
    }
  }

  const handleSaveKey = async (slot: 1 | 2, value: string) => {
    setIsSaving(true)
    setSaveError(null)
    try {
      await onUpdate(config.service_key, slot === 1 ? { api_key_1: value } : { api_key_2: value })
    } catch (e: unknown) {
      const err = e as { response?: { data?: { detail?: string } }; message?: string }
      setSaveError(err?.response?.data?.detail || err?.message || 'Error al guardar')
    } finally {
      setIsSaving(false)
    }
  }

  const handleSetActiveSlot = async (slot: 1 | 2) => {
    setIsSaving(true)
    try {
      await onUpdate(config.service_key, { active_slot: slot })
    } finally {
      setIsSaving(false)
    }
  }

  const handleTest = async () => {
    setIsTesting(true)
    setTestResult(null)
    try {
      const result = await onTest(config.service_key)
      setTestResult(result)
    } catch (e: unknown) {
      const err = e as { response?: { data?: { detail?: string } } }
      setTestResult({ ok: false, message: err?.response?.data?.detail || 'Error al probar' })
    } finally {
      setIsTesting(false)
    }
  }

  const handleDelete = async () => {
    setIsDeleting(true)
    try {
      await onDelete(config.service_key)
    } catch (e: unknown) {
      const err = e as { response?: { data?: { detail?: string } }; message?: string }
      setSaveError(err?.response?.data?.detail || err?.message || 'Error al eliminar')
      setConfirmDelete(false)
    } finally {
      setIsDeleting(false)
    }
  }

  return (
    <div className={`bg-surface-panel border rounded-xl p-5 flex flex-col gap-4 transition-opacity ${!config.is_enabled ? 'opacity-70' : ''} border-surface-border`}>
      {/* Header */}
      <div className="flex items-start justify-between gap-3">
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <h3 className="font-bold text-ink-primary">{config.display_name}</h3>
            <CategoryBadge category={config.category} />
            {config.free_tier && (
              <span className="px-2 py-0.5 rounded-full text-xs font-semibold bg-accent-green/10 text-accent-green border border-accent-green/30">
                Gratuita
              </span>
            )}
            {config.is_custom && (
              <span className="px-2 py-0.5 rounded-full text-xs font-semibold bg-accent-orange/10 text-accent-orange border border-accent-orange/30">
                Personalizada
              </span>
            )}
          </div>
          {config.description && (
            <p className="text-xs text-ink-muted mt-1 leading-relaxed">{config.description}</p>
          )}
          {config.website_url && (
            <a
              href={config.website_url}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-xs text-accent-cyan hover:text-cyan-300 mt-1 transition-colors"
            >
              <ExternalLink size={11} />
              {config.website_url.replace(/^https?:\/\//, '')}
            </a>
          )}
        </div>

        <div className="flex items-center gap-2 flex-shrink-0">
          {/* Botón eliminar (solo custom) */}
          {config.is_custom && !confirmDelete && (
            <button
              onClick={() => setConfirmDelete(true)}
              className="p-1 text-ink-muted hover:text-accent-red transition-colors"
              title="Eliminar integración"
            >
              <Trash2 size={14} />
            </button>
          )}

          {/* Toggle enabled */}
          <span className="text-xs text-ink-muted">{config.is_enabled ? 'Activa' : 'Inactiva'}</span>
          <button
            onClick={handleToggleEnabled}
            disabled={isSaving}
            className={`relative w-10 h-5 rounded-full transition-colors focus:outline-none disabled:opacity-50 ${config.is_enabled ? 'bg-accent-cyan' : 'bg-surface-secondary border border-surface-border'}`}
            title={config.is_enabled ? 'Desactivar' : 'Activar'}
          >
            <span className={`absolute top-0.5 w-4 h-4 rounded-full bg-white shadow transition-transform ${config.is_enabled ? 'translate-x-5' : 'translate-x-0.5'}`} />
          </button>
        </div>
      </div>

      {/* Confirmación de eliminación */}
      {confirmDelete && (
        <div className="flex items-center gap-3 px-3 py-2 rounded-lg bg-accent-red/10 border border-accent-red/30">
          <span className="text-xs text-accent-red flex-1">¿Eliminar esta integración? Esta acción no se puede deshacer.</span>
          <button
            onClick={handleDelete}
            disabled={isDeleting}
            className="text-xs px-3 py-1 rounded bg-accent-red text-white hover:bg-red-600 transition-colors font-medium disabled:opacity-50"
          >
            {isDeleting ? 'Eliminando...' : 'Eliminar'}
          </button>
          <button
            onClick={() => setConfirmDelete(false)}
            className="p-1 text-ink-muted hover:text-ink-primary"
          >
            <X size={14} />
          </button>
        </div>
      )}

      {/* Keys section */}
      {!config.free_tier && (
        <div className="flex flex-col gap-2">
          <KeySlotInput
            label={config.supports_dual_key ? 'Key 1' : 'API Key'}
            isSet={config.key_1_set}
            preview={config.key_1_preview}
            isActive={config.active_slot === 1}
            supportsActive={config.supports_dual_key}
            onSetActive={() => handleSetActiveSlot(1)}
            onSave={v => handleSaveKey(1, v)}
            isSaving={isSaving}
          />

          {config.supports_dual_key ? (
            <>
              <KeySlotInput
                label="Key 2"
                isSet={config.key_2_set}
                preview={config.key_2_preview}
                isActive={config.active_slot === 2}
                supportsActive={true}
                onSetActive={() => handleSetActiveSlot(2)}
                onSave={v => handleSaveKey(2, v)}
                isSaving={isSaving}
              />
              {/* Quitar segunda key solo si está vacía */}
              {!config.key_2_set && (
                <button
                  onClick={() => onUpdate(config.service_key, { supports_dual_key: false })}
                  disabled={isSaving}
                  className="self-start text-xs text-ink-muted hover:text-accent-red transition-colors flex items-center gap-1 disabled:opacity-50"
                >
                  <X size={11} />
                  Quitar segunda key
                </button>
              )}
            </>
          ) : (
            <button
              onClick={() => onUpdate(config.service_key, { supports_dual_key: true })}
              disabled={isSaving}
              className="self-start flex items-center gap-1.5 text-xs px-3 py-1.5 rounded border border-dashed border-surface-border text-ink-muted hover:border-accent-cyan/40 hover:text-accent-cyan transition-colors disabled:opacity-50"
            >
              <KeyRound size={11} />
              Añadir segunda key
            </button>
          )}
        </div>
      )}

      {/* Save error */}
      {saveError && (
        <div className="flex items-center gap-2 text-xs px-3 py-2 rounded-lg bg-accent-red/10 border border-accent-red/30 text-accent-red">
          <XCircle size={12} />
          {saveError}
        </div>
      )}

      {/* Test section */}
      <div className="flex items-center justify-between flex-wrap gap-2 pt-1 border-t border-surface-border">
        <div className="flex items-center gap-2 text-xs text-ink-muted">
          <TestStatusIcon status={config.last_test_status} />
          <span>
            {config.last_tested_at
              ? <>Última prueba: <span className="text-ink-secondary">{fmtDate(config.last_tested_at)}</span></>
              : 'Sin probar'}
          </span>
          {config.last_test_message && (
            <span className={`ml-1 ${config.last_test_status === 'ok' ? 'text-accent-green' : config.last_test_status === 'error' ? 'text-accent-red' : 'text-ink-muted'}`}>
              — {config.last_test_message}
            </span>
          )}
        </div>

        <button
          onClick={handleTest}
          disabled={isTesting}
          className="flex items-center gap-1.5 text-xs px-3 py-1.5 rounded bg-accent-cyan/10 text-accent-cyan hover:bg-accent-cyan/20 transition-colors font-medium disabled:opacity-50"
        >
          {isTesting ? <RefreshCw size={11} className="animate-spin" /> : <Zap size={11} />}
          {isTesting ? 'Probando...' : 'Probar conexión'}
        </button>
      </div>

      {/* Inline test result */}
      {testResult && (
        <div className={`flex items-center gap-2 text-xs px-3 py-2 rounded-lg ${testResult.ok ? 'bg-accent-green/10 border border-accent-green/30 text-accent-green' : 'bg-accent-red/10 border border-accent-red/30 text-accent-red'}`}>
          {testResult.ok ? <CheckCircle size={12} /> : <XCircle size={12} />}
          {testResult.message}
        </div>
      )}
    </div>
  )
}

// ─── Add API Form ─────────────────────────────────────────────────────────────
interface AddApiFormProps {
  onSave: (data: ApiConfigCreate) => Promise<void>
  onCancel: () => void
}

function AddApiForm({ onSave, onCancel }: AddApiFormProps) {
  const [form, setForm] = useState<ApiConfigCreate>({
    display_name: '',
    category: 'threat_intel',
    description: '',
    website_url: '',
    api_key_1: '',
    free_tier: false,
    supports_dual_key: false,
  })
  const [showKey, setShowKey] = useState(false)
  const [isSaving, setIsSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const set = (k: keyof ApiConfigCreate, v: unknown) =>
    setForm(f => ({ ...f, [k]: v }))

  const handleSubmit = async () => {
    if (!form.display_name.trim()) {
      setError('El nombre es obligatorio')
      return
    }
    setIsSaving(true)
    setError(null)
    try {
      await onSave({
        ...form,
        display_name: form.display_name.trim(),
        description: form.description?.trim() || undefined,
        website_url: form.website_url?.trim() || undefined,
        api_key_1: form.api_key_1?.trim() || undefined,
      })
    } catch (e: unknown) {
      const err = e as { response?: { data?: { detail?: string } }; message?: string }
      setError(err?.response?.data?.detail || err?.message || 'Error al crear')
      setIsSaving(false)
    }
  }

  const inputCls = "w-full px-3 py-2 bg-surface-bg border border-surface-border rounded-lg text-sm text-ink-primary focus:ring-1 focus:ring-accent-cyan outline-none"
  const labelCls = "block text-xs font-semibold text-ink-secondary mb-1"

  return (
    <div className="bg-surface-panel border border-accent-cyan/30 rounded-xl p-5 flex flex-col gap-4">
      <div className="flex items-center justify-between">
        <h3 className="font-bold text-ink-primary flex items-center gap-2">
          <PlusCircle size={16} className="text-accent-cyan" />
          Nueva integración
        </h3>
        <button onClick={onCancel} className="p-1 text-ink-muted hover:text-ink-primary">
          <X size={16} />
        </button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        {/* Nombre */}
        <div>
          <label className={labelCls}>Nombre <span className="text-accent-red">*</span></label>
          <input
            className={inputCls}
            placeholder="Ej: GreyNoise, MalwareBazaar…"
            value={form.display_name}
            onChange={e => set('display_name', e.target.value)}
            autoFocus
          />
        </div>

        {/* Categoría */}
        <div>
          <label className={labelCls}>Categoría <span className="text-accent-red">*</span></label>
          <select
            className={inputCls}
            value={form.category}
            onChange={e => set('category', e.target.value)}
          >
            {CATEGORIES.map(c => (
              <option key={c.value} value={c.value}>{c.label}</option>
            ))}
          </select>
        </div>

        {/* Sitio web */}
        <div>
          <label className={labelCls}>URL del sitio</label>
          <input
            className={inputCls}
            placeholder="https://ejemplo.com"
            value={form.website_url}
            onChange={e => set('website_url', e.target.value)}
          />
        </div>

        {/* API Key */}
        <div>
          <label className={labelCls}>API Key (opcional)</label>
          <div className="relative">
            <input
              type={showKey ? 'text' : 'password'}
              className={`${inputCls} pr-9`}
              placeholder="Pega la key aquí…"
              value={form.api_key_1}
              onChange={e => set('api_key_1', e.target.value)}
            />
            <button
              type="button"
              onClick={() => setShowKey(v => !v)}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-ink-muted hover:text-ink-secondary"
            >
              {showKey ? <EyeOff size={14} /> : <Eye size={14} />}
            </button>
          </div>
        </div>
      </div>

      {/* Descripción */}
      <div>
        <label className={labelCls}>Descripción</label>
        <input
          className={inputCls}
          placeholder="Para qué se usa este servicio…"
          value={form.description}
          onChange={e => set('description', e.target.value)}
        />
      </div>

      {/* Opciones */}
      <div className="flex flex-wrap gap-4">
        <label className="flex items-center gap-2 cursor-pointer select-none">
          <input
            type="checkbox"
            className="accent-accent-cyan"
            checked={form.free_tier}
            onChange={e => set('free_tier', e.target.checked)}
          />
          <span className="text-xs text-ink-secondary">Gratuita / sin key</span>
        </label>
        <label className="flex items-center gap-2 cursor-pointer select-none">
          <input
            type="checkbox"
            className="accent-accent-cyan"
            checked={form.supports_dual_key}
            onChange={e => set('supports_dual_key', e.target.checked)}
          />
          <span className="text-xs text-ink-secondary">Soporta dos keys (rotación)</span>
        </label>
      </div>

      {error && (
        <div className="flex items-center gap-2 text-xs px-3 py-2 rounded-lg bg-accent-red/10 border border-accent-red/30 text-accent-red">
          <XCircle size={12} />
          {error}
        </div>
      )}

      <div className="flex gap-2 justify-end pt-1 border-t border-surface-border">
        <button
          onClick={onCancel}
          className="text-xs px-4 py-2 rounded-lg border border-surface-border text-ink-muted hover:bg-surface-secondary transition-colors"
        >
          Cancelar
        </button>
        <button
          onClick={handleSubmit}
          disabled={isSaving || !form.display_name.trim()}
          className="flex items-center gap-2 text-xs px-4 py-2 rounded-lg bg-accent-cyan text-surface-bg font-semibold hover:bg-cyan-400 transition-colors disabled:opacity-50"
        >
          {isSaving ? <RefreshCw size={12} className="animate-spin" /> : <Save size={12} />}
          {isSaving ? 'Guardando…' : 'Crear integración'}
        </button>
      </div>
    </div>
  )
}

// ─── Section with grid ────────────────────────────────────────────────────────
function ApiSection({
  icon, title, iconCls, configs, onUpdate, onTest, onDelete,
}: {
  icon: React.ReactNode
  title: string
  iconCls: string
  configs: ApiConfigResponse[]
  onUpdate: (k: string, d: Record<string, unknown>) => Promise<void>
  onTest: (k: string) => Promise<{ ok: boolean; message: string }>
  onDelete: (k: string) => Promise<void>
}) {
  if (configs.length === 0) return null
  return (
    <section className="mb-8">
      <div className="flex items-center gap-2 mb-4">
        <span className={iconCls}>{icon}</span>
        <h2 className="text-sm font-semibold text-ink-secondary uppercase tracking-wider">{title}</h2>
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {configs.map(cfg => (
          <ApiCard key={cfg.service_key} config={cfg} onUpdate={onUpdate} onTest={onTest} onDelete={onDelete} />
        ))}
      </div>
    </section>
  )
}

// ─── Main Page ───────────────────────────────────────────────────────────────
export default function ConfiguracionesPage() {
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const [showAddForm, setShowAddForm] = useState(false)

  const { data: configs = [], isLoading, isError } = useQuery({
    queryKey: ['settings-apis'],
    queryFn: settingsApi.listApis,
  })

  const updateMutation = useMutation({
    mutationFn: ({ serviceKey, data }: { serviceKey: string; data: Record<string, unknown> }) =>
      settingsApi.updateApi(serviceKey, data as Parameters<typeof settingsApi.updateApi>[1]),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['settings-apis'] }),
  })

  const createMutation = useMutation({
    mutationFn: (data: ApiConfigCreate) => settingsApi.createApi(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings-apis'] })
      setShowAddForm(false)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (serviceKey: string) => settingsApi.deleteApi(serviceKey),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['settings-apis'] }),
  })

  const testMutation = useMutation({
    mutationFn: (serviceKey: string) => settingsApi.testApi(serviceKey),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['settings-apis'] }),
  })

  // Solo admin (después de hooks)
  if (user && user.role !== 'admin') {
    return <Navigate to="/" replace />
  }

  const handleUpdate = async (serviceKey: string, data: Record<string, unknown>) => {
    await updateMutation.mutateAsync({ serviceKey, data })
  }

  const handleTest = async (serviceKey: string) => {
    return testMutation.mutateAsync(serviceKey)
  }

  const handleDelete = async (serviceKey: string) => {
    await deleteMutation.mutateAsync(serviceKey)
  }

  const handleCreate = async (data: ApiConfigCreate) => {
    await createMutation.mutateAsync(data)
  }

  // Group by category
  const threatIntel = configs.filter(c => c.category === 'threat_intel')
  const reputation  = configs.filter(c => c.category === 'reputation')
  const geo         = configs.filter(c => c.category === 'geo')
  const custom      = configs.filter(c => c.category === 'custom')

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-accent-cyan" />
      </div>
    )
  }

  if (isError) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-center">
          <XCircle size={32} className="text-accent-red mx-auto mb-2" />
          <p className="text-ink-secondary">Error al cargar la configuración</p>
        </div>
      </div>
    )
  }

  return (
    <div className="max-w-4xl mx-auto">
      {/* Page header */}
      <div className="flex items-center justify-between gap-3 mb-8">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-accent-cyan/10 rounded-lg border border-accent-cyan/30">
            <Settings size={20} className="text-accent-cyan" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-ink-primary">Configuraciones</h1>
            <p className="text-sm text-ink-muted">Gestión de APIs y parámetros del sistema</p>
          </div>
        </div>

        {/* Botón agregar nueva API */}
        {!showAddForm && (
          <button
            onClick={() => setShowAddForm(true)}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-accent-cyan/10 text-accent-cyan border border-accent-cyan/30 hover:bg-accent-cyan/20 transition-colors text-sm font-semibold"
          >
            <PlusCircle size={15} />
            Nueva API
          </button>
        )}
      </div>

      {/* Formulario de nueva integración */}
      {showAddForm && (
        <div className="mb-8">
          <AddApiForm onSave={handleCreate} onCancel={() => setShowAddForm(false)} />
        </div>
      )}

      <ApiSection
        icon={<Shield size={15} />}
        title="Inteligencia de Amenazas"
        iconCls="text-accent-cyan"
        configs={threatIntel}
        onUpdate={handleUpdate}
        onTest={handleTest}
        onDelete={handleDelete}
      />

      <ApiSection
        icon={<Shield size={15} />}
        title="Reputación de IPs"
        iconCls="text-accent-orange"
        configs={reputation}
        onUpdate={handleUpdate}
        onTest={handleTest}
        onDelete={handleDelete}
      />

      <ApiSection
        icon={<Globe size={15} />}
        title="Geolocalización"
        iconCls="text-accent-blue"
        configs={geo}
        onUpdate={handleUpdate}
        onTest={handleTest}
        onDelete={handleDelete}
      />

      {custom.length > 0 && (
        <ApiSection
          icon={<PlusCircle size={15} />}
          title="Integraciones Personalizadas"
          iconCls="text-ink-muted"
          configs={custom}
          onUpdate={handleUpdate}
          onTest={handleTest}
          onDelete={handleDelete}
        />
      )}
    </div>
  )
}
