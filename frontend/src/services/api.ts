import axios from 'axios'
import type { EmailAnalysis, AnalysisStats, ManualIoc } from '../types/analysis'
import type { TokenResponse, UserCreate, User } from '../types/auth'

const api = axios.create({
  baseURL: '/api/v1',
})

// Request interceptor: attach JWT token
api.interceptors.request.use(config => {
  const token = localStorage.getItem('token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

// Response interceptor: redirect to /login on 401
api.interceptors.response.use(
  response => response,
  error => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token')
      localStorage.removeItem('user')
      window.location.href = '/login'
    }
    return Promise.reject(error)
  }
)

export interface GeoMarker {
  ip: string
  lat?: number
  lon?: number
  country?: string
  city?: string
  region?: string
  isp?: string
  threat_type: string
  is_malicious: boolean
  abuse_score: number
  is_proxy?: boolean
  is_hosting?: boolean
  analysis_id?: number
  subject?: string
  threat_score?: number
}

export const emailApi = {
  upload: async (file: File, force = false): Promise<EmailAnalysis> => {
    const fd = new FormData()
    fd.append('file', file)
    return (await api.post<EmailAnalysis>(`/upload${force ? '?force=true' : ''}`, fd, {
      headers: { 'Content-Type': 'multipart/form-data' },
    })).data
  },

  getAnalysis: async (id: number): Promise<EmailAnalysis> =>
    (await api.get<EmailAnalysis>(`/analysis/${id}`)).data,

  listAnalyses: async (skip = 0, limit = 20) =>
    (await api.get(`/analyses?skip=${skip}&limit=${limit}`)).data,

  getStats: async (dateFrom?: string, dateTo?: string): Promise<AnalysisStats> => {
    const params: Record<string, string> = {}
    if (dateFrom) params.date_from = dateFrom
    if (dateTo)   params.date_to   = dateTo
    return (await api.get<AnalysisStats>('/stats', { params })).data
  },

  getGeoData: async (): Promise<GeoMarker[]> =>
    (await api.get<GeoMarker[]>('/geo')).data,

  deleteAnalysis: async (id: number) =>
    api.delete(`/analysis/${id}`),

  getAnalysisProgress: async (id: number): Promise<AnalysisProgress> =>
    (await api.get<AnalysisProgress>(`/analysis/${id}/progress`)).data,

  downloadPeriodReport: async (dateFrom: string, dateTo: string, client = ''): Promise<void> => {
    const params: Record<string, string> = { date_from: dateFrom, date_to: dateTo }
    if (client) params.client = client
    const resp = await api.get('/stats/report', { params, responseType: 'blob', timeout: 180000 })
    const url = window.URL.createObjectURL(new Blob([resp.data], { type: 'application/pdf' }))
    const link = document.createElement('a')
    link.href = url
    link.download = `reporte_periodo_${dateFrom}_${dateTo}.pdf`
    document.body.appendChild(link)
    link.click()
    link.remove()
    window.URL.revokeObjectURL(url)
  },

  downloadPeriodPresentation: async (dateFrom: string, dateTo: string, client = ''): Promise<void> => {
    const params: Record<string, string> = { date_from: dateFrom, date_to: dateTo }
    if (client) params.client = client
    const resp = await api.get('/stats/report-pptx', { params, responseType: 'blob', timeout: 120000 })
    const mimeType = 'application/vnd.openxmlformats-officedocument.presentationml.presentation'
    const url = window.URL.createObjectURL(new Blob([resp.data], { type: mimeType }))
    const link = document.createElement('a')
    link.href = url
    link.download = `presentacion_sonda_${dateFrom}_${dateTo}.pptx`
    document.body.appendChild(link)
    link.click()
    link.remove()
    window.URL.revokeObjectURL(url)
  },

  markIoc: async (
    id: number,
    ioc_type: 'url' | 'ip' | 'domain',
    value: string,
    reason: string,
    action: 'add' | 'remove',
  ): Promise<EmailAnalysis> =>
    (await api.post<EmailAnalysis>(`/analysis/${id}/iocs`, { ioc_type, value, reason, action })).data,

  downloadBatchReport: async (ids: number[], client = ''): Promise<void> => {
    const resp = await api.post(
      '/report/batch',
      { analysis_ids: ids, client },
      { responseType: 'blob', timeout: 240000 },
    )
    const url = window.URL.createObjectURL(new Blob([resp.data], { type: 'application/pdf' }))
    const link = document.createElement('a')
    link.href = url
    const disposition = resp.headers['content-disposition'] ?? ''
    const match = disposition.match(/filename="?([^"]+)"?/)
    link.download = match ? match[1] : `reporte-multiple-${ids.join('-')}.pdf`
    document.body.appendChild(link)
    link.click()
    link.remove()
    window.URL.revokeObjectURL(url)
  },

  downloadBatchPresentation: async (ids: number[], client = ''): Promise<void> => {
    const resp = await api.post(
      '/report/batch-pptx',
      { analysis_ids: ids, client },
      { responseType: 'blob', timeout: 120000 },
    )
    const mimeType = 'application/vnd.openxmlformats-officedocument.presentationml.presentation'
    const url = window.URL.createObjectURL(new Blob([resp.data], { type: mimeType }))
    const link = document.createElement('a')
    link.href = url
    const disposition = resp.headers['content-disposition'] ?? ''
    const match = disposition.match(/filename="?([^"]+)"?/)
    link.download = match ? match[1] : `presentacion-sonda-${ids.join('-')}.pptx`
    document.body.appendChild(link)
    link.click()
    link.remove()
    window.URL.revokeObjectURL(url)
  },

  downloadReport: async (id: number, client = ''): Promise<void> => {
    const resp = await api.get(`/analysis/${id}/report`, {
      params: client ? { client } : {},
      responseType: 'blob',
      timeout: 180000,  // 3 min — LibreOffice puede tardar
    })
    const url = window.URL.createObjectURL(new Blob([resp.data], { type: 'application/pdf' }))
    const link = document.createElement('a')
    link.href = url
    const disposition = resp.headers['content-disposition'] ?? ''
    const match = disposition.match(/filename="?([^"]+)"?/)
    link.download = match ? match[1] : `reporte-${id}.pdf`
    document.body.appendChild(link)
    link.click()
    link.remove()
    window.URL.revokeObjectURL(url)
  },
}

export interface AnalysisProgress {
  current_step: number
  step_name: string
  steps_completed: number[]
  total_steps: number
}

export const authApi = {
  login: async (username: string, password: string): Promise<TokenResponse> =>
    (await api.post<TokenResponse>('/auth/login', { username, password })).data,

  me: async (): Promise<User> =>
    (await api.get<User>('/auth/me')).data,

  createUser: async (data: UserCreate): Promise<User> =>
    (await api.post<User>('/auth/users', data)).data,

  listUsers: async (): Promise<User[]> =>
    (await api.get<User[]>('/auth/users')).data,

  deleteUser: async (id: number): Promise<void> => {
    await api.delete(`/auth/users/${id}`)
  },
}

export interface ApiConfigResponse {
  id: number
  service_key: string
  display_name: string
  category: string
  description: string
  key_1_set: boolean
  key_2_set: boolean
  key_1_preview: string
  key_2_preview: string
  active_slot: number
  supports_dual_key: boolean
  is_enabled: boolean
  free_tier: boolean
  is_custom: boolean
  website_url?: string
  last_tested_at?: string
  last_test_status?: string  // "ok" | "error" | "untested" | null
  last_test_message?: string
  updated_at?: string
  updated_by?: string
}

export interface ApiConfigCreate {
  display_name: string
  category: string
  description?: string
  website_url?: string
  api_key_1?: string
  free_tier?: boolean
  supports_dual_key?: boolean
}

export const settingsApi = {
  listApis: async (): Promise<ApiConfigResponse[]> =>
    (await api.get<ApiConfigResponse[]>('/settings/apis')).data,

  createApi: async (data: ApiConfigCreate): Promise<ApiConfigResponse> =>
    (await api.post<ApiConfigResponse>('/settings/apis', data)).data,

  updateApi: async (serviceKey: string, data: {
    api_key_1?: string
    api_key_2?: string
    active_slot?: number
    is_enabled?: boolean
    supports_dual_key?: boolean
  }): Promise<ApiConfigResponse> =>
    (await api.put<ApiConfigResponse>(`/settings/apis/${serviceKey}`, data)).data,

  deleteApi: async (serviceKey: string): Promise<void> => {
    await api.delete(`/settings/apis/${serviceKey}`)
  },

  testApi: async (serviceKey: string): Promise<{ ok: boolean; message: string }> =>
    (await api.post(`/settings/apis/${serviceKey}/test`)).data,
}
