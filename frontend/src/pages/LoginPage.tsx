import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Shield, LogIn, Lock, User } from 'lucide-react'
import { useAuth } from '../contexts/AuthContext'

export default function LoginPage() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const handleSubmit = async (e: { preventDefault: () => void }) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      await login(username, password)
      navigate('/', { replace: true })
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Usuario o contraseña incorrectos')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen bg-surface-bg cyber-grid flex items-center justify-center relative overflow-hidden">
      {/* Ambient glow blobs */}
      <div className="absolute top-1/4 left-1/4 w-96 h-96 bg-accent-blue/5 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute bottom-1/4 right-1/4 w-80 h-80 bg-accent-cyan/5 rounded-full blur-3xl pointer-events-none" />

      <div className="relative w-full max-w-sm px-4">
        {/* Logo area */}
        <div className="flex flex-col items-center mb-8">
          <div className="relative mb-4">
            <div className="absolute inset-0 rounded-full bg-accent-cyan/20 blur-xl" />
            <div className="relative w-16 h-16 rounded-full bg-surface-panel border border-accent-cyan/30 flex items-center justify-center shadow-glow-cyan">
              <Shield className="text-accent-cyan" size={32} />
            </div>
          </div>
          <h1 className="text-2xl font-bold text-ink-primary tracking-wide">Fauxand</h1>
          <p className="text-sm text-ink-muted mt-1 tracking-widest uppercase">Security Platform</p>
        </div>

        {/* Card */}
        <div className="bg-surface-panel border border-surface-border rounded-xl shadow-2xl overflow-hidden">
          {/* Top accent bar */}
          <div className="h-0.5 w-full bg-gradient-to-r from-transparent via-accent-cyan to-transparent" />

          <div className="p-7">
            <form onSubmit={handleSubmit} className="space-y-5">
              <div>
                <label className="block text-xs font-bold text-ink-muted mb-1.5 tracking-widest uppercase">
                  Usuario
                </label>
                <div className="relative">
                  <User size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-ink-muted" />
                  <input
                    type="text"
                    autoComplete="username"
                    value={username}
                    onChange={e => setUsername(e.target.value)}
                    required
                    className="w-full pl-9 pr-3 py-2.5 bg-surface-secondary border border-surface-border rounded-lg text-ink-primary text-sm focus:ring-1 focus:ring-accent-cyan focus:border-accent-cyan outline-none transition-colors placeholder-ink-muted"
                    placeholder="usuario"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-bold text-ink-muted mb-1.5 tracking-widest uppercase">
                  Contraseña
                </label>
                <div className="relative">
                  <Lock size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-ink-muted" />
                  <input
                    type="password"
                    autoComplete="current-password"
                    value={password}
                    onChange={e => setPassword(e.target.value)}
                    required
                    className="w-full pl-9 pr-3 py-2.5 bg-surface-secondary border border-surface-border rounded-lg text-ink-primary text-sm focus:ring-1 focus:ring-accent-cyan focus:border-accent-cyan outline-none transition-colors placeholder-ink-muted"
                    placeholder="••••••••"
                  />
                </div>
              </div>

              {error && (
                <div className="flex items-start gap-2 p-3 bg-accent-red/10 border border-accent-red/30 rounded-lg text-accent-red text-xs">
                  <span className="mt-0.5 flex-shrink-0 font-bold">!</span>
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full flex items-center justify-center gap-2 bg-accent-cyan/10 border border-accent-cyan/40 text-accent-cyan py-2.5 rounded-lg hover:bg-accent-cyan/20 hover:border-accent-cyan/60 disabled:opacity-50 disabled:cursor-not-allowed font-bold text-sm tracking-widest uppercase transition-all shadow-glow-cyan"
              >
                <LogIn size={16} />
                {loading ? 'Autenticando...' : 'Acceder'}
              </button>
            </form>
          </div>
        </div>

        <p className="text-center text-xs text-ink-muted mt-6 tracking-wider">
          ACCESO RESTRINGIDO — SOLO PERSONAL AUTORIZADO
        </p>
      </div>
    </div>
  )
}
