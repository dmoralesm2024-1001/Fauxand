import { useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import {
  LayoutDashboard, Upload, List, Users, Shield,
  LogOut, ChevronLeft, ChevronRight, Settings,
} from 'lucide-react'
import { useAuth } from '../contexts/AuthContext'

export default function Sidebar() {
  const loc = useLocation()
  const navigate = useNavigate()
  const { user, logout } = useAuth()

  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem('sidebar-collapsed')
      return saved === null ? true : saved === 'true'
    } catch { return true }
  })

  const toggle = () => {
    setCollapsed(v => {
      const next = !v
      try { localStorage.setItem('sidebar-collapsed', String(next)) } catch {}
      return next
    })
  }

  const links = [
    ...(user?.role === 'admin' || user?.role === 'analyst' ? [{ to: '/', icon: LayoutDashboard, label: 'Dashboard' }] : []),
    { to: '/upload',   icon: Upload,    label: 'Analizar' },
    { to: '/analyses', icon: List,      label: 'Historial' },
    ...(user?.role === 'admin' ? [{ to: '/users', icon: Users, label: 'Usuarios' }] : []),
    ...(user?.role === 'admin' ? [{ to: '/settings', icon: Settings, label: 'Configuraciones' }] : []),
  ]

  return (
    <aside
      className="flex-shrink-0 flex flex-col bg-surface-panel border-r border-surface-border h-full overflow-hidden"
      style={{
        width: collapsed ? '3.5rem' : '13.5rem',
        transition: 'width 0.2s ease',
      }}
    >
      {/* ── Header / Toggle ── */}
      <div className="flex items-center border-b border-surface-border" style={{ minHeight: '3.25rem' }}>
        {/* Logo (visible only expanded) */}
        {!collapsed && (
          <div className="flex items-center gap-2 px-3 flex-1 min-w-0">
            <div className="relative flex-shrink-0">
              <Shield size={18} className="text-accent-cyan" />
              <span className="absolute -top-0.5 -right-0.5 w-1.5 h-1.5 rounded-full bg-accent-cyan pulse-dot" />
            </div>
            <div className="min-w-0">
              <span className="font-bold text-ink-primary text-sm leading-tight block truncate">Fauxand</span>
              <span className="text-xs text-accent-cyan font-semibold tracking-wider">SECURITY PLATFORM</span>
            </div>
          </div>
        )}

        {/* Toggle button — always visible, always same width */}
        <button
          onClick={toggle}
          title={collapsed ? 'Expandir sidebar' : 'Colapsar sidebar'}
          className="flex items-center justify-center flex-shrink-0 text-ink-muted hover:text-accent-cyan hover:bg-accent-cyan/10 transition-colors rounded"
          style={{ width: '3.5rem', height: '3.25rem' }}
        >
          {collapsed ? <ChevronRight size={18} /> : <ChevronLeft size={18} />}
        </button>
      </div>

      {/* ── Navigation ── */}
      <nav className="flex-1 py-2 space-y-0.5 px-1.5 overflow-hidden">
        {links.map(({ to, icon: Icon, label }) => {
          const active = loc.pathname === to
          return (
            <Link
              key={to}
              to={to}
              title={collapsed ? label : undefined}
              className={`relative flex items-center gap-2.5 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap overflow-hidden ${
                active
                  ? 'bg-accent-cyan/10 text-accent-cyan'
                  : 'text-ink-secondary hover:bg-surface-secondary hover:text-ink-primary'
              }`}
              style={{ paddingLeft: '0.625rem', paddingRight: '0.625rem' }}
            >
              {active && (
                <span className="absolute left-0 top-1/2 -translate-y-1/2 w-0.5 h-5 bg-accent-cyan rounded-r" />
              )}
              <Icon size={16} className="flex-shrink-0" />
              {!collapsed && <span className="truncate">{label}</span>}
            </Link>
          )
        })}
      </nav>

      {/* ── Footer ── */}
      <div className="border-t border-surface-border px-1.5 py-2 overflow-hidden">
        {user && !collapsed && (
          <div className="flex items-center gap-2 mb-2 px-1 py-1">
            <div className="w-6 h-6 rounded-full bg-accent-cyan/10 border border-accent-cyan/30 flex items-center justify-center flex-shrink-0">
              <span className="text-xs font-bold text-accent-cyan">
                {user.username[0].toUpperCase()}
              </span>
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-xs font-semibold text-ink-primary truncate">{user.username}</p>
              <span className={`text-xs px-1.5 py-0.5 rounded font-bold tracking-wider ${
                user.role === 'admin'
                  ? 'bg-accent-purple/15 text-accent-purple'
                  : user.role === 'analyst'
                  ? 'bg-accent-orange/15 text-accent-orange'
                  : 'bg-accent-cyan/15 text-accent-cyan'
              }`}>
                {user.role.toUpperCase()}
              </span>
            </div>
          </div>
        )}

        <button
          onClick={() => { logout(); navigate('/login', { replace: true }) }}
          title={collapsed ? 'Salir' : undefined}
          className={`w-full flex items-center gap-2 py-2 rounded-lg text-xs text-ink-muted hover:bg-surface-secondary hover:text-accent-red transition-colors overflow-hidden whitespace-nowrap ${collapsed ? 'justify-center px-0' : 'px-2.5'}`}
        >
          <LogOut size={14} className="flex-shrink-0" />
          {!collapsed && <span className="font-medium tracking-wide">Salir</span>}
        </button>
      </div>
    </aside>
  )
}
