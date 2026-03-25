import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { authApi } from '../services/api'
import { UserRole, type UserCreate } from '../types/auth'
import { UserPlus, Trash2, Users } from 'lucide-react'

export default function UsersPage() {
  const queryClient = useQueryClient()
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState<UserCreate>({ username: '', password: '', role: 'user' })
  const [formError, setFormError] = useState('')

  const { data: users = [], isLoading } = useQuery({
    queryKey: ['users'],
    queryFn: authApi.listUsers,
  })

  const createMutation = useMutation({
    mutationFn: (data: UserCreate) => authApi.createUser(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
      setShowForm(false)
      setForm({ username: '', password: '', role: 'user' })
      setFormError('')
    },
    onError: (err: any) => {
      setFormError(err?.response?.data?.detail || 'Error al crear usuario')
    },
  })

  const deleteMutation = useMutation({
    mutationFn: authApi.deleteUser,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['users'] }),
  })

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault()
    setFormError('')
    createMutation.mutate(form)
  }

  const inputCls = 'w-full px-3 py-2 bg-surface-secondary border border-surface-border rounded-lg text-ink-primary focus:ring-2 focus:ring-accent-blue outline-none'

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-accent-blue" />
      </div>
    )
  }

  return (
    <div>
      <div className="flex justify-between items-center mb-6">
        <div className="flex items-center gap-2">
          <Users size={22} className="text-ink-secondary" />
          <h1 className="text-2xl font-bold text-ink-primary">Gestión de Usuarios</h1>
        </div>
        <button
          onClick={() => setShowForm(v => !v)}
          className="flex items-center gap-2 bg-accent-blue text-white px-4 py-2 rounded-lg hover:bg-blue-400 transition-colors"
        >
          <UserPlus size={16} />
          Nuevo usuario
        </button>
      </div>

      {showForm && (
        <div className="bg-surface-panel border border-surface-border rounded-xl p-6 mb-6">
          <h2 className="font-semibold text-ink-secondary mb-4">Crear nuevo usuario</h2>
          <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-sm font-medium text-ink-secondary mb-1">Usuario</label>
              <input
                type="text"
                required
                autoComplete="username"
                value={form.username}
                onChange={e => setForm(f => ({ ...f, username: e.target.value }))}
                className={inputCls}
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-ink-secondary mb-1">Contraseña</label>
              <input
                type="password"
                required
                autoComplete="new-password"
                value={form.password}
                onChange={e => setForm(f => ({ ...f, password: e.target.value }))}
                className={inputCls}
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-ink-secondary mb-1">Rol</label>
              <select
                value={form.role}
                onChange={e => setForm(f => ({ ...f, role: e.target.value as UserRole }))}
                className={inputCls}
              >
                <option value="user">Usuario</option>
                <option value="analyst">Analista</option>
                <option value="admin">Admin</option>
              </select>
            </div>
            {formError && (
              <p className="md:col-span-3 text-sm text-accent-red bg-accent-red/10 border border-accent-red/30 rounded-lg px-3 py-2">{formError}</p>
            )}
            <div className="md:col-span-3 flex gap-3">
              <button
                type="submit"
                disabled={createMutation.isPending}
                className="bg-accent-blue text-white px-4 py-2 rounded-lg hover:bg-blue-400 disabled:opacity-60 transition-colors"
              >
                {createMutation.isPending ? 'Creando...' : 'Crear'}
              </button>
              <button
                type="button"
                onClick={() => { setShowForm(false); setFormError('') }}
                className="px-4 py-2 rounded-lg border border-surface-border text-ink-secondary hover:bg-surface-secondary transition-colors"
              >
                Cancelar
              </button>
            </div>
          </form>
        </div>
      )}

      <div className="bg-surface-panel border border-surface-border rounded-xl overflow-hidden">
        <table className="w-full">
          <thead className="bg-surface-secondary border-b border-surface-border">
            <tr>
              {['#', 'Usuario', 'Rol', 'Estado', 'Creado', ''].map(h => (
                <th key={h} className="px-4 py-3 text-left text-xs font-semibold text-ink-secondary uppercase">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {users.map((u: any) => (
              <tr key={u.id} className="border-b border-surface-border hover:bg-surface-secondary transition-colors">
                <td className="px-4 py-3 text-sm text-ink-muted">{u.id}</td>
                <td className="px-4 py-3 text-sm font-medium text-ink-primary">{u.username}</td>
                <td className="px-4 py-3">
                  <span className={`px-2 py-1 rounded-full text-xs font-bold ${
                    u.role === 'admin' ? 'bg-accent-purple/20 text-accent-purple'
                    : u.role === 'analyst' ? 'bg-accent-orange/20 text-accent-orange'
                    : 'bg-accent-blue/20 text-accent-blue'
                  }`}>
                    {u.role}
                  </span>
                </td>
                <td className="px-4 py-3">
                  <span className={`px-2 py-1 rounded-full text-xs font-bold ${u.is_active ? 'bg-accent-green/20 text-accent-green' : 'bg-accent-red/20 text-accent-red'}`}>
                    {u.is_active ? 'Activo' : 'Inactivo'}
                  </span>
                </td>
                <td className="px-4 py-3 text-xs text-ink-muted">{new Date(u.created_at).toLocaleDateString('es')}</td>
                <td className="px-4 py-3">
                  <button
                    onClick={() => {
                      if (window.confirm(`¿Eliminar usuario "${u.username}"?`)) {
                        deleteMutation.mutate(u.id)
                      }
                    }}
                    className="text-accent-red hover:text-red-400 transition-colors"
                  >
                    <Trash2 size={14} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
