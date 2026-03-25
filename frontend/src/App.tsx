import React from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import Dashboard from './pages/Dashboard'
import UploadPage from './pages/UploadPage'
import AnalysesList from './pages/AnalysesList'
import AnalysisDetail from './pages/AnalysisDetail'
import LoginPage from './pages/LoginPage'
import UsersPage from './pages/UsersPage'
import ConfiguracionesPage from './pages/ConfiguracionesPage'
import { AuthProvider, useAuth } from './contexts/AuthContext'
import Sidebar from './components/Sidebar'

const qc = new QueryClient({
  defaultOptions: { queries: { refetchOnWindowFocus: false } },
})

function RequireAnalyst({ children }: { children: React.ReactNode }) {
  const { user } = useAuth()
  if (user?.role === 'user') return <Navigate to="/upload" replace />
  return <>{children}</>
}

function AppRoutes() {
  const { isAuthenticated, isLoading } = useAuth()

  if (isLoading) {
    return (
      <div className="flex items-center justify-center min-h-screen bg-surface-bg">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-accent-blue" />
      </div>
    )
  }

  if (!isAuthenticated) {
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    )
  }

  return (
    <div className="h-screen bg-surface-bg flex overflow-hidden">
      <Sidebar />
      <main className="flex-1 min-w-0 overflow-y-auto overflow-x-hidden p-6">
        <Routes>
          <Route path="/" element={<RequireAnalyst><Dashboard /></RequireAnalyst>} />
          <Route path="/upload" element={<UploadPage />} />
          <Route path="/analyses" element={<AnalysesList />} />
          <Route path="/analysis/:id" element={<AnalysisDetail />} />
          <Route path="/users" element={<UsersPage />} />
          <Route path="/settings" element={<ConfiguracionesPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
  )
}

export default function App() {
  return (
    <QueryClientProvider client={qc}>
      <BrowserRouter>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </BrowserRouter>
    </QueryClientProvider>
  )
}
