export type UserRole = 'admin' | 'analyst' | 'user'

export interface User {
  id: number
  username: string
  role: UserRole
  is_active: boolean
  created_at: string
}

export interface LoginRequest {
  username: string
  password: string
}

export interface TokenResponse {
  access_token: string
  token_type: string
  user: User
}

export interface UserCreate {
  username: string
  password: string
  role: UserRole
}
