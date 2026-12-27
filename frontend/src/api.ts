import { currentLang, t } from './i18n'

const TOKEN_KEY = 'cp_token'

export const getToken = (): string => localStorage.getItem(TOKEN_KEY) ?? ''
export const setToken = (tk: string): void => localStorage.setItem(TOKEN_KEY, tk.trim())
export const clearToken = (): void => localStorage.removeItem(TOKEN_KEY)

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

function baseHeaders(): Record<string, string> {
  return { 'Content-Type': 'application/json', 'Accept-Language': currentLang() }
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = baseHeaders()
  const token = getToken()
  if (token) headers.Authorization = `Bearer ${token}`
  const res = await fetch(path, {
    ...init,
    headers: { ...headers, ...(init?.headers as Record<string, string> | undefined) },
  })
  if (res.status === 401) {
    clearToken()
    throw new ApiError(401, t('انتهت الجلسة أو التوكن غير صحيح'))
  }
  if (!res.ok) {
    let detail = t('خطأ {status}', { status: res.status })
    try {
      const body = await res.json()
      if (body?.detail) detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail)
    } catch {
      /* ignore */
    }
    throw new ApiError(res.status, detail)
  }
  return (await res.json()) as T
}

export async function verifyToken(token: string): Promise<boolean> {
  const res = await fetch('/api/overview', {
    headers: { Authorization: `Bearer ${token}`, 'Accept-Language': currentLang() },
  })
  return res.ok
}
