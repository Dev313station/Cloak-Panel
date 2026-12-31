import { currentLang, t } from './i18n'

const TOKEN_KEY = 'cp_token'

export const getToken = (): string => localStorage.getItem(TOKEN_KEY) ?? ''
export const setToken = (tk: string): void => localStorage.setItem(TOKEN_KEY, tk.trim())
export const clearToken = (): void => localStorage.removeItem(TOKEN_KEY)

export class ApiError extends Error {
  status: number
  body?: unknown
  constructor(status: number, message: string, body?: unknown) {
    super(message)
    this.status = status
    this.body = body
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
    let body: unknown
    try {
      body = await res.json()
      const b = body as { detail?: unknown } | null
      if (b?.detail) detail = typeof b.detail === 'string' ? b.detail : JSON.stringify(b.detail)
    } catch {
      /* ignore */
    }
    throw new ApiError(res.status, detail, body)
  }
  return (await res.json()) as T
}

export async function verifyToken(token: string): Promise<boolean> {
  const res = await fetch('/api/overview', {
    headers: { Authorization: `Bearer ${token}`, 'Accept-Language': currentLang() },
  })
  return res.ok
}
