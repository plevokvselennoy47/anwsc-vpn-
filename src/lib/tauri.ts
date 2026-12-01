/**
 * Тонкая обёртка над Tauri v2. В обычном браузере (или в preview) все вызовы
 * становятся безопасными no-op — приложение продолжает работать в демо-режиме.
 *
 * `withGlobalTauri` отключён, поэтому официальный API загружается лениво и
 * только внутри Tauri. Это уменьшает глобальную поверхность для XSS/сторонних
 * скриптов: команды не публикуются в `window`.
 */
export function isTauri(): boolean {
  if (typeof window === 'undefined') return false
  return '__TAURI_INTERNALS__' in window
}

export async function invoke<T>(command: string, args?: Record<string, unknown>): Promise<T | null> {
  if (!isTauri()) return null

  try {
    const api = await import('@tauri-apps/api/core')
    return await api.invoke<T>(command, args)
  } catch (error) {
    console.warn(`Tauri command "${command}" failed:`, error)
    throw error
  }
}
