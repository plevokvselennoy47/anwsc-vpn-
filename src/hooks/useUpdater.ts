import { useCallback, useEffect, useState } from 'react'
import { invoke, isTauri } from '../lib/tauri'
import { APP_VERSION } from '../lib/version'
import type { UpdateInfo } from '../types'

/** Проверка обновлений по release-манифесту. */
export function useUpdater(updateUrl: string) {
  const [info, setInfo] = useState<UpdateInfo | null>(null)
  const [checking, setChecking] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const check = useCallback(
    async (url: string = updateUrl) => {
      const target = url.trim()
      if (!target) {
        setError('Укажите HTTPS-URL release-манифеста')
        return
      }
      if (!isTauri()) {
        setError('Проверка обновлений доступна в десктопном приложении')
        return
      }

      setChecking(true)
      setError(null)
      try {
        const result = await invoke<UpdateInfo>('check_for_updates', {
          current: APP_VERSION,
          url: target,
        })
        if (!result) {
          setError('Бэкенд не вернул результат проверки')
          return
        }
        setInfo(result)
      } catch (caught) {
        setError(caught instanceof Error ? caught.message : 'Не удалось проверить обновления')
      } finally {
        setChecking(false)
      }
    },
    [updateUrl],
  )

  useEffect(() => {
    if (!updateUrl.trim()) return
    void check(updateUrl)
  }, [updateUrl, check])

  return { info, checking, error, check }
}
