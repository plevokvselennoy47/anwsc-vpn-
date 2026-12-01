import { useEffect, useMemo, useState } from 'react'
import Icon from './Icon'
import { useUpdater } from '../hooks/useUpdater'
import { APP_NAME, APP_VERSION } from '../lib/version'
import releaseRaw from '../../release?raw'
import type { AppSettings } from '../types'

interface ReleaseEntry {
  version: string
  date?: string
  details: string
}

interface ReleaseManifest {
  app?: string
  version?: string
  artifact?: string
  history?: ReleaseEntry[]
}

interface UpdatesProps {
  settings: AppSettings
  onChange: (settings: AppSettings) => void
  onSave: (nextSettings?: AppSettings) => void | Promise<void>
  saveState: 'idle' | 'saving' | 'saved' | 'error'
}

const RELEASE_EXAMPLE = 'https://example.com/anwsc-zpn/release'

function readBundledRelease(): ReleaseManifest {
  try {
    const parsed = JSON.parse(releaseRaw) as ReleaseManifest
    return {
      app: parsed.app,
      version: parsed.version,
      artifact: parsed.artifact,
      history: Array.isArray(parsed.history)
        ? parsed.history.filter(
            (entry) =>
              entry &&
              typeof entry.version === 'string' &&
              typeof entry.details === 'string',
          )
        : [],
    }
  } catch {
    return {}
  }
}

export default function Updates({ settings, onChange, onSave, saveState }: UpdatesProps) {
  const [draftUrl, setDraftUrl] = useState(settings.updateUrl)
  const release = useMemo(readBundledRelease, [])
  const updater = useUpdater(settings.updateUrl)

  useEffect(() => {
    setDraftUrl(settings.updateUrl)
  }, [settings.updateUrl])

  const commitUrl = (url: string) => {
    const normalized = url.trim()
    setDraftUrl(normalized)
    const nextSettings = { ...settings, updateUrl: normalized }
    onChange(nextSettings)
    void onSave(nextSettings)
  }

  const handleCheck = () => {
    void updater.check(draftUrl)
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <section className="panel rounded-2xl border border-line p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <div className="w-12 h-12 rounded-xl bg-blue-500/15 flex items-center justify-center flex-shrink-0">
              <Icon name="fa-rotate" className="text-blue-300 text-xl" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-content">Обновления</h2>
              <p className="text-xs text-muted mt-0.5">
                Проверка по release-манифесту
              </p>
            </div>
          </div>
          <div className="text-right">
            <p className="text-sm font-semibold text-content">{APP_NAME} v{APP_VERSION}</p>
            <p className="text-[11px] text-muted mt-0.5">
              {updater.info ? `${updater.info.platform} · ${updater.info.channel}` : 'канал stable'}
            </p>
          </div>
        </div>
      </section>

      <section className="panel rounded-2xl border border-line p-6">
        <h3 className="text-lg font-semibold text-content mb-2">
          <Icon name="fa-link" className="mr-2 text-cyan-400" />
          Источник обновлений
        </h3>
        <p className="text-xs text-muted mb-4">
          Укажите HTTPS-адрес файла <code>release</code>. Запрос выполняет бэкенд: `http://`,
          localhost и приватные адреса отклоняются. Оставьте поле пустым, чтобы проверка не
          запускалась автоматически.
        </p>
        <div className="space-y-3">
          <label className="block text-sm text-muted" htmlFor="update-url">
            URL release-манифеста
          </label>
          <input
            id="update-url"
            type="url"
            value={draftUrl}
            onChange={(event) => setDraftUrl(event.target.value)}
            className="input w-full font-mono"
            placeholder="https://example.com/anwsc-zpn/release"
            maxLength={2048}
            autoComplete="off"
            spellCheck={false}
          />
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleCheck}
              disabled={updater.checking || !draftUrl.trim()}
              className="px-4 py-2 rounded-lg bg-blue-500/20 text-blue-300 text-sm inline-flex items-center gap-2 disabled:opacity-50"
            >
              <Icon name={updater.checking ? 'fa-spinner' : 'fa-rotate'} spin={updater.checking} />
              {updater.checking ? 'Проверяем…' : 'Проверить'}
            </button>
            <button
              type="button"
              onClick={() => commitUrl(draftUrl)}
              disabled={draftUrl.trim() === settings.updateUrl || saveState === 'saving'}
              className="px-4 py-2 rounded-lg subtle-panel border border-line text-sm text-muted hover:text-content disabled:opacity-50"
            >
              Сохранить URL
            </button>
            <button
              type="button"
              onClick={() => setDraftUrl(RELEASE_EXAMPLE)}
              className="px-4 py-2 rounded-lg subtle-panel border border-line text-sm text-muted hover:text-content"
            >
              Пример формата
            </button>
          </div>
          {saveState === 'saved' && (
            <p className="text-xs text-emerald-400">URL сохранён</p>
          )}
          {saveState === 'error' && (
            <p role="alert" className="text-xs text-red-400">
              Не удалось сохранить URL. Проверьте, что это HTTPS-ссылка.
            </p>
          )}
          {updater.error && (
            <p role="alert" className="text-xs text-red-400">
              {updater.error}
            </p>
          )}
        </div>
      </section>

      {updater.info && (
        <section
          className={`panel rounded-2xl border p-6 ${
            updater.info.available
              ? 'border-emerald-500/30 bg-emerald-500/5'
              : 'border-line'
          }`}
        >
          <div className="flex items-start gap-3">
            <Icon
              name={updater.info.available ? 'fa-check' : 'fa-shield-halved'}
              className={
                updater.info.available ? 'text-emerald-400 mt-0.5' : 'text-blue-400 mt-0.5'
              }
            />
            <div className="min-w-0 flex-1">
              <p className="text-sm font-medium text-content">
                {updater.info.available
                  ? `Доступна версия ${updater.info.latest}`
                  : `Версия ${updater.info.latest} актуальна`}
              </p>
              <p className="text-xs text-muted mt-1">
                Текущая: {updater.info.current} · платформа: {updater.info.platform}
              </p>
              {updater.info.details && (
                <pre className="text-xs text-content mt-3 whitespace-pre-line font-sans">
                  {updater.info.details}
                </pre>
              )}
              {updater.info.available && (
                <div className="mt-4">
                  {updater.info.link ? (
                    <a
                      href={updater.info.link}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-500/15 text-emerald-300 text-sm hover:bg-emerald-500/25"
                    >
                      <Icon name="fa-download" />
                      Скачать обновление
                      <Icon name="fa-external-link-alt" />
                    </a>
                  ) : (
                    <p className="text-xs text-muted">
                      Публичная ссылка на загрузку не настроена. Используйте встроенный
                      самораспаковщик из release-ленты.
                    </p>
                  )}
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      <section className="panel rounded-2xl border border-line p-6">
        <h3 className="text-lg font-semibold text-content mb-4">
          <Icon name="fa-clock" className="mr-2 text-purple-400" />
          Release-лента
        </h3>
        {release.history && release.history.length > 0 ? (
          <ol className="space-y-4">
            {release.history.map((entry) => (
              <li
                key={entry.version}
                className="subtle-panel rounded-xl border border-line p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-sm font-semibold text-content">
                    v{entry.version}
                    {entry.version === APP_VERSION && (
                      <span className="ml-2 text-[10px] text-blue-300">текущая</span>
                    )}
                  </p>
                  {entry.date && <p className="text-[11px] text-muted">{entry.date}</p>}
                </div>
                <pre className="text-xs text-muted mt-2 whitespace-pre-line font-sans">
                  {entry.details}
                </pre>
              </li>
            ))}
          </ol>
        ) : (
          <p className="text-sm text-muted">Лента обновлений пока пуста.</p>
        )}
        {release.artifact && (
          <p className="text-[11px] text-muted mt-4">
            Комплект поставки: <code>{release.artifact}</code>
          </p>
        )}
      </section>
    </div>
  )
}
