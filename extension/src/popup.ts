import './popup.css'
import {
  createRandomAlias,
  createTempInbox24h,
  extractSafeHostname,
  originPatternForBaseUrl,
  sanitizeRecentList,
  validateApiKey,
  validateBaseUrl,
  type CreatedAliasRecord,
  type ExtensionConfig,
} from './api'

const STORAGE_CONFIG_KEY = 'mf_ext_config'
const STORAGE_RECENT_KEY = 'mf_ext_recent'
const MAX_RECENT = 8

const btnCreateAlias = document.getElementById('btn-create-alias') as HTMLButtonElement
const btnCreateTemp = document.getElementById('btn-create-temp') as HTMLButtonElement
const statusEl = document.getElementById('status') as HTMLDivElement
const recentListEl = document.getElementById('recent-list') as HTMLUListElement
const settingsPanel = document.getElementById('settings-panel') as HTMLDetailsElement
const settingsForm = document.getElementById('settings-form') as HTMLFormElement
const baseUrlInput = document.getElementById('base-url') as HTMLInputElement
const apiKeyInput = document.getElementById('api-key') as HTMLInputElement
const btnClearSettings = document.getElementById('btn-clear-settings') as HTMLButtonElement

function setStatus(kind: 'ok' | 'error' | '', text: string) {
  if (!text) {
    statusEl.hidden = true
    statusEl.textContent = ''
    statusEl.className = 'status'
    return
  }
  statusEl.hidden = false
  statusEl.textContent = text
  statusEl.className = `status ${kind}`.trim()
  statusEl.setAttribute('role', kind === 'error' ? 'alert' : 'status')
}

async function getConfig(): Promise<ExtensionConfig | null> {
  const stored = await chrome.storage.local.get(STORAGE_CONFIG_KEY)
  const cfg = stored[STORAGE_CONFIG_KEY] as ExtensionConfig | undefined
  if (!cfg?.baseUrl || !cfg?.apiKey) return null
  try {
    return { baseUrl: validateBaseUrl(cfg.baseUrl), apiKey: validateApiKey(cfg.apiKey) }
  } catch {
    return null
  }
}

/**
 * Without a host permission the popup's fetch is CORS-blocked (Core does
 * not allow extension origins). Request access to exactly the origin the
 * user configured; must be called from a user gesture.
 */
async function ensureHostPermission(baseUrl: string): Promise<boolean> {
  try {
    const pattern = originPatternForBaseUrl(baseUrl)
    if (await chrome.permissions.contains({ origins: [pattern] })) return true
    return await chrome.permissions.request({ origins: [pattern] })
  } catch {
    return false
  }
}

async function getRecent(): Promise<CreatedAliasRecord[]> {
  const stored = await chrome.storage.local.get(STORAGE_RECENT_KEY)
  return sanitizeRecentList(stored[STORAGE_RECENT_KEY])
}

// Reuse one idempotency key per create kind until it succeeds: if a
// request times out after the server processed it, the user's retry must
// not mint a second alias.
const pendingIdempotencyKeys: Partial<Record<'permanent' | 'temporary', string>> = {}
function pendingKey(kind: 'permanent' | 'temporary'): string {
  pendingIdempotencyKeys[kind] ??= crypto.randomUUID()
  return pendingIdempotencyKeys[kind]
}

async function pushRecent(record: CreatedAliasRecord) {
  const current = await getRecent()
  const updated = [record, ...current.filter((item) => item.address !== record.address)].slice(
    0,
    MAX_RECENT,
  )
  await chrome.storage.local.set({ [STORAGE_RECENT_KEY]: updated })
  renderRecent(updated)
}

function renderRecent(items: CreatedAliasRecord[]) {
  recentListEl.innerHTML = ''
  if (items.length === 0) {
    const empty = document.createElement('li')
    empty.className = 'recent-meta'
    empty.textContent = 'No aliases created yet.'
    recentListEl.appendChild(empty)
    return
  }
  for (const item of items) {
    const li = document.createElement('li')
    li.className = 'recent-item'

    const info = document.createElement('div')
    info.style.minWidth = '0'
    info.style.flex = '1'

    const addr = document.createElement('div')
    addr.className = 'recent-addr'
    addr.textContent = item.address

    const meta = document.createElement('div')
    meta.className = 'recent-meta'
    const expired =
      item.kind === 'temporary' &&
      item.expiresAt != null &&
      Date.parse(item.expiresAt) <= Date.now()
    meta.textContent = `${item.kind === 'temporary' ? '24h temp' : 'alias'}${expired ? ' · expired' : ''}${item.note ? ` · ${item.note}` : ''}`

    info.append(addr, meta)

    const copyBtn = document.createElement('button')
    copyBtn.type = 'button'
    copyBtn.className = 'copy-mini'
    copyBtn.textContent = 'Copy'
    copyBtn.setAttribute('aria-label', `Copy ${item.address}`)
    copyBtn.addEventListener('click', () => {
      void copyAddress(item.address)
    })

    li.append(info, copyBtn)
    recentListEl.appendChild(li)
  }
}

async function copyAddress(address: string) {
  try {
    await navigator.clipboard.writeText(address)
    setStatus('ok', `Copied: ${address}`)
  } catch {
    setStatus('error', `Created: ${address} (copy manually)`)
  }
}

async function getActiveTabHostname(): Promise<string | undefined> {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
    return extractSafeHostname(tab?.url)
  } catch {
    return undefined
  }
}

async function handleCreate(kind: 'permanent' | 'temporary') {
  // Disable synchronously so a double-click cannot create two aliases.
  btnCreateAlias.disabled = true
  btnCreateTemp.disabled = true
  const config = await getConfig()
  if (!config) {
    btnCreateAlias.disabled = false
    btnCreateTemp.disabled = false
    settingsPanel.open = true
    setStatus('error', 'Configure MailForge Base URL and API key first.')
    return
  }
  if (!(await ensureHostPermission(config.baseUrl))) {
    btnCreateAlias.disabled = false
    btnCreateTemp.disabled = false
    setStatus(
      'error',
      'Host access to your MailForge server was not granted, so the extension cannot reach it.',
    )
    return
  }
  setStatus('', kind === 'temporary' ? 'Creating temp inbox…' : 'Creating alias…')
  try {
    const hostname = await getActiveTabHostname()
    const idempotencyKey = pendingKey(kind)
    const record =
      kind === 'temporary'
        ? await createTempInbox24h({ config, hostname, idempotencyKey })
        : await createRandomAlias({ config, hostname, idempotencyKey })
    delete pendingIdempotencyKeys[kind]
    await pushRecent(record)
    await copyAddress(record.address)
  } catch (err) {
    setStatus('error', err instanceof Error ? err.message : 'Request failed.')
  } finally {
    btnCreateAlias.disabled = false
    btnCreateTemp.disabled = false
  }
}

settingsForm.addEventListener('submit', async (event) => {
  event.preventDefault()
  try {
    const baseUrl = validateBaseUrl(baseUrlInput.value)
    const apiKey = validateApiKey(apiKeyInput.value)
    baseUrlInput.value = baseUrl
    // Request host permission FIRST, while the submit gesture is still
    // active; awaiting storage first can lose transient activation
    // (Firefox) and the permission prompt then never appears.
    const granted = await ensureHostPermission(baseUrl)
    await chrome.storage.local.set({ [STORAGE_CONFIG_KEY]: { baseUrl, apiKey } })
    settingsPanel.open = false
    setStatus(
      granted ? 'ok' : 'error',
      granted
        ? 'Connection settings saved locally.'
        : 'Settings saved, but host access was not granted — creation will fail until it is.',
    )
  } catch (err) {
    setStatus('error', err instanceof Error ? err.message : 'Invalid settings.')
  }
})

btnClearSettings.addEventListener('click', () => {
  void (async () => {
    const config = await getConfig().catch(() => null)
    await chrome.storage.local.remove([STORAGE_CONFIG_KEY, STORAGE_RECENT_KEY])
    if (config) {
      // Also revoke the granted host access; removing settings alone left
      // the extension able to reach the server origin.
      await chrome.permissions
        .remove({ origins: [originPatternForBaseUrl(config.baseUrl)] })
        .catch(() => false)
    }
    baseUrlInput.value = ''
    apiKeyInput.value = ''
    renderRecent([])
    settingsPanel.open = true
    setStatus(
      'ok',
      'Saved settings, API key, recent aliases and host access removed from this browser.',
    )
  })()
})

btnCreateAlias.addEventListener('click', () => {
  void handleCreate('permanent')
})

btnCreateTemp.addEventListener('click', () => {
  void handleCreate('temporary')
})

async function init() {
  const config = await getConfig().catch(() => null)
  if (config) {
    baseUrlInput.value = config.baseUrl
    apiKeyInput.value = config.apiKey
  } else {
    settingsPanel.open = true
  }
  renderRecent(await getRecent().catch(() => []))
}

void init()
