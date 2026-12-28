import './popup.css'
import {
  createRandomAlias,
  createTempInbox24h,
  extractSafeHostname,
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
}

async function getConfig(): Promise<ExtensionConfig | null> {
  const stored = await chrome.storage.local.get(STORAGE_CONFIG_KEY)
  const cfg = stored[STORAGE_CONFIG_KEY] as ExtensionConfig | undefined
  if (!cfg?.baseUrl || !cfg?.apiKey) return null
  return cfg
}

async function getRecent(): Promise<CreatedAliasRecord[]> {
  const stored = await chrome.storage.local.get(STORAGE_RECENT_KEY)
  const list = stored[STORAGE_RECENT_KEY]
  return Array.isArray(list) ? (list as CreatedAliasRecord[]) : []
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
    meta.textContent = `${item.kind === 'temporary' ? '24h temp' : 'alias'}${item.note ? ` · ${item.note}` : ''}`

    info.append(addr, meta)

    const copyBtn = document.createElement('button')
    copyBtn.type = 'button'
    copyBtn.className = 'copy-mini'
    copyBtn.textContent = 'Copy'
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
  const config = await getConfig()
  if (!config) {
    settingsPanel.open = true
    setStatus('error', 'Configure MailForge Base URL and API key first.')
    return
  }
  btnCreateAlias.disabled = true
  btnCreateTemp.disabled = true
  setStatus('', kind === 'temporary' ? 'Creating temp inbox…' : 'Creating alias…')
  try {
    const hostname = await getActiveTabHostname()
    const record =
      kind === 'temporary'
        ? await createTempInbox24h({ config, hostname })
        : await createRandomAlias({ config, hostname })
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
    await chrome.storage.local.set({ [STORAGE_CONFIG_KEY]: { baseUrl, apiKey } })
    settingsPanel.open = false
    setStatus('ok', 'Connection settings saved locally.')
  } catch (err) {
    setStatus('error', err instanceof Error ? err.message : 'Invalid settings.')
  }
})

btnCreateAlias.addEventListener('click', () => {
  void handleCreate('permanent')
})

btnCreateTemp.addEventListener('click', () => {
  void handleCreate('temporary')
})

async function init() {
  const config = await getConfig()
  if (config) {
    baseUrlInput.value = config.baseUrl
    apiKeyInput.value = config.apiKey
  } else {
    settingsPanel.open = true
  }
  renderRecent(await getRecent())
}

void init()
