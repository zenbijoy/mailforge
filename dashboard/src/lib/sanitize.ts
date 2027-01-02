import DOMPurify from 'dompurify'

export interface SanitizeResult {
  html: string
  blockedRemoteImages: number
  strippedTrackingParams: number
  linkMismatches: number
}

const TRACKING_PARAM_PREFIXES = ['utm_']
const TRACKING_PARAMS = new Set([
  'fbclid',
  'gclid',
  'yclid',
  'mc_eid',
  'mc_cid',
  'igshid',
  'msclkid',
  'ref_src',
  'ref_url',
  'mkt_tok',
  'vero_id',
  'vero_conv',
  's_kwcid',
])

const REMOTE_URL_RE = /^(?:https?:)?\/\//i
const SAFE_IMG_DATA_RE = /^data:image\/(?:png|jpe?g|gif|webp);base64,/i

function isTrackingParam(name: string): boolean {
  const lower = name.toLowerCase()
  if (TRACKING_PARAMS.has(lower)) return true
  return TRACKING_PARAM_PREFIXES.some((prefix) => lower.startsWith(prefix))
}

export function stripTrackingParams(rawUrl: string): { url: string; removed: number } {
  try {
    const parsed = new URL(rawUrl)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { url: rawUrl, removed: 0 }
    }
    let removed = 0
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (isTrackingParam(key)) {
        parsed.searchParams.delete(key)
        removed += 1
      }
    }
    return { url: removed > 0 ? parsed.toString() : rawUrl, removed }
  } catch {
    return { url: rawUrl, removed: 0 }
  }
}

function detectLinkMismatch(anchorText: string, href: string): boolean {
  const trimmed = anchorText.trim()
  if (!/^https?:\/\//i.test(trimmed) && !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+/i.test(trimmed)) {
    return false
  }
  try {
    const targetHost = new URL(href).hostname.toLowerCase().replace(/^www\./, '')
    const textUrl = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed.split(/\s+/)[0]}`
    const displayHost = new URL(textUrl).hostname.toLowerCase().replace(/^www\./, '')
    return Boolean(displayHost && targetHost && displayHost !== targetHost)
  } catch {
    return false
  }
}

export function sanitizeEmailHtml(
  rawHtml: string,
  options: { allowRemoteImages?: boolean } = {},
): SanitizeResult {
  const allowRemoteImages = options.allowRemoteImages ?? false

  // First pass: DOMPurify strict allow-list (zero scripts/styles/iframes/svgs/forms/objects).
  const cleaned = DOMPurify.sanitize(rawHtml, {
    USE_PROFILES: { html: true },
    FORBID_TAGS: [
      'script',
      'style',
      'iframe',
      'frame',
      'frameset',
      'object',
      'embed',
      'applet',
      'svg',
      'math',
      'form',
      'input',
      'button',
      'textarea',
      'select',
      'base',
      'meta',
      'link',
      'noscript',
    ],
    FORBID_ATTR: ['srcdoc', 'formaction', 'xlink:href'],
    ALLOW_DATA_ATTR: false,
  })

  if (typeof DOMParser === 'undefined') {
    return {
      html: cleaned,
      blockedRemoteImages: 0,
      strippedTrackingParams: 0,
      linkMismatches: 0,
    }
  }

  const parser = new DOMParser()
  const doc = parser.parseFromString(cleaned, 'text/html')
  let blockedRemoteImages = 0
  let strippedTrackingParams = 0
  let linkMismatches = 0

  for (const el of Array.from(doc.querySelectorAll('*'))) {
    // Strip any inline background image urls when remote images are blocked.
    const style = el.getAttribute('style')
    if (style && !allowRemoteImages && /url\s*\(/i.test(style)) {
      el.setAttribute('style', style.replace(/url\s*\([^)]*\)/gi, 'none'))
      blockedRemoteImages += 1
    }
    if (el.hasAttribute('background')) {
      if (!allowRemoteImages) {
        el.removeAttribute('background')
        blockedRemoteImages += 1
      }
    }
  }

  for (const img of Array.from(doc.querySelectorAll('img'))) {
    const src = (img.getAttribute('src') || '').trim()
    const srcset = (img.getAttribute('srcset') || '').trim()

    if (srcset && !allowRemoteImages) {
      img.removeAttribute('srcset')
      blockedRemoteImages += 1
    }

    if (!src) continue
    if (REMOTE_URL_RE.test(src)) {
      if (!allowRemoteImages) {
        img.removeAttribute('src')
        img.setAttribute('data-blocked-remote-image', '1')
        if (!img.getAttribute('alt')) {
          img.setAttribute('alt', '[Remote image blocked]')
        }
        blockedRemoteImages += 1
      }
    } else if (/^cid:/i.test(src) || SAFE_IMG_DATA_RE.test(src)) {
      // Allowed inline safe image.
    } else if (/^(?:javascript|vbscript|data:text\/html)/i.test(src)) {
      img.removeAttribute('src')
    }
  }

  for (const source of Array.from(doc.querySelectorAll('source'))) {
    const srcset = (source.getAttribute('srcset') || '').trim()
    // Any remote candidate anywhere in the srcset counts, not just a
    // leading one ("/local.png 1x, https://tracker/x.png 2x" bypass).
    if (srcset && !allowRemoteImages && /(?:https?:)?\/\//i.test(srcset)) {
      source.removeAttribute('srcset')
      blockedRemoteImages += 1
    }
    const src = (source.getAttribute('src') || '').trim()
    if (src && !allowRemoteImages && REMOTE_URL_RE.test(src)) {
      source.removeAttribute('src')
      blockedRemoteImages += 1
    }
  }

  // Remote media/posters are never needed to read mail; strip when blocked
  // (the iframe CSP also blocks them, this keeps stats honest).
  if (!allowRemoteImages) {
    for (const media of Array.from(doc.querySelectorAll('video, audio'))) {
      for (const attr of ['src', 'poster']) {
        const value = (media.getAttribute(attr) || '').trim()
        if (value && REMOTE_URL_RE.test(value)) {
          media.removeAttribute(attr)
          blockedRemoteImages += 1
        }
      }
    }
  }

  for (const link of Array.from(doc.querySelectorAll('a'))) {
    const rawHref = (link.getAttribute('href') || '').trim()
    if (!rawHref) continue
    link.removeAttribute('ping')
    if (/^(?:javascript|vbscript|data:)/i.test(rawHref)) {
      link.removeAttribute('href')
      continue
    }
    const { url, removed } = stripTrackingParams(rawHref)
    if (removed > 0) {
      link.setAttribute('href', url)
      strippedTrackingParams += removed
    }
    if (detectLinkMismatch(link.textContent || '', url)) {
      linkMismatches += 1
    }
    link.setAttribute('target', '_blank')
    link.setAttribute('rel', 'noopener noreferrer nofollow')
  }

  return {
    html: doc.body.innerHTML,
    blockedRemoteImages,
    strippedTrackingParams,
    linkMismatches,
  }
}

export function buildIframeSrcDoc(sanitizedHtml: string, allowRemoteImages: boolean, dark: boolean): string {
  const imgPolicy = allowRemoteImages ? 'https: data: cid:' : 'data: cid:'
  const csp = `default-src 'none'; img-src ${imgPolicy}; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';`
  const bg = dark ? '#111114' : '#ffffff'
  const fg = dark ? '#f4f4f5' : '#0f172a'
  const link = dark ? '#2dd4bf' : '#0f766e'

  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><style>body{margin:0;padding:16px;font-family:system-ui,-apple-system,sans-serif;font-size:14px;line-height:1.55;background:${bg};color:${fg};overflow-wrap:anywhere;}a{color:${link};}img{max-width:100%;height:auto;}img[data-blocked-remote-image]{display:inline-block;padding:2px 6px;border:1px dashed #94a3b8;border-radius:4px;font-size:11px;color:#64748b;}pre,code{white-space:pre-wrap;word-break:break-word;}</style></head><body>${sanitizedHtml}</body></html>`
}
