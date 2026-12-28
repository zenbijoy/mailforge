import { describe, expect, it } from 'vitest'
import { buildIframeSrcDoc, sanitizeEmailHtml, stripTrackingParams } from '../sanitize'

describe('sanitizeEmailHtml', () => {
  it('strips script, onerror, svg, iframe, and javascript: URLs', () => {
    const hostile = `
      <div>
        <p>Hello</p>
        <script>alert('xss')</script>
        <img src="x" onerror="alert(1)">
        <svg onload="alert(2)"><circle r="5"></circle></svg>
        <iframe src="https://evil.example"></iframe>
        <a href="javascript:alert(3)">Click me</a>
      </div>
    `
    const result = sanitizeEmailHtml(hostile)
    expect(result.html).toContain('<p>Hello</p>')
    expect(result.html.toLowerCase()).not.toContain('<script')
    expect(result.html.toLowerCase()).not.toContain('onerror')
    expect(result.html.toLowerCase()).not.toContain('<svg')
    expect(result.html.toLowerCase()).not.toContain('<iframe')
    expect(result.html.toLowerCase()).not.toContain('javascript:')
  })

  it('blocks remote images by default and allows opt-in per message', () => {
    const html = '<p>Logo: <img src="https://tracker.example/pixel.png" alt="tracker"></p>'
    const blocked = sanitizeEmailHtml(html)
    expect(blocked.blockedRemoteImages).toBe(1)
    expect(blocked.html).not.toContain('https://tracker.example/pixel.png')
    expect(blocked.html).toContain('data-blocked-remote-image="1"')

    const allowed = sanitizeEmailHtml(html, { allowRemoteImages: true })
    expect(allowed.blockedRemoteImages).toBe(0)
    expect(allowed.html).toContain('https://tracker.example/pixel.png')
  })

  it('strips tracking parameters and detects link text vs href mismatch', () => {
    const cleaned = stripTrackingParams(
      'https://example.com/verify?token=abc&utm_source=email&utm_medium=cpc&fbclid=xyz&gclid=123',
    )
    expect(cleaned.removed).toBe(4)
    expect(cleaned.url).toBe('https://example.com/verify?token=abc')

    const html = '<a href="https://evil.example/login?utm_campaign=phish">https://bank.example/login</a>'
    const res = sanitizeEmailHtml(html)
    expect(res.strippedTrackingParams).toBe(1)
    expect(res.linkMismatches).toBe(1)
    expect(res.html).not.toContain('utm_campaign')
    expect(res.html).toContain('rel="noopener noreferrer nofollow"')
  })

  it('builds iframe srcDoc with strict CSP blocking scripts and remote images', () => {
    const doc = buildIframeSrcDoc('<p>Safe</p>', false, true)
    expect(doc).toContain("default-src 'none'")
    expect(doc).toContain('img-src data: cid:')
    expect(doc).not.toContain('img-src https:')
    expect(doc).toContain("base-uri 'none'")
    expect(doc).toContain("form-action 'none'")
  })
})
