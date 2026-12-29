import '@testing-library/jest-dom/vitest'
import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { translate } from '../i18n'
import { MessageDetailPage } from '../../pages/MessageDetailPage'
import { OtpCenterPage } from '../../pages/OtpCenterPage'
import type { EmailMessageDetail, OtpInfo } from '../../types'

const t = (key: Parameters<typeof translate>[1]) => translate('en', key)

describe('dashboard security & OTP UI smoke tests', () => {
  it('renders MessageDetailPage with inert iframe sandbox (zero allow-scripts) and OTP banner', () => {
    const msg: EmailMessageDetail = {
      id: 'msg-1',
      alias_id: 'alias-1',
      alias_address: 'shop@example.com',
      sender: 'noreply@example.org',
      sender_domain: 'example.org',
      subject: 'Your verification code',
      snippet: 'Use 482910 to sign in',
      folder: 'inbox',
      is_read: false,
      leak_flagged: false,
      trust_status: 'verified',
      has_attachments: false,
      otp_status: 'confirmed',
      received_at: '2026-12-27T10:00:00Z',
      text_plain: 'Your code is 482910',
      html_body:
        '<p>Code: 482910</p><script>alert(1)</script><img src="https://tracker.example/p.png" alt="pixel">',
      attachments: [],
      otp: {
        id: 'otp-1',
        message_id: 'msg-1',
        alias_address: 'shop@example.com',
        code: '482910',
        sender: 'noreply@example.org',
        subject: 'Your verification code',
        confidence: 0.96,
        status: 'confirmed',
        signals: ['keyword_subject', 'digits_6'],
        received_at: '2026-12-27T10:00:00Z',
      },
      trust: {
        spf: 'pass',
        dkim: 'pass',
        dmarc: 'pass',
        punycode_flagged: false,
        homograph_flagged: false,
        reply_to_mismatch: false,
        link_mismatch_count: 0,
        warnings: [],
      },
    }

    render(
      <MessageDetailPage
        t={t}
        messageId="msg-1"
        theme="dark"
        initialMessage={msg}
        onBack={vi.fn()}
        onToast={vi.fn()}
      />,
    )

    expect(screen.getByText('482910')).toBeInTheDocument()
    expect(screen.getByText('Confirmed')).toBeInTheDocument()
    expect(screen.getByText(/SPF: PASS/i)).toBeInTheDocument()
    expect(screen.getByText(/1 remote images blocked/i)).toBeInTheDocument()

    const iframe = screen.getByTitle('Your verification code')
    expect(iframe.tagName).toBe('IFRAME')
    // User-clicked links may open in a new tab; the frame itself must stay
    // scriptless and origin-isolated.
    expect(iframe.getAttribute('sandbox')).toBe(
      'allow-popups allow-popups-to-escape-sandbox',
    )
    expect(iframe.getAttribute('sandbox')).not.toContain('allow-scripts')
    expect(iframe.getAttribute('sandbox')).not.toContain('allow-same-origin')
    expect(iframe.getAttribute('srcdoc')).not.toContain('<script')
    expect(iframe.getAttribute('srcdoc')).not.toContain('https://tracker.example/p.png')
  })

  it('renders OtpCenterPage with confirmed and possible codes', () => {
    const otps: OtpInfo[] = [
      {
        id: 'otp-1',
        message_id: 'msg-1',
        alias_address: 'alpha@example.com',
        code: '918273',
        sender: 'auth@service.example',
        subject: 'Login code',
        confidence: 0.94,
        status: 'confirmed',
        signals: ['digits_6'],
        received_at: '2026-12-27T10:00:00Z',
      },
    ]

    render(
      <OtpCenterPage
        t={t}
        refreshTick={0}
        initialOtps={otps}
        onOpenMessage={vi.fn()}
        onToast={vi.fn()}
      />,
    )

    expect(screen.getByText('OTP Center')).toBeInTheDocument()
    expect(screen.getByText('918273')).toBeInTheDocument()
    expect(screen.getByText(/Confirmed 94%/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Copy code/i })).toBeInTheDocument()
  })
})
