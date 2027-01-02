import { useMemo } from 'react'
import { buildIframeSrcDoc, sanitizeEmailHtml } from '../lib/sanitize'

interface SandboxedMailFrameProps {
  html: string | null
  textPlain: string | null
  allowRemoteImages: boolean
  dark: boolean
  title: string
  onStats?: (stats: { blockedRemoteImages: number; strippedTrackingParams: number; linkMismatches: number }) => void
}

export function SandboxedMailFrame({
  html,
  textPlain,
  allowRemoteImages,
  dark,
  title,
}: SandboxedMailFrameProps) {
  const rendered = useMemo(() => {
    if (!html) return null
    const result = sanitizeEmailHtml(html, { allowRemoteImages })
    return {
      ...result,
      srcDoc: buildIframeSrcDoc(result.html, allowRemoteImages, dark),
    }
  }, [html, allowRemoteImages, dark])

  if (!html) {
    return (
      <pre className="p-4 text-sm whitespace-pre-wrap break-words font-sans leading-relaxed">
        {textPlain || '(Empty message body)'}
      </pre>
    )
  }

  return (
    <iframe
      title={title}
      sandbox="allow-popups allow-popups-to-escape-sandbox"
      referrerPolicy="no-referrer"
      srcDoc={rendered?.srcDoc}
      className="w-full min-h-[420px] rounded-lg border border-[var(--mf-border)] bg-white dark:bg-[#111114]"
    />
  )
}
