type BadgeTone = 'success' | 'warning' | 'danger' | 'neutral' | 'accent'

interface StatusBadgeProps {
  label: string
  tone?: BadgeTone
  mono?: boolean
}

const tones: Record<BadgeTone, string> = {
  success: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
  warning: 'bg-amber-500/12 text-amber-800 dark:text-amber-300 border-amber-500/30',
  danger: 'bg-red-500/12 text-red-700 dark:text-red-300 border-red-500/30',
  accent: 'bg-teal-500/12 text-teal-800 dark:text-teal-300 border-teal-500/30',
  neutral: 'bg-slate-500/10 text-slate-700 dark:text-slate-300 border-slate-500/25',
}

export function StatusBadge({ label, tone = 'neutral', mono = false }: StatusBadgeProps) {
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium border ${tones[tone]} ${mono ? 'mf-mono' : ''}`}
    >
      {label}
    </span>
  )
}
