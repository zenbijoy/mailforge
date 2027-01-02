interface LoadErrorProps {
  message: string
  retryLabel: string
  onRetry: () => void
}

/** Inline load-failure state with retry, instead of a misleading empty list. */
export function LoadError({ message, retryLabel, onRetry }: LoadErrorProps) {
  return (
    <div
      role="alert"
      className="mf-card p-6 text-center space-y-3 border-red-500/30"
    >
      <p className="text-sm text-red-700 dark:text-red-300">{message}</p>
      <button
        type="button"
        onClick={onRetry}
        className="mf-btn-secondary px-3.5 py-1.5 rounded-lg text-xs font-medium"
      >
        {retryLabel}
      </button>
    </div>
  )
}
