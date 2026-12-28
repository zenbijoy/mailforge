export interface MailActionInput {
  source: string
  originalSource?: string
  subject?: string
  message?: string
  text?: string
}

export interface ReplyModelFields {
  toName: string
  toMail: string
  subject: string
  contentType: 'html' | 'rich'
  content: string
}

export interface ForwardModelFields {
  subject: string
  contentType: 'html' | 'text'
  content: string
}

/**
 * Outbound reply is disabled in MailForge Lite (Rule 2).
 */
export function buildReplyModel(_mail: MailActionInput, _replyLabel: string): ReplyModelFields {
  throw new Error('Outbound reply is disabled in MailForge Lite.')
}

/**
 * Outbound forward is disabled in MailForge Lite (Rule 2).
 */
export function buildForwardModel(_mail: MailActionInput, _forwardLabel: string): ForwardModelFields {
  throw new Error('Outbound forward is disabled in MailForge Lite.')
}
