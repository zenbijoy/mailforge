import { describe, expect, it } from 'vitest'
import { dictionaries, translate } from '../i18n'

describe('i18n parity', () => {
  it('has exact EN and Bangla key parity with non-empty translations', () => {
    const enKeys = Object.keys(dictionaries.en).sort()
    const bnKeys = Object.keys(dictionaries.bn).sort()
    expect(bnKeys).toEqual(enKeys)

    for (const key of enKeys as Array<keyof typeof dictionaries.en>) {
      expect(dictionaries.en[key].trim().length).toBeGreaterThan(0)
      expect(dictionaries.bn[key].trim().length).toBeGreaterThan(0)
    }

    expect(translate('bn', 'navInbox')).toBe('ইনবক্স')
    expect(translate('en', 'navInbox')).toBe('Inbox')
  })
})
