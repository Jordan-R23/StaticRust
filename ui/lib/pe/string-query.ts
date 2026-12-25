const MAX_PATTERN = 200
const MAX_SPANS = 32

export const URL_INTEREST =
  String.raw`\b(?:(?:https?|hxxps?|ftp)://|www\.)[^\s<>"'\\]+`
export const KEYWORD_INTEREST =
  String.raw`\b(?:passwords?|passwds?|pwd|secrets?|api[-_ ]?keys?|access[-_ ]?keys?|private[-_ ]?keys?|credentials?|bearer|authorization)\b|\btokens?\s*[:=]`
export const REGISTRY_INTEREST =
  String.raw`\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG)(?:\\[^\s<>"']+)?|\bSoftware\\Microsoft\\Windows\\CurrentVersion\\Run(?:OnceEx|Once)?|\bSoftware\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon|\bImage File Execution Options|\bAppInit_DLLs\b|\bAppCertDLLs\b`
export const FILE_INTEREST =
  String.raw`(?:[a-z]:\\|\\\\|%[^%\\]+%\\)?(?:[\w .-]+\\)*[\w.-]+\.(?:exe|scr|bat|cmd|ps1|vbs|hta|msi)\b`
export const PAYLOAD_INTEREST =
  String.raw`\b(?:payloads?|shellcodes?|meterpreters?|implants?|droppers?|stagers?)\b|\bbeacons?(?![\w.])`

export type StringMatcher =
  | { kind: 'all' }
  | { kind: 'text'; needle: string }
  | { kind: 'regex'; source: string; re: RegExp }
  | { kind: 'invalid'; message: string }

export function stringMatcher(query: string, regex: boolean): StringMatcher {
  const source = query.trim()
  if (!source) return { kind: 'all' }
  if (!regex) return { kind: 'text', needle: source.toLowerCase() }
  if (source.length > MAX_PATTERN) {
    return { kind: 'invalid', message: `Use a pattern of at most ${MAX_PATTERN} characters.` }
  }
  try {
    // No `g` flag: `test` would otherwise advance lastIndex across rows.
    return { kind: 'regex', source, re: new RegExp(source, 'i') }
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Invalid regular expression.'
    return { kind: 'invalid', message }
  }
}

export function stringMatches(value: string, matcher: StringMatcher): boolean {
  if (matcher.kind === 'all') return true
  if (matcher.kind === 'invalid') return false
  if (matcher.kind === 'text') return value.toLowerCase().includes(matcher.needle)
  return matcher.re.test(value)
}

export function matchSpans(value: string, matcher: StringMatcher): Array<[number, number]> {
  if (matcher.kind === 'text') {
    const lower = value.toLowerCase()
    const spans: Array<[number, number]> = []
    let from = 0
    while (spans.length < MAX_SPANS) {
      const at = lower.indexOf(matcher.needle, from)
      if (at < 0) break
      spans.push([at, at + matcher.needle.length])
      from = at + Math.max(matcher.needle.length, 1)
    }
    return spans
  }
  if (matcher.kind !== 'regex') return []
  const spans: Array<[number, number]> = []
  const re = new RegExp(matcher.source, 'gi')
  for (const match of value.matchAll(re)) {
    if (spans.length >= MAX_SPANS) break
    const start = match.index ?? 0
    if (match[0].length === 0) {
      if (re.lastIndex <= start) re.lastIndex = start + 1
      continue
    }
    spans.push([start, start + match[0].length])
  }
  return spans
}
