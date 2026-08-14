export type TargetType = 'ip' | 'domain' | 'url' | 'hash' | 'cve' | 'package'

export interface Target {
  type: TargetType
  value: string
  ecosystem?: string
  version?: string
}

export interface ProviderResult {
  source: string
  title?: string
  summary: string[]
  url?: string
  failed?: boolean
  raw?: unknown
}

export interface QueryOptions {
  json?: boolean
  analyze?: boolean
}
