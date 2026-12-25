import { sortFindings, toSeverity } from './format'
import type {
  Capability,
  CertSummary,
  ChecksumInfo,
  ClrInfo,
  DebugInfo,
  DisasmLine,
  EntryPoint,
  ExportEntry,
  Finding,
  ImportDll,
  ImportFunction,
  Iocs,
  Overlay,
  Packer,
  PeReport,
  RelocationInfo,
  ToolchainHit,
  PeString,
  ResourceNode,
  Resources,
  RichHeader,
  RichTool,
  Section,
  SignatureInfo,
  SuspiciousInfo,
  TlsCallback,
  TlsInfo,
  VersionStrings,
} from './types'

type Dict = Record<string, unknown>

const isDict = (value: unknown): value is Dict => typeof value === 'object' && value !== null && !Array.isArray(value)
const asDict = (value: unknown): Dict => (isDict(value) ? value : {})
const asArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : [])
const num = (value: unknown): number | undefined =>
  typeof value === 'number' && Number.isFinite(value) ? value : undefined
const numOr = (value: unknown, fallback: number): number => num(value) ?? fallback
const str = (value: unknown): string => (typeof value === 'string' ? value : '')
const optStr = (value: unknown): string | undefined => (typeof value === 'string' && value.length > 0 ? value : undefined)
const bool = (value: unknown): boolean | undefined => (typeof value === 'boolean' ? value : undefined)
const intOrNull = (value: unknown): number | null => num(value) ?? null
const nameOrNull = (value: unknown): string | null => (typeof value === 'string' && value.length > 0 ? value : null)

function normalizeSuspicious(value: unknown): SuspiciousInfo | null {
  if (!isDict(value)) return null
  return {
    severity: toSeverity(value.severity),
    reason: str(value.reason),
    class: str(value.class),
    dll: optStr(value.dll),
    symbol: optStr(value.symbol),
    mitre: optStr(value.mitre),
  }
}

function normalizeImportFunctions(value: unknown): ImportFunction[] {
  return asArray(value).map((item) => {
    if (typeof item === 'string') return { name: item, ordinal: null, suspicious: null }
    const fn = asDict(item)
    return {
      name: nameOrNull(fn.name),
      ordinal: intOrNull(fn.ordinal),
      rva: num(fn.rva),
      file_offset: num(fn.file_offset),
      suspicious: normalizeSuspicious(fn.suspicious),
    }
  })
}

function normalizeImports(value: unknown): ImportDll[] | undefined {
  if (value === undefined || value === null) return undefined
  const list = Array.isArray(value) ? value : asArray(asDict(value).dlls)
  return list.map((item) => {
    const dll = asDict(item)
    return {
      name: str(dll.name) || '(unnamed)',
      functions: normalizeImportFunctions(dll.functions),
    }
  })
}

function normalizeIocs(value: unknown): Iocs | undefined {
  if (!isDict(value)) return undefined
  const list = (input: unknown) => asArray(input).filter((item): item is string => typeof item === 'string' && item.length > 0)
  return {
    urls: list(value.urls),
    ips: list(value.ips),
    domains: list(value.domains),
    registry_keys: list(value.registry_keys),
    mutexes: list(value.mutexes),
    keywords: list(value.keywords),
    executables: list(value.executables),
  }
}

function normalizeSections(value: unknown): Section[] {
  return asArray(value).map((item) => {
    const section = asDict(item)
    const perms = asDict(section.permissions)
    return {
      name: str(section.name) || '(unnamed)',
      virtual_address: numOr(section.virtual_address, 0),
      virtual_size: numOr(section.virtual_size, 0),
      raw_size: numOr(section.raw_size, 0),
      raw_offset: numOr(section.raw_offset, 0),
      entropy: numOr(section.entropy, 0),
      permissions: {
        read: bool(perms.read) === true,
        write: bool(perms.write) === true,
        execute: bool(perms.execute) === true,
      },
      characteristics: num(section.characteristics),
    }
  })
}

function normalizeExports(value: unknown): ExportEntry[] | undefined {
  if (value === undefined || value === null) return undefined
  return asArray(value).map((item) => {
    const entry = asDict(item)
    return { name: nameOrNull(entry.name), ordinal: intOrNull(entry.ordinal), rva: numOr(entry.rva, 0) }
  })
}

function normalizeStrings(value: unknown): PeString[] | undefined {
  if (value === undefined || value === null) return undefined
  return asArray(value).map((item) => {
    const entry = asDict(item)
    const key = entry.key
    return {
      offset: numOr(entry.offset, 0),
      encoding: str(entry.encoding) || 'ascii',
      value: str(entry.value),
      key: typeof key === 'number' ? key : undefined,
    }
  })
}

function normalizePackers(value: unknown): Packer[] | undefined {
  if (value === undefined || value === null) return undefined
  return asArray(value).map((item) => {
    const entry = asDict(item)
    return {
      family: str(entry.family) || 'unknown',
      confidence: str(entry.confidence) || 'low',
      indicators: asArray(entry.indicators).filter((indicator): indicator is string => typeof indicator === 'string'),
    }
  })
}

function normalizeToolchains(value: unknown): ToolchainHit[] | undefined {
  if (value === undefined || value === null) return undefined
  return asArray(value).map((item) => {
    const entry = asDict(item)
    return {
      name: str(entry.name) || 'unknown',
      confidence: str(entry.confidence) || 'low',
      indicators: asArray(entry.indicators).filter((indicator): indicator is string => typeof indicator === 'string'),
    }
  })
}

function normalizeRelocations(value: unknown): RelocationInfo | undefined {
  if (!isDict(value)) return undefined
  return {
    present: bool(value.present) === true,
    blocks: numOr(value.blocks, 0),
    entries: numOr(value.entries, 0),
    truncated: bool(value.truncated) === true,
  }
}

function normalizeCapabilities(value: unknown): Capability[] | undefined {
  if (value === undefined || value === null) return undefined
  return asArray(value).map((item) => {
    const entry = asDict(item)
    return {
      name: str(entry.name) || 'check',
      count: numOr(entry.count, 0),
      examples: asArray(entry.examples).filter((example): example is string => typeof example === 'string'),
    }
  })
}

function normalizeRich(value: unknown): RichHeader | undefined {
  if (!isDict(value)) return undefined
  const hash = str(value.hash)
  if (!hash) return undefined
  const tools: RichTool[] = asArray(value.tools).map((item) => {
    const tool = asDict(item)
    return { product: numOr(tool.product, 0), build: numOr(tool.build, 0), count: numOr(tool.count, 0) }
  })
  return { hash, entries: numOr(value.entries, tools.length), tools }
}

function normalizeInstructions(value: unknown): DisasmLine[] {
  return asArray(value).map((item) => {
    const row = asDict(item)
    return { rva: numOr(row.rva, 0), bytes: str(row.bytes), text: str(row.text) }
  })
}

function normalizeEntryPoint(value: unknown): EntryPoint | undefined {
  if (!isDict(value)) return undefined
  return {
    rva: numOr(value.rva, 0),
    va: numOr(value.va, 0),
    section: optStr(value.section),
    executable: bool(value.executable) === true,
    file_offset: num(value.file_offset),
    past_raw: bool(value.past_raw) === true,
    instructions: normalizeInstructions(value.instructions),
    preview_hex: str(value.preview_hex),
    note: optStr(value.note),
  }
}

function normalizeTls(value: unknown): TlsInfo | undefined {
  if (!isDict(value)) return undefined
  const callbacks: TlsCallback[] = asArray(value.callbacks).map((item) => {
    const row = asDict(item)
    return { va: numOr(row.va, 0), rva: num(row.rva), section: optStr(row.section) }
  })
  return {
    present: bool(value.present) === true,
    address_of_callbacks: numOr(value.address_of_callbacks, 0),
    callbacks,
  }
}

function normalizeVersion(value: unknown): VersionStrings | undefined {
  if (!isDict(value)) return undefined
  const version: VersionStrings = {
    file_version: optStr(value.file_version),
    product_version: optStr(value.product_version),
    company_name: optStr(value.company_name),
    file_description: optStr(value.file_description),
    product_name: optStr(value.product_name),
    original_filename: optStr(value.original_filename),
    internal_name: optStr(value.internal_name),
    legal_copyright: optStr(value.legal_copyright),
  }
  return Object.values(version).some(Boolean) ? version : undefined
}

function normalizeResources(value: unknown): Resources | undefined {
  if (!isDict(value)) return undefined
  const nodes: ResourceNode[] = asArray(value.nodes).map((item) => {
    const row = asDict(item)
    return {
      path: str(row.path),
      type_name: str(row.type_name),
      name: str(row.name),
      language: num(row.language),
      rva: numOr(row.rva, 0),
      file_offset: num(row.file_offset),
      size: numOr(row.size, 0),
      entropy: numOr(row.entropy, 0),
      kind: str(row.kind) || 'other',
      preview_hex: str(row.preview_hex),
      text: optStr(row.text),
      image: optStr(row.image),
    }
  })
  return {
    present: bool(value.present) === true,
    count: numOr(value.count, nodes.length),
    truncated: bool(value.truncated) === true,
    version: normalizeVersion(value.version),
    manifest: optStr(value.manifest),
    nodes,
  }
}

function normalizeSignature(value: unknown): SignatureInfo | undefined {
  if (!isDict(value)) return undefined
  const certificates: CertSummary[] = asArray(value.certificates).map((item) => {
    const row = asDict(item)
    return {
      subject: str(row.subject),
      issuer: str(row.issuer),
      is_ca: bool(row.is_ca) === true,
      self_signed: bool(row.self_signed) === true,
      not_before: optStr(row.not_before),
      not_after: optStr(row.not_after),
    }
  })
  return {
    present: bool(value.present) === true,
    parsed: bool(value.parsed) === true,
    certificate_count: numOr(value.certificate_count, certificates.length),
    bytes: numOr(value.bytes, 0),
    signer: optStr(value.signer),
    self_signed: bool(value.self_signed) === true,
    certificates,
    note: str(value.note),
  }
}

function normalizeOverlay(value: unknown): Overlay | undefined {
  if (!isDict(value)) return undefined
  return {
    present: bool(value.present) === true,
    offset: numOr(value.offset, 0),
    size: numOr(value.size, 0),
    entropy: numOr(value.entropy, 0),
    preview_hex: str(value.preview_hex),
    authenticode_only: bool(value.authenticode_only) === true,
    payload_size: numOr(value.payload_size, 0),
    payload_entropy: numOr(value.payload_entropy, 0),
    note: str(value.note),
  }
}

function normalizeDebug(value: unknown): DebugInfo | undefined {
  if (!isDict(value)) return undefined
  return {
    pdb_path: optStr(value.pdb_path),
    guid: optStr(value.guid),
    age: num(value.age),
  }
}

function normalizeClr(value: unknown): ClrInfo | undefined {
  if (!isDict(value)) return undefined
  return {
    present: bool(value.present) === true,
    version: optStr(value.version),
    il_only: bool(value.il_only) === true,
  }
}

function normalizeChecksum(value: unknown): ChecksumInfo | undefined {
  if (!isDict(value)) return undefined
  return {
    stored: numOr(value.stored, 0),
    computed: numOr(value.computed, 0),
    matches: bool(value.matches) === true,
  }
}

function normalizeFindings(value: unknown): Finding[] | undefined {
  if (value === undefined || value === null) return undefined
  const findings = asArray(value).map((item) => {
    const entry = asDict(item)
    return { severity: toSeverity(entry.severity), rule: str(entry.rule), detail: str(entry.detail) }
  })
  return sortFindings(findings)
}

export function normalizeReport(input: unknown): PeReport {
  if (!isDict(input)) throw new Error('The report must be a JSON object.')
  if (!('headers' in input || 'sections' in input || 'file_name' in input || 'sha256' in input)) {
    throw new Error('The JSON does not look like a PE report: file_name, headers, or sections is missing.')
  }

  const headers = asDict(input.headers)
  const dos = asDict(headers.dos)
  const coff = asDict(headers.coff)
  const optional = asDict(headers.optional)
  const mitigations = asDict(optional.mitigations)

  return {
    schema_version:
      typeof input.schema_version === 'number' && Number.isFinite(input.schema_version)
        ? String(input.schema_version)
        : str(input.schema_version),
    file_name: str(input.file_name),
    size: numOr(input.size, 0),
    md5: str(input.md5),
    sha256: str(input.sha256),
    imphash: optStr(input.imphash),
    rich: normalizeRich(input.rich),
    entry_point: normalizeEntryPoint(input.entry_point),
    tls: normalizeTls(input.tls),
    resources: normalizeResources(input.resources),
    signature: normalizeSignature(input.signature),
    overlay: normalizeOverlay(input.overlay),
    debug: normalizeDebug(input.debug),
    clr: normalizeClr(input.clr),
    delay_imports: normalizeImports(input.delay_imports),
    checksum: normalizeChecksum(input.checksum),
    headers: {
      dos: { e_magic: num(dos.e_magic), e_lfanew: num(dos.e_lfanew) },
      signature: num(headers.signature),
      coff: {
        machine: num(coff.machine),
        machine_name: optStr(coff.machine_name),
        number_of_sections: num(coff.number_of_sections),
        time_date_stamp: num(coff.time_date_stamp),
        is_dll: bool(coff.is_dll),
        is_executable: bool(coff.is_executable),
        major_linker_version: num(coff.major_linker_version),
        minor_linker_version: num(coff.minor_linker_version),
        characteristics: num(coff.characteristics),
      },
      optional: {
        kind: optStr(optional.kind),
        magic: num(optional.magic),
        subsystem: num(optional.subsystem),
        subsystem_name: optStr(optional.subsystem_name),
        address_of_entry_point: num(optional.address_of_entry_point),
        image_base: num(optional.image_base),
        section_alignment: num(optional.section_alignment),
        file_alignment: num(optional.file_alignment),
        size_of_image: num(optional.size_of_image),
        dll_characteristics: num(optional.dll_characteristics),
        mitigations: {
          aslr: bool(mitigations.aslr),
          dep: bool(mitigations.dep),
          cfg: bool(mitigations.cfg),
          high_entropy_va: bool(mitigations.high_entropy_va),
          no_seh: bool(mitigations.no_seh),
        },
        data_directories:
          optional.data_directories === undefined
            ? undefined
            : asArray(optional.data_directories).map((item) => {
                const dir = asDict(item)
                return {
                  name: str(dir.name),
                  virtual_address: numOr(dir.virtual_address, 0),
                  size: numOr(dir.size, 0),
                }
              }),
      },
    },
    sections: normalizeSections(input.sections),
    imports: normalizeImports(input.imports),
    exports: normalizeExports(input.exports),
    strings: normalizeStrings(input.strings),
    strings_truncated: bool(input.strings_truncated),
    iocs: normalizeIocs(input.iocs),
    packers: normalizePackers(input.packers),
    toolchains: normalizeToolchains(input.toolchains),
    relocations: normalizeRelocations(input.relocations),
    capabilities: normalizeCapabilities(input.capabilities),
    findings: normalizeFindings(input.findings),
  }
}
