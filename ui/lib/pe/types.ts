export type Severity = 'info' | 'low' | 'medium' | 'high'

export interface DosHeader {
  e_magic?: number
  e_lfanew?: number
}

export interface CoffHeader {
  machine?: number
  machine_name?: string
  number_of_sections?: number
  time_date_stamp?: number
  is_dll?: boolean
  is_executable?: boolean
  major_linker_version?: number
  minor_linker_version?: number
  characteristics?: number
}

export interface Mitigations {
  aslr?: boolean
  dep?: boolean
  cfg?: boolean
  high_entropy_va?: boolean
  no_seh?: boolean
}

export interface DataDirectory {
  name: string
  virtual_address: number
  size: number
}

export interface OptionalHeader {
  kind?: string
  magic?: number
  subsystem?: number
  subsystem_name?: string
  address_of_entry_point?: number
  image_base?: number
  section_alignment?: number
  file_alignment?: number
  size_of_image?: number
  dll_characteristics?: number
  mitigations?: Mitigations
  data_directories?: DataDirectory[]
}

export interface ReportHeaders {
  dos?: DosHeader
  signature?: number
  coff?: CoffHeader
  optional?: OptionalHeader
}

export interface SectionPermissions {
  read: boolean
  write: boolean
  execute: boolean
}

export interface Section {
  name: string
  virtual_address: number
  virtual_size: number
  raw_size: number
  raw_offset: number
  entropy: number
  permissions: SectionPermissions
  characteristics?: number
}

export interface SuspiciousInfo {
  severity: Severity
  reason: string
  class: string
  dll?: string
  symbol?: string
  mitre?: string
}

export interface ImportFunction {
  name: string | null
  ordinal: number | null
  rva?: number
  file_offset?: number
  suspicious: SuspiciousInfo | null
}

export interface ImportDll {
  name: string
  functions: ImportFunction[]
}

export interface ExportEntry {
  name: string | null
  ordinal: number | null
  rva: number
}

export interface PeString {
  offset: number
  encoding: string
  value: string
  key?: number
}

export interface ToolchainHit {
  name: string
  confidence: string
  indicators: string[]
}

export interface RelocationInfo {
  present: boolean
  blocks: number
  entries: number
  truncated: boolean
}

export interface Capability {
  name: string
  count: number
  examples: string[]
}

export interface Iocs {
  urls?: string[]
  ips?: string[]
  domains?: string[]
  registry_keys?: string[]
  mutexes?: string[]
  keywords?: string[]
  executables?: string[]
}

export interface Packer {
  family: string
  confidence: string
  indicators: string[]
}

export interface Finding {
  severity: Severity
  rule: string
  detail: string
}

export interface RichTool {
  product: number
  build: number
  count: number
}

export interface RichHeader {
  hash: string
  entries: number
  tools: RichTool[]
}

export interface DisasmLine {
  rva: number
  bytes: string
  text: string
}

export interface EntryPoint {
  rva: number
  va: number
  section?: string
  executable: boolean
  file_offset?: number
  past_raw: boolean
  instructions: DisasmLine[]
  preview_hex: string
  note?: string
}

export interface TlsCallback {
  va: number
  rva?: number
  section?: string
}

export interface TlsInfo {
  present: boolean
  address_of_callbacks: number
  callbacks: TlsCallback[]
}

export interface VersionStrings {
  file_version?: string
  product_version?: string
  company_name?: string
  file_description?: string
  product_name?: string
  original_filename?: string
  internal_name?: string
  legal_copyright?: string
}

export interface ResourceNode {
  path: string
  type_name: string
  name: string
  language?: number
  rva: number
  file_offset?: number
  size: number
  entropy: number
  kind: string
  preview_hex: string
  text?: string
  image?: string
}

export interface Resources {
  present: boolean
  count: number
  truncated: boolean
  version?: VersionStrings
  manifest?: string
  nodes: ResourceNode[]
}

export interface CertSummary {
  subject: string
  issuer: string
  is_ca: boolean
  self_signed?: boolean
  not_before?: string
  not_after?: string
}

export interface SignatureInfo {
  present: boolean
  parsed: boolean
  certificate_count: number
  bytes: number
  signer?: string
  self_signed?: boolean
  certificates: CertSummary[]
  note: string
}

export interface Overlay {
  present: boolean
  offset: number
  size: number
  entropy: number
  preview_hex: string
  authenticode_only: boolean
  payload_size: number
  payload_entropy: number
  note: string
}

export interface DebugInfo {
  pdb_path?: string
  guid?: string
  age?: number
}

export interface ClrInfo {
  present: boolean
  version?: string
  il_only: boolean
}

export interface ChecksumInfo {
  stored: number
  computed: number
  matches: boolean
}

export interface PeReport {
  schema_version: string
  file_name: string
  size: number
  md5: string
  sha256: string
  imphash?: string
  rich?: RichHeader
  entry_point?: EntryPoint
  tls?: TlsInfo
  resources?: Resources
  signature?: SignatureInfo
  overlay?: Overlay
  debug?: DebugInfo
  clr?: ClrInfo
  delay_imports?: ImportDll[]
  checksum?: ChecksumInfo
  headers: ReportHeaders
  sections: Section[]
  imports?: ImportDll[]
  exports?: ExportEntry[]
  strings?: PeString[]
  strings_truncated?: boolean
  iocs?: Iocs
  packers?: Packer[]
  toolchains?: ToolchainHit[]
  relocations?: RelocationInfo
  capabilities?: Capability[]
  findings?: Finding[]
}
