import {
  BadgeCheck,
  Braces,
  FileCode,
  Flag,
  FolderTree,
  Globe,
  Layers,
  LayoutDashboard,
  Network,
  Package,
  PackageCheck,
  Radar,
  ShieldAlert,
  TextSearch,
  type LucideIcon,
} from 'lucide-react'

export type ViewId =
  | 'overview'
  | 'headers'
  | 'sections'
  | 'resources'
  | 'imports'
  | 'flagged'
  | 'exports'
  | 'strings'
  | 'iocs'
  | 'findings'
  | 'packers'
  | 'signature'
  | 'reputation'
  | 'raw'

export interface NavItem {
  id: ViewId
  label: string
  icon: LucideIcon
  blurb: string
}

export const NAV_ITEMS: readonly NavItem[] = [
  {
    id: 'overview',
    label: 'Overview',
    icon: LayoutDashboard,
    blurb: 'Verdict from the findings, the binary map, IOCs, and key headers.',
  },
  {
    id: 'headers',
    label: 'Headers',
    icon: FileCode,
    blurb: 'DOS, COFF, and optional headers, mitigations, and data directories.',
  },
  {
    id: 'sections',
    label: 'Sections',
    icon: Layers,
    blurb: 'Section table: virtual address, size, entropy, and permissions.',
  },
  {
    id: 'resources',
    label: 'Resources',
    icon: FolderTree,
    blurb: 'Version info, manifest, icons, and other resources. Leaves can be saved.',
  },
  {
    id: 'imports',
    label: 'Imports',
    icon: Network,
    blurb: 'Imported functions, delay-load imports, and MITRE tags on suspicious APIs.',
  },
  {
    id: 'flagged',
    label: 'Flagged APIs',
    icon: Flag,
    blurb: 'Catalog hits only, normal and delay-load, with severity, class, IAT RVA, and file offset.',
  },
  {
    id: 'exports',
    label: 'Exports',
    icon: Package,
    blurb: 'Functions exported by the binary: name, ordinal, and RVA.',
  },
  {
    id: 'strings',
    label: 'Strings',
    icon: TextSearch,
    blurb: 'Strings extracted from the file, with offset and encoding.',
  },
  {
    id: 'iocs',
    label: 'IOCs',
    icon: Radar,
    blurb: 'Indicators of compromise grouped by type and ready to copy.',
  },
  {
    id: 'findings',
    label: 'Findings',
    icon: ShieldAlert,
    blurb: 'Findings ordered by severity: high, medium, low, info.',
  },
  {
    id: 'packers',
    label: 'Packers',
    icon: PackageCheck,
    blurb: 'Detected packers, their confidence, and indicators.',
  },
  {
    id: 'signature',
    label: 'Signature',
    icon: BadgeCheck,
    blurb: 'Authenticode presence and the signer name. The certificate chain is not validated.',
  },
  {
    id: 'reputation',
    label: 'Reputation',
    icon: Globe,
    blurb: 'Hash lookup on VirusTotal and MalwareBazaar. The file is not uploaded.',
  },
  {
    id: 'raw',
    label: 'Raw JSON',
    icon: Braces,
    blurb: 'The original JSON object as the report was loaded.',
  },
]

export const NAV_BY_ID = Object.fromEntries(NAV_ITEMS.map((item) => [item.id, item])) as Record<ViewId, NavItem>
