export const RULE_NOTES: ReadonlyArray<{ rule: string; when: string; why: string }> = [
  {
    rule: 'suspicious-import',
    when: 'An import matches the watched-function catalog.',
    why: 'A catalog hit is a capability hint. Common APIs are not a verdict by themselves.',
  },
  {
    rule: 'rwx-section',
    when: 'A section is readable, writable, and executable.',
    why: 'Read-write-execute is a common unpacking pattern. Legitimate sections are rarely all three.',
  },
  {
    rule: 'high-entropy-section',
    when: 'An executable section other than .rsrc has entropy ≥ 6.70 (low) or ≥ 7.20 (medium).',
    why: 'High entropy in executable bytes can mean compression or encryption.',
  },
  {
    rule: 'packed-hint',
    when: 'Entropy ≥ 7.20, fewer than 5 imports including delay-load, and no packer name.',
    why: 'High entropy plus very few imports often means a packer stub. The real APIs may be resolved at runtime.',
  },
  {
    rule: 'packer-section',
    when: 'A section name matches a known packer.',
    why: 'The name is a hint. Confirm it with entropy, imports, and the entry point.',
  },
  {
    rule: 'tls-callback',
    when: 'The TLS directory lists one or more callbacks.',
    why: 'TLS callbacks run before the entry point. That can be a normal runtime, or an unpacker or anti-debug stub.',
  },
  {
    rule: 'entry-point-out-of-range',
    when: 'AddressOfEntryPoint does not fall inside a section. A DLL with entry point 0 is skipped.',
    why: 'The entry point is outside every section. That is unusual for a normal image.',
  },
  {
    rule: 'entry-point-not-executable',
    when: 'The entry point lands in a section that is not executable and not marked as code.',
    why: 'The entry point is not in an executable section.',
  },
  {
    rule: 'entry-point-beyond-raw',
    when: 'The entry point is inside the virtual section but past SizeOfRawData.',
    why: 'Those bytes are not stored on disk. The loader would have to fill them, which is a packing signal.',
  },
  {
    rule: 'checksum-mismatch',
    when: 'The stored checksum is non-zero and does not match the computed PE checksum.',
    why: 'A non-zero mismatch means the optional-header checksum was not updated. A stored zero is common and is not flagged.',
  },
  {
    rule: 'section-overlap',
    when: 'Two sections overlap in virtual address space or in the file.',
    why: 'Overlapping sections can hide a difference between the file on disk and the mapped image.',
  },
  {
    rule: 'executable-without-raw',
    when: 'An executable section has no raw bytes on disk.',
    why: 'The section is marked executable but contributes no bytes in the file.',
  },
  {
    rule: 'virtual-size-gap',
    when: 'An executable section has virtual size greater than eight times its raw size, and the gap is at least 64 KiB.',
    why: 'A large virtual gap is normal for uninitialized data, and it is also used when unpacking into memory.',
  },
  {
    rule: 'timestamp-zero',
    when: 'The COFF timestamp is zero.',
    why: 'A zero timestamp is often a stripped or forged compile time. It is a weak signal.',
  },
  {
    rule: 'timestamp-future',
    when: 'The COFF timestamp is more than a day ahead of the clock used for the analysis.',
    why: 'A future timestamp is unusual for a linker and can be forged.',
  },
  {
    rule: 'unusual-alignment',
    when: 'File or section alignment is outside the values linkers usually emit.',
    why: 'Odd alignment is a structural anomaly. It is not evidence of malice on its own.',
  },
  {
    rule: 'overlay-high-entropy',
    when: 'At least 64 bytes after the last section are outside the certificate table and have entropy ≥ 7.20.',
    why: 'Those bytes are not mapped as a section. Appended payloads often sit here.',
  },
  {
    rule: 'clr-assembly',
    when: 'A CLR data directory was parsed.',
    why: 'This is a .NET assembly. Native imports can be a stub; more of the behavior may live in IL.',
  },
]

const WHY_BY_RULE = new Map(RULE_NOTES.map((entry) => [entry.rule, entry.why]))

export function whyFor(rule: string): string | undefined {
  return WHY_BY_RULE.get(rule)
}
