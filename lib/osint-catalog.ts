export type OsintLevel = 1 | 2 | 3 | 4

export type OsintCategory =
  | "Identity"
  | "Discovery"
  | "Domain"
  | "Records"
  | "Infrastructure"
  | "Collection"
  | "Analysis"
  | "Reporting"

export type WorkflowTask = {
  id: string
  name: string
  description: string
}

export type OsintTool = {
  id: string
  name: string
  category: OsintCategory
  level: OsintLevel
  purpose: string
  appropriateUse: string
  sourceUrl: string
  sourceLabel: string
  example: string
  limitations: string
  tasks: string[]
  collectionOriented?: boolean
}

export const workflowTasks: WorkflowTask[] = [
  { id: "username", name: "Investigate a username", description: "Compare consistent public names across public profiles and source directories." },
  { id: "email", name: "Check a public email footprint", description: "Document public domain, DNS, and breach-reference context." },
  { id: "phone", name: "Research a phone number", description: "Review numbering, public listing, and carrier-context sources." },
  { id: "domain", name: "Investigate a domain", description: "Map DNS, ownership context, certificates, and public infrastructure." },
  { id: "urls", name: "Find historical URLs", description: "Discover prior public URLs and archived page references." },
  { id: "certificates", name: "Examine certificate records", description: "Review certificate transparency and public TLS issuance history." },
  { id: "metadata", name: "Inspect file metadata", description: "Examine dates, software, structure, and embedded context in owned evidence." },
  { id: "crawl", name: "Crawl an authorized website", description: "Collect links and evidence only from an expressly authorized scope." },
  { id: "hosts", name: "Search indexed public hosts", description: "Search public internet indexes for assets within authorized scope." },
  { id: "graph", name: "Build an entity relationship graph", description: "Organize entities and corroborated links for defensive analysis." },
  { id: "sources", name: "Browse OSINT sources", description: "Navigate curated source directories and public research tools." },
]

export const osintTools: OsintTool[] = [
  {
    id: "sherlock",
    name: "Sherlock",
    category: "Identity",
    level: 1,
    purpose: "Checks usernames across many public social and community profiles.",
    appropriateUse: "Use for namespaced public-persona triage where a lawful research purpose exists.",
    sourceUrl: "https://github.com/sherlock-project/sherlock",
    sourceLabel: "Official Sherlock repository",
    example: "Record which public profiles use an exact username; corroborate links before drawing conclusions.",
    limitations: "Name matches are not proof of identity; sites may rate-limit or change and false matches are common.",
    tasks: ["username", "sources"],
  },
  {
    id: "holehe",
    name: "Holehe",
    category: "Identity",
    level: 1,
    purpose: "Checks whether public service registration pages expose that an email may be associated with an account.",
    appropriateUse: "Use only for reviewing an email address you own or are authorized to investigate.",
    sourceUrl: "https://github.com/megadose/holehe",
    sourceLabel: "Official Holehe repository",
    example: "Document public registration signals for an approved mailbox as part of a defensive inventory.",
    limitations: "Registration indicators are not definitive, may be outdated, and can change without notice.",
    tasks: ["email"],
  },
  {
    id: "phoneinfoga",
    name: "PhoneInfoga",
    category: "Identity",
    level: 1,
    purpose: "Provides numbering context and supports searches for public phone-number information.",
    appropriateUse: "Use with owned or authorized numbers and corroborate every public listing.",
    sourceUrl: "https://github.com/sundowndev/phoneinfoga",
    sourceLabel: "Official PhoneInfoga repository",
    example: "Record country code, numbering format, and approved public-listing references.",
    limitations: "Public results vary; carrier ownership and location data are estimates, not identity proof.",
    tasks: ["phone"],
  },
  {
    id: "osintframework",
    name: "OSINT Framework",
    category: "Discovery",
    level: 1,
    purpose: "A curated, navigable directory of public OSINT resources.",
    appropriateUse: "Use to locate reputable source options for a defined research question.",
    sourceUrl: "https://osintframework.com/",
    sourceLabel: "OSINT Framework directory",
    example: "Start with the Identity or Email branch, then open only sources relevant to the approved scope.",
    limitations: "Directory entries may become outdated and require independent verification.",
    tasks: ["sources", "username", "email", "phone"],
  },
  {
    id: "google-dorks",
    name: "Google Hacking Database",
    category: "Discovery",
    level: 1,
    purpose: "Reference catalog for search patterns that help locate publicly indexed information.",
    appropriateUse: "Use for defensive discovery of public exposures and authorized assets.",
    sourceUrl: "https://www.exploit-db.com/google-hacking-database",
    sourceLabel: "Exploit-DB Google Hacking Database",
    example: "Search an owned domain with a narrowly documented public-index query; record result URLs and timestamps.",
    limitations: "Search syntax and indexed results change; these references must not be used for unauthorized discovery.",
    tasks: ["sources", "domain", "hosts"],
  },
  {
    id: "dns",
    name: "DNS lookup resources",
    category: "Domain",
    level: 2,
    purpose: "Publishes DNS record data useful for documenting domain and mail infrastructure.",
    appropriateUse: "Use against domains you own or are authorized to assess.",
    sourceUrl: "https://dns.google/",
    sourceLabel: "Google Public DNS",
    example: "Compare public NS, A, AAAA, MX, and TXT records for lab.example.test before and after a change.",
    limitations: "DNS caching and split-horizon data can hide or delay the true operational view.",
    tasks: ["domain"],
  },
  {
    id: "crt",
    name: "crt.sh",
    category: "Records",
    level: 2,
    purpose: "Searches public certificate transparency data for certificate issuance.",
    appropriateUse: "Use to inventory publicly issued certificates for owned or authorized domains.",
    sourceUrl: "https://crt.sh/",
    sourceLabel: "Certificate Search",
    example: "Search for %.lab.example.test and keep a dated list of observed subjects and issuing CAs.",
    limitations: "Presence in transparency logs does not prove current operation or authorization.",
    tasks: ["domain", "certificates", "hosts"],
  },
  {
    id: "archive",
    name: "Internet Archive",
    category: "Records",
    level: 2,
    purpose: "Provides historical snapshots and URL discovery for public web content.",
    appropriateUse: "Use for legitimate historical research and preservation of public evidence.",
    sourceUrl: "https://archive.org/",
    sourceLabel: "Internet Archive",
    example: "Review captures for a public page owned by a lab and cite capture dates in notes.",
    limitations: "Archives are incomplete and snapshots can differ from content delivered at the time.",
    tasks: ["urls", "domain", "sources"],
  },
  {
    id: "commoncrawl",
    name: "Common Crawl",
    category: "Records",
    level: 2,
    purpose: "Offers public crawl datasets and indexes of historical web content.",
    appropriateUse: "Use for evidence research and historical URL analysis within lawful scope.",
    sourceUrl: "https://commoncrawl.org/",
    sourceLabel: "Common Crawl",
    example: "Search the public index for an owned lab hostname, then archive only relevant result metadata.",
    limitations: "Coverage is uneven; index records may be stale and include endpoints no longer live.",
    tasks: ["urls", "domain", "hosts", "sources"],
  },
  {
    id: "shodan",
    name: "Shodan",
    category: "Infrastructure",
    level: 2,
    purpose: "Searches public internet service metadata and historical exposure observations.",
    appropriateUse: "Use to review exposure of owned or expressly authorized assets.",
    sourceUrl: "https://www.shodan.io/",
    sourceLabel: "Shodan",
    example: "Filter results to an owned organization or network and document only relevant public exposure.",
    limitations: "Observations are sampled and may be stale; service banners do not establish vulnerabilities.",
    tasks: ["hosts", "domain"],
  },
  {
    id: "censys",
    name: "Censys",
    category: "Infrastructure",
    level: 2,
    purpose: "Provides public internet host and certificate search for infrastructure inventory.",
    appropriateUse: "Use for asset inventory and exposure review with explicit authorization.",
    sourceUrl: "https://search.censys.io/",
    sourceLabel: "Censys Search",
    example: "Review public certificates and service names for a lab domain before a scope change.",
    limitations: "Index coverage and attribution can be incomplete or ambiguous.",
    tasks: ["hosts", "domain", "certificates"],
  },
  {
    id: "katana",
    name: "Katana",
    category: "Collection",
    level: 3,
    purpose: "Discovers web links and endpoints from an authorized target using a crawler.",
    appropriateUse: "Use only against systems you own or have written authorization to crawl.",
    sourceUrl: "https://github.com/projectdiscovery/katana",
    sourceLabel: "Official Katana repository",
    example: "Use the scope checkpoint, then operate only against an isolated lab URL and retain the crawl configuration.",
    limitations: "Crawling can generate traffic and surface private content; scope, rate limits, and robots policy require care.",
    tasks: ["crawl", "domain"],
    collectionOriented: true,
  },
  {
    id: "exiftool",
    name: "ExifTool",
    category: "Collection",
    level: 3,
    purpose: "Reads metadata and embedded tags from image, document, and media files.",
    appropriateUse: "Use on evidence you own or are authorized to analyze.",
    sourceUrl: "https://exiftool.org/",
    sourceLabel: "Official ExifTool documentation",
    example: "Extract metadata from a locally stored owned-evidence file and record the original hash separately.",
    limitations: "Metadata can be forged or stripped and must be treated as untrusted evidence.",
    tasks: ["metadata"],
  },
  {
    id: "spiderfoot",
    name: "SpiderFoot",
    category: "Collection",
    level: 3,
    purpose: "Coordinates multiple public-source OSINT modules into a documented collection workspace.",
    appropriateUse: "Use for authorized public-source collection and evidence organization.",
    sourceUrl: "https://github.com/smicallef/spiderfoot",
    sourceLabel: "Official SpiderFoot repository",
    example: "Create a case for an owned lab domain and enable only documented modules approved for that scope.",
    limitations: "Integrations and API requirements vary; collection can increase external traffic and must remain scoped.",
    tasks: ["sources", "domain", "crawl"],
    collectionOriented: true,
  },
  {
    id: "maltego",
    name: "Maltego",
    category: "Analysis",
    level: 4,
    purpose: "Provides entity and link visualization for analyst-led investigation workflows.",
    appropriateUse: "Use to organize corroborated entities and relationships in a documented case.",
    sourceUrl: "https://www.maltego.com/",
    sourceLabel: "Official Maltego",
    example: "Map a domain, owned certificate, DNS names, and supporting evidence as separate linked entities.",
    limitations: "Transforms may use third-party services or paid sources; graph conclusions require human review.",
    tasks: ["graph", "domain", "sources"],
  },
  {
    id: "gephi",
    name: "Gephi",
    category: "Analysis",
    level: 4,
    purpose: "Visualizes and analyzes relationship graphs created from structured evidence.",
    appropriateUse: "Use for defensive entity correlation and graph exploration of normalized case data.",
    sourceUrl: "https://gephi.org/",
    sourceLabel: "Official Gephi",
    example: "Import a reviewed CSV of entities and edges derived only from authorized evidence.",
    limitations: "Large graphs can imply certainty; layout and community metrics need methodological context.",
    tasks: ["graph"],
  },
]

export function filterOsintTools(
  tools: OsintTool[],
  search: string,
  category: OsintCategory | "All",
  level: OsintLevel | "All",
  taskId?: string,
): OsintTool[] {
  const query = search.trim().toLowerCase()
  return tools.filter((tool) => {
    const matchesSearch =
      !query ||
      [tool.name, tool.category, tool.purpose, tool.appropriateUse, tool.example]
        .join(" ")
        .toLowerCase()
        .includes(query)
    const matchesCategory = category === "All" || tool.category === category
    const matchesLevel = level === "All" || tool.level === level
    const matchesTask = !taskId || tool.tasks.includes(taskId)
    return matchesSearch && matchesCategory && matchesLevel && matchesTask
  })
}
