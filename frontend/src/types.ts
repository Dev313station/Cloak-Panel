export type Band = 'good' | 'warn' | 'bad'
export type CheckStatus = 'pass' | 'warn' | 'fail' | 'info'

export interface AuditChain {
  ok: boolean
  count: number
  broken_at: number | null
}

export interface AuditEntry {
  id: number
  ts: string
  actor: string
  action: string
  detail: string
  prev_hash: string
  hash: string
}

export interface WgPeer {
  endpoint: string | null
  allowed_ips: string[]
  latest_handshake: number | null
  handshake_age: number | null
  rx_bytes: number
  tx_bytes: number
}

export interface WgInterface {
  name: string
  listen_port: number | null
  peers: WgPeer[]
  full_tunnel: boolean
  handshake_fresh: boolean
}

export interface WgStatus {
  available: boolean
  interfaces: WgInterface[]
  active: boolean
  detail: string
}

export interface WgConfig {
  name: string
  file: string
  active: boolean
  address: string[]
  dns: string[]
  endpoints: string[]
  full_tunnel: boolean
  private_key_present: boolean
  peers: number
}

export interface KillswitchStatus {
  active: boolean
  wg_iface: string | null
  applied_at: string | null
  rules_output: string
  detail: string
}

export interface WireguardPayload {
  status: WgStatus
  configs: WgConfig[]
  killswitch: KillswitchStatus
  anonymity: { anonsurf: boolean; tor: boolean }
}

export interface AnonsurfStatus {
  installed: boolean
  anonsurf: boolean
  tor: boolean
  dns: string
  servers: string
  detail: string
}

export interface ProxychainsStatus {
  installed: boolean
  config_path: string | null
  chain: string | null
  proxies: string[]
  tor_socks_configured: boolean
}

export interface AnonymityPayload {
  anonsurf: AnonsurfStatus
  proxychains: ProxychainsStatus
  wireguard_active: boolean
  wireguard_interfaces: string[]
  killswitch_active: boolean
  dnscrypt_active: boolean
}

export interface MacInterface {
  name: string
  mac: string
  state: string
  wireless: boolean
}

export interface MacConnection {
  name: string
  type: string
  device: string
  cloned_mac?: string
  randomized?: boolean
}

export interface MacPayload {
  interfaces: MacInterface[]
  connections: MacConnection[]
  policies: string[]
  macchanger_available: boolean
}

export interface DnsStatus {
  dnscrypt_installed: boolean
  config_exists: boolean
  listen_addresses: string[]
  server_names: string[]
  service_active: boolean
  resolv_nameservers: string[]
  resolv_loopback: boolean
  backup_exists: boolean
}

export interface FirejailProfile {
  path: string
  exists: boolean
  valid: boolean
  missing: string[]
}

export interface BrowserInfo {
  id: string
  label: string
  installed: boolean
  binary: string | null
  firejail_profile: FirejailProfile
}

export interface BrowsersPayload {
  browsers: BrowserInfo[]
  firejail_installed: boolean
}

export interface BrowserPreview {
  ok: boolean
  browser: string
  argv: string[]
  command: string
  firejail: boolean
  profile?: FirejailProfile
  detail?: string
  install_hint?: string
}

export type OpsecLevel = 'protected' | 'partial' | 'exposed' | 'critical'
export type ExposureVerdict = 'protected' | 'partial' | 'exposed'

export interface OpsecCheck {
  id: string
  kind: string
  status: CheckStatus
  weight: number
  title: string
  title_en: string
  detail: string
  detail_en: string
  fix: string
  fix_en?: string
  page: string
}

export interface OpsecPayload {
  score: number
  band: Band
  level: OpsecLevel
  verdict: ExposureVerdict
  earned_weight: number
  max_weight: number
  checks: OpsecCheck[]
  time: string
  lang: string
}

export interface OnlineCheck {
  ok: boolean
  ip: string
  city: string
  region: string
  country: string
  org: string
  timezone?: string
  time: string
}

export interface TraceCategory {
  id: string
  label: string
  label_en: string
  requires_approval: boolean
  mode: string
  files: number
  bytes: number
  sample: string[]
  available: boolean
}

export interface TraceScan {
  categories: TraceCategory[]
  total_bytes: number
  time: string
  home: string
}

export interface TraceScanPayload {
  scan: TraceScan
  confirm_phrase: string
  approval_categories: string[]
}

export interface TracePlan {
  run_id: string
  created: number
  scan: TraceScan
}

export interface TraceApproval {
  ok: boolean
  token: string
  run_id: string
  action: string
  reason: string
  expires_at: string
  confirm_phrase: string
}

export interface TraceResultRow {
  id: string
  files: number
  removed?: number
  freed?: number
  bytes?: number
  method?: string
  detail?: string
}

export interface TraceResidual {
  id: string
  label: string
  label_en: string
  files: number
  bytes: number
}

export interface TraceVerify {
  clean: boolean
  residuals: TraceResidual[]
  swap: { devices: string[]; encrypted: boolean; used_bytes: number }
  time: string
}

export interface TraceEvidenceRef {
  path: string
  sha256: string
  files: number
  bytes: number
}

export interface TraceRunPayload {
  ok: boolean
  run_id: string
  shred: boolean
  results: TraceResultRow[]
  evidence: { before: TraceEvidenceRef; after: TraceEvidenceRef }
  verify: TraceVerify
}

export interface EvidenceRow {
  id: number
  ts: string
  run_id: string
  action: string
  path: string
  sha256: string
  note: string
}

export interface EvidenceRun {
  run_id: string
  has_before: boolean
  has_after: boolean
}

export interface EvidenceItem {
  path: string
  size: number
  sha256: string | null
}

export interface EvidenceSnapshot {
  run_id: string
  phase: string
  time: string
  categories: Record<string, { files: number; bytes: number; items: EvidenceItem[] }>
}

export interface EvidenceDetail {
  run_id: string
  before: EvidenceSnapshot | null
  after: EvidenceSnapshot | null
}

export interface SessionInfo {
  active: boolean
  id?: string
  started_at?: string
  workdir?: string
  size_mb?: number
  browser?: string | null
  firejail?: boolean
  mounted?: boolean
  command?: string | null
}

export type ServiceState = 'running' | 'stopped' | 'failed' | 'not-installed' | 'unknown'

export interface ServiceInfo {
  id: string
  unit: string
  label: string
  purpose: string
  state: ServiceState
  active: string
  sub_state: string
  load_state: string
  enabled: boolean
  unit_file_state: string
  pid: number | null
  memory_bytes: number | null
  restarts: number
  error: string | null
}

export interface LayerInfo {
  id: string
  label: string
  state: ServiceState
  detail: string
  page: string
}

export interface ServicesPayload {
  services: ServiceInfo[]
  actions: string[]
  layers: LayerInfo[]
  layer_conflict: boolean
}

export type NoticeSeverity = 'critical' | 'high' | 'medium' | 'info'

export interface NoticeAction {
  label: string
  method: string
  path: string
  confirm: string
}

export interface AdvisorNotice {
  id: string
  severity: NoticeSeverity
  title: string
  detail: string
  fix: string
  page: string
  action: NoticeAction | null
}

export interface AdvisorPayload {
  time: string
  lang: string
  score: number
  band: Band
  level: OpsecLevel
  verdict: ExposureVerdict
  earned_weight: number
  max_weight: number
  counts: Record<NoticeSeverity, number>
  notices: AdvisorNotice[]
}

export interface NotificationItem {
  id: number
  ts: string
  severity: NoticeSeverity
  title: string
  detail: string
  fix: string
  page: string
  action: NoticeAction | null
  desktop_sent: boolean
  read: boolean
}

export interface NotificationsPayload {
  unread: number
  items: NotificationItem[]
}

export type CompatState = 'active' | 'inactive' | 'ready' | 'unavailable'

export interface CompatLayer {
  id: string
  label: string
  summary: string
  tip: string
  page: string
  state: CompatState
  active: boolean
  detail: string
  conflicts_with: string[]
  compatible_with: string[]
}

export interface ActiveConflict {
  id: string
  severity: NoticeSeverity
  title: string
  detail: string
  fix: string
  page: string
  action: NoticeAction | null
}

export interface CompatibilityPayload {
  time: string
  lang: string
  layers: CompatLayer[]
  active_conflicts: ActiveConflict[]
}

export type PresetStatus = 'active' | 'partial' | 'ready' | 'blocked'

export interface PresetLayer {
  id: string
  label: string
  active: boolean
  available: boolean
  optional: boolean
}

export interface PresetCompanion {
  id: string
  label: string
}

export interface PresetStepPlan {
  layer: string
  label: string
}

export interface PresetPlan {
  start: PresetStepPlan[]
  stop: PresetStepPlan[]
  warnings: string[]
  wireguard_config: string | null
}

export interface PresetItem {
  id: string
  label: string
  desc: string
  pros: string[]
  cons: string[]
  status: PresetStatus
  reason: string
  layers: PresetLayer[]
  companions: PresetCompanion[]
  plan: PresetPlan
  can_apply: boolean
}

export interface PresetsPayload {
  time: string
  lang: string
  current: string | null
  presets: PresetItem[]
  wireguard_configs: string[]
}

export interface PresetStepResult {
  layer: string
  action: string
  ok: boolean
  detail: string
  label: string
}

export interface PresetRollbackResult {
  ok: boolean
  detail: string
}

export interface PresetActionResponse {
  ok: boolean
  preset: string
  steps: PresetStepResult[]
  preset_state?: PresetItem
  already_active?: boolean
  rollback?: PresetRollbackResult[]
}

export interface ToolRow {
  package: string
  label: string
  installed: string | null
  candidate: string | null
  upgradable: boolean
  security: boolean
}

export interface PanelUpdate {
  current: string
  latest: string | null
  url: string
  update_available: boolean
  checked: boolean
}

export interface UpdatesPayload {
  checked_at: string | null
  panel: PanelUpdate
  tools: ToolRow[]
  upgradable_count: number
  security_count?: number
}

export interface OverviewPayload {
  time: string
  version: string
  wireguard: { active: boolean; interfaces: string[] }
  anonymity: AnonsurfStatus
  proxychains: ProxychainsStatus
  killswitch: KillswitchStatus
  dns: DnsStatus
  opsec: {
    score: number
    band: Band
    checks: OpsecCheck[]
    level?: OpsecLevel | null
    verdict?: ExposureVerdict | null
    earned_weight?: number | null
    max_weight?: number | null
  }
  session: SessionInfo
  audit: AuditChain
  updates: PanelUpdate | null
}

export interface AuditPayload {
  chain: AuditChain
  entries: AuditEntry[]
}
