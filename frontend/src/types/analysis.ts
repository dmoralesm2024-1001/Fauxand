export enum ThreatType {
  MALWARE = 'malware',
  PHISHING = 'phishing',
  SPAM = 'spam',
  MARKETING = 'marketing',
  CLEAN = 'clean',
  UNKNOWN = 'unknown',
}

export enum AnalysisStatus {
  PENDING = 'pending',
  PROCESSING = 'processing',
  COMPLETED = 'completed',
  FAILED = 'failed',
}

export interface ZipFileInfo {
  filename: string
  size: number
  compressed_size?: number
  extension: string
  is_suspicious: boolean
  hash?: string
  detected_as?: string
  error?: string
  virustotal?: VirusTotalResult
}

export interface VirusTotalResult {
  available: boolean
  found: boolean
  malicious?: number
  suspicious?: number
  harmless?: number
  undetected?: number
  total_engines?: number
  detected_by?: string[]
  threat_names?: string[]
  is_malicious?: boolean
  type_description?: string
  meaningful_name?: string
  error?: string
  url?: string
  categories?: Record<string, string>
  final_url?: string
  redirect_detected?: boolean
  redirect_url?: string
}

export interface AttachmentForensics {
  file_type_detected?: string
  extension_claimed?: string
  extension_mismatch?: boolean
  evidence?: string[]
  macros?: {
    has_macros: boolean
    has_external_links: boolean
    macro_files?: string[]
    external_links?: string[]
  }
  pdf_analysis?: {
    has_javascript: boolean
    has_auto_action: boolean
    has_embedded_file: boolean
    suspicious_elements?: string[]
    pdf_urls?: string[]
  }
}

export interface AttachmentInfo {
  filename: string
  size: number
  extension: string
  content_type: string
  is_suspicious: boolean
  hash?: string
  zip_contents?: ZipFileInfo[]
  virustotal?: VirusTotalResult
  detected_as?: string
  forensics?: AttachmentForensics
  otx?: {
    available: boolean
    pulse_count?: number
    is_known_threat?: boolean
    threat_names?: string[]
  }
  preview_b64?: string
  preview_type?: string
  pdf_url_vt?: Record<string, VirusTotalResult>
}

export interface ShodanData {
  ip?: string
  org?: string
  os?: string
  ports?: number[]
  vulns?: string[]
  error?: string
}

export interface OtxData {
  available: boolean
  pulse_count?: number
  is_known_threat?: boolean
  threat_names?: string[]
  country?: string
  asn?: string
}

export interface IPReputation {
  ip_address: string
  abuse_score: number
  is_malicious: boolean
  is_vpn: boolean
  is_tor: boolean
  country?: string
  city?: string
  region?: string
  isp?: string
  lat?: number
  lon?: number
  is_proxy?: boolean
  is_hosting?: boolean
  otx?: OtxData
  shodan?: ShodanData
}

export interface UrlScreenshot {
  available: boolean
  uuid?: string
  url?: string
  screenshot_url?: string
  scan_url?: string
  is_malicious?: boolean
  is_suspicious?: boolean
  score?: number
  brands?: string[]
  page_domain?: string
  page_title?: string
  page_ip?: string
  page_country?: string
  categories?: string[]
  pending?: boolean
  error?: string
}

export interface HeaderAnalysis {
  reply_to?: string
  return_path?: string
  x_mailer?: string
  x_originating_ip?: string
  reply_to_mismatch?: boolean
  return_path_mismatch?: boolean
  x_mailer_suspicious?: boolean
  findings?: string[]
}

export interface SubjectAnalysis {
  score: number
  findings: string[]
  is_suspicious: boolean
}

export interface SenderAnalysis {
  score: number
  findings: string[]
  is_suspicious: boolean
  display_name: string
  email: string
  domain: string
}

export interface SignatureAnalysis {
  score: number
  findings: string[]
  has_signature: boolean
  signature_text: string
}

export interface BodyAnalysis {
  findings: string[]
  sensitive_keywords?: string[]
}

export interface PhishingIndicators {
  score: number
  subject_analysis?: SubjectAnalysis
  sender_analysis?: SenderAnalysis
  signature_analysis?: SignatureAnalysis
  body_analysis?: BodyAnalysis
  header_findings?: string[]
  typosquatting_findings?: string[]
  is_newsletter?: boolean
  ransomware_findings?: string[]
}

export interface ThreatEvidence {
  type: 'AUTH' | 'ADJUNTO' | 'URL' | 'DOMINIO' | 'IP' | 'REMITENTE' | 'HEADER' | 'CUERPO'
  value: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  reason: string
  threat_category: string
}

export interface SpellingWordAnalysis {
  source: string
  language_detected: string
  total_words: number
  words_checked: number
  misspelled_count: number
  error_rate: number
  error_rate_pct: number
  misspelled_words: string[]
  suggestions: Record<string, string[]>
  writing_quality: {
    sentence_count: number
    avg_sentence_length: number
    caps_words_count: number
    caps_ratio: number
    exclamation_count: number
    question_count: number
    language_mixing: boolean
    weird_punctuation: boolean
  }
  risk_level: 'low' | 'medium' | 'high'
}

export interface SpellingAnalysis {
  available: boolean
  reason?: string
  language_detected?: string
  global_error_rate?: number
  global_error_rate_pct?: number
  total_words_analyzed?: number
  total_misspelled?: number
  risk_level?: 'low' | 'medium' | 'high'
  spelling_score?: number
  analyses?: SpellingWordAnalysis[]
}

export interface EmailAnalysis {
  id: number
  filename: string
  file_size?: number
  file_hash?: string
  subject?: string
  sender?: string
  recipient?: string
  status: AnalysisStatus
  threat_type: ThreatType
  threat_subtype?: string
  threat_score: number
  source_ips?: string[]
  destination_ips?: string[]
  urls?: string[]
  domains?: string[]
  has_attachments: boolean
  attachment_count: number
  attachments_info?: AttachmentInfo[]
  ip_reputation?: Record<string, IPReputation>
  domain_reputation?: Record<string, VirusTotalResult>
  spf_result?: string
  dkim_result?: string
  dmarc_result?: string
  phishing_indicators?: PhishingIndicators
  malware_indicators?: { score: number; ransomware_score?: number; ransomware_findings?: string[] }
  spam_indicators?: { score: number; spam_findings?: string[] }
  verdict_reason?: string
  confidence_score?: number
  recommendations?: string[]
  url_screenshots?: Record<string, UrlScreenshot>
  header_analysis?: HeaderAnalysis
  spelling_analysis?: SpellingAnalysis
  body_html?: string
  body_text?: string
  created_at: string
  processing_time?: number
  threat_evidence?: ThreatEvidence[]
  manual_iocs?: ManualIocs
}

export interface ManualIoc {
  value: string
  reason?: string
  marked_by?: string
  marked_at?: string
}

export interface ManualIocs {
  urls?: ManualIoc[]
  ips?: ManualIoc[]
  domains?: ManualIoc[]
}

export interface DailyCount {
  date: string
  count: number
  malware?: number
  phishing?: number
  spam?: number
  marketing?: number
  clean?: number
  unknown?: number
}

export interface AnalysisStats {
  total_analyses: number
  total_global?: number
  threat_distribution: Record<string, number>
  subtype_distribution?: Record<string, number>
  recent_threats: number
  average_processing_time: number
  daily_counts?: DailyCount[]
  date_from?: string
  date_to?: string
}
