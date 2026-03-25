from pydantic import BaseModel
from typing import List, Optional, Dict, Any
from datetime import datetime
from app.models.email import ThreatType, AnalysisStatus


class AttachmentInfo(BaseModel):
    filename: str
    size: int
    extension: str
    content_type: str
    is_suspicious: bool = False
    hash: Optional[str] = None
    zip_contents: Optional[List[Dict]] = None
    virustotal: Optional[Dict[str, Any]] = None
    detected_as: Optional[str] = None
    forensics: Optional[Dict[str, Any]] = None


class EmailAnalysisResponse(BaseModel):
    id: int
    filename: str
    file_size: Optional[int] = None
    file_hash: Optional[str] = None
    subject: Optional[str] = None
    sender: Optional[str] = None
    recipient: Optional[str] = None
    status: AnalysisStatus
    threat_type: ThreatType
    threat_score: float
    source_ips: Optional[List[str]] = None
    destination_ips: Optional[List[str]] = None
    urls: Optional[List[str]] = None
    domains: Optional[List[str]] = None
    has_attachments: bool
    attachment_count: int
    attachments_info: Optional[List[Dict]] = None
    ip_reputation: Optional[Dict[str, Any]] = None
    domain_reputation: Optional[Dict[str, Any]] = None
    spf_result: Optional[str] = None
    dkim_result: Optional[str] = None
    dmarc_result: Optional[str] = None
    phishing_indicators: Optional[Dict[str, Any]] = None
    malware_indicators: Optional[Dict[str, Any]] = None
    spam_indicators: Optional[Dict[str, Any]] = None
    threat_subtype: Optional[str] = None
    verdict_reason: Optional[str] = None
    confidence_score: Optional[float] = None
    recommendations: Optional[List[str]] = None
    url_screenshots: Optional[Dict[str, Any]] = None
    header_analysis: Optional[Dict[str, Any]] = None
    spelling_analysis: Optional[Dict[str, Any]] = None
    manual_iocs: Optional[Dict[str, Any]] = None
    body_html: Optional[str] = None
    body_text: Optional[str] = None
    created_at: datetime
    processing_time: Optional[float] = None
    threat_evidence: Optional[List[Dict[str, Any]]] = None

    class Config:
        from_attributes = True


class EmailAnalysisList(BaseModel):
    total: int
    items: List[EmailAnalysisResponse]


class DailyCount(BaseModel):
    date: str
    count: int
    malware: Optional[int] = 0
    phishing: Optional[int] = 0
    spam: Optional[int] = 0
    marketing: Optional[int] = 0
    clean: Optional[int] = 0
    unknown: Optional[int] = 0


class AnalysisStats(BaseModel):
    total_analyses: int
    total_global: Optional[int] = None
    threat_distribution: Dict[str, int]
    subtype_distribution: Optional[Dict[str, int]] = None
    recent_threats: int
    average_processing_time: float
    daily_counts: Optional[List[DailyCount]] = None
    date_from: Optional[str] = None
    date_to: Optional[str] = None
