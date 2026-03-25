from sqlalchemy import Column, Integer, String, DateTime, Text, Boolean, JSON, Float, Enum
from sqlalchemy.sql import func
from app.core.database import Base
import enum


class ThreatType(str, enum.Enum):
    MALWARE = "malware"
    PHISHING = "phishing"
    SPAM = "spam"
    MARKETING = "marketing"
    CLEAN = "clean"
    UNKNOWN = "unknown"


class AnalysisStatus(str, enum.Enum):
    PENDING = "pending"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"


class EmailAnalysis(Base):
    __tablename__ = "email_analyses"
    
    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(255), nullable=False)
    file_size = Column(Integer)
    file_hash = Column(String(64), index=True)
    subject = Column(Text)
    sender = Column(String(255), index=True)
    recipient = Column(Text)
    date_sent = Column(DateTime(timezone=True))
    status = Column(Enum(AnalysisStatus), default=AnalysisStatus.PENDING, index=True)
    threat_type = Column(Enum(ThreatType), default=ThreatType.UNKNOWN)
    threat_score = Column(Float, default=0.0)
    source_ips = Column(JSON)
    destination_ips = Column(JSON)
    urls = Column(JSON)
    domains = Column(JSON)
    has_attachments = Column(Boolean, default=False)
    attachment_count = Column(Integer, default=0)
    attachments_info = Column(JSON)
    ip_reputation = Column(JSON)
    domain_reputation = Column(JSON)
    spf_result = Column(String(50))
    dkim_result = Column(String(50))
    dmarc_result = Column(String(50))
    headers_raw = Column(Text)
    body_text = Column(Text)
    body_html = Column(Text)
    phishing_indicators = Column(JSON)
    malware_indicators = Column(JSON)
    spam_indicators = Column(JSON)
    threat_subtype = Column(String(100))
    verdict_reason = Column(Text)
    confidence_score = Column(Float)
    recommendations = Column(JSON)
    url_screenshots = Column(JSON)
    header_analysis = Column(JSON)
    spelling_analysis = Column(JSON)
    manual_iocs = Column(JSON)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    processing_time = Column(Float)
