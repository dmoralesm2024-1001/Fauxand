from sqlalchemy import Column, Integer, String, Boolean, DateTime, func
from app.core.database import Base


class ApiConfig(Base):
    __tablename__ = "api_configs"
    id = Column(Integer, primary_key=True)
    service_key = Column(String, unique=True, nullable=False)  # "virustotal", "shodan", etc.
    display_name = Column(String, nullable=False)
    category = Column(String, nullable=False)  # "threat_intel", "geo", "reputation"
    description = Column(String)
    api_key_1 = Column(String, nullable=True)       # clave primaria
    api_key_2 = Column(String, nullable=True)       # clave secundaria (solo VT)
    active_slot = Column(Integer, default=1)         # 1 o 2 (cuál key está activa)
    supports_dual_key = Column(Boolean, default=False)
    is_enabled = Column(Boolean, default=True)
    free_tier = Column(Boolean, default=False)       # True si es gratuita sin key
    website_url = Column(String, nullable=True)
    last_tested_at = Column(DateTime, nullable=True)
    last_test_status = Column(String, nullable=True)  # "ok", "error", "untested"
    last_test_message = Column(String, nullable=True)
    updated_at = Column(DateTime, server_default=func.now(), onupdate=func.now())
    updated_by = Column(String, nullable=True)
    is_custom = Column(Boolean, default=False)  # True = creada por admin, no es la default del sistema
