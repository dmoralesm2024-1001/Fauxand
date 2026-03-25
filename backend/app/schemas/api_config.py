from pydantic import BaseModel, field_validator
from typing import Optional
from datetime import datetime
import re


class ApiConfigResponse(BaseModel):
    id: int
    service_key: str
    display_name: str
    category: str
    description: Optional[str] = None
    key_1_set: bool
    key_2_set: bool
    key_1_preview: str
    key_2_preview: str
    active_slot: int
    supports_dual_key: bool
    is_enabled: bool
    free_tier: bool
    is_custom: bool
    website_url: Optional[str] = None
    last_tested_at: Optional[datetime] = None
    last_test_status: Optional[str] = None
    last_test_message: Optional[str] = None
    updated_at: Optional[datetime] = None
    updated_by: Optional[str] = None

    model_config = {"from_attributes": True}

    @classmethod
    def from_orm_safe(cls, obj) -> "ApiConfigResponse":
        """Convierte un ApiConfig a respuesta, ocultando los valores reales de las keys."""
        key1 = obj.api_key_1 or ""
        key2 = obj.api_key_2 or ""
        return cls(
            id=obj.id,
            service_key=obj.service_key,
            display_name=obj.display_name,
            category=obj.category,
            description=obj.description,
            key_1_set=bool(key1),
            key_2_set=bool(key2),
            key_1_preview=key1[-4:] if key1 else "",
            key_2_preview=key2[-4:] if key2 else "",
            active_slot=obj.active_slot or 1,
            supports_dual_key=obj.supports_dual_key or False,
            is_enabled=obj.is_enabled if obj.is_enabled is not None else True,
            free_tier=obj.free_tier or False,
            is_custom=obj.is_custom or False,
            website_url=obj.website_url,
            last_tested_at=obj.last_tested_at,
            last_test_status=obj.last_test_status,
            last_test_message=obj.last_test_message,
            updated_at=obj.updated_at,
            updated_by=obj.updated_by,
        )


class ApiConfigUpdate(BaseModel):
    api_key_1: Optional[str] = None        # "" para limpiar, None para no tocar
    api_key_2: Optional[str] = None        # "" para limpiar, None para no tocar
    active_slot: Optional[int] = None
    is_enabled: Optional[bool] = None
    supports_dual_key: Optional[bool] = None  # habilitar/deshabilitar segundo slot


class ApiConfigCreate(BaseModel):
    display_name: str
    category: str                       # threat_intel | geo | reputation | custom
    description: Optional[str] = None
    website_url: Optional[str] = None
    api_key_1: Optional[str] = None
    free_tier: bool = False
    supports_dual_key: bool = False

    @field_validator("display_name")
    @classmethod
    def name_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("El nombre no puede estar vacío")
        return v.strip()

    @field_validator("category")
    @classmethod
    def valid_category(cls, v: str) -> str:
        allowed = {"threat_intel", "geo", "reputation", "custom"}
        if v not in allowed:
            raise ValueError(f"Categoría inválida. Valores permitidos: {', '.join(sorted(allowed))}")
        return v

    def to_service_key(self) -> str:
        """Genera un service_key único a partir del display_name."""
        slug = re.sub(r"[^a-z0-9]+", "_", self.display_name.lower()).strip("_")
        return slug[:40]
