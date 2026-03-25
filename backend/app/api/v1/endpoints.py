from fastapi import APIRouter, UploadFile, File, Depends, HTTPException, Query, Body
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc, literal_column, text
from sqlalchemy.orm.attributes import flag_modified
from pydantic import BaseModel as PydanticBase
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any, Literal
import asyncio
import os
import hashlib
import json
from collections import defaultdict
from app.core.database import get_db
from app.core.redis import get_redis
from app.models.email import EmailAnalysis, ThreatType, AnalysisStatus
from app.schemas.email import EmailAnalysisResponse, EmailAnalysisList, AnalysisStats
from app.tasks.email_tasks import analyze_email_task
from app.core.config import settings
from app.services.threat_analyzer import ThreatAnalyzer
from app.services.report_service import generate_report_pdf, generate_period_report_pdf, generate_multi_report_pdf
from app.services.presentation_service import generate_presentation_pptx
from app.services.chart_service import generate_charts_png
from app.core.auth import get_current_user, require_admin, require_analyst
from app.models.user import User

router = APIRouter()


class ManualIocRequest(PydanticBase):
    ioc_type: Literal['url', 'ip', 'domain']
    value: str
    reason: str = ""
    action: Literal['add', 'remove'] = 'add'


class BatchReportRequest(PydanticBase):
    analysis_ids: List[int]
    client: str = ""


@router.post("/upload", response_model=EmailAnalysisResponse, status_code=201)
async def upload_email(
    file: UploadFile = File(...),
    force: bool = Query(False, description="Forzar nuevo análisis aunque el correo ya exista"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in settings.ALLOWED_EXTENSIONS:
        raise HTTPException(400, f"Tipo no permitido. Use: {', '.join(settings.ALLOWED_EXTENSIONS)}")

    # Lee el contenido en memoria para calcular el hash antes de persistir
    content = await file.read()
    file_hash = hashlib.sha256(content).hexdigest()

    # ── Detección de duplicados ─────────────────────────────────────────────
    existing = (await db.execute(
        select(EmailAnalysis)
        .where(
            EmailAnalysis.file_hash == file_hash,
            EmailAnalysis.status != AnalysisStatus.FAILED,
        )
        .limit(1)
    )).scalar_one_or_none()

    if existing and not force:
        raise HTTPException(
            status_code=409,
            detail={
                "message": "Este correo ya fue analizado anteriormente.",
                "existing_id": existing.id,
                "threat_type": existing.threat_type.value,
                "subject": existing.subject or "",
                "created_at": existing.created_at.isoformat(),
            },
        )

    analysis = EmailAnalysis(
        filename=file.filename,
        file_size=len(content),
        file_hash=file_hash,
        status=AnalysisStatus.PENDING,
    )
    db.add(analysis)
    await db.flush()

    upload_dir = "/tmp/email_uploads"
    os.makedirs(upload_dir, exist_ok=True)
    file_path = os.path.join(upload_dir, f"{analysis.id}_{file.filename}")

    with open(file_path, "wb") as buf:
        buf.write(content)

    await db.commit()
    await db.refresh(analysis)

    analyze_email_task.delay(analysis.id, file_path, file.filename)

    return analysis


@router.get("/analysis/{analysis_id}", response_model=EmailAnalysisResponse)
async def get_analysis(
    analysis_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    a = await db.get(EmailAnalysis, analysis_id)
    if not a:
        raise HTTPException(404, "No encontrado")

    # Construir evidencia específica sobre la marcha (no requiere columna en BD)
    evidence = ThreatAnalyzer.build_evidence(
        sender=a.sender or '',
        urls=a.urls or [],
        domains=a.domains or [],
        attachments=a.attachments_info or [],
        ip_reputation=a.ip_reputation or {},
        spf=a.spf_result,
        dkim=a.dkim_result,
        dmarc=a.dmarc_result,
        header_analysis=a.header_analysis or {},
        phishing_indicators=a.phishing_indicators or {},
        url_screenshots=a.url_screenshots or {},
        domain_reputation=a.domain_reputation or {},
        body_html=a.body_html or '',
        manual_iocs=a.manual_iocs or {},
    )

    resp = EmailAnalysisResponse.model_validate(a)
    resp.threat_evidence = evidence or None
    return resp


@router.post("/analysis/{analysis_id}/iocs", response_model=EmailAnalysisResponse)
async def mark_manual_ioc(
    analysis_id: int,
    req: ManualIocRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Marca o desmarca un IOC (URL, IP, dominio) como malicioso manualmente."""
    a = await db.get(EmailAnalysis, analysis_id)
    if not a:
        raise HTTPException(404, "No encontrado")

    manual_iocs: Dict[str, Any] = dict(a.manual_iocs or {})
    key = req.ioc_type + 's'  # "urls", "ips", "domains"
    entries: List[Dict] = list(manual_iocs.get(key, []))

    if req.action == 'add':
        if not any(e['value'] == req.value for e in entries):
            entries.append({
                'value': req.value,
                'reason': req.reason,
                'marked_by': current_user.username,
                'marked_at': datetime.utcnow().isoformat(),
            })
    else:  # remove
        entries = [e for e in entries if e['value'] != req.value]

    manual_iocs[key] = entries
    a.manual_iocs = manual_iocs
    flag_modified(a, 'manual_iocs')
    await db.commit()
    await db.refresh(a)

    evidence = ThreatAnalyzer.build_evidence(
        sender=a.sender or '',
        urls=a.urls or [],
        domains=a.domains or [],
        attachments=a.attachments_info or [],
        ip_reputation=a.ip_reputation or {},
        spf=a.spf_result,
        dkim=a.dkim_result,
        dmarc=a.dmarc_result,
        header_analysis=a.header_analysis or {},
        phishing_indicators=a.phishing_indicators or {},
        url_screenshots=a.url_screenshots or {},
        domain_reputation=a.domain_reputation or {},
        body_html=a.body_html or '',
        manual_iocs=manual_iocs,
    )
    resp = EmailAnalysisResponse.model_validate(a)
    resp.threat_evidence = evidence or None
    return resp


@router.get("/analysis/{analysis_id}/progress")
async def get_analysis_progress(
    analysis_id: int,
    current_user: User = Depends(get_current_user),
):
    redis = await get_redis()
    key = f"analysis:{analysis_id}:progress"
    data = await redis.get(key) if redis else None
    if not data:
        return {"current_step": 0, "step_name": "", "steps_completed": [], "total_steps": 13}
    return json.loads(data)


@router.get("/analysis/{analysis_id}/report")
async def download_report(
    analysis_id: int,
    client: str = Query(default="", description="Nombre del cliente para la portada"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Genera y descarga el reporte PDF del análisis con la plantilla SONDA."""
    a = await db.get(EmailAnalysis, analysis_id)
    if not a:
        raise HTTPException(404, "No encontrado")
    if a.status != AnalysisStatus.COMPLETED:
        raise HTTPException(400, "El análisis aún no ha completado")

    # Construir dict con todos los datos necesarios para el reporte
    data = {
        "client":         client or "",
        "subject":        a.subject,
        "sender":         a.sender,
        "recipient":      a.recipient,
        "cc":             None,
        "email_date":     (a.date_sent.strftime("%d/%m/%Y") if a.date_sent else
                          (a.created_at.strftime("%d/%m/%Y") if a.created_at else "")),
        "report_date":    datetime.now().strftime("%d/%m/%Y"),
        "threat_type":    a.threat_type.value if a.threat_type else "UNKNOWN",
        "threat_score":   a.threat_score,
        "threat_subtype": a.threat_subtype,
        "verdict_reason": a.verdict_reason,
        "file_hash":      a.file_hash,
        "attachments_info": a.attachments_info or [],
        "urls":           a.urls or [],
        "domains":        a.domains or [],
        "source_ips":     a.source_ips or [],
        "spf_result":     a.spf_result,
        "dkim_result":    a.dkim_result,
        "dmarc_result":   a.dmarc_result,
        "header_analysis": a.header_analysis or {},
        "recommendations": a.recommendations or [],
        "manual_iocs": a.manual_iocs or {},
    }

    loop = asyncio.get_event_loop()
    try:
        pdf_bytes = await asyncio.wait_for(
            loop.run_in_executor(None, generate_report_pdf, data),
            timeout=180.0,
        )
    except asyncio.TimeoutError:
        raise HTTPException(504, "La generación del reporte tardó demasiado. Inténtalo de nuevo.")
    except Exception as exc:
        raise HTTPException(500, f"Error generando el reporte: {exc}")

    safe_subject = (a.subject or "reporte")[:40].replace(" ", "_").replace("/", "-")
    filename = f"reporte_{analysis_id}_{safe_subject}.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/report/batch")
async def download_batch_report(
    req: BatchReportRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Genera un PDF con múltiples análisis en un solo documento estructurado.
    Cada análisis ocupa su propia sección (encabezado + tabla) separada por salto de página.
    Máximo 20 análisis por reporte.
    """
    if not req.analysis_ids:
        raise HTTPException(400, "Debe indicar al menos un análisis")
    if len(req.analysis_ids) > 20:
        raise HTTPException(400, "Máximo 20 análisis por reporte")

    analyses = []
    for aid in req.analysis_ids:
        a = await db.get(EmailAnalysis, aid)
        if not a:
            raise HTTPException(404, f"Análisis {aid} no encontrado")
        if a.status != AnalysisStatus.COMPLETED:
            raise HTTPException(400, f"El análisis {aid} aún no ha completado")
        analyses.append(a)

    report_date = datetime.now().strftime("%d/%m/%Y")

    analyses_data = []
    for a in analyses:
        analyses_data.append({
            "client":           req.client or "",
            "subject":          a.subject,
            "sender":           a.sender,
            "recipient":        a.recipient,
            "cc":               None,
            "email_date":       (a.date_sent.strftime("%d/%m/%Y") if a.date_sent else
                                 (a.created_at.strftime("%d/%m/%Y") if a.created_at else "")),
            "report_date":      report_date,
            "threat_type":      a.threat_type.value if a.threat_type else "UNKNOWN",
            "threat_score":     a.threat_score,
            "threat_subtype":   a.threat_subtype,
            "verdict_reason":   a.verdict_reason,
            "file_hash":        a.file_hash,
            "attachments_info": a.attachments_info or [],
            "urls":             a.urls or [],
            "domains":          a.domains or [],
            "source_ips":       a.source_ips or [],
            "spf_result":       a.spf_result,
            "dkim_result":      a.dkim_result,
            "dmarc_result":     a.dmarc_result,
            "header_analysis":  a.header_analysis or {},
            "recommendations":  a.recommendations or [],
        })

    loop = asyncio.get_event_loop()
    try:
        pdf_bytes = await asyncio.wait_for(
            loop.run_in_executor(
                None,
                lambda: generate_multi_report_pdf(analyses_data, req.client, report_date),
            ),
            timeout=240.0,
        )
    except asyncio.TimeoutError:
        raise HTTPException(504, "La generación del reporte tardó demasiado. Inténtalo de nuevo.")
    except Exception as exc:
        raise HTTPException(500, f"Error generando el reporte: {exc}")

    ids_str = "-".join(str(a.id) for a in analyses[:5])
    if len(analyses) > 5:
        ids_str += f"-y{len(analyses)-5}mas"
    filename = f"reporte_multiple_{ids_str}.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/report/batch-pptx")
async def download_batch_presentation(
    req: BatchReportRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Genera una presentación PPTX SONDA con múltiples análisis.
    Selección dinámica y aleatoria de slides manteniendo la esencia visual de SONDA.
    Máximo 20 análisis por presentación.
    """
    if not req.analysis_ids:
        raise HTTPException(400, "Debe indicar al menos un análisis")
    if len(req.analysis_ids) > 20:
        raise HTTPException(400, "Máximo 20 análisis por presentación")

    analyses = []
    for aid in req.analysis_ids:
        a = await db.get(EmailAnalysis, aid)
        if not a:
            raise HTTPException(404, f"Análisis {aid} no encontrado")
        if a.status != AnalysisStatus.COMPLETED:
            raise HTTPException(400, f"El análisis {aid} aún no ha completado")
        analyses.append(a)

    report_date = datetime.now().strftime("%d/%m/%Y")

    analyses_data = []
    for a in analyses:
        analyses_data.append({
            "client":           req.client or "",
            "subject":          a.subject,
            "sender":           a.sender,
            "recipient":        a.recipient,
            "email_date":       (a.date_sent.strftime("%d/%m/%Y") if a.date_sent else
                                 (a.created_at.strftime("%d/%m/%Y") if a.created_at else "")),
            "report_date":      report_date,
            "threat_type":      a.threat_type.value if a.threat_type else "UNKNOWN",
            "threat_score":     a.threat_score,
            "threat_subtype":   a.threat_subtype,
            "verdict_reason":   a.verdict_reason,
            "file_hash":        a.file_hash,
            "attachments_info": a.attachments_info or [],
            "urls":             a.urls or [],
            "domains":          a.domains or [],
            "source_ips":       a.source_ips or [],
            "spf_result":       a.spf_result,
            "dkim_result":      a.dkim_result,
            "dmarc_result":     a.dmarc_result,
            "recommendations":  a.recommendations or [],
            "manual_iocs":      a.manual_iocs or {},
        })

    loop = asyncio.get_event_loop()
    try:
        pptx_bytes = await asyncio.wait_for(
            loop.run_in_executor(
                None,
                lambda: generate_presentation_pptx(analyses_data, req.client, report_date),
            ),
            timeout=120.0,
        )
    except asyncio.TimeoutError:
        raise HTTPException(504, "La generación de la presentación tardó demasiado. Inténtalo de nuevo.")
    except Exception as exc:
        raise HTTPException(500, f"Error generando la presentación: {exc}")

    ids_str = "-".join(str(a.id) for a in analyses[:5])
    if len(analyses) > 5:
        ids_str += f"-y{len(analyses)-5}mas"
    filename = f"presentacion_sonda_{ids_str}.pptx"

    return Response(
        content=pptx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.presentationml.presentation",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/analyses", response_model=EmailAnalysisList)
async def list_analyses(
    skip: int = 0,
    limit: int = 20,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = select(EmailAnalysis).order_by(desc(EmailAnalysis.created_at))
    total = (await db.execute(select(func.count()).select_from(EmailAnalysis))).scalar()
    items = (await db.execute(q.offset(skip).limit(limit))).scalars().all()
    return {"total": total, "items": items}


@router.get("/stats", response_model=AnalysisStats)
async def get_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
    date_from: Optional[str] = Query(None, description="Fecha inicio ISO (YYYY-MM-DD o YYYY-MM-DDTHH:MM:SS)"),
    date_to: Optional[str] = Query(None, description="Fecha fin ISO (YYYY-MM-DD o YYYY-MM-DDTHH:MM:SS)"),
):
    # Construir filtros de fecha
    date_filters = []
    parsed_from: Optional[datetime] = None
    parsed_to: Optional[datetime] = None

    if date_from:
        # Si es solo fecha (YYYY-MM-DD), inicio del día; si lleva hora, respetar
        if len(date_from) == 10:
            try:
                parsed_from = datetime.strptime(date_from, "%Y-%m-%d")
            except ValueError:
                raise HTTPException(400, f"Formato date_from inválido: {date_from}")
        else:
            try:
                parsed_from = datetime.fromisoformat(date_from.replace("Z", "+00:00"))
            except ValueError:
                raise HTTPException(400, f"Formato date_from inválido: {date_from}")
        date_filters.append(EmailAnalysis.created_at >= parsed_from)

    if date_to:
        # Si es solo fecha (YYYY-MM-DD), fin del día 23:59:59; si lleva hora, respetar
        if len(date_to) == 10:
            try:
                parsed_to = datetime.strptime(date_to, "%Y-%m-%d").replace(hour=23, minute=59, second=59)
            except ValueError:
                raise HTTPException(400, f"Formato date_to inválido: {date_to}")
        else:
            try:
                parsed_to = datetime.fromisoformat(date_to.replace("Z", "+00:00"))
            except ValueError:
                raise HTTPException(400, f"Formato date_to inválido: {date_to}")
        date_filters.append(EmailAnalysis.created_at <= parsed_to)

    # ── Total de análisis (con o sin filtro de fechas) ──────────────
    base_q = select(func.count()).select_from(EmailAnalysis)
    if date_filters:
        base_q = base_q.where(*date_filters)
    total = (await db.execute(base_q)).scalar()

    # ── Total global (sin filtro, para contexto) ────────────────────
    total_global = (await db.execute(
        select(func.count()).select_from(EmailAnalysis)
    )).scalar()

    # ── Distribución de amenazas ────────────────────────────────────
    dist_q = select(EmailAnalysis.threat_type, func.count()).group_by(EmailAnalysis.threat_type)
    if date_filters:
        dist_q = dist_q.where(*date_filters)
    dist_r = await db.execute(dist_q)
    dist = {str(t.value): c for t, c in dist_r.all() if t is not None}

    # ── Distribución de subtipos ────────────────────────────────────
    sub_q = select(EmailAnalysis.threat_subtype, func.count()).group_by(EmailAnalysis.threat_subtype)
    if date_filters:
        sub_q = sub_q.where(*date_filters)
    sub_r = await db.execute(sub_q)
    subtype_dist = {
        str(s): c for s, c in sub_r.all()
        if s and s not in ("Email legítimo", "No clasificado")
    }

    # ── Amenazas recientes (24h) – siempre sin filtro de fecha personalizado ──
    recent_time = datetime.utcnow() - timedelta(hours=24)
    recent = (await db.execute(
        select(func.count()).select_from(EmailAnalysis).where(
            EmailAnalysis.created_at >= recent_time,
            EmailAnalysis.threat_type.in_([ThreatType.MALWARE, ThreatType.PHISHING, ThreatType.SPAM])
        )
    )).scalar()

    # ── Tiempo promedio (con filtro si aplica) ──────────────────────
    avg_q = select(func.avg(EmailAnalysis.processing_time)).select_from(EmailAnalysis)
    if date_filters:
        avg_q = avg_q.where(*date_filters)
    avg = (await db.execute(avg_q)).scalar() or 0

    # ── Análisis por día con desglose por tipo (para gráfico apilado) ──
    # Usamos text() para que 'day' no se parametrice — PostgreSQL requiere literal en date_trunc
    daily_counts = []
    if parsed_from and parsed_to:
        day_trunc = func.date_trunc(text("'day'"), EmailAnalysis.created_at)
        day_q = (
            select(
                day_trunc.label('day'),
                EmailAnalysis.threat_type,
                func.count().label('count'),
            )
            .select_from(EmailAnalysis)
            .where(*date_filters)
            .group_by(
                day_trunc,
                EmailAnalysis.threat_type,
            )
            .order_by(day_trunc)
        )
        day_r = await db.execute(day_q)
        # Agrupar por fecha: {date: {malware:n, phishing:n, ...}}
        day_map: dict = {}
        for row in day_r.all():
            date_str = str(row.day)[:10]
            ttype = str(row.threat_type.value) if row.threat_type else 'unknown'
            if date_str not in day_map:
                day_map[date_str] = {'date': date_str, 'count': 0}
            day_map[date_str][ttype] = row.count
            day_map[date_str]['count'] += row.count
        daily_counts = sorted(day_map.values(), key=lambda x: x['date'])

    return {
        "total_analyses": total,
        "total_global": total_global,
        "threat_distribution": dist,
        "subtype_distribution": subtype_dist,
        "recent_threats": recent,
        "average_processing_time": float(avg),
        "daily_counts": daily_counts,
        "date_from": str(parsed_from) if parsed_from else None,
        "date_to": str(parsed_to) if parsed_to else None,
    }


@router.delete("/analysis/{analysis_id}", status_code=204)
async def delete_analysis(
    analysis_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _: User = Depends(require_admin),
):
    a = await db.get(EmailAnalysis, analysis_id)
    if not a:
        raise HTTPException(404, "No encontrado")
    await db.delete(a)
    await db.commit()


@router.get("/stats/report")
async def download_stats_report(
    date_from: str = Query(..., description="Fecha inicio ISO (YYYY-MM-DD)"),
    date_to: str = Query(..., description="Fecha fin ISO (YYYY-MM-DD)"),
    client: str = Query(default="", description="Nombre del cliente para la portada"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Genera PDF de resumen del período solicitado con plantilla SONDA."""
    try:
        parsed_from = datetime.strptime(date_from, "%Y-%m-%d")
        parsed_to   = datetime.strptime(date_to, "%Y-%m-%d").replace(hour=23, minute=59, second=59)
    except ValueError:
        raise HTTPException(400, "Formato de fecha inválido. Use YYYY-MM-DD")

    if parsed_from > parsed_to:
        raise HTTPException(400, "date_from debe ser anterior a date_to")

    date_filters = [
        EmailAnalysis.created_at >= parsed_from,
        EmailAnalysis.created_at <= parsed_to,
    ]

    # Total
    total = (await db.execute(
        select(func.count()).select_from(EmailAnalysis).where(*date_filters)
    )).scalar() or 0

    # Threat distribution
    dist_r = await db.execute(
        select(EmailAnalysis.threat_type, func.count())
        .where(*date_filters)
        .group_by(EmailAnalysis.threat_type)
    )
    threat_dist = {str(t.value): c for t, c in dist_r.all() if t is not None}

    # Subtype distribution
    sub_r = await db.execute(
        select(EmailAnalysis.threat_subtype, func.count())
        .where(*date_filters)
        .group_by(EmailAnalysis.threat_subtype)
        .order_by(func.count().desc())
        .limit(10)
    )
    subtype_dist = {str(s): c for s, c in sub_r.all() if s}

    # Average processing time
    avg = (await db.execute(
        select(func.avg(EmailAnalysis.processing_time)).where(*date_filters)
    )).scalar() or 0

    # Score promedio por tipo de amenaza (para gráfico)
    score_r = await db.execute(
        select(EmailAnalysis.threat_type, func.avg(EmailAnalysis.threat_score))
        .where(*date_filters, EmailAnalysis.threat_score.isnot(None))
        .group_by(EmailAnalysis.threat_type)
    )
    score_avg = {
        str(t.value): round(float(s), 1)
        for t, s in score_r.all()
        if t is not None and s is not None
    }

    # Tendencia diaria por tipo de amenaza (para gráfico de barras apiladas)
    daily_r = await db.execute(
        select(
            func.date(EmailAnalysis.created_at).label("day"),
            EmailAnalysis.threat_type,
            func.count().label("cnt"),
        )
        .where(*date_filters)
        .group_by(func.date(EmailAnalysis.created_at), EmailAnalysis.threat_type)
        .order_by(func.date(EmailAnalysis.created_at))
    )
    # Agrupar por día en un dict ordenado
    _day_buckets: Dict[str, Dict] = defaultdict(lambda: {
        "date": "", "malware": 0, "phishing": 0, "spam": 0,
        "marketing": 0, "clean": 0, "unknown": 0,
    })
    for row in daily_r.all():
        day_str = str(row.day)
        _day_buckets[day_str]["date"] = day_str
        if row.threat_type is not None:
            key = str(row.threat_type.value)
            _day_buckets[day_str][key] = int(row.cnt)
    daily_data = sorted(_day_buckets.values(), key=lambda x: x["date"])

    # Top analyses by threat score (for IOC collection)
    top_analyses = (await db.execute(
        select(EmailAnalysis)
        .where(*date_filters, EmailAnalysis.status == AnalysisStatus.COMPLETED)
        .order_by(desc(EmailAnalysis.threat_score))
        .limit(20)
    )).scalars().all()

    # Collect unique IOCs from top analyses
    seen_ips: set = set()
    seen_domains: set = set()
    seen_urls: set = set()
    all_ips: list = []
    all_domains: list = []
    all_urls: list = []
    top_subjects: list = []

    for a in top_analyses:
        if a.subject:
            top_subjects.append(a.subject[:100])
        for ip in (a.source_ips or []):
            if ip not in seen_ips:
                seen_ips.add(ip)
                all_ips.append(ip)
        for d in (a.domains or []):
            if d not in seen_domains:
                seen_domains.add(d)
                all_domains.append(d)
        for u in (a.urls or [])[:3]:
            if u not in seen_urls:
                seen_urls.add(u)
                all_urls.append(u)

    dominant = max(threat_dist, key=lambda k: threat_dist[k]) if threat_dist else "unknown"

    # Build contextual recommendations
    recs = []
    if threat_dist.get("malware", 0) > 0:
        recs.append(f"Se detectaron {threat_dist['malware']} correo(s) con malware — reforzar políticas de adjuntos en el gateway de correo.")
    if threat_dist.get("phishing", 0) > 0:
        recs.append(f"Se identificaron {threat_dist['phishing']} intento(s) de phishing — implementar capacitación a usuarios sobre reconocimiento de phishing.")
    if threat_dist.get("spam", 0) > 0:
        recs.append(f"Se registraron {threat_dist['spam']} correo(s) de spam — revisar y actualizar las reglas de filtrado.")
    if not recs:
        recs.append("No se detectaron amenazas críticas en el período analizado.")
    recs.append("Mantener actualizadas las firmas de detección y las políticas de seguridad del correo.")
    recs.append("Revisar y actualizar la lista de remitentes e IPs bloqueados con los IOCs del período.")
    recs.append("Generar y distribuir este reporte al equipo de seguridad y gestión de riesgos.")

    # Generar gráficos en executor (matplotlib es CPU-bound)
    loop = asyncio.get_event_loop()
    try:
        charts_png = await loop.run_in_executor(
            None,
            generate_charts_png,
            threat_dist,
            subtype_dist,
            daily_data,
            score_avg,
            total,
            parsed_from.strftime("%d/%m/%Y"),
            parsed_to.strftime("%d/%m/%Y"),
        )
    except Exception:
        charts_png = None   # Si matplotlib falla, el reporte se genera sin gráficos

    data = {
        "client":              client,
        "date_from":           parsed_from.strftime("%d/%m/%Y"),
        "date_to":             parsed_to.strftime("%d/%m/%Y"),
        "report_date":         datetime.now().strftime("%d/%m/%Y"),
        "total":               total,
        "threat_distribution": threat_dist,
        "subtype_distribution": subtype_dist,
        "dominant_threat":     dominant,
        "avg_processing_time": round(float(avg), 1),
        "top_ips":             all_ips[:15],
        "top_domains":         all_domains[:15],
        "top_urls":            all_urls[:10],
        "top_subjects":        top_subjects[:10],
        "recommendations":     recs,
        "charts_png":          charts_png,
    }

    try:
        pdf_bytes = await asyncio.wait_for(
            loop.run_in_executor(None, generate_period_report_pdf, data),
            timeout=180.0,
        )
    except asyncio.TimeoutError:
        raise HTTPException(504, "La generación del reporte tardó demasiado. Inténtalo de nuevo.")
    except Exception as exc:
        raise HTTPException(500, f"Error generando el reporte: {exc}")

    filename = f"reporte_periodo_{date_from}_{date_to}.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/stats/report-pptx")
async def download_stats_presentation(
    date_from: str = Query(..., description="Fecha inicio ISO (YYYY-MM-DD)"),
    date_to: str = Query(..., description="Fecha fin ISO (YYYY-MM-DD)"),
    client: str = Query(default="", description="Nombre del cliente para la portada"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """
    Genera presentación PPTX SONDA para el período seleccionado.
    Toma automáticamente los análisis más críticos (mayor threat_score) del rango de fechas.
    """
    try:
        parsed_from = datetime.strptime(date_from, "%Y-%m-%d")
        parsed_to   = datetime.strptime(date_to, "%Y-%m-%d").replace(hour=23, minute=59, second=59)
    except ValueError:
        raise HTTPException(400, "Formato de fecha inválido. Use YYYY-MM-DD")

    if parsed_from > parsed_to:
        raise HTTPException(400, "date_from debe ser anterior a date_to")

    date_filters = [
        EmailAnalysis.created_at >= parsed_from,
        EmailAnalysis.created_at <= parsed_to,
        EmailAnalysis.status == AnalysisStatus.COMPLETED,
    ]

    # Tomar los análisis más críticos del período (máx 15 para presentación manejable)
    top_analyses = (await db.execute(
        select(EmailAnalysis)
        .where(*date_filters)
        .order_by(desc(EmailAnalysis.threat_score))
        .limit(15)
    )).scalars().all()

    if not top_analyses:
        raise HTTPException(404, "No se encontraron análisis completados en el período seleccionado.")

    report_date = datetime.now().strftime("%d/%m/%Y")
    analyses_data = []
    for a in top_analyses:
        analyses_data.append({
            "client":           client or "",
            "subject":          a.subject,
            "sender":           a.sender,
            "recipient":        a.recipient,
            "email_date":       (a.date_sent.strftime("%d/%m/%Y") if a.date_sent else
                                 (a.created_at.strftime("%d/%m/%Y") if a.created_at else "")),
            "report_date":      report_date,
            "threat_type":      a.threat_type.value if a.threat_type else "UNKNOWN",
            "threat_score":     a.threat_score,
            "threat_subtype":   a.threat_subtype,
            "verdict_reason":   a.verdict_reason,
            "file_hash":        a.file_hash,
            "attachments_info": a.attachments_info or [],
            "urls":             a.urls or [],
            "domains":          a.domains or [],
            "source_ips":       a.source_ips or [],
            "spf_result":       a.spf_result,
            "dkim_result":      a.dkim_result,
            "dmarc_result":     a.dmarc_result,
            "recommendations":  a.recommendations or [],
        })

    loop = asyncio.get_event_loop()
    try:
        pptx_bytes = await asyncio.wait_for(
            loop.run_in_executor(
                None,
                lambda: generate_presentation_pptx(analyses_data, client, report_date),
            ),
            timeout=120.0,
        )
    except asyncio.TimeoutError:
        raise HTTPException(504, "La generación de la presentación tardó demasiado. Inténtalo de nuevo.")
    except Exception as exc:
        raise HTTPException(500, f"Error generando la presentación: {exc}")

    filename = f"presentacion_sonda_{date_from}_{date_to}.pptx"

    return Response(
        content=pptx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.presentationml.presentation",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/geo", response_model=List[Dict[str, Any]])
async def get_geo_data(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """
    Devuelve una lista de marcadores geográficos para todos los análisis completados.
    Cada entrada es una IP única con sus coordenadas (lat/lon o country code) y tipo de amenaza.
    """
    rows = (await db.execute(
        select(
            EmailAnalysis.id,
            EmailAnalysis.subject,
            EmailAnalysis.threat_score,
            EmailAnalysis.ip_reputation,
            EmailAnalysis.threat_type,
        )
        .where(
            EmailAnalysis.status == AnalysisStatus.COMPLETED,
            EmailAnalysis.ip_reputation.isnot(None),
        )
    )).all()

    markers: List[Dict[str, Any]] = []
    seen: set = set()

    for analysis_id, subject, threat_score, ip_rep, threat_type in rows:
        if not ip_rep:
            continue
        for ip, rep in ip_rep.items():
            if ip in seen:
                continue
            seen.add(ip)
            markers.append({
                "ip": ip,
                "lat": rep.get("lat"),
                "lon": rep.get("lon"),
                "country": rep.get("country"),
                "city": rep.get("city"),
                "region": rep.get("region"),
                "isp": rep.get("isp") or rep.get("org"),
                "threat_type": threat_type.value if threat_type else "unknown",
                "is_malicious": rep.get("is_malicious", False),
                "abuse_score": rep.get("abuse_score", 0),
                "is_proxy": rep.get("is_proxy", False),
                "is_hosting": rep.get("is_hosting", False),
                "analysis_id": analysis_id,
                "subject": subject,
                "threat_score": threat_score,
            })

    return markers
