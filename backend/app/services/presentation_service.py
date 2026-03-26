"""
Servicio de generación de presentaciones PPTX.
Utiliza la plantilla oficial SONDA (plantilla_sonda.pptx) directamente
con python-pptx — layouts vectoriales, sin rasterización de PDFs.
"""

from datetime import datetime
from io import BytesIO
from typing import Any, Dict, List, Optional, Tuple

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.util import Emu, Inches, Pt

# ── Ruta de la plantilla SONDA ─────────────────────────────────────────────────
TEMPLATE_PATH = "/app/app/assets/plantilla_sonda.pptx"

# ── Paleta de colores ──────────────────────────────────────────────────────────
SONDA_BLUE  = RGBColor(0x1D, 0x5C, 0xF6)
BLUE        = RGBColor(0x25, 0x63, 0xEB)
WHITE  = RGBColor(0xFF, 0xFF, 0xFF)
BLACK  = RGBColor(0x11, 0x18, 0x27)
GRAY   = RGBColor(0x6B, 0x72, 0x80)

TC: Dict[str, RGBColor] = {
    "malware":   RGBColor(0xEF, 0x44, 0x44),
    "phishing":  RGBColor(0xF9, 0x73, 0x16),
    "spam":      RGBColor(0xEA, 0xB3, 0x08),
    "marketing": RGBColor(0x3B, 0x82, 0xF6),
    "clean":     RGBColor(0x22, 0xC5, 0x5E),
    "unknown":   RGBColor(0x9C, 0xA3, 0xAF),
}
TL: Dict[str, str] = {
    "malware":   "MALWARE",
    "phishing":  "PHISHING",
    "spam":      "SPAM",
    "marketing": "MARKETING",
    "clean":     "LIMPIO",
    "unknown":   "DESCONOCIDO",
}

# ── Casos por diapositiva ──────────────────────────────────────────────────────
CASES_PER_SLIDE = 3


# ── Helpers de datos ───────────────────────────────────────────────────────────
def _s(v: Any, fb: str = "—") -> str:
    if v is None:
        return fb
    s = str(v).strip()
    return s if s else fb


def _t(s: Any, n: int) -> str:
    s = str(s)
    return s if len(s) <= n else s[:n - 1] + "…"


def _dist(analyses: List[Dict]) -> Dict[str, int]:
    d: Dict[str, int] = {}
    for a in analyses:
        k = str(a.get("threat_type") or "unknown").lower()
        d[k] = d.get(k, 0) + 1
    return d


def _risk(dist: Dict[str, int], total: int) -> Tuple[str, RGBColor]:
    if total == 0:
        return "BAJO", TC["clean"]
    mal = dist.get("malware", 0)
    phi = dist.get("phishing", 0)
    spa = dist.get("spam", 0)
    if mal > 0 or phi / max(total, 1) >= 0.30:
        return "CRÍTICO", TC["malware"]
    if phi > 0 or spa / max(total, 1) >= 0.50:
        return "ALTO", TC["phishing"]
    if spa > 0 or (total - dist.get("clean", 0)) / max(total, 1) >= 0.20:
        return "MEDIO", TC["spam"]
    return "BAJO", TC["clean"]


# ── Primitivas de forma/texto ──────────────────────────────────────────────────
def _txbox(slide, x: Emu, y: Emu, w: Emu, h: Emu):
    tb = slide.shapes.add_textbox(x, y, w, h)
    tb.line.fill.background()
    return tb


def _run(para, text: str, size: int,
         bold: bool = False, italic: bool = False,
         color: Optional[RGBColor] = None):
    run = para.add_run()
    run.text = text
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    if color:
        run.font.color.rgb = color
    return run


def _populate_tf(
    tf,
    sections: List[Tuple[str, List[Tuple[str, Optional[RGBColor]]]]],
    heading_size: int = 16,
    body_size: int = 14,
) -> None:
    """
    Llena un text_frame con las secciones dadas.
    sections = [(título_sección, [(texto_item, color_o_None), ...]), ...]
    """
    from pptx.enum.text import MSO_AUTO_SIZE
    tf.auto_size = MSO_AUTO_SIZE.TEXT_TO_FIT_SHAPE
    tf.word_wrap = True

    first_para = True

    for sec_idx, (heading, items) in enumerate(sections):
        if sec_idx > 0:
            p_sp = tf.add_paragraph()
            p_sp.text = ""
            p_sp.space_before = Pt(6)

        if heading:
            p_h = tf.paragraphs[0] if first_para else tf.add_paragraph()
            first_para = False
            p_h.alignment = PP_ALIGN.LEFT
            p_h.space_before = Pt(8)
            p_h.space_after  = Pt(3)
            _run(p_h, heading, heading_size, bold=True, color=BLUE)

        for text, color in items:
            p_i = tf.paragraphs[0] if first_para else tf.add_paragraph()
            first_para = False
            p_i.alignment = PP_ALIGN.LEFT
            p_i.space_before = Pt(4)
            _run(p_i, text, body_size, color=color or BLACK)


# ── Apertura de plantilla ──────────────────────────────────────────────────────
def _open_template() -> Presentation:
    """
    Abre la plantilla SONDA y elimina todas las diapositivas existentes,
    conservando los masters y layouts para usarlos en diapositivas nuevas.
    """
    prs = Presentation(TEMPLATE_PATH)
    # Eliminar todas las diapositivas del _sldIdLst sin tocar los layouts
    sldIdLst = prs.slides._sldIdLst
    for sldId in list(sldIdLst):
        sldIdLst.remove(sldId)
    return prs


def _set_ph_text(ph, text: str, size: int = 20, bold: bool = False,
                 color: Optional[RGBColor] = None) -> None:
    """Reemplaza el texto de un placeholder limpiando sus párrafos previos."""
    tf = ph.text_frame
    tf.clear()
    tf.word_wrap = True
    para = tf.paragraphs[0]
    para.alignment = PP_ALIGN.LEFT
    _run(para, text, size, bold=bold, color=color)


# ── Tipos de diapositiva ───────────────────────────────────────────────────────
def _slide_cover(prs: Presentation, client: str, date: str, count: int) -> None:
    """
    Portada: Master 0, Layout 0 (PORTADAS).
    Rellena los placeholders del lado derecho:
      idx=0 → título principal (x=9.01" y=1.49")
      idx=1 → subtítulo / datos (x=9.01" y=3.85")
    """
    layout = prs.slide_masters[0].slide_layouts[0]
    sld = prs.slides.add_slide(layout)

    # Título
    ph0 = sld.placeholders[0]
    _set_ph_text(ph0, "Análisis de Correos Sospechosos", size=22, bold=True)

    # Subtítulo: cliente + fecha + conteo
    ph1 = sld.placeholders[1]
    tf = ph1.text_frame
    tf.clear()
    tf.word_wrap = True

    p1 = tf.paragraphs[0]
    p1.alignment = PP_ALIGN.LEFT
    _run(p1, _t(client or "Confidencial", 40), 16)

    p2 = tf.add_paragraph()
    p2.alignment = PP_ALIGN.LEFT
    p2.space_before = Pt(8)
    _run(p2, f"Fecha de corte: {date}", 14)

    p3 = tf.add_paragraph()
    p3.alignment = PP_ALIGN.LEFT
    p3.space_before = Pt(4)
    _run(p3, f"{count} correo{'s' if count != 1 else ''} analizados", 14, bold=True)


def _slide_content(
    prs: Presentation,
    title: str,
    sections: List[Tuple[str, List[Tuple[str, Optional[RGBColor]]]]],
    client: str = "",
    date: str = "",
) -> None:
    """
    Diapositiva de contenido: Master 2, Layout 3 (1_Textos).
    Fondo blanco con logo SONDA en la parte inferior heredado del master.
    Rellena el placeholder de título (idx=0) y añade un cuadro de texto
    en el área blanca por debajo.
    """
    layout = prs.slide_masters[2].slide_layouts[3]
    sld = prs.slides.add_slide(layout)

    # Rellenar placeholder de título (idx=0: y=0.68" h=0.43")
    ph0 = sld.placeholders[0]
    _set_ph_text(ph0, title, size=20, bold=True)

    # Cuadro de texto principal en el área blanca debajo del título
    # (desde y≈1.20" hasta y≈6.70" — antes del footer SONDA del master)
    content_x = Inches(1.22)
    content_y = Inches(1.30)
    content_w = Inches(10.90)
    content_h = Inches(5.40)

    tb = _txbox(sld, content_x, content_y, content_w, content_h)
    _populate_tf(tb.text_frame, sections, heading_size=15, body_size=13)


def _slide_cierre(prs: Presentation) -> None:
    """
    Diapositiva de cierre: Master 3, Layout 0 (1_Cierres).
    Fondo negro con 'SONDA' en azul — sin texto adicional.
    """
    layout = prs.slide_masters[3].slide_layouts[0]
    prs.slides.add_slide(layout)


# ── Contenido de cada sección ─────────────────────────────────────────────────
def _content_resumen(
    analyses: List[Dict], date_from: str, date_to: str
) -> List[Tuple[str, List]]:
    total  = len(analyses)
    dist   = _dist(analyses)
    scores = [float(a.get("threat_score") or 0) for a in analyses]
    avg    = round(sum(scores) / max(len(scores), 1), 1)
    level, lcolor = _risk(dist, total)
    sosp   = total - dist.get("clean", 0)

    dist_lines = []
    for key in ["malware", "phishing", "spam", "marketing", "clean"]:
        cnt = dist.get(key, 0)
        if cnt:
            pct = int(cnt / max(total, 1) * 100)
            dist_lines.append((f"  {TL[key]}: {cnt} correos ({pct}%)", TC.get(key)))

    return [
        ("PERÍODO Y ALCANCE", [
            (f"Período analizado: {date_from} → {date_to}", None),
            (f"Total de correos evaluados: {total}", None),
            (f"Correos sospechosos o maliciosos: {sosp} ({int(sosp/max(total,1)*100)}%)",
             TC["phishing"] if sosp else TC["clean"]),
        ]),
        ("NIVEL DE RIESGO Y DISTRIBUCIÓN", [
            (f"Riesgo general: {level}  —  Score promedio: {avg}/100", lcolor),
        ] + dist_lines),
    ]


def _content_objetivo(
    analyses: List[Dict], date_from: str, date_to: str
) -> List[Tuple[str, List]]:
    total = len(analyses)
    return [
        ("MOTIVACIÓN", [
            ("Evaluación de correos corporativos sospechosos recibidos en el período.", None),
            ("Identificación temprana de amenazas para reducir el riesgo operativo.", None),
        ]),
        ("ALCANCE", [
            (f"Período: {date_from} → {date_to}", None),
            (f"Correos evaluados: {total}  —  Fuente: correo corporativo", None),
        ]),
        ("AMENAZAS BUSCADAS", [
            ("• Phishing y robo de credenciales", TC["phishing"]),
            ("• Malware, ransomware y adjuntos peligrosos", TC["malware"]),
            ("• Suplantación de identidad (BEC / CEO Fraud)", TC["phishing"]),
        ]),
    ]


def _content_metodologia() -> List[Tuple[str, List]]:
    return [
        ("HERRAMIENTAS DE ANÁLISIS", [
            ("• VirusTotal — reputación de hashes y URLs", None),
            ("• Shodan — puertos, OS y CVEs de IPs de origen", None),
            ("• AbuseIPDB / AlienVault OTX — reputación de IPs y dominios", None),
            ("• URLScan.io — capturas y veredicto de sitios web", None),
        ]),
        ("CRITERIOS DE CLASIFICACIÓN", [
            ("• SEGURO       score  0 – 40", TC["clean"]),
            ("• SOSPECHOSO   score 41 – 69", TC["spam"]),
            ("• MALICIOSO    score ≥ 70",    TC["malware"]),
        ]),
    ]


def _content_panorama(analyses: List[Dict]) -> List[Tuple[str, List]]:
    total  = len(analyses)
    dist   = _dist(analyses)
    scores = [float(a.get("threat_score") or 0) for a in analyses]
    avg    = round(sum(scores) / max(len(scores), 1), 1)
    level, lcolor = _risk(dist, total)
    mal  = dist.get("malware", 0) + dist.get("phishing", 0)
    cln  = dist.get("clean", 0)

    dist_lines = []
    for key in ["malware", "phishing", "spam", "marketing", "clean"]:
        cnt = dist.get(key, 0)
        if cnt:
            pct = int(cnt / max(total, 1) * 100)
            dist_lines.append((f"  {TL[key]}: {cnt} ({pct}%)", TC.get(key)))

    return [
        ("RESUMEN GENERAL", [
            (f"Total analizado: {total} correos  —  Score promedio: {avg}/100", None),
            (f"Nivel de riesgo: {level}", lcolor),
            (f"Maliciosos: {mal}  —  Seguros: {cln}", TC["malware"] if mal else TC["clean"]),
        ]),
        ("DISTRIBUCIÓN POR TIPO DE AMENAZA", dist_lines),
    ]


def _content_tipologias(analyses: List[Dict]) -> List[Tuple[str, List]]:
    total = len(analyses)
    dist  = _dist(analyses)
    type_data = [
        ("malware",   "Archivos adjuntos y enlaces que comprometen el sistema."),
        ("phishing",  "Suplantación de identidad para robo de credenciales."),
        ("spam",      "Correo masivo no deseado o de baja relevancia."),
        ("marketing", "Comunicaciones comerciales sin amenaza crítica."),
        ("clean",     "Correos legítimos sin indicadores de amenaza."),
    ]
    items = []
    for key, desc in type_data:
        cnt = dist.get(key, 0)
        if cnt:
            pct = int(cnt / max(total, 1) * 100)
            items.append((f"• {TL[key]} ({cnt} – {pct}%):  {desc}", TC.get(key)))
    if not items:
        items = [("Sin amenazas detectadas en el período.", TC["clean"])]
    return [("CLASIFICACIÓN DE AMENAZAS DETECTADAS", items)]


def _content_ejemplos(examples: List[Dict], offset: int = 0) -> List[Tuple[str, List]]:
    """
    Genera las secciones de contenido para los casos representativos.
    offset: número de caso desde el que iniciar la numeración (para múltiples slides).
    """
    sections = []
    for i, ex in enumerate(examples, offset + 1):
        ttype  = str(ex.get("threat_type") or "unknown").lower()
        label  = TL.get(ttype, ttype.upper())
        color  = TC.get(ttype, GRAY)
        score  = int(ex.get("threat_score") or 0)
        sender = _t(_s(ex.get("sender")), 55)
        subj   = _t(_s(ex.get("subject")), 60)
        spf    = _s(ex.get("spf_result"),  "N/A")
        dkim   = _s(ex.get("dkim_result"), "N/A")
        dmarc  = _s(ex.get("dmarc_result"), "N/A")
        sections.append((
            f"CASO {i} — {label}  |  Score {score}/100",
            [
                (f"Remitente: {sender}", None),
                (f"Asunto:    {subj}", None),
                (f"SPF: {spf}  ·  DKIM: {dkim}  ·  DMARC: {dmarc}",
                 TC["clean"] if all(v.lower() == "pass" for v in [spf, dkim, dmarc])
                 else TC["malware"]),
            ],
        ))
    return sections


def _content_riesgo(analyses: List[Dict]) -> List[Tuple[str, List]]:
    total  = len(analyses)
    dist   = _dist(analyses)
    level, lcolor = _risk(dist, total)
    mal = dist.get("malware", 0)
    phi = dist.get("phishing", 0)
    spa = dist.get("spam", 0)
    cln = dist.get("clean", 0)

    imp_items: List[Tuple[str, Optional[RGBColor]]] = []
    if mal:
        imp_items.append((f"• Malware detectado ({mal}):   impacto CRÍTICO", TC["malware"]))
    if phi:
        imp_items.append((f"• Phishing detectado ({phi}):  impacto ALTO", TC["phishing"]))
    if spa:
        imp_items.append((f"• Spam detectado ({spa}):      impacto BAJO", TC["spam"]))
    if cln:
        imp_items.append((f"• Correos limpios ({cln}):     sin impacto", TC["clean"]))
    if not imp_items:
        imp_items = [("Sin amenazas significativas detectadas.", TC["clean"])]

    recipients: Dict[str, int] = {}
    for a in analyses:
        r = _s(a.get("recipient"), "")
        if r and r != "—":
            recipients[r] = recipients.get(r, 0) + 1
    top_r = sorted(recipients.items(), key=lambda x: -x[1])[:3]
    af_items = [(f"• {_t(r, 50)} — {cnt} correo(s)", None) for r, cnt in top_r] or [
        ("Sin datos de destinatarios.", GRAY)
    ]

    return [
        ("NIVEL DE EXPOSICIÓN", [
            (f"Calificación: {level}", lcolor),
        ] + imp_items),
        ("USUARIOS MÁS EXPUESTOS", af_items),
    ]


def _content_hallazgos(analyses: List[Dict]) -> List[Tuple[str, List]]:
    total   = len(analyses)
    dist    = _dist(analyses)
    critical= dist.get("malware", 0) + dist.get("phishing", 0)
    high_sc = sum(1 for a in analyses if (a.get("threat_score") or 0) >= 70)
    spf_f   = sum(1 for a in analyses if str(a.get("spf_result") or "").lower()  in ("fail", "softfail"))
    dkim_f  = sum(1 for a in analyses if str(a.get("dkim_result") or "").lower() == "fail")
    dmarc_f = sum(1 for a in analyses if str(a.get("dmarc_result") or "").lower() in ("fail", "none"))

    hall: List[Tuple[str, Optional[RGBColor]]] = []
    if critical:
        hall.append((f"• {critical} amenaza(s) crítica(s) confirmadas en el período.", TC["malware"]))
    if high_sc:
        hall.append((f"• {high_sc} correo(s) con score ≥ 70/100.", TC["phishing"]))
    hall += [
        ("• Patrones de ataque recurrentes identificados.", None),
        ("• Debilidades detectadas en filtros de correo.", None),
    ]

    # IOCs marcados manualmente por el analista
    manual_urls:    List[str] = []
    manual_ips:     List[str] = []
    manual_domains: List[str] = []
    for a in analyses:
        miocs = a.get("manual_iocs") or {}
        manual_urls    += [e.get("value","") for e in (miocs.get("urls")    or []) if e.get("value")]
        manual_ips     += [e.get("value","") for e in (miocs.get("ips")     or []) if e.get("value")]
        manual_domains += [e.get("value","") for e in (miocs.get("domains") or []) if e.get("value")]
    # Deduplicar preservando orden
    seen: set = set()
    def _dedup(lst: List[str]) -> List[str]:
        out = []
        for v in lst:
            if v not in seen:
                seen.add(v); out.append(v)
        return out
    manual_urls    = _dedup(manual_urls)
    manual_ips     = _dedup(manual_ips)
    manual_domains = _dedup(manual_domains)

    ioc_section: List[Tuple[str, Optional[RGBColor]]] = []
    for u in manual_urls[:4]:
        ioc_section.append((f"• URL:    {_t(u, 60)}", TC["malware"]))
    for ip in manual_ips[:3]:
        ioc_section.append((f"• IP:     {ip}", TC["malware"]))
    for d in manual_domains[:3]:
        ioc_section.append((f"• Dominio: {_t(d, 55)}", TC["malware"]))

    sections = [
        ("HALLAZGOS CLAVE", hall),
        ("FALLAS DE AUTENTICACIÓN EMAIL", [
            (f"• SPF fallido:    {spf_f} / {total} correos",
             TC["malware"] if spf_f  else TC["clean"]),
            (f"• DKIM fallido:   {dkim_f} / {total} correos",
             TC["malware"] if dkim_f else TC["clean"]),
            (f"• DMARC fallido:  {dmarc_f} / {total} correos",
             TC["malware"] if dmarc_f else TC["clean"]),
        ]),
    ]
    if ioc_section:
        sections.append((f"IOCs CONFIRMADOS POR ANALISTA ({len(manual_urls)+len(manual_ips)+len(manual_domains)} indicadores)", ioc_section))
    return sections


def _content_recomendaciones(analyses: List[Dict]) -> List[Tuple[str, List]]:
    top_a = max(analyses, key=lambda a: a.get("threat_score") or 0) if analyses else {}
    recs  = (top_a.get("recommendations") or [])[:2]
    corto = [(f"• {_t(r, 70)}", None) for r in recs] or [
        ("• Bloquear IOCs y notificar a usuarios afectados.", None),
        ("• Ajustar reglas del gateway de correo.", None),
    ]
    return [
        ("CORTO PLAZO — Acción inmediata", corto[:2] + [
            ("• Ajustar reglas del gateway de correo y filtros antispam.", None),
        ]),
        ("MEDIANO PLAZO — 1 a 3 meses", [
            ("• Capacitación en ciberseguridad para toda la organización.", None),
            ("• Simulaciones de phishing para medir concientización.", None),
            ("• Fortalecer políticas SPF, DKIM y DMARC.", None),
        ]),
        ("LARGO PLAZO — Más de 3 meses", [
            ("• Evaluar EDR y Email Security Gateway avanzado.", None),
            ("• Automatizar la respuesta a incidentes de correo.", None),
        ]),
    ]


def _content_plan() -> List[Tuple[str, List]]:
    rows = [
        ("Bloqueo de IOCs",          "SOC / IT-Sec",  "24 horas",  TC["malware"]),
        ("Notificación a afectados", "IT / RRHH",     "Hoy mismo", TC["malware"]),
        ("Ajuste de filtros",        "Gateway",        "1 semana",  TC["phishing"]),
        ("Capacitación usuarios",    "RRHH / SOC",    "1 mes",     TC["spam"]),
        ("Simulación de phishing",   "SOC",           "2 meses",   TC["spam"]),
        ("Políticas DMARC/SPF",      "IT-Sec",        "3 meses",   TC["marketing"]),
    ]
    return [
        ("ACTIVIDAD  /  RESPONSABLE  /  PLAZO", [
            (f"• {act:<28}  {resp:<16}  {plazo}", color)
            for act, resp, plazo, color in rows
        ]),
        ("SEGUIMIENTO", [
            ("• Revisión semanal de bloqueos activos.", None),
            ("• Reporte mensual de incidentes a gestión.", None),
        ]),
    ]


def _content_conclusion(analyses: List[Dict]) -> List[Tuple[str, List]]:
    total    = len(analyses)
    dist     = _dist(analyses)
    level, lcolor = _risk(dist, total)
    critical = dist.get("malware", 0) + dist.get("phishing", 0)
    cln      = dist.get("clean", 0)
    urgencia = "ALTA" if critical > 0 else ("MEDIA" if dist.get("spam", 0) else "BAJA")
    u_color  = (TC["malware"] if urgencia == "ALTA"
                else TC["phishing"] if urgencia == "MEDIA" else TC["clean"])
    return [
        ("SITUACIÓN ACTUAL", [
            (f"Nivel de riesgo: {level}  —  Urgencia de acción: {urgencia}",
             lcolor if critical else u_color),
            (f"Total: {total} correos  —  Amenazas: {total - cln}  —  Seguros: {cln}", None),
        ]),
        ("PRÓXIMOS PASOS", [
            ("1. Bloquear los IOCs identificados de forma inmediata.", None),
            ("2. Comunicar hallazgos al equipo de gestión y seguridad.", None),
            ("3. Iniciar capacitación según el plan de acción.", None),
            ("4. Seguimiento en 30 días para medir avances.", None),
        ]),
    ]


# ── Función principal ──────────────────────────────────────────────────────────
def generate_presentation_pptx(
    analyses_list: List[Dict[str, Any]],
    client: str = "",
    report_date: Optional[str] = None,
) -> bytes:
    """
    Genera una presentación PPTX con los análisis dados.
    Usa la plantilla oficial SONDA con layouts vectoriales nativos.
    """
    if not report_date:
        report_date = datetime.now().strftime("%d/%m/%Y")

    count = len(analyses_list)

    # Rango de fechas
    dates = sorted(
        str(a.get("email_date") or a.get("report_date") or "")[:10]
        for a in analyses_list
        if a.get("email_date") or a.get("report_date")
    )
    date_from = dates[0]  if dates else report_date[:10]
    date_to   = dates[-1] if dates else report_date[:10]

    # Todos los casos ordenados por score descendente
    examples_all = sorted(
        analyses_list, key=lambda a: a.get("threat_score") or 0, reverse=True
    )

    prs  = _open_template()
    foot = {"client": client, "date": report_date}

    # 1. Portada
    _slide_cover(prs, client, report_date, count)

    # 2. Resumen Ejecutivo
    _slide_content(prs, "Resumen Ejecutivo",
                   _content_resumen(analyses_list, date_from, date_to), **foot)

    # 3. Objetivo del Análisis
    _slide_content(prs, "Objetivo del Análisis",
                   _content_objetivo(analyses_list, date_from, date_to), **foot)

    # 4. Metodología
    _slide_content(prs, "Metodología", _content_metodologia(), **foot)

    # 5. Panorama General
    _slide_content(prs, "Panorama General de Amenazas",
                   _content_panorama(analyses_list), **foot)

    # 6. Tipologías de Amenazas
    _slide_content(prs, "Tipologías de Amenazas Detectadas",
                   _content_tipologias(analyses_list), **foot)

    # 7. Casos Representativos — TODOS los casos, 3 por diapositiva
    total_cases  = len(examples_all)
    total_slides = max(1, -(-total_cases // CASES_PER_SLIDE))  # ceil division

    for slide_idx in range(total_slides):
        offset = slide_idx * CASES_PER_SLIDE
        chunk  = examples_all[offset:offset + CASES_PER_SLIDE]
        if total_slides > 1:
            slide_title = f"Casos Representativos ({slide_idx + 1}/{total_slides})"
        else:
            slide_title = "Casos Representativos"
        _slide_content(prs, slide_title,
                       _content_ejemplos(chunk, offset), **foot)

    # 8. Análisis de Riesgo
    _slide_content(prs, "Análisis de Riesgo",
                   _content_riesgo(analyses_list), **foot)

    # 9. Principales Hallazgos
    _slide_content(prs, "Principales Hallazgos",
                   _content_hallazgos(analyses_list), **foot)

    # 10. Recomendaciones
    _slide_content(prs, "Recomendaciones de Seguridad",
                   _content_recomendaciones(analyses_list), **foot)

    # 11. Plan de Acción
    _slide_content(prs, "Plan de Acción", _content_plan(), **foot)

    # 12. Conclusión
    _slide_content(prs, "Conclusión y Próximos Pasos",
                   _content_conclusion(analyses_list), **foot)

    # 13. Cierre SONDA
    _slide_cierre(prs)

    buf = BytesIO()
    prs.save(buf)
    return buf.getvalue()
