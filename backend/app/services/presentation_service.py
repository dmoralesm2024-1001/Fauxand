"""
Servicio de generación de presentaciones PPTX.
Construido desde cero con python-pptx — sin dependencia de plantilla externa.
Layout limpio 16:9 con diseño consistente.
"""

from datetime import datetime
from io import BytesIO
from typing import Any, Dict, List, Optional, Tuple

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.util import Emu, Inches, Pt

# ── Dimensiones del slide (16:9 widescreen) ────────────────────────────────────
SW = Inches(13.33)   # ancho
SH = Inches(7.5)     # alto

# ── Rutas de plantillas PDF ────────────────────────────────────────────────────
PDF_PORTADA = "/media/sf_SocDana/portada.pdf"
PDF_CUERPO  = "/media/sf_SocDana/cuerpo.pdf"
PDF_FINAL   = "/media/sf_SocDana/final.pdf"

# ── Dimensiones exactas del PDF plantilla (en pt) ─────────────────────────────
_PDF_W = 1920.0
_PDF_H = 1096.0

def _px(pt: float) -> Emu:
    """Convierte coordenada X del PDF (pt) a EMU del slide."""
    return Inches(13.33 * pt / _PDF_W)

def _py(pt: float) -> Emu:
    """Convierte coordenada Y del PDF (pt) a EMU del slide."""
    return Inches(7.5 * pt / _PDF_H)

# ── Paleta de colores ──────────────────────────────────────────────────────────
DARK        = RGBColor(0x1E, 0x3A, 0x5F)   # azul oscuro propio
BLUE        = RGBColor(0x25, 0x63, 0xEB)   # azul medio propio
ACCENT      = RGBColor(0x0E, 0xA5, 0xE9)   # celeste acento
SONDA_BLUE  = RGBColor(0x1D, 0x5C, 0xF6)   # azul exacto de los PDFs SONDA
WHITE  = RGBColor(0xFF, 0xFF, 0xFF)
BLACK  = RGBColor(0x11, 0x18, 0x27)
GRAY   = RGBColor(0x6B, 0x72, 0x80)
LGRAY  = RGBColor(0xF1, 0xF5, 0xF9)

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

# ── Layout (medidas fijas) ─────────────────────────────────────────────────────
MARGIN    = Inches(0.55)
CONTENT_W = Inches(12.23)   # SW - 2*MARGIN

HEADER_H  = Inches(0.90)    # barra de título
FOOTER_H  = Inches(0.28)
CONTENT_Y = Inches(1.00)    # justo debajo del header
CONTENT_H = Inches(6.22)    # SH - CONTENT_Y - FOOTER_H

# Dos columnas
COL_GAP = Inches(0.40)
COL_W   = Inches(5.915)     # (CONTENT_W - COL_GAP) / 2
COL2_X  = Inches(6.865)     # MARGIN + COL_W + COL_GAP


# ── Helpers de datos ──────────────────────────────────────────────────────────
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


# ── Fondo desde PDF ───────────────────────────────────────────────────────────
def _bg_from_pdf(slide, pdf_path: str) -> bool:
    """
    Renderiza la 1ª página del PDF y la inserta como imagen que cubre el slide.
    Retorna True si tuvo éxito, False si el archivo no existe o falla.
    """
    try:
        import fitz  # PyMuPDF
        import os
        if not os.path.exists(pdf_path):
            return False
        doc = fitz.open(pdf_path)
        page = doc[0]
        mat = fitz.Matrix(2.0, 2.0)   # ~144 DPI — buena calidad
        pix = page.get_pixmap(matrix=mat, alpha=False)
        img_bytes = pix.tobytes("png")
        doc.close()
        img_io = BytesIO(img_bytes)
        slide.shapes.add_picture(img_io, Emu(0), Emu(0), SW, SH)
        return True
    except Exception:
        return False


# ── Primitivas python-pptx ─────────────────────────────────────────────────────
def _new_prs() -> Presentation:
    prs = Presentation()
    prs.slide_width  = SW
    prs.slide_height = SH
    return prs


def _blank_layout(prs: Presentation):
    for layout in prs.slide_layouts:
        if "blank" in layout.name.lower() or "en blanco" in layout.name.lower():
            return layout
    return prs.slide_layouts[6]


def _bg(slide, color: RGBColor) -> None:
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = color


def _rect(slide, x: Emu, y: Emu, w: Emu, h: Emu, color: RGBColor):
    from pptx.enum.shapes import MSO_AUTO_SHAPE_TYPE
    shape = slide.shapes.add_shape(MSO_AUTO_SHAPE_TYPE.RECTANGLE, x, y, w, h)
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background()
    return shape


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
    heading_size: int = 20,
    body_size: int = 18,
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
            p_sp.space_before = Pt(8)

        if heading:
            p_h = tf.paragraphs[0] if first_para else tf.add_paragraph()
            first_para = False
            p_h.alignment = PP_ALIGN.LEFT
            p_h.space_before = Pt(10)
            p_h.space_after  = Pt(4)
            _run(p_h, heading, heading_size, bold=True, color=BLUE)

        for text, color in items:
            p_i = tf.paragraphs[0] if first_para else tf.add_paragraph()
            first_para = False
            p_i.alignment = PP_ALIGN.LEFT
            p_i.space_before = Pt(5)
            _run(p_i, text, body_size, color=color or BLACK)


# ── Componentes de slide ───────────────────────────────────────────────────────
def _add_header(slide, title: str, subtitle: str = "") -> None:
    """Barra azul oscuro con título blanco."""
    _rect(slide, Emu(0), Emu(0), SW, HEADER_H, DARK)
    tb = _txbox(slide, MARGIN, Inches(0.15), CONTENT_W, Inches(0.78))
    tf = tb.text_frame
    tf.word_wrap = True
    p1 = tf.paragraphs[0]
    p1.alignment = PP_ALIGN.LEFT
    _run(p1, title, 22, bold=True, color=WHITE)


def _add_footer(slide, client: str, date: str) -> None:
    """Franja gris fina al fondo."""
    _rect(slide, Emu(0), SH - FOOTER_H, SW, FOOTER_H, LGRAY)
    tb = _txbox(slide, MARGIN, SH - FOOTER_H + Inches(0.04), CONTENT_W, Inches(0.22))
    p = tb.text_frame.paragraphs[0]
    p.alignment = PP_ALIGN.LEFT
    _run(p, f"SONDA  ·  {_t(client or 'Confidencial', 40)}  ·  {date}", 9, color=GRAY)


# ── Tipos de slide ─────────────────────────────────────────────────────────────
def _slide_cover(prs: Presentation, client: str, date: str, count: int) -> None:
    """
    Portada: portada.pdf como fondo.
    Borra el texto existente con rectángulos del mismo azul SONDA y pone el nuestro
    alineado izquierda-centro, igual que la plantilla original.
    Área de texto del PDF: x=59-824, y=440-698  (en pt del PDF 1920×1096)
    """
    sld = prs.slides.add_slide(_blank_layout(prs))

    has_pdf = _bg_from_pdf(sld, PDF_PORTADA)
    if not has_pdf:
        _bg(sld, SONDA_BLUE)

    # ── Borrar texto existente: rectángulo del mismo azul del fondo ──────────
    # Cubre todo el bloque de texto original (y=425 a y=710, x=40 a x=840)
    _rect(sld, _px(40), _py(425), _px(840), _py(285), SONDA_BLUE)

    # ── Texto nuevo, izquierda-centro, mismo estilo que la plantilla ─────────
    # Línea 1: tipo de informe (fijo)
    tb1 = _txbox(sld, _px(60), _py(440), _px(760), _py(55))
    p1 = tb1.text_frame.paragraphs[0]
    p1.alignment = PP_ALIGN.LEFT
    _run(p1, "Informe Ejecutivo", 20, color=WHITE)

    # Línea 2: nombre del servicio
    tb2 = _txbox(sld, _px(60), _py(498), _px(760), _py(55))
    p2 = tb2.text_frame.paragraphs[0]
    p2.alignment = PP_ALIGN.LEFT
    _run(p2, "Análisis de Correos Sospechosos", 20, color=WHITE)

    # Línea 3: cliente
    tb3 = _txbox(sld, _px(60), _py(554), _px(760), _py(55))
    p3 = tb3.text_frame.paragraphs[0]
    p3.alignment = PP_ALIGN.LEFT
    _run(p3, _t(client or "Confidencial", 50), 20, color=WHITE)

    # Etiqueta "Fecha de corte:"
    tb4 = _txbox(sld, _px(60), _py(618), _px(500), _py(40))
    p4 = tb4.text_frame.paragraphs[0]
    p4.alignment = PP_ALIGN.LEFT
    _run(p4, "Fecha de corte:", 16, color=WHITE)

    # Fecha grande (mismo estilo del template)
    tb5 = _txbox(sld, _px(60), _py(658), _px(760), _py(52))
    p5 = tb5.text_frame.paragraphs[0]
    p5.alignment = PP_ALIGN.LEFT
    _run(p5, f"{date}  ·  {count} correo{'s' if count != 1 else ''} analizados",
         22, bold=True, color=WHITE)


def _slide_section(prs: Presentation, number: str, title: str,
                   subtitle: str = "", client: str = "", date: str = "") -> None:
    """Slide divisor de sección: fondo azul, número grande, título."""
    sld = prs.slides.add_slide(_blank_layout(prs))
    _bg(sld, DARK)

    # Acento lateral izquierdo
    _rect(sld, Emu(0), Emu(0), Inches(0.14), SH, ACCENT)

    # Número de sección (decorativo, semitransparente)
    if number:
        tb_n = _txbox(sld, Inches(0.4), Inches(1.2), Inches(2.2), Inches(2.0))
        p_n = tb_n.text_frame.paragraphs[0]
        p_n.alignment = PP_ALIGN.LEFT
        _run(p_n, number, 90, bold=True, color=RGBColor(0x1A, 0x33, 0x6E))

    # Título
    tb_t = _txbox(sld, Inches(0.45), Inches(2.75), SW - Inches(1.0), Inches(1.5))
    tb_t.text_frame.word_wrap = True
    p_t = tb_t.text_frame.paragraphs[0]
    p_t.alignment = PP_ALIGN.LEFT
    _run(p_t, title, 30, bold=True, color=WHITE)

    # Subtítulo
    if subtitle:
        tb_s = _txbox(sld, Inches(0.45), Inches(4.35), SW - Inches(1.0), Inches(0.9))
        tb_s.text_frame.word_wrap = True
        p_s = tb_s.text_frame.paragraphs[0]
        p_s.alignment = PP_ALIGN.LEFT
        _run(p_s, subtitle, 14, italic=True, color=RGBColor(0xBF, 0xDB, 0xFF))

    _add_footer(sld, client, date)


def _slide_content(
    prs: Presentation,
    title: str,
    sections: List[Tuple[str, List[Tuple[str, Optional[RGBColor]]]]],
    client: str = "",
    date: str = "",
) -> None:
    """
    Slide de contenido: cuerpo.pdf como fondo.
    - Borra el header original (y=0-127) con el mismo azul SONDA y escribe el título.
    - Borra todo el cuerpo (y=127-1036) con blanco — incluye texto y gráficos.
    - Pone nuestro contenido en el área limpia.
    Medidas del PDF plantilla (1920×1096 pt):
      Header azul: y=20-127  |  Body: y=127-1036  |  Footer: y=1036-1096
    """
    sld = prs.slides.add_slide(_blank_layout(prs))

    has_pdf = _bg_from_pdf(sld, PDF_CUERPO)

    # ── Borrar header original → nuestro azul SONDA + título ────────────────
    _rect(sld, Emu(0), _py(0), SW, _py(127), SONDA_BLUE)

    tb_title = _txbox(sld, _px(30), _py(20), _px(1860), _py(107))
    tf_t = tb_title.text_frame
    tf_t.word_wrap = True
    p_t = tf_t.paragraphs[0]
    p_t.alignment = PP_ALIGN.LEFT
    _run(p_t, title, 24, bold=True, color=WHITE)

    # ── Borrar todo el cuerpo (texto + gráficos de la plantilla) → blanco ───
    body_y  = _py(127)
    body_h  = _py(1036 - 127)
    _rect(sld, Emu(0), body_y, SW, body_h, WHITE)

    # ── Contenido en área limpia ──────────────────────────────────────────────
    content_margin_x = _px(40)
    content_w        = _px(1840)
    content_y        = _py(145)
    content_h        = _py(1036 - 145 - 10)

    tb = _txbox(sld, content_margin_x, content_y, content_w, content_h)
    _populate_tf(tb.text_frame, sections, heading_size=20, body_size=18)

    # ── Footer: solo texto sobre la franja existente del PDF ─────────────────
    footer_y = _py(1040)
    footer_h = _py(56)
    tb_f = _txbox(sld, _px(40), footer_y, _px(1200), footer_h)
    p_f  = tb_f.text_frame.paragraphs[0]
    p_f.alignment = PP_ALIGN.LEFT
    _run(p_f, f"Análisis de Correos Sospechosos  ·  {_t(client or 'Confidencial', 40)}  ·  {date}",
         9, color=GRAY)

    if not has_pdf:
        # Fallback mínimo si el PDF no existe
        _bg(sld, WHITE)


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


def _content_ejemplos(examples: List[Dict]) -> List[Tuple[str, List]]:
    sections = []
    for i, ex in enumerate(examples, 1):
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


# ── Slide de cierre ───────────────────────────────────────────────────────────
def _slide_cierre(prs: Presentation) -> None:
    """Diapositiva final: usa final.pdf como fondo completo, sin texto adicional."""
    sld = prs.slides.add_slide(_blank_layout(prs))

    has_pdf = _bg_from_pdf(sld, PDF_FINAL)
    if not has_pdf:
        # Fallback: diseño propio si el PDF no está disponible
        _bg(sld, DARK)
        _rect(sld, Emu(0), Emu(0),            SW, Inches(0.12), ACCENT)
        _rect(sld, Emu(0), SH - Inches(0.12), SW, Inches(0.12), ACCENT)
        _rect(sld, Inches(4.5), Inches(3.1),  Inches(4.33), Inches(0.04), ACCENT)
        tb = _txbox(sld, MARGIN, Inches(3.2), CONTENT_W, Inches(1.5))
        tf = tb.text_frame
        tf.word_wrap = False
        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER
        _run(p, "SONDA", 72, bold=True, color=WHITE)
        _rect(sld, Inches(4.5), Inches(4.75), Inches(4.33), Inches(0.04), ACCENT)


# ── Función principal ──────────────────────────────────────────────────────────
def generate_presentation_pptx(
    analyses_list: List[Dict[str, Any]],
    client: str = "",
    report_date: Optional[str] = None,
) -> bytes:
    """
    Genera una presentación PPTX con los análisis dados.
    Sin dependencia de plantilla externa.
    """
    if not report_date:
        report_date = datetime.now().strftime("%d/%m/%Y")

    count = len(analyses_list)

    # Rango de fechas desde email_date (formato DD/MM/YYYY)
    dates = sorted(
        str(a.get("email_date") or a.get("report_date") or "")[:10]
        for a in analyses_list
        if a.get("email_date") or a.get("report_date")
    )
    date_from = dates[0]  if dates else report_date[:10]
    date_to   = dates[-1] if dates else report_date[:10]

    # Top 3 casos por score
    examples = sorted(
        analyses_list, key=lambda a: a.get("threat_score") or 0, reverse=True
    )[:3]

    prs  = _new_prs()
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

    # 7. Ejemplos Representativos — todos en un solo slide
    _slide_content(prs, "Casos Representativos",
                   _content_ejemplos(examples), **foot)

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
