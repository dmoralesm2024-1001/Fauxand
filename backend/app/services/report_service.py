"""
Servicio de generación de reportes PDF.
Estrategia: manipulación directa del XML del DOCX + conversión con LibreOffice.
"""

import io
import os
import re
import signal
import struct
import subprocess
import tempfile
import threading
import zipfile
from datetime import datetime
from typing import Any, Dict, List, Optional
from copy import deepcopy

from lxml import etree
from PIL import Image

# Namespaces para la inyección de imagen inline en el DOCX
_NS_A   = "http://schemas.openxmlformats.org/drawingml/2006/main"
_NS_PIC = "http://schemas.openxmlformats.org/drawingml/2006/picture"
_NS_WP  = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
_NS_R   = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_NS_W   = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_NS_PKG = "http://schemas.openxmlformats.org/package/2006/relationships"

TEMPLATE_PATH = os.path.join(
    os.path.dirname(__file__), "..", "assets", "template.docx"
)

def _run_proc(cmd: list, timeout_s: int, env: dict) -> subprocess.CompletedProcess:
    """
    Ejecuta un proceso con timeout y garantiza que todo el grupo de procesos
    (incluyendo hijos de LibreOffice) sea terminado con SIGKILL si supera el límite.
    """
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        preexec_fn=os.setsid,  # nuevo session group → podemos matar todo el árbol
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
        return subprocess.CompletedProcess(cmd, proc.returncode, stdout.decode(), stderr.decode())
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            proc.kill()
        proc.communicate()
        raise RuntimeError(f"LibreOffice superó el tiempo límite de {timeout_s}s y fue terminado")


def _libreoffice_to_pdf(filled_docx: str, pdf_path: str, tmpdir: str) -> None:
    """
    Convierte DOCX → PDF usando LibreOffice headless.
    La calidad de la imagen de portada está garantizada por el upscale JPEG
    a 300 DPI (quality=95) cacheado en módulo — la mejora es 3-4× vs el original.
    """
    env = os.environ.copy()
    env["HOME"] = tmpdir
    res = _run_proc(
        [
            "libreoffice",
            "--headless",
            "--norestore",
            "--nofirststartwizard",
            "--convert-to", "pdf:writer_pdf_Export",
            "--outdir", tmpdir,
            filled_docx,
        ],
        timeout_s=90,
        env=env,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"LibreOffice falló (código {res.returncode}):\n"
            f"stdout: {res.stdout}\nstderr: {res.stderr}"
        )

# Namespaces relevantes
W  = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
A  = "http://schemas.openxmlformats.org/drawingml/2006/main"
WP = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
R  = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


# Tamaño objetivo para la portada: A4 a 300 DPI (coincide con el extent del DOCX: 8.50"×11.42")
_COVER_TARGET_W = 2550
_COVER_TARGET_H = 3430
_COVER_DPI      = 300

# Dimensiones de la imagen de portada original (detectar por tamaño para no hardcodear nombre)
_COVER_ORIG_W   = 568
_COVER_ORIG_H   = 735

# Cache de portada upscalada (se construye la primera vez, se reutiliza)
_cached_cover_jpeg: Optional[bytes] = None
_cover_cache_lock  = threading.Lock()


def _png_dimensions(data: bytes):
    """Devuelve (width, height) de un PNG sin dependencias externas."""
    if data[:8] != b'\x89PNG\r\n\x1a\n':
        return None, None
    w, h = struct.unpack('>II', data[16:24])
    return w, h


def _upscale_to_jpeg(data: bytes, target_w: int, target_h: int, dpi: int,
                     quality: int = 95) -> bytes:
    """
    Reescala un PNG a target_w×target_h usando Lanczos y lo devuelve como JPEG.
    JPEG ocupa ~300-500 KB vs ~15-25 MB de PNG sin comprimir, lo que reduce
    significativamente el tiempo de conversión en LibreOffice.
    Si falla por cualquier razón, devuelve los bytes originales intactos.
    """
    try:
        img = Image.open(io.BytesIO(data))
        img = img.convert('RGB')  # JPEG no soporta canal alpha
        upscaled = img.resize((target_w, target_h), Image.LANCZOS)
        buf = io.BytesIO()
        upscaled.save(buf, format='JPEG', quality=quality, dpi=(dpi, dpi), optimize=True)
        return buf.getvalue()
    except Exception:
        return data  # si PIL falla, no romper la generación del reporte


def _get_cached_cover() -> Optional[bytes]:
    """
    Devuelve los bytes JPEG de la portada upscalada a 300 DPI.
    La primera llamada hace el trabajo (Lanczos 568→2550 px, ~3-5s).
    Las siguientes devuelven el resultado en caché instantáneamente.
    Seguro para uso concurrente gracias al Lock.
    """
    global _cached_cover_jpeg
    if _cached_cover_jpeg is not None:
        return _cached_cover_jpeg
    with _cover_cache_lock:
        # Segunda comprobación dentro del lock (otro hilo pudo haberlo cacheado ya)
        if _cached_cover_jpeg is not None:
            return _cached_cover_jpeg
        try:
            with zipfile.ZipFile(TEMPLATE_PATH, "r") as zin:
                for item in zin.infolist():
                    if item.filename.startswith("word/media/") and item.filename.endswith(".png"):
                        raw = zin.read(item.filename)
                        w, h = _png_dimensions(raw)
                        if w == _COVER_ORIG_W and h == _COVER_ORIG_H:
                            _cached_cover_jpeg = _upscale_to_jpeg(
                                raw, _COVER_TARGET_W, _COVER_TARGET_H, _COVER_DPI
                            )
                            return _cached_cover_jpeg
        except Exception:
            pass
    return None


def _load_template_files(placeholder_map: Dict[str, str]) -> Dict:
    """
    Lee el template.docx, reemplaza placeholders en XML/RELS e inyecta la
    portada upscalada (300 DPI, JPEG cacheado) en lugar de la PNG original.
    Devuelve un dict {filename: (bytes, ZipInfo)}.
    """
    cover_jpeg = _get_cached_cover()  # None si el template no tiene portada reconocida
    files = {}
    with zipfile.ZipFile(TEMPLATE_PATH, "r") as zin:
        for item in zin.infolist():
            data = zin.read(item.filename)

            if item.filename.endswith(".xml") or item.filename.endswith(".rels"):
                try:
                    data = _replace_in_xml_bytes(data, placeholder_map)
                except Exception:
                    pass

            elif (cover_jpeg is not None
                  and item.filename.startswith("word/media/")
                  and item.filename.endswith(".png")):
                w, h = _png_dimensions(data)
                if w == _COVER_ORIG_W and h == _COVER_ORIG_H:
                    # Usar JPEG cacheado — sin coste de PIL en esta llamada
                    data = cover_jpeg

            files[item.filename] = (data, item)
    return files


# Precalentar caché de portada al importar el módulo
try:
    _get_cached_cover()
except Exception:
    pass


# ── Helpers de texto ──────────────────────────────────────────────────────

def _safe(value, fallback="—") -> str:
    if value is None:
        return fallback
    s = str(value).strip()
    return s if s else fallback


def _list_to_lines(lst, max_items=12, fallback="—") -> str:
    if not lst:
        return fallback
    items = [str(x).strip() for x in lst if x][:max_items]
    return "\n".join(items) if items else fallback


def _truncate(text: str, max_chars: int) -> str:
    """Trunca el texto para que quepa en text boxes de la portada."""
    if len(text) <= max_chars:
        return text
    return text[:max_chars - 1] + "…"


def _escape(text: str) -> str:
    return (text.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;"))


# ── Manipulación XML de celdas ─────────────────────────────────────────────

_THREAT_TYPE_COLORS = {
    'malware':   'FF4545',
    'phishing':  'FF7C2A',
    'spam':      'E6A817',
    'marketing': '4DB3FF',
    'clean':     '2ECC71',
    'unknown':   '8892A4',
}

def _inject_text_in_cell(tc_elem, text: str, bold: bool = False, color: str = '') -> None:
    """
    Reemplaza todo el contenido de una celda (<w:tc>) con el texto dado.
    Crea un párrafo separado por cada línea del texto. Usar párrafos separados
    (en vez de <w:br/> dentro de uno solo) permite a LibreOffice paginar
    correctamente el contenido sin recortes.
    """
    # Eliminar todos los párrafos existentes
    for para in tc_elem.findall(f"{{{W}}}p"):
        tc_elem.remove(para)

    b_tag    = "<w:b/><w:bCs/>" if bold else ""
    clr_tag  = f'<w:color w:val="{color}"/>' if color else ""
    # sz=14 (7pt) + interlineado 180 (9pt) para que la tabla quepa en una página
    rpr_base = (
        f'<w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/>'
        f'{b_tag}{clr_tag}'
        f'<w:sz w:val="14"/><w:szCs w:val="14"/>'
    )

    lines = (text or "—").split("\n")
    for line in lines:
        escaped = _escape(line)
        para_xml = (
            f'<w:p xmlns:w="{W}">'
            f'<w:pPr><w:spacing w:after="0" w:line="180" w:lineRule="exact"/></w:pPr>'
            f'<w:r><w:rPr>{rpr_base}</w:rPr>'
            f'<w:t xml:space="preserve">{escaped}</w:t></w:r>'
            f'</w:p>'
        )
        tc_elem.append(etree.fromstring(para_xml))


def _trim_body(root: etree.Element) -> None:
    """
    Elimina únicamente los párrafos vacíos de overflow que crean la página en blanco
    entre la portada y la tabla. NO toca nada después de la tabla (page break,
    página negra SONDA final, etc.).

    NO toca los párrafos que sirven de anchor para los text boxes de la portada
    ([CLIENTE], [ASUNTO], [FECHA]) porque sus posiciones flotantes son relativas
    a sus párrafos anchor; moverlos rompería el layout de la portada.
    """
    _ANCHOR = "{http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing}anchor"

    body = root.find(f"{{{W}}}body")
    if body is None:
        return

    children = list(body)
    tbl_idx = next(
        (i for i, c in enumerate(children) if c.tag == f"{{{W}}}tbl"), None
    )
    if tbl_idx is None:
        return

    # Índice del último párrafo CON drawing antes de la tabla
    last_cover_anchor_idx = 0
    for i, child in enumerate(children[:tbl_idx]):
        if child.tag == f"{{{W}}}p" and child.findall(f".//{_ANCHOR}"):
            last_cover_anchor_idx = i

    to_remove = []
    for i, child in enumerate(children):
        tag_local = child.tag.split("}")[-1] if "}" in child.tag else child.tag
        if tag_local in ("sectPr", "tbl"):
            continue
        if tag_local == "p":
            has_anchor = bool(child.findall(f".//{_ANCHOR}"))
            has_text   = any(t.text for t in child.findall(f".//{{{W}}}t"))
            # Solo eliminar párrafos vacíos entre el último anchor de portada y la tabla
            if last_cover_anchor_idx < i < tbl_idx and not has_anchor and not has_text:
                to_remove.append(child)

    for child in to_remove:
        body.remove(child)


def _ensure_sonda_page_break(root: etree.Element) -> None:
    """
    Garantiza que el párrafo ancla de la página negra SONDA (el que contiene
    las imágenes flotantes al final del documento) siempre empiece en una hoja
    nueva, independientemente de cuánto contenido haya en la hoja anterior.

    Sin esto, cuando la tabla desborda a una nueva página (p.ej. recomendaciones
    largas), las imágenes flotantes de la página negra quedan ancladas en esa
    misma hoja y se superponen al contenido.

    Se aplica tanto al reporte individual como al de período.
    """
    _ANCHOR_TAG = (
        "{http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing}anchor"
    )
    body = root.find(f"{{{W}}}body")
    if body is None:
        return

    children = list(body)
    tbl_idx = next(
        (i for i, c in enumerate(children) if c.tag == f"{{{W}}}tbl"), None
    )
    if tbl_idx is None:
        return

    # Buscar el primer párrafo con anchor flotante DESPUÉS de la tabla
    for elem in children[tbl_idx + 1:]:
        if elem.tag != f"{{{W}}}p":
            continue
        if not elem.findall(f".//{_ANCHOR_TAG}"):
            continue

        # Asegurar que tiene <w:pPr>
        pPr = elem.find(f"{{{W}}}pPr")
        if pPr is None:
            pPr = etree.Element(f"{{{W}}}pPr")
            elem.insert(0, pPr)

        # Añadir pageBreakBefore si no existe ya
        if pPr.find(f"{{{W}}}pageBreakBefore") is None:
            pbr = etree.fromstring(
                f'<w:pageBreakBefore xmlns:w="{W}" w:val="on"/>'
            )
            pPr.insert(0, pbr)
        break   # solo el primer párrafo ancla post-tabla


def _set_rows_auto_height(table_elem: etree.Element) -> None:
    """
    Fuerza w:hRule="auto" en todas las filas que tengan altura exacta (w:hRule="exact").
    El template actual ya usa auto en todas las filas, por lo que esta función es
    principalmente defensiva para templates futuros.
    """
    rows = table_elem.findall(f"{{{W}}}tr")
    for tr in rows:
        tr_pr = tr.find(f"{{{W}}}trPr")
        if tr_pr is None:
            continue
        tr_height = tr_pr.find(f"{{{W}}}trHeight")
        if tr_height is not None:
            tr_height.set(f"{{{W}}}hRule", "auto")


def _get_value_cells(rows) -> Dict[str, Any]:
    """
    Devuelve un dict con las celdas físicas de valor para cada fila.
    rows = lista de <w:tr> elements.
    """
    def phys_cells(row):
        return row.findall(f"{{{W}}}tc")

    return {
        "fecha_val":    phys_cells(rows[1])[1],   # row1 col1
        "tipo_val":     phys_cells(rows[1])[3],   # row1 col3
        "de_val":       phys_cells(rows[4])[1],   # row4 col1
        "cc_val":       phys_cells(rows[4])[3],   # row4 col3
        "para_val":     phys_cells(rows[5])[1],   # row5 col1
        "fecha_c_val":  phys_cells(rows[5])[3],   # row5 col3
        "asunto_val":   phys_cells(rows[6])[1],   # row6 col1 (merged)
        "adjunto_val":  phys_cells(rows[9])[1],   # row9 col1 (merged)
        "url_val":      phys_cells(rows[10])[1],  # row10
        "payload_val":  phys_cells(rows[11])[1],  # row11
        "otro_val":     phys_cells(rows[12])[1],  # row12
        "ioc_asunto":   phys_cells(rows[15])[1],  # row15
        "ioc_urls":     phys_cells(rows[16])[1],  # row16
        "ioc_ips":      phys_cells(rows[17])[1],  # row17
        "ioc_dominios": phys_cells(rows[18])[1],  # row18
        "ioc_sha256":   phys_cells(rows[19])[1],  # row19
        "ioc_sha1":     phys_cells(rows[20])[1],  # row20
        "ioc_md5":      phys_cells(rows[21])[1],  # row21
        "recom_val":    phys_cells(rows[24])[0],  # row24 col0 (merged)
    }


# ── Reemplazo de placeholders en text boxes (portada) ─────────────────────

def _replace_in_xml_bytes(xml_bytes: bytes, mapping: Dict[str, str]) -> bytes:
    """
    Reemplaza placeholders en XML.
    Maneja el caso en que el texto esté partido entre múltiples runs
    consolidando primero los <w:t> y <a:t> dentro de cada párrafo.
    """
    content = xml_bytes.decode("utf-8")

    # Estrategia 1: reemplazo directo (placeholder en un solo nodo)
    for placeholder, value in mapping.items():
        content = content.replace(placeholder, _escape(value))

    # Estrategia 2: consolidar runs partidos en párrafos de text boxes
    # Word a veces rompe "[CLIENTE]" en ["[","CLIENTE","]"] entre runs
    # Regex para encontrar texto partido dentro de un <a:p> (DrawingML)
    def consolidate_a_paragraph(m):
        para_xml = m.group(0)
        # Extraer todo el texto de los <a:t> y reemplazar si contiene placeholder
        texts = re.findall(r'<a:t[^>]*>([^<]*)</a:t>', para_xml)
        full_text = ''.join(texts)
        replaced = full_text
        for placeholder, value in mapping.items():
            replaced = replaced.replace(_escape(placeholder), _escape(value))
            replaced = replaced.replace(placeholder, _escape(value))
        if replaced != full_text:
            # Poner todo el texto en el primer <a:t> y vaciar el resto
            new_para = re.sub(r'<a:t([^>]*)>[^<]*</a:t>', '', para_xml, count=999)
            first_t = re.search(r'<a:r[^>]*>', new_para)
            if first_t:
                insert_pos = new_para.find('</a:r>', first_t.start())
                if insert_pos >= 0:
                    new_para = (new_para[:insert_pos]
                                + f'<a:t>{replaced}</a:t>'
                                + new_para[insert_pos:])
            return new_para
        return para_xml

    content = re.sub(r'<a:p\b[^>]*>.*?</a:p>', consolidate_a_paragraph,
                     content, flags=re.DOTALL)

    return content.encode("utf-8")


# ── Resumen ejecutivo breve del análisis ──────────────────────────────────

def _build_intent_sentence(subject: str, threat_type: str, threat_subtype: str) -> str:
    """
    Genera una frase corta sobre la intención aparente del correo
    basándose en palabras clave del asunto y la clasificación de amenaza.
    Retorna "" si no hay suficiente información para describir la intención.
    """
    s    = (subject       or "").lower()
    t    = (threat_type   or "").lower()
    sub  = (threat_subtype or "").lower()

    _CRED     = ["contraseña", "password", "clave", "verificar", "verificacion",
                 "acceso", "cuenta", "login", "usuario", "credencial", "autenticar"]
    _URGENCY  = ["urgente", "inmediato", "expira", "vencimiento", "limite",
                 "urgent", "immediately", "expire", "action required", "deadline",
                 "last chance", "ultima oportunidad"]
    _INVOICE  = ["factura", "pago", "cobro", "recibo", "invoice", "payment",
                 "billing", "estado de cuenta", "comprobante"]
    _DELIVERY = ["entrega", "paquete", "envio", "envío", "delivery", "package",
                 "tracking", "shipment", "rastreo", "pedido"]
    _SECURITY = ["seguridad", "alerta", "sospechoso", "suspendida", "bloqueada",
                 "actividad", "security", "alert", "suspicious", "suspended",
                 "blocked", "unusual activity", "acceso no autorizado"]
    _PRIZE    = ["ganaste", "ganador", "premio", "regalo", "gratis", "oferta",
                 "winner", "won", "prize", "free", "offer", "congratulations",
                 "seleccionado", "elegido"]

    has_cred     = any(k in s for k in _CRED)
    has_urgency  = any(k in s for k in _URGENCY)
    has_invoice  = any(k in s for k in _INVOICE)
    has_delivery = any(k in s for k in _DELIVERY)
    has_security = any(k in s for k in _SECURITY)
    has_prize    = any(k in s for k in _PRIZE)

    if t == "phishing":
        if has_cred:
            return "Aparenta ser una notificación legítima con el objetivo de obtener credenciales del destinatario."
        if has_security:
            return "Simula una alerta de seguridad para inducir al destinatario a revelar información personal."
        if has_invoice:
            return "Se presenta como una notificación de cobro para redirigir al usuario a un sitio fraudulento."
        if has_delivery:
            return "Finge ser una notificación de entrega para llevar al destinatario a un sitio falso."
        if has_urgency:
            return "Utiliza urgencia artificial para presionar al destinatario a actuar sin verificar la fuente."
        if has_prize:
            return "Ofrece premios o beneficios falsos con el fin de captar datos personales del destinatario."
        if "spear" in sub or "dirigido" in sub:
            return "Ataque de phishing dirigido, posiblemente personalizado para un destinatario específico."
        if "bec" in sub or "ceo" in sub:
            return "Suplantación de identidad ejecutiva orientada a autorizar transferencias o acciones internas."
        return "Intenta engañar al destinatario suplantando una fuente o entidad de confianza."

    if t == "malware":
        if has_invoice:
            return "Distribuye contenido malicioso disfrazado de documento de cobro o factura."
        if "ransomware" in sub:
            return "Intenta distribuir ransomware capaz de cifrar archivos y exigir rescate económico."
        if "enlace" in sub or "link" in sub:
            return "Distribuye malware a través de un enlace malicioso incluido en el cuerpo del mensaje."
        return "Porta contenido malicioso diseñado para comprometer el sistema del destinatario."

    if t == "spam":
        if has_prize:
            return "Correo de spam que ofrece premios o beneficios para captar la atención del destinatario."
        if has_invoice:
            return "Correo no solicitado con contenido de facturación o cobro."
        return "Correo no solicitado con contenido publicitario o de baja relevancia operacional."

    if t == "marketing":
        return "Correo de naturaleza comercial o publicitaria, sin indicadores de amenaza directa."

    # clean / unknown → sin frase de intención
    return ""


def _build_email_summary(data: Dict[str, Any]) -> str:
    """
    Genera un párrafo de resumen ejecutivo de 1-2 oraciones para incluir
    en los reportes individuales y múltiples bajo el asunto del correo.
    """
    _LABELS = {
        'malware': 'MALWARE', 'phishing': 'PHISHING', 'spam': 'SPAM',
        'marketing': 'MARKETING', 'clean': 'LIMPIO', 'unknown': 'DESCONOCIDO',
    }

    threat_type  = str(data.get("threat_type") or "").lower()
    subtype      = (data.get("threat_subtype") or "").strip()
    score        = int(data.get("threat_score") or 0)
    verdict      = (data.get("verdict_reason") or "").strip()
    spf          = _safe(data.get("spf_result"),  "N/A")
    dkim         = _safe(data.get("dkim_result"), "N/A")
    dmarc        = _safe(data.get("dmarc_result"), "N/A")
    attach_count = len(data.get("attachments_info") or [])
    url_count    = len(data.get("urls") or [])
    ip_count     = len(data.get("source_ips") or [])

    threat_label = _LABELS.get(threat_type, threat_type.upper())

    # Oración 1: clasificación + score + subtipo
    line1 = f"Clasificado como {threat_label}"
    if subtype:
        line1 += f" — {_truncate(subtype, 45)}"
    line1 += f" con score de riesgo {score}/100."

    # Oración 2: intención del correo derivada del asunto + tipo de amenaza
    subject_text = (data.get("subject") or "").strip()
    line2 = _build_intent_sentence(subject_text, threat_type, subtype)

    # Fallback: veredicto técnico o indicadores si no hay frase de intención
    if not line2:
        if verdict:
            line2 = _truncate(verdict, 130)
        else:
            parts = []
            if attach_count:
                parts.append(f"{attach_count} adjunto(s)")
            if url_count:
                parts.append(f"{url_count} URL(s)")
            if ip_count:
                parts.append(f"{ip_count} IP(s) de origen")
            auth_issues = [
                lbl for lbl, val in [("SPF", spf), ("DKIM", dkim), ("DMARC", dmarc)]
                if val.lower() not in ("pass", "n/a", "—")
            ]
            if auth_issues:
                parts.append(f"falla de autenticación ({', '.join(auth_issues)})")
            line2 = ("Se identificaron: " + "; ".join(parts) + ".") if parts else ""

    lines = [line1]
    if line2:
        lines.append(line2)
    return "\n".join(lines)


# ── Helper: rellena una tabla con los datos de un análisis ────────────────

def _fill_analysis_table(table_elem: etree.Element, analysis_data: Dict[str, Any]) -> None:
    """
    Rellena in-place una tabla (clonada o la original) con los datos de un análisis.
    Centraliza la lógica para que generate_report_pdf y generate_multi_report_pdf
    usen exactamente el mismo código de inyección.
    """
    # Liberar alturas fijas para que el contenido no quede recortado
    _set_rows_auto_height(table_elem)

    rows  = table_elem.findall(f"{{{W}}}tr")
    cells = _get_value_cells(rows)

    report_date = analysis_data.get("report_date", datetime.now().strftime("%d/%m/%Y"))
    subject     = _safe(analysis_data.get("subject"))

    attachments  = analysis_data.get("attachments_info") or []
    attach_lines = [
        f"{a.get('filename','?')} [{a.get('extension','?').upper()}]"
        f" — SHA256: {(a.get('sha256') or '')[:32]}{'...' if a.get('sha256') else ''}"
        for a in attachments
    ]
    urls    = list(analysis_data.get("urls") or [])
    domains = list(analysis_data.get("domains") or [])
    ips     = list(analysis_data.get("source_ips") or [])

    # IOCs marcados manualmente por el analista — se añaden con prefijo ★
    manual_iocs = analysis_data.get("manual_iocs") or {}
    for entry in (manual_iocs.get("urls") or []):
        val = entry.get("value", "")
        if val and val not in urls:
            urls.insert(0, f"★ {val}")
        elif val:
            idx = urls.index(val)
            urls[idx] = f"★ {val}"
    for entry in (manual_iocs.get("domains") or []):
        val = entry.get("value", "")
        if val and val not in domains:
            domains.insert(0, f"★ {val}")
        elif val:
            idx = domains.index(val)
            domains[idx] = f"★ {val}"
    for entry in (manual_iocs.get("ips") or []):
        val = entry.get("value", "")
        if val and val not in ips:
            ips.insert(0, f"★ {val}")
        elif val:
            idx = ips.index(val)
            ips[idx] = f"★ {val}"

    payloads = [
        f"{a.get('filename','?')} — {(a.get('virustotal') or {}).get('positives',0)} detecciones VT"
        for a in attachments
        if a.get("is_dangerous") or (a.get("virustotal") or {}).get("positives", 0) > 0
    ]

    header_an = analysis_data.get("header_analysis") or {}
    otros: List[str] = []
    if header_an.get("reply_to_mismatch"):
        otros.append(f"Reply-To mismatch: {header_an.get('reply_to','')}")
    if header_an.get("return_path_mismatch"):
        otros.append(f"Return-Path mismatch: {header_an.get('return_path','')}")
    if header_an.get("x_mailer"):
        otros.append(f"X-Mailer: {header_an['x_mailer']}")
    spf   = _safe(analysis_data.get("spf_result"),  "N/A")
    dkim  = _safe(analysis_data.get("dkim_result"), "N/A")
    dmarc = _safe(analysis_data.get("dmarc_result"), "N/A")
    otros.append(f"SPF: {spf}  |  DKIM: {dkim}  |  DMARC: {dmarc}")

    sha256_list = [a["sha256"] for a in attachments if a.get("sha256")]
    sha1_list   = [a["sha1"]   for a in attachments if a.get("sha1")]
    md5_list    = [a["md5"]    for a in attachments if a.get("md5")]

    recs = analysis_data.get("recommendations") or [
        "Eliminar el correo y no propagarlo internamente.",
        "Bloquear los IOCs (remitente, dominios, hashes) en las herramientas de seguridad.",
        "No hacer clic en enlaces ni abrir adjuntos del mensaje.",
        "Reportar el incidente al equipo de seguridad.",
    ]

    def _trunc_list(items, max_items: int = 3, max_chars: int = 60):
        return [(u[:max_chars] + '…') if len(u) > max_chars else u
                for u in (items or [])[:max_items]]

    threat_type_raw = str(analysis_data.get("threat_type") or "").lower()
    tipo_color      = _THREAT_TYPE_COLORS.get(threat_type_raw, '')
    score           = analysis_data.get("threat_score") or 0
    subtype         = analysis_data.get("threat_subtype") or ""
    verdict         = analysis_data.get("verdict_reason") or ""
    file_hash       = analysis_data.get("file_hash") or ""

    # ── tipo_val: una línea con tipo y score; subtipo en segunda línea corta ─
    threat_label = _safe(analysis_data.get("threat_type"))
    tipo_text = f"{threat_label}  —  {int(score)}/100"
    if subtype:
        tipo_text += f"\n{_truncate(subtype, 35)}"

    # ── otro_val: veredicto truncado + SPF/DKIM/DMARC + headers ──────────
    otro_parts: List[str] = []
    if verdict:
        otro_parts.append(f"Veredicto: {_truncate(verdict, 90)}")
    otro_parts.extend(otros[:3])
    otro_text = "\n".join(otro_parts) if otro_parts else "—"

    # ── Hashes: hash del archivo .eml primero, luego adjuntos ────────────
    full_sha256: List[str] = []
    if file_hash:
        full_sha256.append(f"[Email] {file_hash}")
    full_sha256.extend(sha256_list)

    # Asunto + resumen ejecutivo breve
    summary = _build_email_summary(analysis_data)
    asunto_text = subject + ("\n\n" + summary if summary else "")

    _inject_text_in_cell(cells["fecha_val"],   report_date)
    _inject_text_in_cell(cells["tipo_val"],    tipo_text, bold=True, color=tipo_color)
    _inject_text_in_cell(cells["de_val"],      _safe(analysis_data.get("sender")))
    _inject_text_in_cell(cells["cc_val"],      _safe(analysis_data.get("cc")))
    _inject_text_in_cell(cells["para_val"],    _safe(analysis_data.get("recipient")))
    _inject_text_in_cell(cells["fecha_c_val"], _safe(analysis_data.get("email_date")))
    _inject_text_in_cell(cells["asunto_val"],  asunto_text)

    _inject_text_in_cell(cells["adjunto_val"],
                         _list_to_lines(attach_lines, max_items=3, fallback="Sin adjuntos"))
    _inject_text_in_cell(cells["url_val"],
                         _list_to_lines(_trunc_list(urls, max_items=3), fallback="Sin URLs"))
    _inject_text_in_cell(cells["payload_val"],
                         _list_to_lines(payloads, max_items=2, fallback="Sin carga útil detectada"))
    _inject_text_in_cell(cells["otro_val"],    otro_text)

    _inject_text_in_cell(cells["ioc_asunto"],   _truncate(subject, 80))
    _inject_text_in_cell(cells["ioc_urls"],
                         _list_to_lines(_trunc_list(urls, max_items=4)))
    _inject_text_in_cell(cells["ioc_ips"],
                         _list_to_lines(ips, max_items=4))
    _inject_text_in_cell(cells["ioc_dominios"],
                         _list_to_lines(_trunc_list(domains, max_items=4)))
    _inject_text_in_cell(cells["ioc_sha256"],   _list_to_lines(full_sha256, max_items=4))
    _inject_text_in_cell(cells["ioc_sha1"],     _list_to_lines(sha1_list, max_items=3))
    _inject_text_in_cell(cells["ioc_md5"],      _list_to_lines(md5_list, max_items=3))
    _inject_text_in_cell(cells["recom_val"],
                         "\n".join(f"• {r}" for r in recs[:4]))


# ── Función principal (análisis individual) ───────────────────────────────

def generate_report_pdf(analysis_data: Dict[str, Any]) -> bytes:
    """
    Genera el PDF del reporte usando el template DOCX original.
    1. Reemplaza placeholders en el XML crudo (portada)
    2. Inyecta datos directamente en las celdas de la tabla via lxml
    3. Convierte a PDF con LibreOffice
    """
    client      = analysis_data.get("client", "")
    subject     = _safe(analysis_data.get("subject"))
    report_date = analysis_data.get("report_date",
                                    datetime.now().strftime("%d/%m/%Y %H:%M"))
    analysis_data["report_date"] = report_date  # asegurar que el helper lo lea

    placeholder_map = {
        "[CLIENTE]": _truncate(client, 60),
        "[Asunto]":  _truncate(subject, 80),
        "[Fecha]":   report_date,
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        filled_docx = os.path.join(tmpdir, "reporte.docx")
        pdf_path    = os.path.join(tmpdir, "reporte.pdf")

        files = _load_template_files(placeholder_map)

        doc_xml = files["word/document.xml"][0]
        root = etree.fromstring(doc_xml)
        _trim_body(root)

        table = root.find(f".//{{{W}}}tbl")
        _fill_analysis_table(table, analysis_data)
        _ensure_sonda_page_break(root)   # página negra siempre en hoja nueva

        new_doc_xml = etree.tostring(root, xml_declaration=True,
                                     encoding="UTF-8", standalone=True)
        files["word/document.xml"] = (new_doc_xml, files["word/document.xml"][1])

        with zipfile.ZipFile(filled_docx, "w", zipfile.ZIP_DEFLATED) as zout:
            for filename, (data, info) in files.items():
                zout.writestr(info, data)

        _libreoffice_to_pdf(filled_docx, pdf_path, tmpdir)

        with open(pdf_path, "rb") as f:
            return f.read()


# ── Helpers para gráficos del reporte múltiple ────────────────────────────

def _compute_multi_charts(
    analyses_list: List[Dict[str, Any]],
    report_date: str,
) -> Optional[bytes]:
    """
    Calcula estadísticas agregadas de los análisis del reporte múltiple
    y genera el PNG de dashboard de gráficos (fondo blanco).
    Retorna None si matplotlib falla (degradación graceful).
    """
    try:
        from app.services.chart_service import generate_charts_png

        # Distribución por tipo de amenaza
        threat_dist: Dict[str, int] = {}
        for a in analyses_list:
            t = (a.get("threat_type") or "unknown").lower()
            threat_dist[t] = threat_dist.get(t, 0) + 1

        # Distribución por subtipo
        subtype_dist: Dict[str, int] = {}
        for a in analyses_list:
            s = (a.get("threat_subtype") or "").strip()
            if s:
                subtype_dist[s] = subtype_dist.get(s, 0) + 1

        # Tendencia diaria (usando email_date en formato DD/MM/YYYY → YYYY-MM-DD)
        daily_groups: Dict[str, Dict[str, int]] = {}
        for a in analyses_list:
            raw_date = a.get("email_date") or ""
            # Convertir DD/MM/YYYY → YYYY-MM-DD
            try:
                parts = str(raw_date).split("/")
                if len(parts) == 3:
                    date_str = f"{parts[2]}-{parts[1]}-{parts[0]}"
                else:
                    date_str = report_date[:10]
            except Exception:
                date_str = report_date[:10]
            t = (a.get("threat_type") or "unknown").lower()
            if date_str not in daily_groups:
                daily_groups[date_str] = {}
            daily_groups[date_str][t] = daily_groups[date_str].get(t, 0) + 1

        daily_data = [
            {"date": d, **counts}
            for d, counts in sorted(daily_groups.items())
        ]

        # Score promedio por tipo
        score_acc: Dict[str, List[float]] = {}
        for a in analyses_list:
            t = (a.get("threat_type") or "unknown").lower()
            s = float(a.get("threat_score") or 0)
            score_acc.setdefault(t, []).append(s)
        score_avg = {t: sum(v) / len(v) for t, v in score_acc.items()}

        dates = sorted(daily_groups.keys())
        date_from = dates[0] if dates else ""
        date_to   = dates[-1] if dates else ""

        return generate_charts_png(
            threat_dist=threat_dist,
            subtype_dist=subtype_dist,
            daily_data=daily_data,
            score_avg=score_avg,
            total=len(analyses_list),
            date_from=date_from,
            date_to=date_to,
        )
    except Exception:
        return None


def _register_chart_png(files: Dict, chart_png: bytes) -> None:
    """Registra el PNG en el dict de archivos y añade su relación al DOCX."""
    import zipfile as _zf

    CHART_FILENAME = "word/media/chart_dashboard.png"
    CHART_RID      = "rIdChart01"

    fake_info = _zf.ZipInfo(CHART_FILENAME)
    files[CHART_FILENAME] = (chart_png, fake_info)

    rels_key = "word/_rels/document.xml.rels"
    rels_bytes, rels_info = files[rels_key]
    rels_xml = rels_bytes.decode("utf-8")
    if CHART_RID not in rels_xml:
        new_rel = (
            f'<Relationship Id="{CHART_RID}" '
            f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
            f'Target="media/chart_dashboard.png"/>'
        )
        rels_xml = rels_xml.replace("</Relationships>", new_rel + "</Relationships>")
        files[rels_key] = (rels_xml.encode("utf-8"), rels_info)


def _chart_inline_paragraph() -> etree.Element:
    """Párrafo Word con la imagen de gráficos como elemento inline."""
    CHART_RID = "rIdChart01"
    CX = 6_120_000              # 17 cm en EMU
    CY = int(CX * 8.5 / 12)    # proporción figsize(12, 8.5)

    IMG_XML = (
        f'<w:p xmlns:w="{_NS_W}"'
        f' xmlns:wp="{_NS_WP}"'
        f' xmlns:a="{_NS_A}"'
        f' xmlns:pic="{_NS_PIC}"'
        f' xmlns:r="{_NS_R}">'
        f'<w:pPr><w:jc w:val="center"/></w:pPr>'
        f'<w:r><w:drawing>'
        f'<wp:inline distT="0" distB="0" distL="0" distR="0">'
        f'<wp:extent cx="{CX}" cy="{CY}"/>'
        f'<wp:effectExtent l="0" t="0" r="0" b="0"/>'
        f'<wp:docPr id="202" name="multi_chart_dashboard" descr="Dashboard de amenazas"/>'
        f'<wp:cNvGraphicFramePr>'
        f'<a:graphicFrameLocks xmlns:a="{_NS_A}" noChangeAspect="1"/>'
        f'</wp:cNvGraphicFramePr>'
        f'<a:graphic xmlns:a="{_NS_A}">'
        f'<a:graphicData uri="{_NS_PIC}">'
        f'<pic:pic xmlns:pic="{_NS_PIC}">'
        f'<pic:nvPicPr>'
        f'<pic:cNvPr id="202" name="multi_chart_dashboard"/>'
        f'<pic:cNvPicPr>'
        f'<a:picLocks noChangeAspect="1" noChangeArrowheads="1"/>'
        f'</pic:cNvPicPr>'
        f'</pic:nvPicPr>'
        f'<pic:blipFill>'
        f'<a:blip r:embed="{CHART_RID}" xmlns:r="{_NS_R}"/>'
        f'<a:stretch><a:fillRect/></a:stretch>'
        f'</pic:blipFill>'
        f'<pic:spPr bwMode="auto">'
        f'<a:xfrm><a:off x="0" y="0"/><a:ext cx="{CX}" cy="{CY}"/></a:xfrm>'
        f'<a:prstGeom prst="rect"><a:avLst/></a:prstGeom>'
        f'<a:noFill/>'
        f'</pic:spPr>'
        f'</pic:pic>'
        f'</a:graphicData>'
        f'</a:graphic>'
        f'</wp:inline>'
        f'</w:drawing></w:r>'
        f'</w:p>'
    )
    return etree.fromstring(IMG_XML)


# ── Reporte múltiple (varios análisis en un solo PDF estructurado) ─────────

def generate_multi_report_pdf(
    analyses_list: List[Dict[str, Any]],
    client: str = "",
    report_date: Optional[str] = None,
) -> bytes:
    """
    Genera un PDF con múltiples análisis de correo.
    Estructura:
      Portada → Tabla×1 → … → Tabla×N → Resumen + Gráficos → Página negra SONDA
    Cada análisis ocupa su propia página (salto tras cada tabla, incluida la última).
    La página negra SONDA siempre es la última.
    """
    if not report_date:
        report_date = datetime.now().strftime("%d/%m/%Y")

    count = len(analyses_list)
    placeholder_map = {
        "[CLIENTE]": _truncate(client or "—", 60),
        "[Asunto]":  _truncate(f"Reporte múltiple — {count} análisis", 80),
        "[Fecha]":   report_date,
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        filled_docx = os.path.join(tmpdir, "reporte.docx")
        pdf_path    = os.path.join(tmpdir, "reporte.pdf")

        files = _load_template_files(placeholder_map)
        doc_xml = files["word/document.xml"][0]
        root = etree.fromstring(doc_xml)
        _trim_body(root)

        body = root.find(f"{{{W}}}body")
        original_table = root.find(f".//{{{W}}}tbl")
        sect_pr = body.find(f"{{{W}}}sectPr")

        _ANCHOR_TAG = (
            "{http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing}anchor"
        )

        # Extraer el párrafo ancla de la página negra SONDA
        snap = list(body)
        tbl_pos = snap.index(original_table)
        sonda_para = None
        for elem in snap[tbl_pos + 1:]:
            if elem.tag == f"{{{W}}}p" and elem.findall(f".//{_ANCHOR_TAG}"):
                sonda_para = elem
                body.remove(sonda_para)
                break

        # Retirar la tabla original (se usarán clones)
        body.remove(original_table)

        # Eliminar párrafos vacíos que quedaron tras la tabla
        current = list(body)
        last_anchor_idx = max(
            (i for i, e in enumerate(current)
             if e.tag == f"{{{W}}}p" and e.findall(f".//{_ANCHOR_TAG}")),
            default=0,
        )
        for elem in current[last_anchor_idx + 1:]:
            if elem.tag == f"{{{W}}}sectPr":
                break
            if elem.tag == f"{{{W}}}p":
                has_text = any(t.text for t in elem.iter(f"{{{W}}}t"))
                has_anc  = bool(elem.findall(f".//{_ANCHOR_TAG}"))
                if not has_text and not has_anc:
                    body.remove(elem)

        new_elements: List[etree.Element] = []

        for analysis_data in analyses_list:
            analysis_data["report_date"] = report_date
            table_clone = deepcopy(original_table)
            _fill_analysis_table(table_clone, analysis_data)
            new_elements.append(table_clone)
            # Salto de página después de CADA tabla (incluida la última)
            # para que los gráficos y la página SONDA siempre empiecen en hoja nueva
            new_elements.append(etree.fromstring(
                f'<w:p xmlns:w="{W}"><w:r><w:br w:type="page"/></w:r></w:p>'
            ))

        # ── Gráficos de resumen (fondo blanco) ────────────────────────────
        chart_png = _compute_multi_charts(analyses_list, report_date)
        if chart_png is not None:
            _register_chart_png(files, chart_png)
            new_elements.append(_chart_inline_paragraph())

        # Insertar todos los elementos antes de sectPr
        if sect_pr is not None:
            idx = list(body).index(sect_pr)
            for elem in reversed(new_elements):
                body.insert(idx, elem)
        else:
            for elem in new_elements:
                body.append(elem)

        # Reinsertar la página negra SONDA AL FINAL.
        # pageBreakBefore en el párrafo ancla es más fiable para imágenes flotantes
        # que un párrafo de salto explícito anterior.
        if sonda_para is not None:
            pPr = sonda_para.find(f"{{{W}}}pPr")
            if pPr is None:
                pPr = etree.Element(f"{{{W}}}pPr")
                sonda_para.insert(0, pPr)
            if pPr.find(f"{{{W}}}pageBreakBefore") is None:
                pPr.insert(0, etree.fromstring(
                    f'<w:pageBreakBefore xmlns:w="{W}" w:val="on"/>'
                ))
            if sect_pr is not None:
                body.insert(list(body).index(sect_pr), sonda_para)
            else:
                body.append(sonda_para)

        new_doc_xml = etree.tostring(root, xml_declaration=True,
                                     encoding="UTF-8", standalone=True)
        files["word/document.xml"] = (new_doc_xml, files["word/document.xml"][1])

        with zipfile.ZipFile(filled_docx, "w", zipfile.ZIP_DEFLATED) as zout:
            for filename, (data, info) in files.items():
                zout.writestr(info, data)

        _libreoffice_to_pdf(filled_docx, pdf_path, tmpdir)

        with open(pdf_path, "rb") as f:
            return f.read()


def _inject_chart_page(
    files: Dict,
    root: etree.Element,
    chart_png: bytes,
) -> None:
    """
    Añade una nueva página al DOCX con el dashboard de gráficos.

    Pasos:
    1. Registra la imagen PNG en word/media/chart_dashboard.png (files dict).
    2. Añade la relación en word/_rels/document.xml.rels.
    3. Inserta en el body un page-break + párrafo con imagen inline.

    La imagen se muestra a ancho completo de página (16 cm) manteniendo
    proporción 11:8 (figsize del chart_service).
    """
    CHART_FILENAME = "word/media/chart_dashboard.png"
    CHART_RID      = "rIdChart01"

    # ── 1. Registrar la imagen en el dict de archivos ────────────────────
    import zipfile as _zf
    fake_info = _zf.ZipInfo(CHART_FILENAME)
    files[CHART_FILENAME] = (chart_png, fake_info)

    # ── 2. Actualizar document.xml.rels ──────────────────────────────────
    rels_key = "word/_rels/document.xml.rels"
    rels_bytes, rels_info = files[rels_key]
    rels_xml = rels_bytes.decode("utf-8")

    if CHART_RID not in rels_xml:
        new_rel = (
            f'<Relationship Id="{CHART_RID}" '
            f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
            f'Target="media/chart_dashboard.png"/>'
        )
        rels_xml = rels_xml.replace("</Relationships>", new_rel + "</Relationships>")
        files[rels_key] = (rels_xml.encode("utf-8"), rels_info)

    # ── 3. Insertar en document.xml: page-break + imagen inline ─────────
    # Dimensiones EMU: 17 cm de ancho, proporción 12:8.5 (figsize del chart_service)
    CX = 6_120_000          # 17 cm en EMU
    CY = int(CX * 8.5 / 12)  # proporción correcta para figsize(12, 8.5)

    # XML del párrafo de page-break
    BREAK_XML = (
        f'<w:p xmlns:w="{_NS_W}">'
        f'<w:r><w:br w:type="page"/></w:r>'
        f'</w:p>'
    )

    # XML del párrafo con imagen inline
    IMG_XML = (
        f'<w:p xmlns:w="{_NS_W}"'
        f' xmlns:wp="{_NS_WP}"'
        f' xmlns:a="{_NS_A}"'
        f' xmlns:pic="{_NS_PIC}"'
        f' xmlns:r="{_NS_R}">'
        f'<w:pPr><w:jc w:val="center"/></w:pPr>'
        f'<w:r>'
        f'<w:drawing>'
        f'<wp:inline distT="0" distB="0" distL="0" distR="0">'
        f'<wp:extent cx="{CX}" cy="{CY}"/>'
        f'<wp:effectExtent l="0" t="0" r="0" b="0"/>'
        f'<wp:docPr id="200" name="chart_dashboard" descr="Dashboard de amenazas"/>'
        f'<wp:cNvGraphicFramePr>'
        f'<a:graphicFrameLocks xmlns:a="{_NS_A}" noChangeAspect="1"/>'
        f'</wp:cNvGraphicFramePr>'
        f'<a:graphic xmlns:a="{_NS_A}">'
        f'<a:graphicData uri="{_NS_PIC}">'
        f'<pic:pic xmlns:pic="{_NS_PIC}">'
        f'<pic:nvPicPr>'
        f'<pic:cNvPr id="200" name="chart_dashboard"/>'
        f'<pic:cNvPicPr><a:picLocks noChangeAspect="1" noChangeArrowheads="1"/></pic:cNvPicPr>'
        f'</pic:nvPicPr>'
        f'<pic:blipFill>'
        f'<a:blip r:embed="{CHART_RID}" xmlns:r="{_NS_R}"/>'
        f'<a:stretch><a:fillRect/></a:stretch>'
        f'</pic:blipFill>'
        f'<pic:spPr bwMode="auto">'
        f'<a:xfrm><a:off x="0" y="0"/><a:ext cx="{CX}" cy="{CY}"/></a:xfrm>'
        f'<a:prstGeom prst="rect"><a:avLst/></a:prstGeom>'
        f'<a:noFill/>'
        f'</pic:spPr>'
        f'</pic:pic>'
        f'</a:graphicData>'
        f'</a:graphic>'
        f'</wp:inline>'
        f'</w:drawing>'
        f'</w:r>'
        f'</w:p>'
    )

    body = root.find(f"{{{_NS_W}}}body")
    if body is None:
        return

    break_elem = etree.fromstring(BREAK_XML)
    img_elem   = etree.fromstring(IMG_XML)

    # Insertar los gráficos INMEDIATAMENTE después de la tabla, antes de la
    # página negra SONDA del template.  Orden final:
    #   Portada → Tabla (+ recomendaciones) → Gráficos → Página negra
    _ANCHOR_TAG = (
        "{http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing}anchor"
    )

    children = list(body)
    tbl_idx = next(
        (i for i, c in enumerate(children) if c.tag == f"{{{_NS_W}}}tbl"), None
    )
    if tbl_idx is not None:
        # Localizar la página negra SONDA (párrafo con anchors flotantes después de la tabla)
        black_page_idx = next(
            (i for i, c in enumerate(children)
             if i > tbl_idx
             and c.tag == f"{{{_NS_W}}}p"
             and c.findall(f".//{_ANCHOR_TAG}")),
            None,
        )

        # Insertar: page-break + imagen de gráficos después de la tabla
        body.insert(tbl_idx + 1, img_elem)
        body.insert(tbl_idx + 1, break_elem)
        # Ahora hay 2 elementos extra → los índices originales se desplazan +2

        # Garantizar que la página negra siempre empiece en página nueva
        if black_page_idx is not None:
            black_para = children[black_page_idx]  # referencia directa, válida aunque cambie el índice
            pPr = black_para.find(f"{{{_NS_W}}}pPr")
            if pPr is None:
                pPr = etree.SubElement(black_para, f"{{{_NS_W}}}pPr")
                black_para.insert(0, pPr)
            # Añadir pageBreakBefore si no está ya presente
            if pPr.find(f"{{{_NS_W}}}pageBreakBefore") is None:
                pbr = etree.fromstring(
                    f'<w:pageBreakBefore xmlns:w="{_NS_W}" w:val="on"/>'
                )
                pPr.insert(0, pbr)
    else:
        # Fallback: justo antes de sectPr
        sect_pr = body.find(f"{{{_NS_W}}}sectPr")
        if sect_pr is not None:
            idx = list(body).index(sect_pr)
            body.insert(idx, img_elem)
            body.insert(idx, break_elem)
        else:
            body.append(break_elem)
            body.append(img_elem)


def generate_period_report_pdf(stats_data: Dict[str, Any]) -> bytes:
    """
    Genera PDF de resumen de período usando el mismo template SONDA.
    Mapea estadísticas del período a las celdas de la tabla existente.
    """
    client       = stats_data.get("client", "") or "—"
    date_from    = stats_data.get("date_from", "")
    date_to      = stats_data.get("date_to", "")
    report_date  = stats_data.get("report_date", datetime.now().strftime("%d/%m/%Y"))
    total        = stats_data.get("total", 0)
    threat_dist  = stats_data.get("threat_distribution", {})
    subtype_dist = stats_data.get("subtype_distribution", {})
    top_ips      = stats_data.get("top_ips", [])
    top_domains  = stats_data.get("top_domains", [])
    top_urls     = stats_data.get("top_urls", [])
    top_subjects = stats_data.get("top_subjects", [])
    dominant     = stats_data.get("dominant_threat", "UNKNOWN")
    avg_time     = stats_data.get("avg_processing_time", 0)
    recs         = stats_data.get("recommendations", [])

    _LABELS = {
        'malware': 'MALWARE', 'phishing': 'PHISHING', 'spam': 'SPAM',
        'marketing': 'MARKETING', 'clean': 'LIMPIO', 'unknown': 'DESCONOCIDO',
    }

    # Distribución con porcentaje — máx 6 líneas
    total_dist = sum(threat_dist.values()) or 1
    dist_lines = [
        f"• {_LABELS.get(k, k.upper())}: {v} ({int(v/total_dist*100)}%)"
        for k, v in sorted(threat_dist.items(), key=lambda x: -x[1])
    ][:6]
    dist_text = "\n".join(dist_lines) if dist_lines else "Sin amenazas detectadas"

    # Subtipos — máx 5 líneas, truncar nombre largo
    sub_lines = [
        f"• {(k[:35] + '…') if len(k) > 35 else k}: {v}"
        for k, v in list(subtype_dist.items())[:5]
    ]
    sub_text = "\n".join(sub_lines) if sub_lines else "—"

    # Estadísticas resumidas
    stats_text = (
        f"Total analizado: {total} correo(s)\n"
        f"Amenaza principal: {_LABELS.get(dominant, dominant.upper())}\n"
        f"Tiempo prom. análisis: {avg_time}s"
    )

    # Dominios — máx 8, truncar a 50 chars
    def _trunc_url(u: str, n: int = 50) -> str:
        return (u[:n] + '…') if len(u) > n else u

    dom_lines  = [f"• {_trunc_url(d)}" for d in top_domains[:5]]
    url_lines  = [f"• {_trunc_url(u)}" for u in top_urls[:4]]
    ip_lines   = [f"• {ip}" for ip in top_ips[:8]]
    subj_lines = [f"• {_trunc_url(s, 55)}" for s in top_subjects[:4]]

    placeholder_map = {
        "[CLIENTE]": _truncate(client, 60),
        "[Asunto]":  _truncate(f"Reporte de Período: {date_from} – {date_to}", 80),
        "[Fecha]":   report_date,
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        filled_docx = os.path.join(tmpdir, "reporte.docx")
        pdf_path    = os.path.join(tmpdir, "reporte.pdf")

        files = _load_template_files(placeholder_map)

        doc_xml = files["word/document.xml"][0]
        root = etree.fromstring(doc_xml)

        _trim_body(root)

        table = root.find(f".//{{{W}}}tbl")
        _set_rows_auto_height(table)   # liberar alturas fijas para que el contenido no se corte
        rows  = table.findall(f"{{{W}}}tr")
        cells = _get_value_cells(rows)

        # ── Identificación del reporte ──────────────────────────────────
        _inject_text_in_cell(cells["fecha_val"],   report_date)
        _inject_text_in_cell(cells["tipo_val"],    "RESUMEN DE PERÍODO")
        _inject_text_in_cell(cells["de_val"],      f"Desde: {date_from}")
        _inject_text_in_cell(cells["cc_val"],      f"Hasta:  {date_to}")
        _inject_text_in_cell(cells["para_val"],    client)
        _inject_text_in_cell(cells["fecha_c_val"], f"{total} análisis")
        _inject_text_in_cell(cells["asunto_val"],
            f"Resumen ejecutivo — {date_from} al {date_to}\n{stats_text}")

        # ── Análisis del período ────────────────────────────────────────
        _inject_text_in_cell(cells["adjunto_val"],
            "DISTRIBUCIÓN DE AMENAZAS:\n" + dist_text)
        _inject_text_in_cell(cells["url_val"],
            ("DOMINIOS SOSPECHOSOS:\n" + "\n".join(dom_lines)) if dom_lines else "—")
        _inject_text_in_cell(cells["payload_val"],
            ("SUBTIPOS DETECTADOS:\n" + sub_text) if sub_text != "—" else "—")
        _inject_text_in_cell(cells["otro_val"], stats_text)

        # ── IOCs del período ────────────────────────────────────────────
        _inject_text_in_cell(cells["ioc_asunto"],
            "\n".join(subj_lines) if subj_lines else "—")
        _inject_text_in_cell(cells["ioc_urls"],
            "\n".join(url_lines) if url_lines else "—")
        _inject_text_in_cell(cells["ioc_ips"],
            "\n".join(ip_lines) if ip_lines else "—")
        _inject_text_in_cell(cells["ioc_dominios"],
            "\n".join(dom_lines) if dom_lines else "—")
        _inject_text_in_cell(cells["ioc_sha256"],  "No aplica")
        _inject_text_in_cell(cells["ioc_sha1"],    "No aplica")
        _inject_text_in_cell(cells["ioc_md5"],     "No aplica")
        _inject_text_in_cell(cells["recom_val"],
            "\n".join(f"• {r}" for r in recs[:6]))

        # ── Página de gráficos (si está disponible) ────────────────────
        chart_png: Optional[bytes] = stats_data.get("charts_png")
        if chart_png:
            _inject_chart_page(files, root, chart_png)

        new_doc_xml = etree.tostring(root, xml_declaration=True,
                                     encoding="UTF-8", standalone=True)
        files["word/document.xml"] = (new_doc_xml, files["word/document.xml"][1])

        with zipfile.ZipFile(filled_docx, "w", zipfile.ZIP_DEFLATED) as zout:
            for filename, (data, info) in files.items():
                zout.writestr(info, data)

        _libreoffice_to_pdf(filled_docx, pdf_path, tmpdir)

        with open(pdf_path, "rb") as f:
            return f.read()
