import email
import re
import hashlib
import zipfile
import io
from email import policy
from email.parser import BytesParser
from typing import Dict, List, Tuple, Optional
import extract_msg


class EmailParser:
    DANGEROUS_EXT = [
        'exe', 'dll', 'scr', 'bat', 'cmd', 'com', 'pif', 'vbs', 'js', 'jar',
        'zip', 'rar', '7z', 'iso', 'msi', 'ps1', 'hta', 'reg', 'lnk', 'wsf',
        'jse', 'vbe', 'wsh', 'cpl', 'inf', 'docm', 'xlsm', 'pptm',
    ]

    # Extensiones de Office modernas (OOXML = ZIP internamente)
    OFFICE_EXT = ['docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'potm']

    @staticmethod
    def parse_eml(file_path: str) -> Dict:
        with open(file_path, 'rb') as f:
            msg = BytesParser(policy=policy.default).parse(f)
        return EmailParser._extract_email_data(msg)

    @staticmethod
    def parse_msg(file_path: str) -> Dict:
        try:
            msg = extract_msg.Message(file_path)
            body_text = msg.body or ''
            body_html = msg.htmlBody or ''
            data = {
                'subject': msg.subject or '',
                'sender': msg.sender or '',
                'to': msg.to or '',
                'body_text': body_text,
                'body_html': body_html if isinstance(body_html, str) else (body_html.decode('utf-8', errors='ignore') if body_html else ''),
                'attachments': [],
                'headers': {},
                'signature': EmailParser.extract_signature(body_text),
            }
            for att in msg.attachments:
                name = att.longFilename or att.shortFilename or 'unknown'
                att_data = att.data or b''
                data['attachments'].append(EmailParser._analyze_attachment(att_data, name))
            msg.close()
            return data
        except Exception:
            return {
                'subject': '', 'sender': '', 'to': '',
                'body_text': '', 'body_html': '',
                'attachments': [], 'headers': {},
                'signature': '',
            }

    @staticmethod
    def _get_part_text(part) -> str:
        """Extrae el texto de una parte MIME de forma robusta, compatible con policy.default."""
        charset = part.get_content_charset() or 'utf-8'
        # Intentar get_content() (API nueva, EmailMessage con policy.default)
        try:
            content = part.get_content()
            if isinstance(content, str):
                return content
            if isinstance(content, bytes):
                return content.decode(charset, errors='ignore')
        except Exception:
            pass
        # Fallback: get_payload(decode=True) (API clásica)
        try:
            raw = part.get_payload(decode=True)
            if isinstance(raw, bytes):
                return raw.decode(charset, errors='ignore')
            if isinstance(raw, str):
                return raw
        except Exception:
            pass
        return ''

    @staticmethod
    def _extract_email_data(msg) -> Dict:
        body_text = ''
        body_html = ''
        attachments = []

        if msg.is_multipart():
            for part in msg.walk():
                ct = part.get_content_type()
                disposition = part.get_content_disposition()

                if ct == 'text/plain' and not body_text and disposition != 'attachment':
                    body_text = EmailParser._get_part_text(part)
                elif ct == 'text/html' and not body_html and disposition != 'attachment':
                    body_html = EmailParser._get_part_text(part)

                # Adjunto explícito (disposition=attachment) o inline con nombre de archivo
                # Algunos clientes envían adjuntos como inline con filename en Content-Type
                fn = part.get_filename() or part.get_param('name', header='content-type')
                is_attachment = disposition == 'attachment'
                is_inline_with_name = disposition == 'inline' and fn
                is_nameless_nontext = (disposition is None and fn
                                       and ct not in ('text/plain', 'text/html'))
                if fn and (is_attachment or is_inline_with_name or is_nameless_nontext):
                    try:
                        content = part.get_payload(decode=True)
                        attachments.append(EmailParser._analyze_attachment(content or b'', fn))
                    except Exception:
                        pass
        else:
            body_text_or_html = EmailParser._get_part_text(msg)
            if msg.get_content_type() == 'text/html':
                body_html = body_text_or_html
            else:
                body_text = body_text_or_html

        return {
            'subject': msg.get('subject', ''),
            'sender': msg.get('from', ''),
            'to': msg.get('to', ''),
            'body_text': body_text,
            'body_html': body_html,
            'attachments': attachments,
            'headers': dict(msg.items()),
            'signature': EmailParser.extract_signature(body_text),
        }

    # ── ANÁLISIS DE ADJUNTOS ───────────────────────────────────────────────

    @staticmethod
    def _analyze_attachment(content: bytes, filename: str) -> Dict:
        if not content:
            content = b''

        ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
        sha256 = hashlib.sha256(content).hexdigest()
        is_suspicious = ext in EmailParser.DANGEROUS_EXT or len(filename.split('.')) > 2

        result = {
            'filename': filename,
            'size': len(content),
            'extension': ext,
            'content_type': 'application/octet-stream',
            'hash': sha256,
            'is_suspicious': is_suspicious,
            'zip_contents': [],
            'virustotal': {},
            'forensics': {},
        }

        # Detección por magic bytes
        detected_type, type_findings = EmailParser._detect_file_type(content, filename, ext)
        if detected_type:
            result['detected_as'] = detected_type
        if type_findings:
            result['is_suspicious'] = True

        # Inicializar forensics
        forensics = {
            'file_type_detected': detected_type or ext.upper(),
            'extension_claimed': ext,
            'extension_mismatch': False,
            'evidence': type_findings[:],
        }

        # Análisis específico por tipo
        if ext == 'zip' and content:
            result['zip_contents'] = EmailParser._analyze_zip(content, filename)
            for zf in result['zip_contents']:
                if zf.get('extension', '') in EmailParser.DANGEROUS_EXT:
                    result['is_suspicious'] = True
                    forensics['evidence'].append(
                        f"ZIP contiene archivo peligroso: {zf['filename']} (.{zf['extension']})"
                    )
                    break
                if zf.get('detected_as'):
                    forensics['evidence'].append(
                        f"Archivo dentro del ZIP: {zf['filename']} — {zf['detected_as']}"
                    )

        elif ext in EmailParser.OFFICE_EXT and content:
            office = EmailParser._analyze_office_file(content, filename)
            forensics['macros'] = office
            if office.get('has_macros'):
                result['is_suspicious'] = True
                forensics['evidence'].append(
                    f"Macros VBA detectadas ({', '.join(office.get('macro_files', [])[:3])})"
                )
            if office.get('has_external_links'):
                forensics['evidence'].append(
                    f"El documento tiene {len(office.get('external_links', []))} enlace(s) a recursos externos"
                )
                for link in office.get('external_links', [])[:3]:
                    forensics['evidence'].append(f"Enlace externo: {link}")

        elif ext == 'pdf' and content:
            pdf = EmailParser._analyze_pdf(content)
            forensics['pdf_analysis'] = pdf
            for item in pdf.get('suspicious_elements', []):
                result['is_suspicious'] = True
                forensics['evidence'].append(item)
            if pdf.get('pdf_urls'):
                for u in pdf['pdf_urls'][:3]:
                    forensics['evidence'].append(f"URL embebida en PDF: {u}")

        # Detectar mismatch extension vs magic bytes
        if detected_type and ext:
            mismatch = EmailParser._check_extension_mismatch(detected_type, ext)
            if mismatch:
                forensics['extension_mismatch'] = True
                forensics['evidence'].append(
                    f"Extensión real ({detected_type}) no coincide con extensión declarada (.{ext})"
                )
                result['is_suspicious'] = True

        # Nombres engañosos: document.exe, invoice.pdf.exe, etc.
        name_lower = filename.lower()
        deceptive_combos = [
            ('invoice', ['exe', 'scr', 'bat', 'js', 'vbs']),
            ('payment', ['exe', 'scr', 'bat', 'js', 'vbs']),
            ('receipt', ['exe', 'scr', 'bat']),
            ('document', ['exe', 'scr', 'bat']),
            ('factura', ['exe', 'scr', 'bat', 'js']),
            ('contrato', ['exe', 'scr', 'bat']),
        ]
        for keyword, exts in deceptive_combos:
            if keyword in name_lower and ext in exts:
                forensics['evidence'].append(
                    f"Nombre engañoso: '{filename}' simula ser un documento pero es ejecutable"
                )
                result['is_suspicious'] = True
                break

        # Múltiples extensiones (archivo.pdf.exe)
        if len(filename.split('.')) > 2:
            forensics['evidence'].append(
                f"Múltiples extensiones: '{filename}' — técnica para ocultar extensión real"
            )

        result['forensics'] = forensics

        # --- Preview generation ---
        preview_b64 = None
        preview_type = None
        img_exts = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.tiff', '.tif'}
        extension_with_dot = f'.{ext}' if ext else ''
        if extension_with_dot in img_exts:
            try:
                from PIL import Image
                import base64
                img = Image.open(io.BytesIO(content))
                img.thumbnail((800, 800))
                if img.mode not in ('RGB', 'L'):
                    img = img.convert('RGB')
                buf = io.BytesIO()
                img.save(buf, format='JPEG', quality=80)
                preview_b64 = base64.b64encode(buf.getvalue()).decode()
                preview_type = 'image/jpeg'
            except Exception:
                pass
        elif ext == 'pdf':
            try:
                import fitz
                import base64
                doc = fitz.open(stream=content, filetype='pdf')
                if len(doc) > 0:
                    pix = doc[0].get_pixmap(matrix=fitz.Matrix(1.5, 1.5))
                    preview_b64 = base64.b64encode(pix.tobytes('jpeg')).decode()
                    preview_type = 'image/jpeg'
                doc.close()
            except Exception:
                pass

        result['preview_b64'] = preview_b64
        result['preview_type'] = preview_type
        return result

    @staticmethod
    def _detect_file_type(content: bytes, filename: str, claimed_ext: str) -> Tuple[Optional[str], List[str]]:
        """Detecta tipo real de archivo por magic bytes."""
        findings = []
        if not content or len(content) < 4:
            return None, findings

        magic = content[:8]

        # Ejecutable PE (EXE, DLL, SCR)
        if magic[:2] == b'MZ':
            detected = 'Ejecutable PE (EXE/DLL/SCR)'
            if claimed_ext not in ('exe', 'dll', 'scr', 'sys', 'cpl'):
                findings.append(f"ALERTA: El archivo es un ejecutable PE disfrazado como .{claimed_ext}")
            return detected, findings

        # ZIP (también base de OOXML, JAR, APK)
        if magic[:4] == b'PK\x03\x04':
            if claimed_ext not in ('zip', 'jar', 'docx', 'xlsx', 'pptx', 'docm', 'xlsm',
                                   'pptm', 'apk', 'odt', 'ods', 'odp'):
                findings.append(f"El archivo es un ZIP disfrazado como .{claimed_ext}")
            return 'Archivo ZIP', findings

        # PDF
        if magic[:4] == b'%PDF':
            return 'PDF', findings

        # RAR
        if magic[:7] == b'Rar!\x1a\x07\x00' or magic[:8] == b'Rar!\x1a\x07\x01\x00':
            return 'RAR', findings

        # 7-Zip
        if magic[:6] == b'7z\xbc\xaf\x27\x1c':
            return '7-Zip', findings

        # ISO 9660
        if len(content) > 0x8001 and content[0x8001:0x8006] == b'CD001':
            return 'ISO 9660', findings

        # MS Office antiguo (DOC, XLS, PPT — OLE2)
        if magic[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
            return 'OLE2 (Office antiguo/MSI)', findings

        # Script PS1 / texto
        try:
            snippet = content[:200].decode('utf-8', errors='ignore').lower()
            if snippet.startswith('#!') or 'powershell' in snippet or 'set-executionpolicy' in snippet:
                if claimed_ext not in ('ps1', 'sh', 'bash'):
                    findings.append(f"El archivo contiene código de script disfrazado como .{claimed_ext}")
                return 'Script', findings
        except Exception:
            pass

        return None, findings

    @staticmethod
    def _check_extension_mismatch(detected_type: str, claimed_ext: str) -> bool:
        """Comprueba si hay inconsistencia entre tipo detectado y extensión."""
        type_lower = detected_type.lower()
        safe_combos = {
            'ejecutable pe': ['exe', 'dll', 'scr', 'sys', 'cpl', 'ocx'],
            'archivo zip': ['zip', 'jar', 'docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm', 'apk'],
            'pdf': ['pdf'],
            'rar': ['rar'],
            '7-zip': ['7z'],
            'ole2': ['doc', 'xls', 'ppt', 'msi', 'msg'],
        }
        for type_key, exts in safe_combos.items():
            if type_key in type_lower:
                return claimed_ext not in exts
        return False

    @staticmethod
    def _analyze_office_file(content: bytes, filename: str) -> Dict:
        """Inspecciona archivos Office OOXML en busca de macros y enlaces externos."""
        result = {
            'has_macros': False,
            'has_external_links': False,
            'macro_files': [],
            'external_links': [],
        }
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                names = zf.namelist()

                # Detectar macros VBA
                for name in names:
                    if 'vbaProject.bin' in name or (name.endswith('.bin') and 'vba' in name.lower()):
                        result['has_macros'] = True
                        result['macro_files'].append(name)

                # Detectar enlaces externos en XML
                for name in names:
                    if name.endswith(('.xml', '.rels')):
                        try:
                            data = zf.read(name).decode('utf-8', errors='ignore')
                            # Buscar URLs externas (no las internas de Office)
                            externals = re.findall(
                                r'(?:Target|href|src)\s*=\s*"(https?://[^"]+)"',
                                data
                            )
                            # Filtrar URLs de Microsoft (legítimas)
                            filtered = [
                                u for u in externals
                                if 'microsoft.com' not in u and 'w3.org' not in u
                                and 'openxmlformats.org' not in u
                            ]
                            if filtered:
                                result['has_external_links'] = True
                                result['external_links'].extend(filtered[:5])
                        except Exception:
                            pass
        except Exception:
            pass
        return result

    @staticmethod
    def _analyze_pdf(content: bytes) -> Dict:
        """Análisis básico de PDF buscando elementos maliciosos."""
        result = {
            'has_javascript': False,
            'has_auto_action': False,
            'has_embedded_file': False,
            'suspicious_elements': [],
            'pdf_urls': [],
        }
        try:
            # Analizar los primeros 100KB del PDF (suficiente para el catálogo)
            chunk = content[:102400]

            if b'/JS ' in chunk or b'/JavaScript' in chunk:
                result['has_javascript'] = True
                result['suspicious_elements'].append(
                    'JavaScript embebido — los PDFs legítimos rara vez usan JS'
                )

            if b'/OpenAction' in chunk or b'/AA ' in chunk:
                result['has_auto_action'] = True
                result['suspicious_elements'].append(
                    'Acción automática al abrir (OpenAction/AA) — puede ejecutar código sin interacción'
                )

            if b'/EmbeddedFile' in chunk:
                result['has_embedded_file'] = True
                result['suspicious_elements'].append(
                    'Archivo embebido dentro del PDF'
                )

            if b'/Launch' in chunk:
                result['suspicious_elements'].append(
                    'Acción /Launch detectada — puede ejecutar programas del sistema'
                )

            if b'/RichMedia' in chunk:
                result['suspicious_elements'].append(
                    '/RichMedia detectado — puede ejecutar Flash o contenido activo'
                )

            # Extraer URLs del PDF
            urls = re.findall(rb'/URI\s*\(([^)]+)\)', chunk)
            if urls:
                result['pdf_urls'] = [
                    u.decode('utf-8', errors='ignore') for u in urls[:10]
                ]

        except Exception:
            pass
        return result

    # ── ANÁLISIS DE ZIP ────────────────────────────────────────────────────

    @staticmethod
    def _analyze_zip(content: bytes, parent_filename: str) -> List[Dict]:
        files_info = []
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                for info in zf.infolist():
                    name = info.filename
                    ext = name.rsplit('.', 1)[-1].lower() if '.' in name else ''
                    is_dangerous = ext in EmailParser.DANGEROUS_EXT or len(name.split('.')) > 2

                    file_info = {
                        'filename': name,
                        'size': info.file_size,
                        'compressed_size': info.compress_size,
                        'extension': ext,
                        'is_suspicious': is_dangerous,
                    }

                    try:
                        file_data = zf.read(info.filename)
                        file_info['hash'] = hashlib.sha256(file_data).hexdigest()

                        # Magic bytes dentro del ZIP
                        if len(file_data) >= 2 and file_data[:2] == b'MZ':
                            file_info['is_suspicious'] = True
                            file_info['detected_as'] = 'Ejecutable PE dentro del ZIP'
                        elif len(file_data) >= 4 and file_data[:4] == b'PK\x03\x04':
                            if ext not in ('zip', 'docx', 'xlsx', 'pptx', 'jar'):
                                file_info['detected_as'] = 'ZIP anidado'
                    except Exception:
                        file_info['hash'] = None

                    files_info.append(file_info)

        except zipfile.BadZipFile:
            files_info.append({
                'filename': parent_filename,
                'error': 'ZIP corrupto o inválido',
                'is_suspicious': True,
            })
        except Exception as e:
            files_info.append({
                'filename': parent_filename,
                'error': f'Error al leer ZIP: {str(e)}',
                'is_suspicious': False,
            })

        return files_info

    # ── ANÁLISIS DE HEADERS ────────────────────────────────────────────────

    @staticmethod
    def extract_header_info(headers: Dict, sender: str) -> Dict:
        """
        Extrae y analiza anomalías en headers de email:
        Reply-To, Return-Path, X-Mailer, X-Originating-IP.
        """
        result = {
            'reply_to': None,
            'return_path': None,
            'x_mailer': None,
            'x_originating_ip': None,
            'reply_to_mismatch': False,
            'return_path_mismatch': False,
            'x_mailer_suspicious': False,
            'findings': [],
        }

        # Normalizar headers (case-insensitive)
        h = {k.lower(): str(v) for k, v in headers.items()}

        sender_domain = ''
        if sender and '@' in sender:
            m = re.search(r'@([\w.\-]+)', sender)
            if m:
                sender_domain = m.group(1).lower()

        # ── Reply-To ──
        reply_to = h.get('reply-to', '')
        if reply_to:
            result['reply_to'] = reply_to
            reply_domain = ''
            m = re.search(r'@([\w.\-]+)', reply_to)
            if m:
                reply_domain = m.group(1).lower()

            if sender_domain and reply_domain and reply_domain != sender_domain:
                result['reply_to_mismatch'] = True
                result['findings'].append(
                    f"Reply-To ({reply_domain}) no coincide con From ({sender_domain}) "
                    f"— las respuestas irán a un dominio diferente"
                )

        # ── Return-Path ──
        return_path = h.get('return-path', '')
        if return_path:
            result['return_path'] = return_path
            rp_domain = ''
            m = re.search(r'@([\w.\-]+)', return_path)
            if m:
                rp_domain = m.group(1).lower()

            if sender_domain and rp_domain and rp_domain != sender_domain:
                result['return_path_mismatch'] = True
                result['findings'].append(
                    f"Return-Path ({rp_domain}) no coincide con From ({sender_domain})"
                )

        # ── X-Mailer ──
        x_mailer = h.get('x-mailer', '') or h.get('user-agent', '')
        if x_mailer:
            result['x_mailer'] = x_mailer
            xm_lower = x_mailer.lower()
            suspicious_mailers = [
                ('phpmailer', 'PHPMailer — frecuentemente usado en campañas de spam masivo'),
                ('sendgrid', 'SendGrid — servicio de email masivo'),
                ('mailchimp', 'Mailchimp — plataforma de email marketing'),
                ('massmailer', 'MassMailer — software de envío masivo'),
                ('bulk', 'Software de envío masivo detectado'),
                ('blast', 'Software de email blast detectado'),
            ]
            for keyword, desc in suspicious_mailers:
                if keyword in xm_lower:
                    result['x_mailer_suspicious'] = True
                    result['findings'].append(f"X-Mailer: {desc}")
                    break

        # ── X-Originating-IP ──
        orig_ip = h.get('x-originating-ip', '') or h.get('x-sender-ip', '')
        if orig_ip:
            clean_ip = re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', orig_ip)
            if clean_ip:
                result['x_originating_ip'] = clean_ip.group(0)

        # ── X-PHP-Originating-Script (mass mailing via PHP) ──
        php_script = h.get('x-php-originating-script', '') or h.get('x-php-script', '')
        if php_script:
            result['x_mailer_suspicious'] = True
            result['findings'].append(
                f"X-PHP-Originating-Script detectado — email generado por script PHP "
                f"(indicador de envío masivo o campaña de spam/phishing)"
            )

        # ── X-Loop (indicador de listas de correo automatizadas) ──
        x_loop = h.get('x-loop', '')
        if x_loop and x_loop.strip():
            result['findings'].append(
                f"X-Loop header presente ({x_loop.strip()}) — email procesado por sistema de envío automatizado"
            )

        # ── Received chain inconsistency ──
        received_headers = [str(v) for k, v in headers.items() if k.lower() == 'received']
        if len(received_headers) > 5:
            result['findings'].append(
                f"Cadena de servidores inusualmente larga ({len(received_headers)} saltos) "
                f"— puede indicar relay por servidores comprometidos"
            )

        # ── From vs Envelope-From mismatch ──
        envelope_from = h.get('envelope-from', '') or h.get('x-envelope-from', '')
        if envelope_from and sender_domain:
            m = re.search(r'@([\w.\-]+)', envelope_from)
            if m and m.group(1).lower() != sender_domain:
                result['findings'].append(
                    f"Envelope-From ({m.group(1)}) no coincide con From ({sender_domain})"
                )

        return result

    # ── FIRMA ──────────────────────────────────────────────────────────────

    @staticmethod
    def extract_signature(body_text: str) -> str:
        if not body_text:
            return ''

        lines = body_text.splitlines()

        sig_separators = [
            r'^--\s*$',
            r'^_{3,}\s*$',
            r'^-{3,}\s*$',
            r'^\*{3,}\s*$',
            r'^={3,}\s*$',
        ]
        sig_starters = [
            'best regards', 'regards', 'kind regards', 'sincerely', 'thanks',
            'thank you', 'best', 'cheers', 'atentamente', 'saludos', 'cordialmente',
            'gracias', 'un saludo', 'saludos cordiales', 'with best regards',
            'yours sincerely', 'yours faithfully', 'warm regards',
        ]

        for i, line in enumerate(lines):
            for pattern in sig_separators:
                if re.match(pattern, line.strip()):
                    sig = '\n'.join(lines[i + 1:]).strip()
                    if sig:
                        return sig[:500]

        tail_lines = lines[-15:] if len(lines) > 15 else lines
        for i, line in enumerate(tail_lines):
            line_lower = line.strip().lower()
            for starter in sig_starters:
                if line_lower.startswith(starter):
                    sig = '\n'.join(tail_lines[i:]).strip()
                    if sig and len(sig) > 5:
                        return sig[:500]

        return ''

    # ── IPs, URLs, DOMINIOS ────────────────────────────────────────────────

    @staticmethod
    def extract_ips(headers: Dict) -> Tuple[List[str], List[str]]:
        received_values = []
        for key, val in headers.items():
            if key.lower() == 'received':
                received_values.append(str(val))

        received = ' '.join(received_values) or str(headers.get('Received', ''))
        all_ips = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', received)
        public_ips = [ip for ip in all_ips if not EmailParser._is_private(ip)]
        seen = set()
        unique_ips = []
        for ip in public_ips:
            if ip not in seen:
                seen.add(ip)
                unique_ips.append(ip)
        return unique_ips[:5], []

    @staticmethod
    def _is_private(ip: str) -> bool:
        try:
            p = ip.split('.')
            f, s = int(p[0]), int(p[1])
            return f in [10, 127] or (f == 172 and 16 <= s <= 31) or (f == 192 and s == 168)
        except Exception:
            return True

    # Dominios de namespaces XML / estándares que nunca son URLs navegables
    _XML_NAMESPACE_HOSTS = frozenset({
        'schemas.microsoft.com',
        'schemas.openxmlformats.org',
        'www.w3.org',
        'purl.org',
        'ns.adobe.com',
        'schemas.android.com',
        'a9.com',
        'www.w3.org',
        'dublincore.org',
    })

    @staticmethod
    def extract_urls(text: str) -> List[str]:
        if not text:
            return []
        urls = re.findall(r'https?://[^\s<>"{}|\\^`\[\]\']+', text)
        seen = set()
        unique = []
        for u in urls:
            u_clean = u.rstrip('.,;:)')
            # Descartar URIs de namespaces XML que no son URLs navegables reales
            try:
                host = u_clean.split('//', 1)[1].split('/')[0].split('?')[0].lower()
                if host in EmailParser._XML_NAMESPACE_HOSTS:
                    continue
            except Exception:
                pass
            if u_clean not in seen:
                seen.add(u_clean)
                unique.append(u_clean)
        return unique

    @staticmethod
    def extract_domains(urls: List[str]) -> List[str]:
        domains = []
        seen = set()
        for url in urls:
            m = re.search(r'https?://([^/?#\s]+)', url)
            if m:
                d = m.group(1).lower()
                if d not in seen:
                    seen.add(d)
                    domains.append(d)
        return domains

    @staticmethod
    def check_auth(headers: Dict, auth_type: str) -> str:
        ar = ''
        for key, val in headers.items():
            if key.lower() in ('authentication-results', 'arc-authentication-results'):
                ar += str(val).lower() + ' '

        if not ar:
            ar = str(headers.get('Authentication-Results', '')).lower()

        if f'{auth_type}=pass' in ar:
            return 'pass'
        if f'{auth_type}=fail' in ar:
            return 'fail'
        return 'none'
