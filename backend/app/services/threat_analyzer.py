import re
from typing import Dict, List, Tuple, Any, Optional
from app.models.email import ThreatType


class ThreatSubtype:
    PHISHING_GENERICO        = "Phishing genérico"
    SPEAR_PHISHING           = "Spear phishing"
    FACTURAS_FALSAS          = "Facturas o confirmaciones falsas"
    ACTUALIZACION_CUENTA     = "Actualización de cuenta"
    SPOOFING_REMITENTE       = "Spoofing de remitente"
    BEC                      = "BEC (Compromiso de email empresarial)"
    ESTAFA_NIGERIANA         = "Estafa nigeriana o de herencia"
    ESTAFA_COMUN             = "Estafa común (premio / lotería)"
    MALWARE_ADJUNTO          = "Malware por adjunto"
    MALWARE_ENLACE           = "Malware por enlace"
    RANSOMWARE               = "Ransomware"
    SPAM_PUBLICITARIO        = "Spam publicitario"
    LIMPIO                   = "Email legítimo"
    DESCONOCIDO              = "No clasificado"


class ThreatAnalyzer:
    # Solo frases directivas que un atacante usa para presionar al destinatario.
    # Excluidos: 'suspicious', 'security alert', 'unauthorized', 'credential',
    # 'expires/expired', 'security notice', 'authenticate' — son vocabulario
    # informativo habitual en boletines de seguridad, NO indicadores de ataque.
    PHISHING_KW = [
        # English
        'verify account', 'confirm identity', 'update payment',
        'urgent action', 'reset password', 'unusual activity',
        'prize', 'winner', 'congratulations', 'claim your',
        'act now', 'limited time', 'dear customer',
        'verify your', 'account locked', 'payment failed',
        'click here', 'update now', 'confirm now',
        'action required', 'immediate action', 'account suspension',
        'billing problem', 'validate', 'reactivate', 'immediate payment',
        'overdue', 'final notice', 'last chance',
        # Portuguese phishing
        'clique aqui', 'clique no link', 'clique no botão', 'acesse agora',
        'acesse sua conta', 'atualizar agora', 'confirme agora', 'verifique agora',
        'conta bloqueada', 'senha expirada', 'acesso negado', 'ação necessária',
        'ação imediata', 'suspensão de conta', 'dados desatualizados',
        'seu pedido', 'confirme seu', 'verifique seu', 'atualize seus dados',
        # Spanish phishing
        'haga clic', 'clic aquí', 'acceder ahora', 'verifique ahora',
        'cuenta bloqueada', 'acceso denegado', 'acción requerida',
        'actualizar ahora', 'confirmar ahora', 'sus datos', 'actualice sus datos',
        'suspensión de cuenta', 'datos desactualizados',
    ]

    # Indicadores de contexto informativo / boletín de seguridad.
    # Si el correo los contiene, no es un ataque sino un reporte de amenazas.
    _NEWSLETTER_KW = frozenset([
        'boletín', 'boletin', 'newsletter', 'informe de seguridad',
        'reporte de seguridad', 'security report', 'security brief',
        'threat intelligence', 'threat intel', 'security digest',
        'security bulletin', 'security advisory', 'cyber brief',
        'cybersecurity news', 'ciberseguridad', 'noticias de seguridad',
        'vulnerabilidades reportadas', 'parche disponible', 'aviso de seguridad',
        'alerta de seguridad', 'intel de amenazas', 'resumen semanal',
        'resumen mensual', 'edición', 'edicion',
    ])

    RANSOMWARE_KW = [
        'ransom', 'bitcoin', 'btc', 'decrypt', 'encrypted', 'files locked', 'pay now',
        'countdown', 'time limit', 'permanent loss', 'restore access', 'crypto',
        'wallet address', 'payment required', 'unlock files', 'do not contact',
        'hours remaining', 'days remaining', 'deadline', 'irreversible',
    ]

    MALWARE_EXT = ['exe', 'dll', 'scr', 'bat', 'cmd', 'pif', 'vbs', 'js', 'jar', 'msi', 'ps1', 'hta', 'reg', 'lnk']

    SPAM_KW = [
        'buy now', 'call now', 'order now', 'weight loss', 'casino', 'lottery', 'free money',
        'guaranteed', 'no obligation', 'risk free', 'incredible deal', 'unsubscribe',
        'click to unsubscribe', 'opt out', 'promotional', 'special offer', 'limited offer',
        'discount', 'coupon', 'earn money', 'work from home',
    ]

    # Palabras/términos sensibles que, al aparecer en el cuerpo, indican posible
    # solicitud de datos confidenciales. Se detectan de forma individual (word-boundary)
    # y generan alertas visuales en la pestaña CUERPO aunque no sumen al score de phishing.
    SENSITIVE_DATA_KW = [
        # Credenciales
        'password', 'contraseña', 'clave', 'pin', 'passcode',
        # Datos de identidad
        'dni', 'rut', 'curp', 'nss', 'ssn', 'número de seguridad social',
        'social security', 'passport number', 'número de pasaporte',
        # Datos bancarios
        'número de cuenta', 'account number', 'iban', 'routing number',
        'tarjeta de crédito', 'tarjeta de débito', 'credit card', 'debit card',
        'número de tarjeta', 'card number', 'cvv', 'cvc', 'ccv',
        'fecha de vencimiento', 'expiry date', 'expiration date',
        'datos bancarios', 'bank account', 'información bancaria',
        # Acceso a sistemas
        'usuario', 'username', 'user id', 'código de acceso', 'access code',
        'token', 'otp', 'código de verificación', 'verification code',
        'código de seguridad', 'security code', 'clave dinámica',
        # Datos personales genéricos
        'datos personales', 'información personal', 'personal information',
        'fecha de nacimiento', 'date of birth', 'dirección', 'domicilio',
    ]

    BRANDS = [
        'paypal', 'amazon', 'microsoft', 'apple', 'google', 'facebook', 'banco', 'netflix',
        'spotify', 'ebay', 'instagram', 'twitter', 'linkedin', 'dropbox', 'adobe', 'office',
        'outlook', 'gmail', 'yahoo', 'bank', 'visa', 'mastercard', 'dhl', 'fedex', 'ups',
        'steam', 'epic games', 'coinbase', 'binance',
    ]

    # Dominios de marcas conocidas para typosquatting
    BRAND_DOMAINS = [
        'paypal', 'amazon', 'microsoft', 'apple', 'google', 'facebook', 'netflix',
        'spotify', 'ebay', 'instagram', 'twitter', 'linkedin', 'dropbox', 'adobe',
        'outlook', 'gmail', 'yahoo', 'bankofamerica', 'wellsfargo', 'chase', 'citibank',
        'steam', 'coinbase', 'binance', 'office365', 'onedrive', 'sharepoint', 'zoom',
        'docusign', 'wetransfer', 'whatsapp', 'telegram',
    ]

    FREE_EMAIL_PROVIDERS = [
        'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'protonmail.com',
        'temp-mail.org', 'guerrillamail.com', 'mailinator.com', 'yopmail.com',
        'throwam.com', 'sharklasers.com',
    ]

    SUSPICIOUS_TLDS = [
        '.xyz', '.top', '.click', '.gq', '.ml', '.cf', '.tk', '.pw', '.cc',
        '.su', '.icu', '.online', '.site', '.work', '.loan', '.date', '.win',
    ]

    # ── TYPOSQUATTING ──────────────────────────────────────────────────────

    @staticmethod
    def _levenshtein(s1: str, s2: str) -> int:
        if len(s1) < len(s2):
            return ThreatAnalyzer._levenshtein(s2, s1)
        if len(s2) == 0:
            return len(s1)
        prev = list(range(len(s2) + 1))
        for i, c1 in enumerate(s1):
            curr = [i + 1]
            for j, c2 in enumerate(s2):
                curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (c1 != c2)))
            prev = curr
        return prev[len(s2)]

    @staticmethod
    def _check_typosquatting(domain: str) -> Optional[Tuple[str, int]]:
        """Retorna (brand, distancia) si el dominio es typosquatting, None si no."""
        parts = domain.split('.')
        if len(parts) < 2:
            return None
        domain_base = parts[0].lower()
        if len(domain_base) < 4:
            return None

        for brand in ThreatAnalyzer.BRAND_DOMAINS:
            if domain_base == brand:
                return None  # Match exacto, no es typosquatting
            dist = ThreatAnalyzer._levenshtein(domain_base, brand)
            # Distancia 1-2 en dominios de >= 5 chars
            if 1 <= dist <= 2 and len(domain_base) >= 5:
                return (brand, dist)

        # Detectar subdomain trick: paypal.com.evil.xyz
        full_domain = domain.lower()
        for brand in ThreatAnalyzer.BRAND_DOMAINS:
            if f'{brand}.com.' in full_domain or f'{brand}.net.' in full_domain:
                # El dominio real no es la marca
                real_domain = '.'.join(parts[-2:])
                brand_domain = f'{brand}.com'
                if real_domain != brand_domain:
                    return (brand, 0)  # distancia 0 = subdomain trick

        return None

    @staticmethod
    def _analyze_urls_typosquatting(urls: List[str], domains: List[str]) -> List[str]:
        """Detecta typosquatting en URLs y dominios. Retorna lista de hallazgos."""
        findings = []
        seen = set()
        for domain in domains:
            clean_domain = domain.split(':')[0]  # quitar puerto si hay
            result = ThreatAnalyzer._check_typosquatting(clean_domain)
            if result and clean_domain not in seen:
                seen.add(clean_domain)
                brand, dist = result
                if dist == 0:
                    findings.append(
                        f"Subdomain trick: '{clean_domain}' simula ser '{brand}.com'"
                    )
                else:
                    findings.append(
                        f"Posible typosquatting: '{clean_domain}' similar a '{brand}' (diferencia: {dist} caracter{'es' if dist > 1 else ''})"
                    )
        return findings

    # ── ANÁLISIS DE ANOMALÍAS DE HEADERS ──────────────────────────────────

    @staticmethod
    def _score_header_anomalies(header_analysis: Dict) -> Tuple[int, List[str]]:
        """Puntua las anomalías de headers y retorna (score, findings)."""
        score = 0
        findings = []

        if not header_analysis:
            return 0, []

        if header_analysis.get('reply_to_mismatch'):
            score += 20
            findings.extend([f for f in header_analysis.get('findings', []) if 'Reply-To' in f])

        if header_analysis.get('return_path_mismatch'):
            score += 15
            findings.extend([f for f in header_analysis.get('findings', []) if 'Return-Path' in f])

        if header_analysis.get('x_mailer_suspicious'):
            score += 10
            findings.extend([f for f in header_analysis.get('findings', []) if 'X-Mailer' in f])

        # Cadena de saltos inusual
        for f in header_analysis.get('findings', []):
            if 'saltos' in f or 'relay' in f:
                score += 8
                findings.append(f)

        # Envelope-From mismatch
        for f in header_analysis.get('findings', []):
            if 'Envelope-From' in f:
                score += 12
                findings.append(f)

        return min(score, 50), findings

    # ── ANÁLISIS PRINCIPAL ─────────────────────────────────────────────────

    @staticmethod
    def analyze(
        subject: str,
        body_text: str,
        body_html: str,
        sender: str,
        urls: List[str],
        domains: List[str],
        attachments: List[Dict],
        ip_rep: Dict,
        spf: str,
        dkim: str,
        dmarc: str,
        signature: str = '',
        header_analysis: Optional[Dict] = None,
        spelling_score: int = 0,
    ) -> Tuple[ThreatType, float, str, Dict[str, Any], str, List[str]]:

        text = f"{subject} {body_text} {body_html}".lower()
        subject_lower = (subject or '').lower()
        body_lower = (body_text or '').lower()

        # Análisis por componente
        subject_analysis = ThreatAnalyzer._analyze_subject(subject_lower)
        sender_analysis = ThreatAnalyzer._analyze_sender(sender or '', text)
        signature_analysis = ThreatAnalyzer._analyze_signature(body_text or '', signature)
        body_analysis = ThreatAnalyzer._analyze_body(body_lower)

        # Typosquatting en URLs
        typo_findings = ThreatAnalyzer._analyze_urls_typosquatting(urls, domains)

        # Anomalías de headers
        header_score, header_findings = ThreatAnalyzer._score_header_anomalies(header_analysis or {})

        ph = ThreatAnalyzer._phishing(text, subject_lower, sender or '', urls, spf, dkim, dmarc)
        ph += subject_analysis['score']
        ph += sender_analysis['score']
        ph += signature_analysis['score']
        ph += header_score

        # Typosquatting suma al score de phishing
        ph += len(typo_findings) * 15

        # Ortografía: errores frecuentes son señal de phishing/spam
        if spelling_score > 0:
            ph += int(spelling_score * 0.5)   # hasta +15 pts en phishing
            # (se suma también al spam abajo)

        ml = ThreatAnalyzer._malware(attachments, urls)
        sp = ThreatAnalyzer._spam(subject_lower, text)

        # Ortografía contribuye al spam también
        if spelling_score > 0:
            sp += int(spelling_score * 0.4)   # hasta +12 pts en spam
        rw = ThreatAnalyzer._ransomware(text, subject_lower, attachments)

        # Capturar qué keywords de ransomware dispararon el score
        rw_kw_hits = [kw for kw in ThreatAnalyzer.RANSOMWARE_KW if kw in text]

        # Capturar qué keywords de spam dispararon el score
        spam_kw_hits = [kw for kw in ThreatAnalyzer.SPAM_KW if kw in text]

        ml += rw

        if ip_rep and ip_rep.get('is_malicious'):
            ph += 25
            ml += 15

        # IPs conocidas en OTX
        if ip_rep and ip_rep.get('otx', {}).get('is_known_threat'):
            ph += 20
            ml += 10

        if ml >= 40:
            ph = max(ph, 35)

        # ── Descuento global por contexto newsletter / boletín ─────────────
        # Un boletín de seguridad DISCUTE amenazas en tercera persona: menciona
        # ransomware, bitcoin, malware como contenido informativo.  Sin descuento
        # en ml/rw estos temas disparan scores altísimos que no corresponden a la
        # realidad.  Se aplica el mismo descuento a los tres scores.
        is_newsletter = ThreatAnalyzer._is_newsletter_context(text, sender or '')
        if is_newsletter:
            ph = int(ph * 0.35)   # descuento del 65 %
            ml = int(ml * 0.40)   # boletín discute malware, no lo contiene
            rw = int(rw * 0.30)   # keywords ransomware son informativas en boletines

        ph = min(ph, 100)
        ml = min(ml, 100)
        sp = min(sp, 100)
        rw = min(rw, 100)

        scores = {'phishing': ph, 'malware': ml, 'spam': sp, 'ransomware': rw}
        top = max(scores, key=scores.get)
        top_score = scores[top]

        detailed_indicators = {
            'phishing': ph,
            'malware': ml,
            'spam': sp,
            'ransomware': rw,
            'subject_analysis': subject_analysis,
            'sender_analysis': sender_analysis,
            'signature_analysis': signature_analysis,
            'body_analysis': body_analysis,
            'header_findings': header_findings,
            'typosquatting_findings': typo_findings,
            'is_newsletter': is_newsletter,
            'ransomware_findings': rw_kw_hits,
            'spam_findings': spam_kw_hits,
        }

        # ── Construir veredicto explicativo ───────────────────────────────
        def _build_verdict(threat_type: 'ThreatType', score: float) -> str:
            label = {
                'CLEAN': 'Correo legítimo',
                'PHISHING': 'Posible phishing',
                'MALWARE': 'Posible malware/ransomware',
                'SPAM': 'Correo no deseado',
                'MARKETING': 'Marketing/publicidad',
                'UNKNOWN': 'Clasificación incierta',
            }.get(threat_type.value, threat_type.value)

            parts = []

            # Indicar contexto newsletter si aplica
            if is_newsletter:
                parts.append('Detectado como boletín/newsletter informativo de seguridad')

            # Factores del remitente (solo los relevantes)
            for f in sender_analysis.get('findings', [])[:2]:
                parts.append(f)

            # Factores del asunto (solo los relevantes, excluyendo caps en newsletters)
            for f in subject_analysis.get('findings', []):
                if is_newsletter and 'mayúsculas' in f.lower():
                    continue  # no reportar caps en newsletter (es branding)
                parts.append(f)
                if len(parts) >= 4:
                    break

            # Anomalías de headers
            for f in (header_findings or [])[:2]:
                parts.append(f)

            # Autenticación
            auth_issues = []
            if spf == 'fail':   auth_issues.append('SPF')
            if dkim == 'fail':  auth_issues.append('DKIM')
            if dmarc == 'fail': auth_issues.append('DMARC')
            if spf == 'none' and dkim == 'none':
                auth_issues.append('sin registros SPF/DKIM')
            if auth_issues and threat_type.value not in ('CLEAN',):
                parts.append('Autenticación: ' + ', '.join(auth_issues))

            # Typosquatting
            if typo_findings:
                parts.append(f'Dominio sospechoso: {typo_findings[0]}')

            # Adjuntos peligrosos
            for att in attachments:
                ext = (att.get('extension') or '').lower().lstrip('.')
                if ext in ('exe', 'scr', 'bat', 'msi', 'ps1', 'vbs', 'hta', 'dll'):
                    parts.append(f'Adjunto peligroso: {att.get("filename", ext)}')
                    break

            # Keywords de ransomware/malware que contribuyeron al score
            if threat_type.value == 'MALWARE' and rw_kw_hits:
                kw_str = ', '.join(rw_kw_hits[:4])
                if is_newsletter:
                    parts.append(f'Términos informativos de ransomware en boletín: {kw_str}')
                else:
                    parts.append(f'Palabras clave de ransomware: {kw_str}')

            # Score breakdown para todos los tipos
            score_parts = []
            if ph > 5:
                score_parts.append(f'phishing {ph}')
            if ml > 5:
                score_parts.append(f'malware {ml}')
            if sp > 5:
                score_parts.append(f'spam {sp}')
            if score_parts:
                parts.append(f'Scores internos: {", ".join(score_parts)}')

            if not parts:
                return f'{label}. Score: {score:.0f}/100. Sin indicadores específicos detectados.'
            return f'{label}. Score: {score:.0f}/100. {"; ".join(parts[:6])}.'

        # Determinar tipo de amenaza
        # Umbral CLEAN en 25: un email legítimo con auth=none/none/none ya suma ~8 pts,
        # más una firma breve suma ~4. Total ~12 → CLEAN sin necesidad de indicadores reales.
        # Subir a 25 da margen para emails normales sin SPF/DKIM que tampoco son amenazas.
        if top_score < 25:
            subtype = ThreatSubtype.LIMPIO
            recs = ThreatAnalyzer._generate_recommendations(
                ThreatType.CLEAN, subtype, detailed_indicators, spf, dkim, dmarc,
                len(attachments) > 0, urls, ip_rep, header_analysis or {}
            )
            verdict = _build_verdict(ThreatType.CLEAN, top_score)
            return ThreatType.CLEAN, top_score, verdict, detailed_indicators, subtype, recs

        elif rw >= 40 or ml >= 60:
            subtype = ThreatAnalyzer._classify_subtype(
                ThreatType.MALWARE, text, subject_lower, sender,
                attachments, urls, sender_analysis, rw
            )
            recs = ThreatAnalyzer._generate_recommendations(
                ThreatType.MALWARE, subtype, detailed_indicators, spf, dkim, dmarc,
                len(attachments) > 0, urls, ip_rep, header_analysis or {}
            )
            verdict = _build_verdict(ThreatType.MALWARE, max(ml, rw))
            return ThreatType.MALWARE, max(ml, rw), verdict, detailed_indicators, subtype, recs

        elif top == 'phishing' and ph >= 45:
            subtype = ThreatAnalyzer._classify_subtype(
                ThreatType.PHISHING, text, subject_lower, sender,
                attachments, urls, sender_analysis, rw
            )
            recs = ThreatAnalyzer._generate_recommendations(
                ThreatType.PHISHING, subtype, detailed_indicators, spf, dkim, dmarc,
                len(attachments) > 0, urls, ip_rep, header_analysis or {}
            )
            verdict = _build_verdict(ThreatType.PHISHING, ph)
            return ThreatType.PHISHING, ph, verdict, detailed_indicators, subtype, recs

        elif top_score >= 40:
            subtype = ThreatAnalyzer._classify_subtype(
                ThreatType.SPAM, text, subject_lower, sender,
                attachments, urls, sender_analysis, rw
            )
            recs = ThreatAnalyzer._generate_recommendations(
                ThreatType.SPAM, subtype, detailed_indicators, spf, dkim, dmarc,
                len(attachments) > 0, urls, ip_rep, header_analysis or {}
            )
            verdict = _build_verdict(ThreatType.SPAM, top_score)
            return ThreatType.SPAM, top_score, verdict, detailed_indicators, subtype, recs

        else:
            subtype = ThreatSubtype.SPAM_PUBLICITARIO
            recs = ThreatAnalyzer._generate_recommendations(
                ThreatType.MARKETING, subtype, detailed_indicators, spf, dkim, dmarc,
                len(attachments) > 0, urls, ip_rep, header_analysis or {}
            )
            verdict = _build_verdict(ThreatType.MARKETING, top_score)
            return ThreatType.MARKETING, top_score, verdict, detailed_indicators, subtype, recs

    # ── RECOMENDACIONES ────────────────────────────────────────────────────

    @staticmethod
    def _generate_recommendations(
        threat_type: ThreatType,
        subtype: str,
        indicators: Dict,
        spf: str,
        dkim: str,
        dmarc: str,
        has_attachments: bool,
        urls: List[str],
        ip_rep: Optional[Dict],
        header_analysis: Dict,
    ) -> List[str]:
        recs = []

        if threat_type == ThreatType.MALWARE:
            recs.append("NO abrir ni ejecutar ningún archivo adjunto del correo")
            recs.append("Eliminar el correo sin interactuar con él y vaciarlo de la papelera")
            recs.append("Reportar el correo al equipo de seguridad con el archivo en cuarentena")
            if subtype == ThreatSubtype.RANSOMWARE:
                recs.append("ALERTA CRÍTICA: posible campaña de ransomware — notificar al equipo de IT inmediatamente")
                recs.append("Verificar si otros usuarios recibieron correos similares del mismo remitente")
                recs.append("No conectar unidades externas al equipo que recibió el correo")
            recs.append("Ejecutar análisis antivirus completo en el equipo receptor")

        elif threat_type == ThreatType.PHISHING:
            recs.append("NO hacer clic en ningún enlace del correo")
            recs.append("NO ingresar credenciales en ninguna página vinculada desde este correo")
            recs.append("Verificar la solicitud por un canal alternativo (teléfono, portal oficial)")

            if subtype == ThreatSubtype.BEC:
                recs.append("ALERTA: posible BEC — NO procesar ninguna transferencia bancaria solicitada por email")
                recs.append("Confirmar la solicitud directamente con la persona por teléfono antes de actuar")
                recs.append("Notificar al área financiera y a la dirección de la empresa")

            elif subtype == ThreatSubtype.SPOOFING_REMITENTE:
                recs.append("El nombre del remitente puede ser falso — verificar el dominio real del email")
                recs.append("Comprobar si el dominio real corresponde a la organización que dice ser")

            elif subtype == ThreatSubtype.FACTURAS_FALSAS:
                recs.append("Verificar la factura con el proveedor real por teléfono antes de pagar")
                recs.append("Comparar los datos bancarios con registros anteriores del proveedor")

            elif subtype == ThreatSubtype.ACTUALIZACION_CUENTA:
                recs.append("Acceder a la cuenta directamente desde el sitio web oficial (no desde el enlace del correo)")
                recs.append("Si la cuenta requiere atención, contactar al soporte oficial por los canales habituales")

            if spf == 'fail' or dkim == 'fail':
                recs.append("El correo NO pasó validación SPF/DKIM — el origen declarado no es legítimo")

            if header_analysis.get('reply_to_mismatch'):
                recs.append("NO responder este correo — el Reply-To apunta a un dominio diferente al remitente")

        elif threat_type == ThreatType.SPAM:
            recs.append("Marcar como spam y eliminar el correo")
            recs.append("No responder ni hacer clic en enlaces de desubscripción en correos no solicitados")
            if subtype == ThreatSubtype.ESTAFA_NIGERIANA:
                recs.append("ESTAFA CLÁSICA: no enviar dinero ni datos personales bajo ningún concepto")
            elif subtype == ThreatSubtype.ESTAFA_COMUN:
                recs.append("No hay ningún premio real — es una estafa para obtener datos o dinero")

        elif threat_type == ThreatType.CLEAN:
            recs.append("El correo no presenta indicadores de amenaza significativos")
            if has_attachments:
                recs.append("Verificar que los adjuntos son esperados antes de abrirlos")

        # Recomendaciones comunes por hallazgos específicos
        if has_attachments and threat_type != ThreatType.CLEAN:
            recs.append("Escanear los adjuntos con antivirus antes de abrir en caso de duda")

        if urls and threat_type in (ThreatType.PHISHING, ThreatType.MALWARE):
            recs.append("Verificar los enlaces en un servicio sandbox (ej: URLScan.io) antes de visitar")

        typo = indicators.get('typosquatting_findings', [])
        if typo:
            recs.append("Se detectaron dominios falsos similares a marcas conocidas — no visitar los enlaces")

        if ip_rep and ip_rep.get('is_malicious'):
            recs.append("La IP origen está marcada como maliciosa — bloquear en el firewall corporativo")

        if ip_rep and ip_rep.get('otx', {}).get('is_known_threat'):
            otx_threats = ip_rep.get('otx', {}).get('threat_names', [])
            if otx_threats:
                recs.append(f"IP asociada a amenazas conocidas en OTX: {', '.join(otx_threats[:2])}")

        return recs

    # ── CLASIFICACIÓN DE SUBTIPO ───────────────────────────────────────────

    @staticmethod
    def _classify_subtype(
        threat_type: ThreatType,
        text: str,
        subject: str,
        sender: str,
        attachments: List[Dict],
        urls: List[str],
        sender_analysis: Dict,
        ransomware_score: int,
    ) -> str:
        if threat_type == ThreatType.MALWARE:
            if ransomware_score >= 40:
                return ThreatSubtype.RANSOMWARE

            dangerous_ext = ['exe', 'dll', 'scr', 'bat', 'cmd', 'vbs', 'js', 'ps1', 'hta']
            for att in attachments:
                if att.get('extension', '').lower() in dangerous_ext:
                    return ThreatSubtype.MALWARE_ADJUNTO
                vt = att.get('virustotal', {})
                if vt.get('is_malicious'):
                    return ThreatSubtype.MALWARE_ADJUNTO
                forensics = att.get('forensics', {})
                if forensics.get('macros', {}).get('has_macros'):
                    return ThreatSubtype.MALWARE_ADJUNTO
                for zf in att.get('zip_contents', []):
                    if zf.get('extension', '').lower() in dangerous_ext:
                        return ThreatSubtype.MALWARE_ADJUNTO

            for url in urls:
                if any(url.lower().endswith(e) for e in ['.exe', '.scr', '.bat', '.msi', '.ps1', '.zip']):
                    return ThreatSubtype.MALWARE_ENLACE

            return ThreatSubtype.MALWARE_ADJUNTO

        if threat_type == ThreatType.SPAM:
            nigerian_kw = [
                'inheritance', 'deceased', 'next of kin', 'beneficiary', 'transfer funds',
                'million dollars', 'million usd', 'million euros', 'foreign fund',
                'prince', 'diplomat', 'barrister', 'attorney', 'nigeria', 'ghana',
            ]
            if sum(1 for kw in nigerian_kw if kw in text) >= 2:
                return ThreatSubtype.ESTAFA_NIGERIANA

            prize_kw = [
                'lottery', 'lotto', 'jackpot', 'prize', 'winner', 'won', 'sweepstakes',
                'claim your prize', 'free iphone', 'free gift', 'gift card',
            ]
            if sum(1 for kw in prize_kw if kw in text) >= 2:
                return ThreatSubtype.ESTAFA_COMUN

            return ThreatSubtype.SPAM_PUBLICITARIO

        if threat_type == ThreatType.PHISHING:
            bec_kw = [
                'wire transfer', 'bank transfer', 'wire payment', 'ach transfer',
                'transfer funds', 'urgent payment', 'confidential', 'do not discuss',
                'ceo', 'cfo', 'chief executive', 'chief financial',
                'approve this payment', 'process payment', 'vendor payment',
                'invoice attached', 'new banking details', 'new bank account',
            ]
            if sum(1 for kw in bec_kw if kw in text) >= 2:
                return ThreatSubtype.BEC

            nigerian_ph_kw = [
                'inheritance', 'next of kin', 'deceased', 'million', 'barrister',
                'attorney', 'transfer', 'confidential',
            ]
            if sum(1 for kw in nigerian_ph_kw if kw in text) >= 3:
                return ThreatSubtype.ESTAFA_NIGERIANA

            if sender_analysis.get('is_suspicious') and sender_analysis.get('findings'):
                findings_text = ' '.join(sender_analysis.get('findings', []))
                if 'suplantación de marca' in findings_text.lower() or 'nombre display' in findings_text.lower():
                    return ThreatSubtype.SPOOFING_REMITENTE

            invoice_kw = [
                'invoice', 'factura', 'payment confirmation', 'order confirmation',
                'receipt', 'your order', 'purchase confirmation', 'your payment',
                'transaction complete', 'payment received', 'remittance', 'billing',
                'statement', 'account statement', 'your invoice',
                # Portuguese
                'nota fiscal', 'nf-e', 'nfe', 'boleto', 'fatura', 'comprovante',
                'pedido', 'pagamento', 'cobrança', 'disponivel para consulta',
                # Spanish
                'recibo', 'comprobante', 'orden de pago', 'aviso de cobro',
                'facturación', 'confirmación de pago', 'su pedido',
            ]
            if sum(1 for kw in invoice_kw if kw in text) >= 1:
                return ThreatSubtype.FACTURAS_FALSAS

            account_kw = [
                'verify account', 'verify your', 'confirm account', 'confirm your',
                'account verification', 'update your account', 'account suspended',
                'account locked', 'unusual activity', 'suspicious login',
                'password expired', 'reset password', 'account security',
                'reactivate', 'validate your', 'authenticate',
            ]
            if sum(1 for kw in account_kw if kw in text) >= 2:
                return ThreatSubtype.ACTUALIZACION_CUENTA

            spear_kw = [
                'dear mr', 'dear ms', 'dear dr', 'dear prof',
                'your organization', 'your company', 'your department',
                'your team', 'your account at', 'your subscription',
            ]
            spear_subject = bool(re.search(r'\b[A-Z][a-z]+ [A-Z][a-z]+\b', subject or ''))
            if sum(1 for kw in spear_kw if kw in text) >= 1 or spear_subject:
                generic_kw = ['dear customer', 'dear user', 'dear member']
                if not any(gk in text for gk in generic_kw):
                    return ThreatSubtype.SPEAR_PHISHING

            return ThreatSubtype.PHISHING_GENERICO

        return ThreatSubtype.DESCONOCIDO

    # ── ANÁLISIS DEL ASUNTO ────────────────────────────────────────────────

    @staticmethod
    def _analyze_subject(subject: str) -> Dict[str, Any]:
        findings = []
        score = 0

        if not subject.strip():
            findings.append("Asunto vacío")
            score += 5

        # Solo palabras que son realmente indicadores de phishing/ingeniería social.
        # Excluidas: 'security', 'account', 'update', 'important', 'required', 'expire',
        # 'limited', 'verify', 'confirm' → aparecen en emails transaccionales legítimos.
        alarm_words = [
            'urgent', 'alert', 'warning', 'suspended', 'locked',
            'overdue', 'final notice', 'immediate action', 'action needed',
        ]
        found_alarm = [w for w in alarm_words if w in subject]
        if found_alarm:
            findings.append(f"Palabras de presión: {', '.join(found_alarm)}")
            score += len(found_alarm) * 7

        if subject:
            caps_ratio = sum(1 for c in subject if c.isupper()) / max(len(subject), 1)
            if caps_ratio > 0.5:
                findings.append("Asunto en mayúsculas (técnica de presión)")
                score += 15

        excl_count = subject.count('!')
        if excl_count > 1:
            findings.append(f"{excl_count} signos de exclamación en asunto")
            score += excl_count * 3

        # Re:/Fwd: solos NO son sospechosos — son prefijos normales de respuesta.
        # Solo marcar si aparece junto a otras palabras de alarma (spoofing de hilo).
        if (subject.startswith('re:') or subject.startswith('fw:') or subject.startswith('fwd:')):
            if found_alarm or subject.count('!') > 0:
                findings.append("Prefijo Re:/Fwd: con palabras de alarma (posible spoofing de conversación)")
                score += 8

        money_kw = ['prize', 'winner', 'gift card', 'reward', 'cash', 'earn money', 'bonus']
        found_money = [w for w in money_kw if w in subject]
        if found_money:
            findings.append(f"Promesas de dinero/premios: {', '.join(found_money)}")
            score += len(found_money) * 8

        return {
            'score': min(score, 50),
            'findings': findings,
            'is_suspicious': score >= 15,
        }

    # ── ANÁLISIS DEL REMITENTE ─────────────────────────────────────────────

    @staticmethod
    def _analyze_sender(sender: str, text: str) -> Dict[str, Any]:
        findings = []
        score = 0

        if not sender:
            findings.append("Remitente desconocido")
            score += 10
            return {'score': score, 'findings': findings, 'is_suspicious': True, 'display_name': '', 'email': '', 'domain': ''}

        display_name = ''
        email_addr = ''
        m_full = re.match(r'^"?([^"<>]+)"?\s*<([^>]+)>', sender)
        if m_full:
            display_name = m_full.group(1).strip()
            email_addr = m_full.group(2).strip()
        elif '@' in sender:
            email_addr = sender.strip()
        else:
            display_name = sender.strip()

        domain = email_addr.split('@')[-1].lower() if '@' in email_addr else ''

        if display_name:
            display_lower = display_name.lower()
            for brand in ThreatAnalyzer.BRANDS:
                if brand in display_lower and brand not in domain:
                    findings.append(f"Suplantación de marca: '{display_name}' pero dominio es '{domain}'")
                    score += 30
                    break

        if display_name:
            dl = display_name.lower()
            if 'paypal' in dl or 'microsoft' in dl or 'apple' in dl:
                if not any(b in domain for b in ['paypal', 'microsoft', 'apple']):
                    findings.append("Nombre display de marca conocida con dominio diferente")
                    score += 25

        for tld in ThreatAnalyzer.SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                findings.append(f"TLD sospechoso: '{tld}'")
                score += 20
                break

        if re.search(r'\d{3,}', domain.split('.')[0] if domain else ''):
            findings.append("Dominio con secuencia de números")
            score += 12

        security_topics = ['security', 'account', 'payment', 'bank', 'verify']
        if domain in ThreatAnalyzer.FREE_EMAIL_PROVIDERS and any(t in text for t in security_topics):
            findings.append(f"Correo gratuito ({domain}) para tema de seguridad/pagos")
            score += 20

        if not domain:
            findings.append("Sin dirección de email válida")
            score += 15

        if email_addr and re.search(r'[+]{2,}|\.{2,}', email_addr):
            findings.append("Caracteres especiales sospechosos en email")
            score += 10

        # Typosquatting en el dominio del remitente
        if domain:
            typo = ThreatAnalyzer._check_typosquatting(domain)
            if typo:
                brand, dist = typo
                if dist == 0:
                    findings.append(f"Subdomain trick en remitente: dominio simula ser '{brand}.com'")
                else:
                    findings.append(f"Dominio remitente similar a '{brand}' (posible typosquatting)")
                score += 25

        return {
            'score': min(score, 60),
            'findings': findings,
            'is_suspicious': score >= 15,
            'display_name': display_name,
            'email': email_addr,
            'domain': domain,
        }

    # ── ANÁLISIS DE FIRMA ──────────────────────────────────────────────────

    @staticmethod
    def _analyze_signature(body_text: str, signature: str) -> Dict[str, Any]:
        findings = []
        score = 0

        if not signature.strip():
            # Muchos emails automáticos legítimos no tienen firma — peso reducido
            findings.append("Sin firma detectada")
            score += 4
        elif len(signature.strip()) < 20:
            findings.append("Firma muy corta o incompleta")
            score += 2
        else:
            sig_lower = signature.lower()
            has_phone = bool(re.search(r'[\+]?[\d\s\-\(\)]{7,}', signature))
            has_url = bool(re.search(r'https?://', sig_lower))
            has_company = bool(re.search(
                r'(inc|ltd|llc|corp|s\.a\.|s\.a\.s\.|gmbh|company|empresa|corporation'
                r'|ltda|s\.l\.|s\.r\.l\.|sonda|grupo|group|solutions|servicios)',
                sig_lower,
            ))
            has_title = bool(re.search(
                r'(manager|director|ceo|cfo|engineer|analyst|support|team|department'
                r'|gerente|analista|ingeniero|consultor|coordinador|especialista'
                r'|jefe|supervisor|ejecutivo|asesor|técnico|tecnico|seguridad)',
                sig_lower,
            ))

            if not has_phone and not has_url and not has_company and not has_title:
                findings.append("Firma sin datos de contacto profesionales")
                score += 6

        if signature:
            sig_lower = signature.lower()
            if 'click here' in sig_lower or 'unsubscribe' in sig_lower:
                findings.append("Firma con enlaces sospechosos")
                score += 10

        return {
            'score': min(score, 25),
            'findings': findings,
            'has_signature': bool(signature.strip()),
            'signature_text': signature[:200] if signature else '',
        }

    # ── ANÁLISIS DEL CUERPO ────────────────────────────────────────────────

    @staticmethod
    def _analyze_body(body: str) -> Dict[str, Any]:
        findings = []

        # Solo frases DIRECTIVAS que piden al usuario proporcionar credenciales.
        # Palabras sueltas como "password" aparecen en newsletters educativos sin ser phishing.
        cred_patterns = [
            'enter your password', 'provide your password', 'confirm your password',
            'reset your password here', 'type your password',
            'enter your username', 'provide your username',
            'enter your pin', 'your credit card number', 'card number',
            'social security number', 'enter your cvv', 'billing information',
            'ingresa tu contraseña', 'introduce tu contraseña', 'escribe tu contraseña',
            'ingresa tu usuario', 'proporciona tus datos',
        ]
        found_creds = [p for p in cred_patterns if p in body]
        if found_creds:
            findings.append(f"Solicitud de información sensible: {', '.join(found_creds)}")

        urgency_patterns = ['immediately', 'within 24 hours', 'within 48 hours', 'today only',
                            'expire', 'last chance', 'act now', 'limited time']
        found_urgency = [p for p in urgency_patterns if p in body]
        if found_urgency:
            findings.append(f"Lenguaje de urgencia: {', '.join(found_urgency)}")

        threat_patterns = ['account will be', 'will be suspended', 'will be deleted',
                           'legal action', 'police', 'lawsuit', 'arrested']
        found_threats = [p for p in threat_patterns if p in body]
        if found_threats:
            findings.append(f"Amenazas directas: {', '.join(found_threats)}")

        generic = ['dear customer', 'dear user', 'dear member', 'valued customer', 'dear account holder']
        found_generic = [g for g in generic if g in body]
        if found_generic:
            findings.append("Saludo genérico (no personalizado)")

        if 'display:none' in body or 'display: none' in body or 'visibility:hidden' in body:
            findings.append("Contenido HTML oculto (técnica de evasión)")

        if re.search(r'<form[^>]*action\s*=\s*"https?://', body):
            findings.append("Formulario HTML con acción a URL externa (posible página de login falsa)")

        if body.count('<a ') > 10:
            findings.append(f"Inusual cantidad de enlaces ({body.count('<a ')})")

        # Detección de palabras clave de datos sensibles (alerta visual, no score)
        # Se busca en el texto plano (sin HTML) con límite de palabra para evitar falsos positivos
        _text_plain = re.sub(r'<[^>]+>', ' ', body)
        _text_lower = _text_plain.lower()
        found_sensitive = [
            kw for kw in ThreatAnalyzer.SENSITIVE_DATA_KW
            if re.search(r'(?<!\w)' + re.escape(kw) + r'(?!\w)', _text_lower)
        ]

        return {'findings': findings, 'sensitive_keywords': found_sensitive}

    # ── SCORING ────────────────────────────────────────────────────────────

    @staticmethod
    def _is_newsletter_context(text: str, sender: str) -> bool:
        """
        Detecta si el correo es un boletín / informe informativo de seguridad.
        Un boletín DISCUTE amenazas; no las comete.
        Criterios: al menos una keyword de newsletter Y remitente corporativo
        (no proveedor de correo gratuito).
        """
        has_newsletter_kw = any(kw in text for kw in ThreatAnalyzer._NEWSLETTER_KW)
        is_corporate = (
            '@' in sender
            and not any(fp in sender.lower() for fp in ThreatAnalyzer.FREE_EMAIL_PROVIDERS)
        )
        return has_newsletter_kw and is_corporate

    @staticmethod
    def _phishing(text: str, subject: str, sender: str, urls: List[str], spf: str, dkim: str, dmarc: str) -> int:
        # ── Detección de contexto informativo ─────────────────────────────
        # Un boletín de seguridad contiene vocabulario de amenazas porque las
        # DESCRIBE, no porque el correo sea malicioso.  Cuando se detecta este
        # contexto se descuenta fuertemente el peso de las keywords genéricas.
        newsletter = ThreatAnalyzer._is_newsletter_context(text, sender)

        kw_hits = sum(1 for kw in ThreatAnalyzer.PHISHING_KW if kw in text)
        # En contexto de newsletter solo cuentan ≥ 3 keywords directivas
        # (se ignoran hasta 2 apariciones que pueden ser citas del contenido)
        if newsletter:
            kw_hits = max(0, kw_hits - 2)
        score = kw_hits * 5

        # "fail" = el servidor rechaza activamente el email → indicador fuerte
        # "none" = simplemente no existe el registro → común en dominios pequeños legítimos
        if spf == 'fail':    score += 20
        elif spf == 'none':  score += 3
        if dkim == 'fail':   score += 20
        elif dkim == 'none': score += 3
        if dmarc == 'fail':  score += 15
        elif dmarc == 'none': score += 2

        shorteners = {
            'bit.ly', 'bitly.com', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
            'is.gd', 'buff.ly', 'rb.gy', 'short.link', 'cutt.ly', 'tiny.cc',
            'shorte.st', 'adf.ly', 'bc.vc', 'clck.ru', 'url.ie',
        }
        def _is_shortener(url: str) -> bool:
            try:
                host = url.lower().split('//', 1)[1].split('/')[0].split('?')[0]
                return host in shorteners
            except Exception:
                return False
        if any(_is_shortener(u) for u in urls):
            score += 15

        # URLs de shorteners + email que dice ser una factura/nota fiscal →
        # combinación muy característica de campañas de phishing de factura falsa
        invoice_claim_kw = [
            'nota fiscal', 'nf-e', 'nfe', 'boleto', 'fatura', 'comprovante',
            'invoice', 'factura', 'recibo', 'comprobante', 'orden de pago',
            'aviso de cobro', 'payment notification', 'your invoice',
        ]
        has_invoice_claim = any(kw in text for kw in invoice_claim_kw)
        if has_invoice_claim and any(_is_shortener(u) for u in urls):
            score += 20  # factura + URL acortada = campaña phishing muy probable

        # Mención de marca: solo penalizar si NO es contexto newsletter.
        # Un boletín legítimo menciona Microsoft/Google al reportar CVEs.
        if not newsletter:
            sender_domain = sender.split('@')[-1].lower() if '@' in sender else ''
            for brand in ThreatAnalyzer.BRANDS:
                if brand in text and brand not in sender_domain:
                    score += 10
                    break

        # "now" y "today" son demasiado comunes en emails legítimos — excluidos
        urgency = ['urgent', 'immediately', 'asap']
        score += min(sum(text.count(w) for w in urgency) * 3, 20)

        alarm = ['urgent', 'alert', 'warning', 'suspended', 'locked', 'overdue', 'final notice']
        if any(a in subject for a in alarm):
            score += 12

        if text.count('!') > 3:
            score += min(text.count('!') * 2, 12)

        # Solicitud explícita de credenciales: solo penalizar en contexto DIRECTIVO.
        # "password" o "username" aparecen en newsletters educativos sin ser phishing.
        if not newsletter:
            creds = ['enter your password', 'provide your password', 'confirm your password',
                     'enter your username', 'your credit card', 'social security number', 'cvv']
            if any(c in text for c in creds):
                score += 12
        else:
            # En newsletter: solo los más específicos de ataque
            creds_strict = ['enter your password', 'your credit card', 'cvv']
            if any(c in text for c in creds_strict):
                score += 12

        if re.search(r'http[s]?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', text):
            score += 15

        generic = ['dear user', 'dear customer', 'dear member', 'valued customer']
        if any(g in text for g in generic):
            score += 8

        if 'login' in text and 'form' in text and not newsletter:
            score += 10

        return min(score, 100)

    @staticmethod
    def _ransomware(text: str, subject: str, attachments: List[Dict]) -> int:
        score = 0
        rw_count = sum(1 for kw in ThreatAnalyzer.RANSOMWARE_KW if kw in text)
        score += rw_count * 8
        if rw_count >= 4:
            score += 30

        if 'bitcoin' in text or 'btc' in text or 'crypto' in text:
            score += 20
        if 'pay' in text and 'decrypt' in text:
            score += 25
        if 'countdown' in text or 'hours remaining' in text or 'deadline' in text:
            score += 15
        if 'permanent' in text and 'loss' in text:
            score += 15
        if 'never recover' in text or 'lost forever' in text:
            score += 20
        if 'do not contact' in text or "don't contact support" in text:
            score += 12

        threat_words = ['encrypted', 'locked', 'ransom', 'payment', 'urgent', 'final', 'deadline']
        if any(w in subject for w in threat_words):
            score += 10

        return min(score, 100)

    @staticmethod
    def _malware(attachments: List[Dict], urls: List[str]) -> int:
        score = 0
        for att in attachments:
            ext = att.get('extension', '').lower()
            filename = att.get('filename', '').lower()

            if ext in ThreatAnalyzer.MALWARE_EXT:
                score += 40
            if ext == 'exe':
                score += 20
            if len(filename.split('.')) > 2:
                score += 25
            if att.get('size', 0) > 10 * 1024 * 1024:
                score += 12

            deceptive_names = ['invoice', 'payment', 'receipt', 'contract', 'document', 'report', 'order']
            if any(n in filename for n in deceptive_names) and ext in ['exe', 'scr', 'bat', 'js', 'vbs']:
                score += 30

            vt = att.get('virustotal', {})
            if vt.get('malicious', 0) > 0:
                score += min(vt['malicious'] * 5, 50)
            if vt.get('suspicious', 0) > 2:
                score += 15

            # Macros en Office
            forensics = att.get('forensics', {})
            if forensics.get('macros', {}).get('has_macros'):
                score += 35

            # Análisis PE / tipo detectado
            if forensics.get('extension_mismatch'):
                score += 20

            # PDF con JS o auto-action
            pdf_analysis = forensics.get('pdf_analysis', {})
            if pdf_analysis.get('has_javascript') or pdf_analysis.get('has_auto_action'):
                score += 25

            zip_contents = att.get('zip_contents', [])
            for zf in zip_contents:
                zext = zf.get('extension', '').lower()
                if zext in ThreatAnalyzer.MALWARE_EXT:
                    score += 35
                    break

            # OTX detection en hash
            otx = att.get('otx', {})
            if otx.get('is_known_threat'):
                score += 30

        for url in urls:
            if any(url.lower().endswith(e) for e in ['.exe', '.scr', '.bat', '.zip', '.msi', '.ps1']):
                score += 30

        return min(score, 100)

    @staticmethod
    def _spam(subject: str, text: str) -> int:
        score = sum(4 for kw in ThreatAnalyzer.SPAM_KW if kw in text)
        if subject:
            caps = sum(1 for c in subject if c.isupper()) / max(len(subject), 1)
            if caps > 0.5:
                score += 15
        score += min(text.count('!') * 2, 12)
        url_count = text.count('http')
        if url_count > 5:
            score += 15
        if text.count('<img') > 5:
            score += 10
        return min(score, 100)

    # ── CONSTRUCCIÓN DE EVIDENCIA ESPECÍFICA ───────────────────────────────

    @staticmethod
    def build_evidence(
        sender: str = '',
        urls: Optional[List[str]] = None,
        domains: Optional[List[str]] = None,
        attachments: Optional[List[Dict]] = None,
        ip_reputation: Optional[Dict] = None,
        spf: Optional[str] = None,
        dkim: Optional[str] = None,
        dmarc: Optional[str] = None,
        header_analysis: Optional[Dict] = None,
        phishing_indicators: Optional[Dict] = None,
        url_screenshots: Optional[Dict] = None,
        domain_reputation: Optional[Dict] = None,
        body_html: str = '',
        manual_iocs: Optional[Dict] = None,
    ) -> List[Dict[str, Any]]:
        """
        Genera la lista de indicadores de amenaza individuales con explicaciones
        en lenguaje natural. Cada elemento describe exactamente qué parte del
        correo es peligrosa y por qué.
        """
        evidence: List[Dict[str, Any]] = []
        urls = urls or []
        domains = domains or []
        attachments = attachments or []
        ip_reputation = ip_reputation or {}
        phishing_indicators = phishing_indicators or {}
        url_screenshots = url_screenshots or {}
        domain_reputation = domain_reputation or {}
        header_analysis = header_analysis or {}

        MALWARE_EXTS = {'exe', 'dll', 'scr', 'bat', 'cmd', 'pif', 'vbs', 'js',
                        'jar', 'msi', 'ps1', 'hta', 'reg', 'lnk'}
        EXT_DESCRIPTIONS = {
            'exe': 'ejecutable de Windows',
            'dll': 'librería dinámica ejecutable',
            'scr': 'salvapantallas ejecutable (disfraz común de malware)',
            'bat': 'script de comandos de Windows',
            'cmd': 'script de comandos de Windows',
            'vbs': 'script de Visual Basic — frecuentemente usado por malware',
            'js':  'script JavaScript ejecutable en Windows',
            'ps1': 'script de PowerShell — potente herramienta de ataque',
            'hta': 'aplicación HTML ejecutable — sin sandbox del navegador',
            'jar': 'aplicativo Java ejecutable',
            'msi': 'instalador de Windows',
            'lnk': 'acceso directo manipulado — puede ejecutar comandos ocultos',
            'reg': 'archivo de registro — puede modificar la configuración del sistema',
        }

        # ── AUTENTICACIÓN ────────────────────────────────────────────────────
        if spf == 'fail':
            evidence.append({
                'type': 'AUTH', 'value': 'SPF: FAIL',
                'severity': 'critical',
                'reason': (
                    'El servidor que envió este correo NO está autorizado a enviar '
                    'en nombre del dominio declarado. El dominio del remitente es '
                    'falso o ha sido suplantado.'
                ),
                'threat_category': 'spoofing',
            })
        if dkim == 'fail':
            evidence.append({
                'type': 'AUTH', 'value': 'DKIM: FAIL',
                'severity': 'critical',
                'reason': (
                    'La firma digital DKIM del correo no es válida. El mensaje puede '
                    'haber sido alterado en tránsito, o el remitente está falsificando '
                    'el origen.'
                ),
                'threat_category': 'spoofing',
            })
        if dmarc == 'fail':
            evidence.append({
                'type': 'AUTH', 'value': 'DMARC: FAIL',
                'severity': 'high',
                'reason': (
                    'El correo no cumple la política DMARC del dominio. El dominio '
                    'legítimo tiene activas medidas anti-spoofing que este correo no supera.'
                ),
                'threat_category': 'spoofing',
            })

        # ── ADJUNTOS ─────────────────────────────────────────────────────────
        for att in attachments:
            fname  = att.get('filename', '?')
            ext    = att.get('extension', '').lower()
            vt     = att.get('virustotal') or {}
            foren  = att.get('forensics') or {}
            otx    = att.get('otx') or {}
            zips   = att.get('zip_contents') or []

            # Ejecutable directo
            if ext in MALWARE_EXTS:
                desc = EXT_DESCRIPTIONS.get(ext, 'archivo ejecutable')
                evidence.append({
                    'type': 'ADJUNTO', 'value': fname,
                    'severity': 'critical',
                    'reason': (
                        f'El adjunto es un {desc} (.{ext}). Los ejecutables enviados '
                        'por correo son la principal vía de distribución de malware, '
                        'ransomware y troyanos. Nunca debe abrirse.'
                    ),
                    'threat_category': 'malware',
                })

            # VirusTotal detecciones
            mal = vt.get('malicious', 0) or 0
            total = vt.get('total_engines', '?')
            if mal > 0:
                names = vt.get('threat_names') or []
                name_str = f' Identificado como: {", ".join(names[:3])}.' if names else ''
                evidence.append({
                    'type': 'ADJUNTO', 'value': fname,
                    'severity': 'critical',
                    'reason': (
                        f'VirusTotal: {mal} de {total} motores antivirus detectan '
                        f'este archivo como malware.{name_str}'
                    ),
                    'threat_category': 'malware',
                })

            # OTX hash
            if otx.get('is_known_threat'):
                pulses = otx.get('pulse_count', '?')
                tnames = otx.get('threat_names') or []
                n_str = f' Amenazas: {", ".join(tnames[:2])}.' if tnames else ''
                evidence.append({
                    'type': 'ADJUNTO', 'value': fname,
                    'severity': 'critical',
                    'reason': (
                        f'Hash del archivo registrado en {pulses} reportes de amenaza '
                        f'en AlienVault OTX.{n_str}'
                    ),
                    'threat_category': 'malware',
                })

            # Macros Office
            macros = foren.get('macros') or {}
            if macros.get('has_macros'):
                ext_links = macros.get('has_external_links', False)
                extra = ' Además contiene enlaces externos que pueden descargar payloads.' if ext_links else ''
                evidence.append({
                    'type': 'ADJUNTO', 'value': fname,
                    'severity': 'high',
                    'reason': (
                        f'El documento Office contiene macros VBA activas.{extra} '
                        'Las macros pueden ejecutar código arbitrario al abrir el '
                        'archivo: descargar malware, cifrar archivos o robar credenciales.'
                    ),
                    'threat_category': 'malware',
                })

            # Type mismatch (camuflaje de extensión)
            if foren.get('extension_mismatch'):
                real_type = foren.get('file_type_detected', 'desconocido')
                evidence.append({
                    'type': 'ADJUNTO', 'value': fname,
                    'severity': 'critical',
                    'reason': (
                        f'El archivo aparenta ser ".{ext}" pero su tipo real detectado '
                        f'es "{real_type}". Técnica de camuflaje para engañar al '
                        'destinatario y evadir filtros de seguridad.'
                    ),
                    'threat_category': 'malware',
                })

            # PDF con JavaScript o auto-acción
            pdf = foren.get('pdf_analysis') or {}
            if pdf.get('has_javascript'):
                evidence.append({
                    'type': 'ADJUNTO', 'value': fname,
                    'severity': 'high',
                    'reason': (
                        'El PDF contiene JavaScript activo. Puede explotar '
                        'vulnerabilidades en lectores de PDF para ejecutar código '
                        'malicioso al abrirlo.'
                    ),
                    'threat_category': 'malware',
                })
            if pdf.get('has_auto_action'):
                evidence.append({
                    'type': 'ADJUNTO', 'value': fname,
                    'severity': 'high',
                    'reason': (
                        'El PDF tiene acciones automáticas al abrirse (OpenAction/AA). '
                        'Puede ejecutar JavaScript, abrir URLs o lanzar aplicaciones '
                        'sin interacción del usuario.'
                    ),
                    'threat_category': 'malware',
                })

            # ZIP con ejecutables ocultos
            for zf in zips:
                zext = (zf.get('extension') or '').lower()
                if zext in MALWARE_EXTS:
                    evidence.append({
                        'type': 'ADJUNTO',
                        'value': f'{fname} → {zf.get("filename", "?")}',
                        'severity': 'critical',
                        'reason': (
                            f'El archivo comprimido oculta un ejecutable: '
                            f'"{zf.get("filename", "?")}" (.{zext}). Técnica habitual '
                            'para evadir filtros de adjuntos que bloquean .exe directos.'
                        ),
                        'threat_category': 'malware',
                    })
                    break

        # ── URLs ─────────────────────────────────────────────────────────────
        for url in urls:
            ul = url.lower()
            ss = url_screenshots.get(url) or {}

            # URLScan confirma maliciosa
            if ss.get('is_malicious'):
                brands = ss.get('brands') or []
                brand_str = f' Suplanta a: {", ".join(brands)}.' if brands else ''
                evidence.append({
                    'type': 'URL', 'value': url,
                    'severity': 'critical',
                    'reason': (
                        f'URLScan.io confirma que esta URL es MALICIOSA.{brand_str} '
                        'Puede ser una página de phishing, descarga de malware o '
                        'redirección a infraestructura atacante.'
                    ),
                    'threat_category': 'phishing',
                })
            elif ss.get('is_suspicious'):
                evidence.append({
                    'type': 'URL', 'value': url,
                    'severity': 'high',
                    'reason': 'URLScan.io marca esta URL como sospechosa.',
                    'threat_category': 'phishing',
                })

            # IP directa en URL
            if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
                evidence.append({
                    'type': 'URL', 'value': url,
                    'severity': 'high',
                    'reason': (
                        'La URL usa una dirección IP directa en lugar de un nombre '
                        'de dominio. Técnica habitual para evadir filtros de reputación '
                        'de dominios y ocultar la infraestructura atacante.'
                    ),
                    'threat_category': 'phishing',
                })

            # Enlace a ejecutable
            for bad_ext in ['.exe', '.scr', '.bat', '.msi', '.ps1', '.vbs', '.hta']:
                if ul.endswith(bad_ext) or f'{bad_ext}?' in ul:
                    evidence.append({
                        'type': 'URL', 'value': url,
                        'severity': 'critical',
                        'reason': (
                            f'La URL apunta directamente a la descarga de un archivo '
                            f'ejecutable ({bad_ext}). Clic en este enlace descarga '
                            'malware automáticamente.'
                        ),
                        'threat_category': 'malware',
                    })
                    break

            # Acortadores de URL — comparar dominio exacto, no substring
            shorteners = {'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
                          'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly'}
            try:
                _host = ul.split('//', 1)[1].split('/')[0].split('?')[0]
            except Exception:
                _host = ''
            if _host in shorteners:
                evidence.append({
                    'type': 'URL', 'value': url,
                    'severity': 'medium',
                    'reason': (
                        'Acortador de URL que oculta el destino real del enlace. '
                        'Técnica común en phishing para enmascarar dominios maliciosos.'
                    ),
                    'threat_category': 'phishing',
                })

        # ── DOMINIOS ─────────────────────────────────────────────────────────
        for domain, rep in (domain_reputation or {}).items():
            if not rep:
                continue
            pulses = rep.get('pulse_count', 0) or 0
            # Solo marcar como amenaza si hay confirmación fuerte:
            # - VT lo marca como malicioso, O
            # - OTX tiene ≥ 5 pulses (is_known_threat ya aplica ese umbral en otx_service)
            # No generar evidencia con pulses = 1-4: demasiados falsos positivos.
            if rep.get('is_malicious') or rep.get('is_known_threat'):
                sev = 'critical' if rep.get('is_malicious') else 'high'
                pulse_str = f' Registrado en {pulses} reportes en OTX.' if pulses >= 5 else ''
                evidence.append({
                    'type': 'DOMINIO', 'value': domain,
                    'severity': sev,
                    'reason': (
                        f'Dominio identificado en bases de datos de amenazas.{pulse_str} '
                        'Enlazar con este dominio expone al usuario a phishing o malware.'
                    ),
                    'threat_category': 'phishing',
                })

        # Typosquatting
        typo_findings = phishing_indicators.get('typosquatting_findings') or []
        for finding in typo_findings:
            evidence.append({
                'type': 'DOMINIO', 'value': finding,
                'severity': 'high',
                'reason': (
                    'Typosquatting: un dominio presente en el correo imita el nombre '
                    'de una marca conocida con una variación mínima para engañar al '
                    'destinatario.'
                ),
                'threat_category': 'phishing',
            })

        # ── IPs ──────────────────────────────────────────────────────────────
        for ip, rep in ip_reputation.items():
            abuse = rep.get('abuse_score', 0) or 0
            otx   = rep.get('otx') or {}

            if rep.get('is_malicious') or abuse > 75:
                evidence.append({
                    'type': 'IP', 'value': ip,
                    'severity': 'critical',
                    'reason': (
                        f'IP de origen con puntuación de abuso de {abuse}%. '
                        'Marcada como activamente maliciosa. Este servidor está '
                        'siendo usado para enviar spam, phishing o malware de forma activa.'
                    ),
                    'threat_category': 'infrastructure',
                })
            elif otx.get('is_known_threat'):
                pulses = otx.get('pulse_count', '?')
                tnames = otx.get('threat_names') or []
                n_str = f' Campañas: {", ".join(tnames[:2])}.' if tnames else ''
                evidence.append({
                    'type': 'IP', 'value': ip,
                    'severity': 'high',
                    'reason': (
                        f'IP del servidor de origen registrada en {pulses} '
                        f'reportes de amenaza en AlienVault OTX.{n_str}'
                    ),
                    'threat_category': 'infrastructure',
                })
            else:
                flags = []
                if rep.get('is_tor'):
                    flags.append(('TOR', 'critical',
                        'El correo fue enviado a través de la red TOR. Técnica '
                        'para anonimizar completamente el origen del atacante y '
                        'evadir rastreos.'))
                if rep.get('is_vpn'):
                    flags.append(('VPN', 'medium',
                        'IP de VPN comercial usada como origen. Puede enmascarar '
                        'la ubicación real del remitente.'))
                if abuse > 30:
                    flags.append(('ABUSO', 'medium',
                        f'IP con historial de abuso moderado ({abuse}%). '
                        'Ha sido reportada en el pasado por actividad no deseada.'))
                for label, sev, reason in flags:
                    evidence.append({
                        'type': 'IP', 'value': f'{ip} [{label}]',
                        'severity': sev,
                        'reason': reason,
                        'threat_category': 'infrastructure',
                    })

        # ── REMITENTE ────────────────────────────────────────────────────────
        sender_an = phishing_indicators.get('sender_analysis') or {}
        for finding in (sender_an.get('findings') or []):
            fl = finding.lower()
            if 'suplantación de marca' in fl or 'nombre display de marca' in fl:
                evidence.append({
                    'type': 'REMITENTE', 'value': sender or '?',
                    'severity': 'critical',
                    'reason': (
                        f'{finding}. El remitente usa el nombre de una empresa '
                        'conocida pero el email proviene de un dominio completamente '
                        'diferente. Técnica clásica de phishing por impersonación.'
                    ),
                    'threat_category': 'phishing',
                })
            elif 'typosquatting' in fl or 'similar a' in fl:
                evidence.append({
                    'type': 'REMITENTE', 'value': sender or '?',
                    'severity': 'high',
                    'reason': (
                        f'{finding}. El dominio del remitente imita una marca '
                        'conocida con errores tipográficos mínimos para parecer legítimo.'
                    ),
                    'threat_category': 'phishing',
                })
            elif 'tld sospechoso' in fl:
                evidence.append({
                    'type': 'REMITENTE', 'value': sender or '?',
                    'severity': 'medium',
                    'reason': (
                        f'{finding}. Los dominios con este TLD son '
                        'frecuentemente registrados para campañas de phishing y spam '
                        'por su bajo coste y anonimato.'
                    ),
                    'threat_category': 'phishing',
                })
            elif 'gratuito' in fl and ('seguridad' in fl or 'pago' in fl):
                evidence.append({
                    'type': 'REMITENTE', 'value': sender or '?',
                    'severity': 'medium',
                    'reason': (
                        f'{finding}. Las empresas legítimas no usan Gmail/Yahoo '
                        'para comunicaciones de seguridad o pagos.'
                    ),
                    'threat_category': 'suspicious',
                })

        # ── HEADERS ──────────────────────────────────────────────────────────
        if header_analysis.get('reply_to_mismatch'):
            rt = header_analysis.get('reply_to', '?')
            evidence.append({
                'type': 'HEADER', 'value': f'Reply-To: {rt}',
                'severity': 'high',
                'reason': (
                    'El campo Reply-To apunta a un dominio diferente al del remitente. '
                    'Al responder este correo, el mensaje irá al atacante en lugar de '
                    'al remitente aparente. Técnica de interceptación de respuestas.'
                ),
                'threat_category': 'phishing',
            })
        if header_analysis.get('return_path_mismatch'):
            rp = header_analysis.get('return_path', '?')
            evidence.append({
                'type': 'HEADER', 'value': f'Return-Path: {rp}',
                'severity': 'medium',
                'reason': (
                    'El Return-Path (dirección de rebote) apunta a un dominio '
                    'diferente al remitente declarado. Indicador de que el correo '
                    'fue enviado a través de infraestructura no vinculada al dominio.'
                ),
                'threat_category': 'spoofing',
            })
        if header_analysis.get('x_mailer_suspicious'):
            xm = header_analysis.get('x_mailer', '?')
            evidence.append({
                'type': 'HEADER', 'value': f'X-Mailer: {xm}',
                'severity': 'low',
                'reason': (
                    f'El software de envío identificado ("{xm}") es inusual o '
                    'conocido por ser usado en campañas de spam/phishing masivo.'
                ),
                'threat_category': 'suspicious',
            })

        # ── KEYWORDS RANSOMWARE/MALWARE ───────────────────────────────────────
        rw_findings = phishing_indicators.get('ransomware_findings') or []
        is_newsletter_ev = phishing_indicators.get('is_newsletter', False)
        if rw_findings:
            severity = 'medium' if is_newsletter_ev else 'high'
            prefix = 'Boletín informativo — ' if is_newsletter_ev else ''
            suffix = (
                'En un boletín de seguridad estos términos son contenido informativo, '
                'no una amenaza activa. El score fue reducido automáticamente.'
                if is_newsletter_ev else
                'Estos términos aparecen frecuentemente en correos de extorsión digital '
                'y campañas de ransomware. Verificar el contexto del mensaje.'
            )
            evidence.append({
                'type': 'CUERPO',
                'value': f"Palabras clave ransomware: {', '.join(rw_findings[:5])}",
                'severity': severity,
                'reason': (
                    f'{prefix}Se encontraron {len(rw_findings)} término(s) asociados a '
                    f'ransomware en el cuerpo del correo: {", ".join(rw_findings[:5])}. '
                    f'{suffix}'
                ),
                'threat_category': 'malware',
            })

        # ── CUERPO ───────────────────────────────────────────────────────────
        body_findings = (phishing_indicators.get('body_analysis') or {}).get('findings') or []
        is_newsletter = phishing_indicators.get('is_newsletter', False)
        for finding in body_findings:
            fl = finding.lower()
            if 'sensible' in fl or 'solicitud' in fl:
                # En boletines informativos no aplica: mencionan credenciales de forma educativa
                if is_newsletter:
                    continue
                evidence.append({
                    'type': 'CUERPO', 'value': 'Solicitud de datos personales/credenciales',
                    'severity': 'critical',
                    'reason': (
                        f'{finding}. Ningún servicio legítimo solicita '
                        'contraseñas, PINs o datos de tarjeta por correo electrónico. '
                        'Es una técnica de phishing para robar credenciales.'
                    ),
                    'threat_category': 'phishing',
                })
            elif 'oculto' in fl or 'hidden' in fl:
                evidence.append({
                    'type': 'CUERPO', 'value': 'Contenido HTML oculto',
                    'severity': 'medium',
                    'reason': (
                        f'{finding}. Se usa para ocultar texto de spam o '
                        'instrucciones maliciosas que los filtros de email no detectan.'
                    ),
                    'threat_category': 'suspicious',
                })
            elif 'formulario' in fl:
                evidence.append({
                    'type': 'CUERPO', 'value': 'Formulario HTML con acción externa',
                    'severity': 'high',
                    'reason': (
                        'El correo contiene un formulario que envía datos a una URL '
                        'externa. Puede capturar credenciales o información personal '
                        'introducida por el usuario.'
                    ),
                    'threat_category': 'phishing',
                })
            elif 'amenazas' in fl or 'legal' in fl or 'arrested' in fl:
                evidence.append({
                    'type': 'CUERPO', 'value': 'Amenazas directas',
                    'severity': 'high',
                    'reason': (
                        f'{finding}. Técnica de ingeniería social para coaccionar '
                        'al destinatario a actuar impulsivamente sin pensar.'
                    ),
                    'threat_category': 'phishing',
                })

        # ── DATOS SENSIBLES EN EL CUERPO ────────────────────────────────────
        sensitive_kws = (phishing_indicators.get('body_analysis') or {}).get('sensitive_keywords') or []
        if sensitive_kws and not is_newsletter:
            kw_list = ', '.join(f'"{k}"' for k in sensitive_kws[:8])
            evidence.append({
                'type': 'CUERPO',
                'value': f'Datos sensibles solicitados: {", ".join(sensitive_kws[:5])}',
                'severity': 'high',
                'reason': (
                    f'El cuerpo del correo contiene términos asociados a datos confidenciales: '
                    f'{kw_list}. Ningún servicio legítimo solicita contraseñas, PINs, datos '
                    'de tarjeta o credenciales por correo electrónico. Puede tratarse de '
                    'una táctica de ingeniería social para obtener información sensible.'
                ),
                'threat_category': 'phishing',
            })

        # ── IOCs MARCADOS MANUALMENTE ────────────────────────────────────────
        manual_iocs = manual_iocs or {}
        for entry in (manual_iocs.get('urls') or []):
            v = entry.get('value', '')
            by = entry.get('marked_by', '?')
            reason = entry.get('reason') or 'Sin descripción'
            evidence.append({
                'type': 'URL', 'value': v,
                'severity': 'high',
                'reason': (
                    f'URL marcada manualmente como maliciosa por {by} (investigación OSINT/manual). '
                    f'Motivo: {reason}.'
                ),
                'threat_category': 'manual',
                'manual': True,
            })
        for entry in (manual_iocs.get('ips') or []):
            v = entry.get('value', '')
            by = entry.get('marked_by', '?')
            reason = entry.get('reason') or 'Sin descripción'
            evidence.append({
                'type': 'IP', 'value': v,
                'severity': 'high',
                'reason': (
                    f'IP marcada manualmente como maliciosa por {by} (investigación OSINT/manual). '
                    f'Motivo: {reason}.'
                ),
                'threat_category': 'manual',
                'manual': True,
            })
        for entry in (manual_iocs.get('domains') or []):
            v = entry.get('value', '')
            by = entry.get('marked_by', '?')
            reason = entry.get('reason') or 'Sin descripción'
            evidence.append({
                'type': 'DOMINIO', 'value': v,
                'severity': 'high',
                'reason': (
                    f'Dominio marcado manualmente como malicioso por {by} (investigación OSINT/manual). '
                    f'Motivo: {reason}.'
                ),
                'threat_category': 'manual',
                'manual': True,
            })

        # ── DEDUPLICAR y ORDENAR ─────────────────────────────────────────────
        seen: set = set()
        deduped = []
        for item in evidence:
            key = (item['type'], item['value'][:80], item['severity'])
            if key not in seen:
                seen.add(key)
                deduped.append(item)

        sev_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        deduped.sort(key=lambda x: sev_order.get(x.get('severity', 'low'), 4))
        return deduped
