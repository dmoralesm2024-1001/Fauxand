"""
spell_service.py — Análisis ortográfico y de calidad de redacción.

Detecta errores ortográficos en el cuerpo del correo y textos de adjuntos.
Estrategia:
  - Inglés:  pyspellchecker (diccionario robusto).
  - Español: pyspellchecker + vocabulario complementario extenso.
"""
import re
from typing import Dict, List, Optional
from spellchecker import SpellChecker

# ── Vocabulario español complementario (palabras que faltan en pyspellchecker) ─

_ES_EXTRA: List[str] = [
    # Artículos y pronombres
    'estos', 'estas', 'esos', 'esas', 'aquel', 'aquella', 'aquellos', 'aquellas',
    'mismo', 'misma', 'mismos', 'mismas', 'cuyo', 'cuya', 'cuyos', 'cuyas',
    # Verbos comunes y conjugaciones frecuentes
    'hace', 'hacen', 'haces', 'hago', 'hiciste', 'hizo', 'haremos',
    'sido', 'sido', 'estaba', 'estaban', 'estoy', 'estamos', 'estais',
    'tiene', 'tienen', 'tienes', 'tenia', 'tenian', 'tengo', 'tuve',
    'puede', 'pueden', 'puedes', 'podia', 'podian', 'pudo', 'pude',
    'debe', 'deben', 'debes', 'debia', 'debian', 'debio',
    'necesita', 'necesitan', 'necesitas', 'necesito', 'necesitamos',
    'verifica', 'verifique', 'verifiquen', 'verificar', 'verificamos',
    'actualiza', 'actualice', 'actualicen', 'actualizar',
    'confirma', 'confirme', 'confirmamos', 'confirmar', 'confirmo', 'confirmen',
    'contacta', 'contacte', 'contactar', 'contactamos',
    'procede', 'proceda', 'proceder', 'procedemos',
    'ingresa', 'ingrese', 'ingresar', 'ingresamos',
    'accede', 'acceda', 'acceder', 'accedemos',
    'revisa', 'revise', 'revisar', 'revisamos',
    'enviar', 'enviamos', 'enviaron', 'envie', 'envio',
    'recibir', 'recibimos', 'recibieron', 'reciba', 'recibio',
    'haber', 'habia', 'habian', 'habra', 'habran', 'habria',
    'tener', 'tendran', 'tendra', 'tendria', 'tenemos',
    'queda', 'quedan', 'quedamos', 'quedar', 'quedo',
    'espera', 'esperamos', 'esperar', 'esperamos',
    'agradece', 'agradecemos', 'agradecer', 'agradecemos',
    'comunica', 'comunique', 'comunicamos', 'comunicar',
    'adjunta', 'adjuntar', 'adjuntamos', 'adjunto', 'adjuntos', 'adjuntas',
    'solicita', 'solicitar', 'solicitamos', 'solicito', 'soliciten',
    'realiza', 'realizar', 'realizamos', 'realizo', 'realicen',
    'presenta', 'presentar', 'presentamos', 'presento', 'presenten',
    'reclama', 'reclamar', 'reclamamos', 'reclamo', 'reclamen',
    # Sustantivos frecuentes en emails
    'horas', 'hora', 'dias', 'semanas', 'meses', 'minutos', 'segundos',
    'fecha', 'fechas', 'plazo', 'plazos', 'vencimiento',
    'cuenta', 'cuentas', 'banco', 'bancos', 'tarjeta', 'tarjetas',
    'pago', 'pagos', 'cobro', 'cobros', 'transferencia', 'transferencias',
    'factura', 'facturas', 'recibo', 'recibos', 'comprobante', 'comprobantes',
    'contrato', 'contratos', 'acuerdo', 'acuerdos',
    'documento', 'documentos', 'archivo', 'archivos', 'adjunto', 'adjuntos',
    'correo', 'correos', 'mensaje', 'mensajes', 'email', 'emails',
    'usuario', 'usuarios', 'contrasena', 'acceso', 'accesos',
    'enlace', 'enlaces', 'link', 'links', 'pagina', 'paginas',
    'codigo', 'codigos', 'numero', 'numeros', 'referencia', 'referencias',
    'datos', 'informacion', 'detalle', 'detalles',
    'empresa', 'empresas', 'cliente', 'clientes', 'proveedor', 'proveedores',
    'departamento', 'area', 'equipo', 'equipo',
    'servicio', 'servicios', 'producto', 'productos',
    'soporte', 'asistencia', 'atencion',
    'seguridad', 'privacidad', 'politica', 'politicas',
    'sistema', 'sistemas', 'plataforma', 'aplicacion', 'aplicaciones',
    'proceso', 'procesos', 'procedimiento', 'procedimientos',
    'reunion', 'reuniones', 'cita', 'citas',
    # Adjetivos frecuentes en emails
    'urgente', 'urgentes', 'importante', 'importantes',
    'necesario', 'necesaria', 'necesarios', 'necesarias',
    'obligatorio', 'obligatoria', 'obligatorios', 'obligatorias',
    'disponible', 'disponibles', 'pendiente', 'pendientes',
    'bloqueado', 'bloqueada', 'bloqueados', 'bloqueadas',
    'suspendido', 'suspendida', 'suspendidos', 'suspendidas',
    'eliminado', 'eliminada', 'eliminados', 'eliminadas',
    'activo', 'activa', 'activos', 'activas',
    'valido', 'valida', 'validos', 'validas',
    'gratuito', 'gratuita', 'gratuitos', 'gratuitas',
    'siguiente', 'siguientes', 'anterior', 'anteriores',
    'nuevo', 'nueva', 'nuevos', 'nuevas',
    'actual', 'actuales', 'reciente', 'recientes',
    # Adverbios y conectores
    'tambien', 'ademas', 'aunque', 'porque', 'cuando', 'donde', 'como',
    'siempre', 'nunca', 'ahora', 'despues', 'antes', 'despues', 'luego',
    'aqui', 'alli', 'aca', 'alla', 'cerca', 'lejos',
    'asi', 'solo', 'sola', 'solos', 'solas', 'quizas', 'tal',
    'todavia', 'aun', 'incluso', 'incluyendo', 'especialmente',
    'generalmente', 'normalmente', 'habitualmente', 'frecuentemente',
    'inmediatamente', 'rapidamente', 'facilmente', 'directamente',
    'automaticamente', 'correctamente', 'completamente',
    # Saludos y despedidas formales
    'hola', 'estimado', 'estimada', 'estimados', 'estimadas',
    'querido', 'querida', 'buenos', 'buenas', 'buen',
    'saludos', 'cordiales', 'cordialmente', 'atentamente', 'gracias',
    'disculpe', 'disculpen', 'lamentamos', 'agradecemos',
    'disponible', 'disposicion', 'consultas', 'dudas',
    # Frases y palabras del ámbito digital
    'clic', 'click', 'sitio', 'sitios', 'web', 'portal', 'portales',
    'inicio', 'sesion', 'contrasena', 'verificacion', 'autenticacion',
    'confirmacion', 'notificacion', 'notificaciones', 'alerta', 'alertas',
    'actualizacion', 'actualizaciones', 'configuracion', 'configuraciones',
    'instalacion', 'descarga', 'descargas', 'instalacion',
    # Números ordinales y otros
    'primero', 'segunda', 'tercer', 'tercero', 'cuarto', 'quinto',
    'unico', 'unica', 'varios', 'varias', 'algunos', 'algunas',
    'todo', 'toda', 'todos', 'todas', 'cada', 'cualquier', 'cualquiera',
    # Identificadores
    'nif', 'dni', 'cif', 'iban', 'iva',
    # Verbos frecuentes adicionales
    'hacemos', 'haceis', 'hicimos', 'hicieron',
    'queremos', 'quieren', 'quieres', 'queria', 'querian',
    'podemos', 'pueden', 'podeis',
    'tenemos', 'teneis',
    'somos', 'sois', 'seamos',
    'vamos', 'vais', 'venimos', 'veneis',
    'sabemos', 'sabeis', 'saben', 'sabes',
    'damos', 'dais', 'daran', 'daria',
    'ayuda', 'ayudas', 'ayudamos', 'ayudar', 'ayudo', 'ayuden',
    'responde', 'responda', 'responder', 'respondemos', 'respondan',
    'trabaja', 'trabajamos', 'trabajar', 'trabajo', 'trabajen',
    'pide', 'pida', 'pedir', 'pedimos', 'pidamos',
    'busca', 'buscamos', 'buscar', 'busquen',
    'llama', 'llamamos', 'llamar', 'llamada', 'llamadas',
    'recuerda', 'recordamos', 'recordar', 'recuerden',
    # Sustantivos y términos frecuentes adicionales
    'ayudas', 'subsidio', 'subvenciones', 'subvencion',
    'becas', 'beca', 'prestacion', 'prestaciones',
    'tramite', 'tramites', 'solicitud', 'solicitudes',
    'expediente', 'expedientes', 'registro', 'registros',
    'certificado', 'certificados', 'certificacion', 'certificaciones',
    'formulario', 'formularios', 'impreso', 'impresos',
    'resolucion', 'resoluciones', 'aprobacion', 'denegacion',
    'entidad', 'entidades', 'organismo', 'organismos',
    'administracion', 'ministerio', 'consejeria', 'ayuntamiento',
    'hacienda', 'seguridad', 'laboral', 'social',
    'nomina', 'nominas', 'contrato', 'contratos',
    'vacaciones', 'permiso', 'permisos', 'baja', 'bajas',
    'jornada', 'horario', 'horarios', 'turno', 'turnos',
    'direccion', 'domicilio', 'localidad', 'municipio', 'provincia',
    # Abreviaturas y siglas comunes en español
    'ltda', 'slu', 'srl', 'sau',
    # Verbo "dar" — base y conjugaciones frecuentes
    'dar', 'doy', 'das', 'dan', 'damos', 'dais',
    'daba', 'dabas', 'daban', 'dabamos',
    'dare', 'daras', 'dara', 'daran', 'daremos',
    'daria', 'darias', 'darian', 'dariamos',
    'dando', 'dado', 'dada', 'dados', 'dadas',
    # Verbos: formas del pasado y gerundios frecuentes
    'fuiste', 'fuimos', 'fueron', 'fui', 'fue',
    'estuve', 'estuviste', 'estuvo', 'estuvimos', 'estuvieron',
    'tuve', 'tuviste', 'tuvo', 'tuvimos', 'tuvieron',
    'hice', 'hiciste', 'hizo', 'hicimos', 'hicieron',
    'vine', 'viniste', 'vino', 'vinimos', 'vinieron',
    'puse', 'pusiste', 'puso', 'pusimos', 'pusieron',
    'dije', 'dijiste', 'dijo', 'dijimos', 'dijeron',
    'traje', 'trajiste', 'trajo', 'trajimos', 'trajeron',
    'manejando', 'maneja', 'manejas', 'manejar', 'manejamos', 'manejo',
    'conectando', 'conectado', 'conectada', 'conectar', 'conectamos', 'conecten',
    'sigues', 'sigue', 'seguimos', 'seguir', 'sigan',
    'viendo', 'vimos', 'veis', 'vieron',
    'siendo', 'llegando', 'yendo', 'viniendo', 'poniendo',
    'haciendo', 'teniendo', 'pudiendo', 'sabiendo', 'queriendo',
    'usando', 'utilizando', 'empleando', 'aplicando', 'creando',
    'generando', 'generado', 'generada', 'generar', 'generamos',
    'procesando', 'procesado', 'procesan', 'procesar', 'procesamos',
    'registrando', 'registrado', 'registraste', 'registra', 'registren',
    'considerando', 'considera', 'consideramos', 'consideren',
    # Sustantivos cotidianos frecuentes
    'cosas', 'cosa', 'temas', 'tema', 'puntos', 'punto',
    'carrito', 'carritos', 'canasta', 'cesta', 'tienda', 'tiendas',
    'redes', 'red', 'sociales', 'social', 'comunidad',
    'niños', 'niñas', 'niño', 'niña', 'adultos', 'adulto',
    'hombros', 'hombro', 'brazos', 'brazo', 'piernas', 'pierna',
    'cabeza', 'cuerpo', 'manos', 'mano', 'ojos', 'ojo',
    'trabajo', 'trabajos', 'empleo', 'empleos', 'cargo', 'cargos',
    'dinero', 'precio', 'precios', 'costo', 'costos', 'valor', 'valores',
    'pedido', 'pedidos', 'orden', 'ordenes', 'envio', 'envios',
    'oferta', 'ofertas', 'descuento', 'descuentos', 'promocion', 'promociones',
    'cambio', 'cambios', 'devolucion', 'devoluciones', 'reembolso',
    'imagen', 'imagenes', 'foto', 'fotos', 'video', 'videos',
    'texto', 'textos', 'titulo', 'titulos', 'nota', 'notas',
    'lista', 'listas', 'tabla', 'tablas', 'columna', 'columnas',
    # Palabras con tilde frecuentes (pyspellchecker puede no tenerlas)
    'está', 'están', 'estás', 'esté', 'estén',
    'había', 'habían', 'habrá', 'habrán', 'habría',
    'podría', 'podrían', 'podías', 'podrías',
    'tendría', 'tendrían', 'tendría',
    'debería', 'deberían', 'deberías',
    'sería', 'serían', 'serías',
    'daría', 'darían', 'darías',
    'también', 'además', 'más', 'así', 'sí', 'sólo',
    'aquí', 'allí', 'allá', 'acá',
    'después', 'antes', 'quizás', 'quizá', 'aún', 'todavía',
    'mañana', 'próximo', 'próxima', 'último', 'última',
    'número', 'números', 'código', 'códigos',
    'información', 'situación', 'relación', 'función', 'solución',
    'atención', 'gestión', 'acción', 'sección', 'dirección',
    'comunicación', 'aplicación', 'actualización', 'verificación',
    'autenticación', 'configuración', 'notificación', 'confirmación',
    'descripción', 'desuscripción', 'suscripción',
    'válido', 'válida', 'fácil', 'rápido', 'rápida', 'único', 'única',
    'escríbenos', 'escríbeme', 'escríbele',
    'hazlo', 'díselo', 'dímelo', 'cuéntanos',
    'llámanos', 'contáctanos', 'envíanos', 'consúltanos',
    'encuéntranos', 'encuéntrame', 'encuéntralo',
    # Sustantivos con tilde
    'electrónicos', 'electrónico', 'electrónica', 'electrónicas',
    'últimas', 'últimos', 'último', 'última',
    'próximas', 'próximos',
    'públicos', 'públicas', 'público', 'pública',
    'técnicos', 'técnicas', 'técnico', 'técnica',
    'básicos', 'básicas', 'básico', 'básica',
    'clásicos', 'clásicas', 'clásico', 'clásica',
    'específicos', 'específicas', 'específico', 'específica',
    'históricos', 'histórico', 'histórica',
    'novedades', 'novedad', 'novedoso', 'novedosa',
    # Verbos con tilde / irregulares adicionales
    'deseas', 'deseo', 'desear', 'deseamos',
    'permití', 'permitiste', 'permitió', 'permitimos', 'permitieron',
    'encontré', 'encontraste', 'encontró', 'encontramos', 'encontraron',
    'comenzaste', 'comenzó', 'comenzamos', 'comenzaron',
    'siguió', 'siguieron', 'seguiste',
    # Moda y estilo (términos de e-commerce frecuentes)
    'curvy', 'oversize', 'outfit', 'looks', 'look', 'style',
    # ── Formas base que pyspellchecker omite ──────────────────────────────
    # Verbos base (infinitivos) — sin ellos _es_inflected no puede recuperar conjugaciones
    'informar', 'gestionar', 'modificar', 'realizar', 'publicar', 'considerar',
    'utilizar', 'implementar', 'ejecutar', 'identificar', 'reportar', 'afectar',
    'explotar', 'comprometer', 'infectar', 'propagar', 'cifrar', 'descifrar',
    'filtrar', 'exfiltrar', 'monitorear', 'detectar', 'mitigar', 'remediar',
    'parchear', 'actualizar', 'bloquear', 'proteger', 'prevenir', 'analizar',
    'atacar', 'robar', 'obtener', 'acceder', 'instalar', 'descargar', 'eliminar',
    'autenticar', 'verificar', 'validar', 'configurar', 'explorar', 'enumerar',
    # Sustantivos base
    'informal', 'informales', 'formal', 'formales',
    'informa', 'informan', 'informamos', 'informar', 'informo', 'informes',
    'forma', 'formas', 'formado', 'formada', 'formados', 'formadas',
    'existente', 'existentes',
    'fuera', 'fueras', 'afuera', 'afueras',
    'posible', 'posibles', 'imposible', 'imposibles',
    'atacante', 'atacantes', 'defensor', 'defensores',
    'empleado', 'empleados', 'empleada', 'empleadas',
    'usuario', 'usuarios', 'equipo', 'equipos',
    'gestionado', 'gestionada', 'gestionados', 'gestionadas',
    'realizado', 'realizada', 'realizados', 'realizadas',
    'modificado', 'modificada', 'modificados', 'modificadas',
    'publicado', 'publicada', 'publicados', 'publicadas',
    'identificado', 'identificada', 'identificados', 'identificadas',
    'infectado', 'infectada', 'infectados', 'infectadas',
    'comprometido', 'comprometida', 'comprometidos', 'comprometidas',
    'informativo', 'informativa', 'informativos', 'informativas',
    'acción', 'acciones', 'accion',
    'gestión', 'gestion', 'gestiones',
    'remediación', 'remediacion',
    'mitigación', 'mitigacion',
    'exfiltración', 'exfiltracion',
    'propagación', 'propagacion',
    'afectación', 'afectacion',
    'permite', 'permiten', 'permites', 'permitir',
    'incluye', 'incluyen', 'incluyes', 'incluir',
    'requiere', 'requieren', 'requieres', 'requerir',
    'obtiene', 'obtienen', 'obtener',
    'mantiene', 'mantienen', 'mantener',
    'contiene', 'contienen', 'contener',
    'previene', 'previenen', 'prevenir',
    'detecta', 'detectan', 'detectar', 'detectado', 'detectados',
    'protege', 'protegen', 'proteger', 'protegido', 'protegidos',
    'bloquea', 'bloquean', 'bloquear', 'bloqueado', 'bloqueados',
    'mejora', 'mejoran', 'mejorar', 'mejorado', 'mejoras',
    'afecta', 'afectan', 'afectar', 'afectado', 'afectados',
    'genera', 'generan', 'generar', 'generado', 'generados',
    # Ciberseguridad en español — palabras compuestas y terminología técnica
    'ciberseguridad', 'ciberataque', 'ciberataques', 'ciberamenaza', 'ciberamenazas',
    'cibercriminal', 'cibercriminales', 'cibercrimen', 'ciberdelincuente',
    'ciberdelincuentes', 'ciberdelito', 'ciberdelitos', 'ciberespionaje',
    'ciberresiliencia', 'ciberincidente', 'ciberincidentes',
    'ransomware', 'malware', 'phishing', 'spyware', 'adware', 'rootkit',
    'botnet', 'exploit', 'exploits', 'payload', 'backdoor', 'keylogger',
    'firewall', 'antivirus', 'endpoint', 'sandbox', 'honeypot',
    'pentest', 'pentesting', 'hacker', 'hackers', 'hackeo', 'hackear',
    'vulnerabilidad', 'vulnerabilidades', 'parche', 'parches', 'parchear',
    'brecha', 'brechas', 'filtración', 'filtracion', 'exfiltración',
    'autenticación', 'autenticacion', 'multifactor', 'contrasena', 'contraseña',
    'credencial', 'credenciales', 'acceso', 'accesos', 'privilegio', 'privilegios',
    'escalada', 'escaladas', 'persistencia', 'evasión', 'evasion',
    'ofuscación', 'ofuscacion', 'cifrado', 'cifrados', 'descifrado',
    'cifrar', 'descifrar', 'encriptar', 'desencriptar',
    'amenaza', 'amenazas', 'actores', 'actor', 'campaña', 'campañas',
    'indicador', 'indicadores', 'compromiso', 'compromisos',
    'inteligencia', 'reputación', 'reputacion',
    'protocolo', 'protocolos', 'tráfico', 'trafico', 'paquete', 'paquetes',
    'túnel', 'tunel', 'enrutamiento', 'cortafuegos', 'proxy', 'proxies',
    'boletín', 'boletin', 'boletines', 'informe', 'informes', 'reporte', 'reportes',
    'edición', 'edicion', 'ediciones', 'publicación', 'publicacion',
    'resumen', 'resumenes', 'resúmenes', 'novedades', 'actualidad',
    'semanal', 'semanales', 'mensual', 'mensuales', 'trimestral', 'trimestrales',
    # Verbos técnicos en ciberseguridad
    'explotar', 'explotar', 'comprometer', 'comprometido', 'comprometida',
    'infectar', 'infectado', 'infectados', 'infectar', 'infectarse',
    'propagarse', 'propagar', 'propagado', 'propagación', 'propagacion',
    'descifrar', 'cifrar', 'encriptar', 'autenticar', 'autorizar',
    'monitorear', 'monitorizar', 'detectar', 'mitigar', 'mitigación',
    'parchear', 'actualizar', 'remediar', 'remediación', 'remediacion',
    'analizar', 'investigar', 'responder', 'contener', 'erradicar',
    'recuperar', 'restaurar', 'fortalecer', 'endurecer', 'hardening',
    # Organismos, estándares y marcos de referencia
    'incibe', 'enisa', 'certsi', 'ccn-cert', 'certs',
    'nist', 'owasp', 'mitre', 'cvss', 'cwe', 'capec',
    'iso27001', 'nis2', 'gdpr', 'rgpd', 'lopd',
    # Términos de inglés técnico usados en contextos hispanohablantes
    'threat', 'threats', 'intel', 'advisory', 'advisory',
    'patch', 'patches', 'zero-day', 'supply', 'chain',
    'breach', 'leak', 'dump', 'lateral', 'movement',
    'privilege', 'escalation', 'persistence', 'evasion',
    'obfuscation', 'command', 'control',
    'phisher', 'spammer', 'attacker', 'defender',
]

# Términos técnicos/marcas que no deben marcarse nunca como error
_BRAND_TECH_WHITELIST = {
    'gmail', 'paypal', 'amazon', 'netflix', 'google', 'microsoft',
    'facebook', 'instagram', 'twitter', 'whatsapp', 'linkedin', 'spotify',
    'ebay', 'apple', 'yahoo', 'outlook', 'hotmail',
    'bitcoin', 'crypto', 'blockchain', 'coinbase', 'binance',
    'pdf', 'doc', 'docx', 'xlsx', 'xls', 'zip', 'exe', 'jpg', 'png',
    'html', 'css', 'api', 'smtp', 'imap', 'ssl', 'tls', 'vpn',
    'covid', 'login', 'online', 'offline', 'software', 'hardware',
    'url', 'www', 'http', 'https', 'ftp',
    # Abreviaturas y acrónimos institucionales / técnicos
    'hmrc', 'hmcts', 'dvla', 'nhs', 'irs', 'fbi', 'cia', 'nsa',
    'nasa', 'unicef', 'unesco', 'who', 'wto', 'imf',
    # Términos genai / fintech frecuentes en emails corporativos
    'genai', 'aitech', 'aibiz', 'fintech', 'saas', 'paas', 'iaas',
    'defi', 'nfts', 'nft', 'dao',
    # Plataformas y herramientas de desarrollo
    'github', 'gitlab', 'bitbucket', 'jira', 'confluence', 'slack',
    'notion', 'trello', 'asana', 'figma', 'canva', 'zapier',
    'openapi', 'swagger', 'graphql', 'kubernetes', 'docker', 'terraform',
    'ansible', 'jenkins', 'circleci', 'travis', 'heroku', 'vercel',
    'netlify', 'cloudflare', 'datadog', 'splunk', 'kibana', 'grafana',
    # Organizaciones y estándares
    'nist', 'owasp', 'gdpr', 'rgpd', 'iso', 'ieee',
    # Palabras en inglés de uso profesional aceptadas
    'invoicer', 'invoicing', 'payslip', 'payroll', 'freelancer',
    'webinar', 'newsletter', 'onboarding', 'offboarding', 'dashboard',
    'analytics', 'backend', 'frontend', 'middleware', 'chatbot', 'helpdesk',
    'upskilling', 'reskilling', 'outsourcing', 'insourcing',
    # Ciberseguridad — términos que aparecen en boletines y análisis legítimos
    'ransomware', 'phishing', 'spyware', 'adware', 'rootkit', 'botnet', 'keylogger',
    'exploit', 'exploits', 'exploiting', 'payload', 'shellcode', 'backdoor',
    'malware', 'trojan', 'worm', 'virus', 'cryptojacking', 'stalkerware',
    'firewall', 'antivirus', 'endpoint', 'sandbox', 'honeypot', 'siem', 'soar',
    'pentest', 'pentesting', 'redteam', 'blueteam', 'purpleteam',
    'cve', 'cvss', 'cwe', 'mitre', 'attack', 'ttps', 'ioc', 'iocs', 'ioa',
    'apt', 'threatintel', 'osint', 'darkweb', 'zeroday',
    'patch', 'patches', 'patching', 'hotfix', 'firmware',
    'hash', 'hashes', 'sha256', 'md5', 'checksum',
    'credential', 'credentials', 'token', 'tokens', 'bearer', 'oauth', 'jwt',
    'mfa', 'totp', 'sso', 'ldap',
    'breach', 'leak', 'exfiltration', 'lateral', 'persistence', 'evasion',
    'obfuscation', 'encryption', 'decryption', 'cipher',
    'packet', 'proxy', 'tunnel', 'onion',
    'sonda', 'sondacybersecurity', 'sondagroup',
    # Nombres propios cortos que pyspellchecker no reconoce
    'dan', 'ana', 'ivan', 'juan', 'luis', 'jose', 'rosa', 'sara', 'lina',
    'alba', 'hugo', 'alex', 'omar', 'ines', 'alba', 'nora', 'vera', 'alan',
    'felix', 'diego', 'lucas', 'pablo', 'simon', 'camila', 'valeria',
    'karen', 'kevin', 'brian', 'bryan', 'jenny', 'wendy', 'diana', 'laura',
    'sofia', 'david', 'mario', 'oscar', 'andres', 'julian', 'nicolas',
    # Infraestructura y frameworks de desarrollo
    'vmware', 'vsphere', 'vcenter', 'vsan',
    'devops', 'devsecops', 'mlops', 'dataops',
    'typeorm', 'sequelize', 'prisma', 'mongoose', 'hibernate',
    'springboot', 'fastapi', 'django', 'flask', 'express', 'nestjs', 'nextjs', 'nuxtjs',
    'react', 'redux', 'vuejs', 'angular', 'svelte', 'tailwind',
    'postgresql', 'mongodb', 'redis', 'elasticsearch', 'cassandra',
    'rabbitmq', 'kafka', 'celery',
    'rest', 'restful', 'grpc', 'microservices', 'monolith',
    'solid', 'clean', 'agile', 'scrum', 'kanban', 'sprint',
    # Certificaciones y estándares de TI
    'ccna', 'ccnp', 'ccie', 'mcsa', 'mcse', 'mcsd', 'gsec', 'cissp', 'cism', 'cisa',
    'pmp', 'itil', 'prince2', 'togaf', 'cobit', 'bpmn', 'uml', 'archimate',
    # Roles y perfiles tecnológicos
    'fullstack', 'fullstack', 'frontend', 'backend', 'devops', 'sysadmin',
    'scrum', 'agile', 'kanban', 'sprint',
    # Tecnología de empleo / plataformas de trabajo
    'ticjob', 'infojobs', 'linkedin', 'glassdoor', 'tecnoempleo',
    # Marcas / entidades conocidas
    'goldengate', 'hitss', 'shein', 'zara', 'zalando',
    # Términos de chat y mensajería
    'chat', 'chats', 'chatear',
    # Técnicas de ataque — inglés usado en contexto hispanohablante
    'sideloading', 'side-loading', 'sideload',
    'typosquatting', 'squatting', 'watering', 'hole',
    'spearphishing', 'vishing', 'smishing', 'quishing',
    'deepfake', 'deepfakes', 'stalkerware',
    'lolbins', 'lolbas', 'living', 'land',
    'shellcode', 'dropper', 'loader', 'stager',
    'cobalt', 'strike', 'mimikatz', 'metasploit',
    'powershell', 'wscript', 'cscript', 'mshta', 'regsvr',
    # Marcos de referencia y estándares
    'framework', 'frameworks',
    'mitre', 'attck', 'killchain', 'lockbit', 'blackcat',
    'alphv', 'revil', 'conti', 'lazarus', 'apt28', 'apt29',
    # Componentes y tecnología
    'plugin', 'plugins', 'addon', 'addons',
    'firmware', 'middleware', 'hypervisor',
    'bypass', 'workaround', 'hotfix', 'rollback',
    'phishing', 'ransomware', 'malware', 'spyware',
    'botnet', 'rootkit', 'keylogger', 'trojan',
    'exploit', 'exploits', 'payload', 'shellcode',
    'sandbox', 'honeypot', 'siem', 'soar', 'xdr', 'edr',
    'pentest', 'pentesters', 'redteam', 'blueteam',
    'cve', 'cvss', 'cwe', 'nvd', 'epss',
    'patch', 'patches', 'unpatched',
    'hash', 'hashes', 'checksum',
    'token', 'tokens', 'oauth', 'jwt', 'saml',
    'mfa', 'totp', 'fido', 'passkey',
    'breach', 'leak', 'dump', 'stealer',
    'lateral', 'persistence', 'evasion', 'obfuscation',
    'exfiltration', 'exfiltración',
    'ciberseguridad', 'sonda', 'sondagroup',
    # Terminología general tech en inglés aceptada
    'cloud', 'onpremise', 'saas', 'paas', 'iaas',
    'devops', 'devsecops', 'mlops',
    'open', 'source', 'opensource',
    'zero', 'trust', 'zerotrust',
    'supply', 'chain',
    'threat', 'hunting', 'intel', 'intelligence',
    'incident', 'response', 'forensics',
    'compliance', 'governance', 'risk',
    'awareness', 'training',
}

# ── Detección de idioma ────────────────────────────────────────────────────

_ES_STOPS = frozenset({
    'de', 'la', 'el', 'en', 'que', 'los', 'del', 'las', 'por', 'un', 'una',
    'con', 'para', 'al', 'como', 'pero', 'sus', 'fue', 'este', 'sin',
    'sobre', 'entre', 'muy', 'hasta', 'desde', 'hay', 'quien', 'cual',
    'esto', 'aunque', 'ser', 'son', 'cuando', 'donde', 'nuestro', 'usted',
    'favor', 'hola', 'estimado', 'cordialmente', 'saludos',
})

_EN_STOPS = frozenset({
    'the', 'be', 'to', 'of', 'and', 'in', 'that', 'have', 'it', 'for',
    'not', 'on', 'with', 'he', 'as', 'you', 'do', 'at', 'this', 'but',
    'his', 'by', 'from', 'they', 'we', 'will', 'my', 'one', 'all',
    'would', 'there', 'their', 'what', 'so', 'if', 'about', 'who',
    'your', 'our', 'please', 'dear', 'thank', 'regards', 'sincerely',
    'attached', 'kindly', 'hereby',
})


def _detect_language(text: str) -> str:
    words = set(re.findall(r'\b[a-záéíóúñüàèìòù]{2,}\b', text.lower()))
    es = len(words & _ES_STOPS)
    en = len(words & _EN_STOPS)
    if re.search(r'[áéíóúñü]', text):
        es += 3
    return 'es' if es >= en else 'en'


# ── Limpieza de texto ──────────────────────────────────────────────────────

def _clean_text(text: str) -> str:
    # Eliminar bloques <style> y <script> completos (contenido incluido)
    text = re.sub(r'<style\b[^>]*>.*?</style>', ' ', text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r'<script\b[^>]*>.*?</script>', ' ', text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r'<[^>]+>', ' ', text)                          # resto de etiquetas HTML
    text = re.sub(r'&[a-zA-Z]{2,8};', ' ', text)                 # entidades HTML (&nbsp; &amp; &lt; ...)
    text = re.sub(r'&#x?[0-9a-fA-F]{1,6};', ' ', text)           # entidades numéricas (&#160; &#x200b; ...)
    text = re.sub(r'[\u200b-\u200f\u202a-\u202e\ufeff\u00ad]', '', text)  # caracteres de anchura cero
    text = re.sub(r'https?://\S+|www\.\S+', ' ', text)
    text = re.sub(r'\S+@\S+\.\S+', ' ', text)
    text = re.sub(r'[A-Za-z0-9+/]{30,}={0,2}', ' ', text)        # base64
    text = re.sub(r'\b\d[\d.,:\-/]*\b', ' ', text)
    return text


def _get_words(text: str) -> List[str]:
    return re.findall(r"\b[a-záéíóúñüàèìòùâêîôûäëïöü']{3,}\b", text.lower())


# ── Filtro morfológico español ─────────────────────────────────────────────

def _es_inflected(word: str, spell: 'SpellChecker') -> bool:
    """
    Devuelve True si `word` es una forma flexionada regular de una palabra
    conocida en español.  Cubre plurales, participios, adverbios y conjugaciones.
    """
    # ── Plurales en -es ───────────────────────────────────────────────────
    if word.endswith('es') and len(word) > 4:
        # Intentar primero quitar solo la 's' final:
        # "posibles"→"posible", "atacantes"→"atacante", "acciones"→"accion"
        if spell.known([word[:-1]]):
            return True
        # Luego quitar 'es':
        # "existentes"→"existente", "informales"→"informal"
        base = word[:-2]
        if spell.known([base]):
            return True
        # -ces → -z: "voces"→"voz", "veces"→"vez"
        if base.endswith('c') and spell.known([base[:-1] + 'z']):
            return True

    # ── Plurales en -s (no -es) ───────────────────────────────────────────
    # "formas"→"forma", "empleados"→"empleado", "informativos"→"informativo"
    if word.endswith('s') and not word.endswith('es') and len(word) > 3:
        if spell.known([word[:-1]]):
            return True

    # ── Participios pasados -ado/-ada/-ados/-adas (verbos -ar) ────────────
    # "realizada"→"realizar", "modificada"→"modificar", "publicado"→"publicar"
    for pp, inf in [('adas', 'ar'), ('ados', 'ar'), ('ada', 'ar'), ('ado', 'ar')]:
        if word.endswith(pp) and len(word) - len(pp) >= 3:
            stem = word[:-len(pp)]
            if spell.known([stem + inf]):
                return True

    # ── Participios pasados -ido/-ida/-idos/-idas (verbos -er/-ir) ────────
    for pp, infs in [('idas', ['ir']), ('idos', ['er', 'ir']),
                     ('ida', ['ir']),  ('ido', ['er', 'ir'])]:
        if word.endswith(pp) and len(word) - len(pp) >= 3:
            stem = word[:-len(pp)]
            for inf in infs:
                if spell.known([stem + inf]):
                    return True

    # ── Concordancia de género (-a / -o) ──────────────────────────────────
    if word.endswith('a') and len(word) > 4:
        if spell.known([word[:-1] + 'o']):   # "nueva"→"nuevo"
            return True
    if word.endswith('o') and len(word) > 4:
        if spell.known([word[:-1] + 'a']):   # "nuevo"→"nueva"
            return True

    # ── Adverbios en -mente ───────────────────────────────────────────────
    if word.endswith('mente') and len(word) > 7:
        adj = word[:-5]
        if spell.known([adj]):
            return True
        if adj.endswith('a') and spell.known([adj[:-1] + 'o']):
            return True

    # ── Infinitivos con pronombres enclíticos ────────────────────────────
    # "moverse"→"mover", "afectarnos"→"afectar", "hacerlo"→"hacer"
    # Estrategia: quitar el clítico y verificar que quede un infinitivo válido.
    _CLITICS = sorted(
        ['arnos', 'ernos', 'irnos',
         'arse',  'erse',  'irse',
         'arme',  'erme',  'irme',
         'arte',  'erte',  'irte',
         'arle',  'erle',  'irle',
         'arlos', 'erlos', 'irlos',
         'arlas', 'erlas', 'irlas',
         'arles', 'erles', 'irles',
         'arlo',  'erlo',  'irlo',
         'arla',  'erla',  'irla',
         'aros',  'eros',  'iros',
         'aos',   'eos'],
        key=len, reverse=True,   # longest first to avoid partial matches
    )
    for clitic in _CLITICS:
        if word.endswith(clitic) and len(word) > len(clitic) + 1:
            verb_ending = clitic[:2]          # 'ar', 'er', or 'ir'
            candidate   = word[:-len(clitic)] + verb_ending
            if spell.known([candidate]):
                return True

    # ── Conjugaciones verbales → recuperar infinitivo ─────────────────────
    _VERB = [
        ('amos',  3, ['ar']),
        ('emos',  3, ['er']),
        ('imos',  3, ['ir']),
        ('ando',  3, ['ar']),
        ('iendo', 3, ['er', 'ir']),
        ('aron',  3, ['ar']),
        ('ieron', 3, ['er', 'ir']),
        ('aban',  3, ['ar']),
        ('ían',   3, ['er', 'ir']),
        ('arán',  3, ['ar']),
        ('erán',  3, ['er']),
        ('irán',  3, ['ir']),
        ('ará',   3, ['ar']),
        ('erá',   3, ['er']),
        ('irá',   3, ['ir']),
        ('an',    2, ['ar']),    # min_stem=2 cubre "usan"→"us"+"ar"="usar"
        ('en',    2, ['er', 'ir']),
        ('as',    3, ['ar']),
        ('a',     5, ['ar']),
        ('e',     5, ['er', 'ir']),
        ('o',     5, ['ar', 'er', 'ir']),
    ]
    for suffix, min_stem, infs in _VERB:
        if word.endswith(suffix) and len(word) - len(suffix) >= min_stem:
            stem = word[:-len(suffix)]
            # Normalizar tildes del stem para verbos irregulares:
            # "envían" → stem="envía" → quitar tilde → "envia" + "r" = "enviar"
            stem_no_tilde = (stem
                .replace('á', 'a').replace('é', 'e').replace('í', 'i')
                .replace('ó', 'o').replace('ú', 'u'))
            for inf in infs:
                if spell.known([stem + inf]) or spell.known([stem_no_tilde + inf]):
                    return True
            # Cambio vocálico e→ie y o→ue (verbos irregulares: despliegan→desplegar)
            for diphthong, base_vowel in [('ie', 'e'), ('ue', 'o'), ('ue', 'u')]:
                if diphthong in stem_no_tilde:
                    idx = stem_no_tilde.rfind(diphthong)
                    alt_stem = stem_no_tilde[:idx] + base_vowel + stem_no_tilde[idx + len(diphthong):]
                    for inf in infs:
                        if spell.known([alt_stem + inf]):
                            return True

    return False


# ── Inicializar spell checkers ─────────────────────────────────────────────

def _make_spell(lang: str) -> SpellChecker:
    spell = SpellChecker(language=lang)
    if lang == 'es':
        spell.word_frequency.load_words(_ES_EXTRA)
    return spell


_SPELL_CACHE: Dict[str, SpellChecker] = {}


def _get_spell(lang: str) -> SpellChecker:
    if lang not in _SPELL_CACHE:
        try:
            _SPELL_CACHE[lang] = _make_spell(lang)
        except Exception:
            _SPELL_CACHE[lang] = _make_spell('en')
    return _SPELL_CACHE[lang]


# ── Métricas de calidad de redacción ──────────────────────────────────────

def _writing_quality(text: str) -> Dict:
    sentences = [s.strip() for s in re.split(r'[.!?]+', text) if len(s.strip()) > 5]
    all_words = re.findall(r'\b\w+\b', text)
    total_words = len(all_words) or 1

    caps_words = re.findall(r'\b[A-ZÁÉÍÓÚ]{3,}\b', text)
    exclamations = text.count('!')
    questions = text.count('?')

    avg_len = (
        sum(len(re.findall(r'\b\w+\b', s)) for s in sentences) / len(sentences)
        if sentences else 0
    )

    es_kw = len(re.findall(
        r'\b(estimado|adjunto|saludos|favor|cuenta|banco|usuario|correo|clic|contrasena|verificar)\b',
        text.lower(),
    ))
    en_kw = len(re.findall(
        r'\b(dear|click|account|verify|password|login|urgent|attached|link|security|update)\b',
        text.lower(),
    ))
    # Requiere al menos 2 keywords de CADA idioma para evitar falsos positivos
    # en boletines técnicos en español que incluyen terminología inglesa normal.
    language_mixing = es_kw >= 2 and en_kw >= 2

    weird_punct = bool(
        re.search(r'\.{4,}|!{3,}|\?\?+', text) or
        re.search(r'\s[.,;!?]', text)
    )

    return {
        'sentence_count': len(sentences),
        'avg_sentence_length': round(avg_len, 1),
        'caps_words_count': len(caps_words),
        'caps_ratio': round(len(caps_words) / total_words, 3),
        'exclamation_count': exclamations,
        'question_count': questions,
        'language_mixing': language_mixing,
        'weird_punctuation': weird_punct,
    }


def _risk_level(error_rate: float, writing: Dict) -> str:
    score = 0
    if error_rate >= 0.18:
        score += 3
    elif error_rate >= 0.10:
        score += 2
    elif error_rate >= 0.06:
        score += 1
    if writing.get('caps_ratio', 0) > 0.10:
        score += 1
    if writing.get('exclamation_count', 0) >= 3:
        score += 1
    if writing.get('language_mixing'):
        score += 1
    if writing.get('weird_punctuation'):
        score += 1
    if score >= 4:
        return 'high'
    if score >= 2:
        return 'medium'
    return 'low'


# ── Análisis de un bloque de texto ────────────────────────────────────────

def analyze_text_spelling(
    text: str,
    source: str = 'body',
    language: Optional[str] = None,
) -> Optional[Dict]:
    if not text or len(text.strip()) < 20:
        return None

    cleaned = _clean_text(text)
    words = _get_words(cleaned)

    if len(words) < 8:
        return None

    lang = language or _detect_language(cleaned)
    spell = _get_spell(lang)

    # Palabras capitalizadas en el texto original → probablemente nombres propios
    capitalized = {w.lower() for w in re.findall(r'\b[A-ZÁÉÍÓÚ][a-záéíóú]{2,}\b', text)}

    words_to_check = [
        w for w in words
        if w not in _BRAND_TECH_WHITELIST
        and w not in capitalized
        and len(w) >= 4
    ]

    if len(words_to_check) < 4:
        return None

    # Filtrar palabras sin vocales o con proporción de vocales muy baja (cadenas aleatorias / hashes)
    _VOWELS = frozenset('aeiouáéíóúàèìòùäëïöü')
    words_to_check = [
        w for w in words_to_check
        if len(w) <= 5 or (sum(1 for c in w if c in _VOWELS) / len(w)) >= 0.15
    ]

    if len(words_to_check) < 4:
        return None

    unknown = spell.unknown(words_to_check)

    # Para español: descartar formas flexionadas de palabras conocidas.
    # pyspellchecker no maneja morfología → plurales, conjugaciones y
    # adverbios de palabras válidas aparecen como "desconocidos".
    if lang == 'es':
        unknown = {w for w in unknown if not _es_inflected(w, spell)}

    from collections import Counter
    freq = Counter(words_to_check)
    misspelled = sorted(unknown, key=lambda w: -freq.get(w, 1))[:20]

    suggestions: Dict[str, List[str]] = {}
    for w in misspelled[:10]:
        cands = spell.candidates(w)
        if cands:
            suggestions[w] = sorted(cands)[:3]

    total_checked = len(words_to_check)
    error_count = len(unknown)
    error_rate = round(error_count / total_checked, 3) if total_checked else 0.0

    writing = _writing_quality(text)
    risk = _risk_level(error_rate, writing)

    return {
        'source': source,
        'language_detected': lang,
        'total_words': len(words),
        'words_checked': total_checked,
        'misspelled_count': error_count,
        'error_rate': error_rate,
        'error_rate_pct': round(error_rate * 100, 1),
        'misspelled_words': misspelled,
        'suggestions': suggestions,
        'writing_quality': writing,
        'risk_level': risk,
    }


# ── Punto de entrada principal ─────────────────────────────────────────────

def analyze_email_spelling(
    subject: str = '',
    body_text: str = '',
    body_html: str = '',
    attachments: list = None,
) -> Dict:
    results: List[Dict] = []

    def _strip_html(raw: str) -> str:
        t = re.sub(r'<style\b[^>]*>.*?</style>', ' ', raw, flags=re.DOTALL | re.IGNORECASE)
        t = re.sub(r'<script\b[^>]*>.*?</script>', ' ', t, flags=re.DOTALL | re.IGNORECASE)
        t = re.sub(r'<[^>]+>', ' ', t)
        t = re.sub(r'&[a-zA-Z]{2,8};', ' ', t)
        t = re.sub(r'&#x?[0-9a-fA-F]{1,6};', ' ', t)
        t = re.sub(r'[\u200b-\u200f\u202a-\u202e\ufeff\u00ad]', '', t)
        return t

    # Usar el texto más rico disponible para detectar idioma
    _html_plain = _strip_html(body_html or '')
    combined = f"{subject} {body_text or _html_plain}"
    lang = _detect_language(_clean_text(combined)) if combined.strip() else 'es'

    # Asunto
    if subject and len(subject.strip()) > 5:
        r = analyze_text_spelling(subject, source='subject', language=lang)
        if r:
            results.append(r)

    # Cuerpo
    primary = body_text or _strip_html(body_html or '')
    r = analyze_text_spelling(primary, source='body', language=lang)
    if r:
        results.append(r)

    # Adjuntos (solo texto extraído de PDFs)
    for att in (attachments or []):
        filename = att.get('filename', '')
        forensics = att.get('forensics', {})
        pdf_text = forensics.get('pdf_analysis', {}).get('text', '')
        if pdf_text and len(pdf_text.strip()) > 30:
            r = analyze_text_spelling(pdf_text, source=f'adjunto:{filename}', language=lang)
            if r:
                results.append(r)

    if not results:
        return {'available': False, 'reason': 'Texto insuficiente para analizar'}

    total_words   = sum(r.get('total_words', 0)      for r in results)
    total_checked = sum(r.get('words_checked', 0)    for r in results)
    total_errors  = sum(r.get('misspelled_count', 0) for r in results)
    global_rate   = round(total_errors / total_checked, 3) if total_checked else 0.0

    risk_order = {'high': 2, 'medium': 1, 'low': 0}
    worst = max(results, key=lambda r: risk_order.get(r.get('risk_level', 'low'), 0))

    # Contribución al score de phishing/spam (0–30 puntos).
    # Umbrales más conservadores: pyspellchecker para español no es perfecto
    # y falsos positivos inflaban el score en correos técnicos/profesionales.
    # Solo se penaliza cuando la tasa de error es realmente alta (>10%).
    spelling_score = 0
    if global_rate >= 0.18:
        spelling_score = 30
    elif global_rate >= 0.12:
        spelling_score = 20
    elif global_rate >= 0.08:
        spelling_score = 10
    elif global_rate >= 0.05:
        spelling_score = 4

    for r in results:
        wq = r.get('writing_quality', {})
        if wq.get('caps_ratio', 0) > 0.10:
            spelling_score = min(spelling_score + 8, 30)
        if wq.get('language_mixing'):
            spelling_score = min(spelling_score + 5, 30)

    return {
        'available': True,
        'language_detected': lang,
        'global_error_rate': global_rate,
        'global_error_rate_pct': round(global_rate * 100, 1),
        'total_words_analyzed': total_words,
        'total_misspelled': total_errors,
        'risk_level': worst.get('risk_level', 'low'),
        'spelling_score': spelling_score,
        'analyses': results,
    }
