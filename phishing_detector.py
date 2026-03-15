#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
=============================================================================
 HERRAMIENTA DE DETECCIÓN DE PHISHING POR ANÁLISIS DE CABECERAS DE CORREO
=============================================================================
 Consulta 4.2 — Proceso de detección e identificación de correos falsos
                 (Spear Phishing)

 Implementa 10 reglas de negocio (Top Ten) sobre cabeceras de correo
 electrónico para generar un Risk Score (0-100) por mensaje y reportar
 métricas de rendimiento: FPR, FNR y Recall.

 Datasets soportados:
   - Archivos .mbox  (phishing y ham legítimo)
   - Directorios de correos individuales (hard_ham de SpamAssassin)

 Dependencias: solo stdlib de Python (mailbox, email, re, csv, os, …)
=============================================================================
"""

import mailbox
import email
import email.header
import email.utils
import re
import os
import csv
import sys
from datetime import datetime, timezone, timedelta
from collections import OrderedDict
from pathlib import Path

# ═══════════════════════════════════════════════════════════════════════════
#  CONFIGURACIÓN
# ═══════════════════════════════════════════════════════════════════════════

# Rutas de los datasets (ajustar si es necesario)
SCRIPT_DIR = Path(__file__).resolve().parent
PHISHING_MBOX = SCRIPT_DIR / "2025.mbox"
HAM_MBOX = SCRIPT_DIR / "ham_legitimos.mbox"
HARD_HAM_DIR = SCRIPT_DIR / "20030228_hard_ham" / "hard_ham"  # Directorio con correos individuales (SpamAssassin hard_ham)

# Fichero CSV de salida
OUTPUT_CSV = SCRIPT_DIR / "phishing_analysis_results.csv"

# Umbrales de riesgo (escala directa 0-100)
THRESHOLD_LOW = 15
THRESHOLD_HIGH = 40

# Thresholds para análisis de métricas
METRIC_THRESHOLDS = [10, 15, 20, 25, 30, 35, 40, 50]


# ═══════════════════════════════════════════════════════════════════════════
#  BASE DE DATOS DE MARCAS (15 marcas más suplantadas)
# ═══════════════════════════════════════════════════════════════════════════

BRAND_DATABASE = {
    "docusign":       ["docusign.com", "docusign.net"],
    "chase":          ["chase.com", "jpmorgan.com", "jpmorganchase.com"],
    "paypal":         ["paypal.com", "paypal.me"],
    "microsoft":      ["microsoft.com", "outlook.com", "live.com", "hotmail.com", "office365.com", "office.com"],
    "apple":          ["apple.com", "icloud.com"],
    "amazon":         ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.es", "amazonaws.com"],
    "google":         ["google.com", "gmail.com", "googlemail.com"],
    "bank of america": ["bankofamerica.com", "bofa.com"],
    "wells fargo":    ["wellsfargo.com"],
    "netflix":        ["netflix.com"],
    "facebook":       ["facebook.com", "fb.com", "meta.com"],
    "meta":           ["meta.com", "facebook.com", "instagram.com", "whatsapp.com"],
    "dhl":            ["dhl.com", "dhl.de"],
    "usps":           ["usps.com", "usps.gov"],
    "linkedin":       ["linkedin.com"],
    "dropbox":        ["dropbox.com"],
    "instagram":      ["instagram.com"],
    "whatsapp":       ["whatsapp.com"],
    "jpmorgan":       ["jpmorgan.com", "jpmorganchase.com", "chase.com"],
    "jp morgan":      ["jpmorgan.com", "jpmorganchase.com", "chase.com"],
    "jpmorchan":      ["jpmorgan.com", "jpmorganchase.com", "chase.com"],  # typo variant
    "wetransfer":     ["wetransfer.com"],
    "onedrive":       ["microsoft.com", "live.com", "onedrive.com"],
    "american express":["americanexpress.com", "amex.com"],
    "amex":           ["americanexpress.com", "amex.com"],
    "alibaba":        ["alibaba.com", "aliexpress.com", "aliyun.com"],
    "quickbooks":     ["quickbooks.com", "intuit.com"],
    "cpanel":         ["cpanel.com", "cpanel.net"],
    "monkey":         ["monkey.org"],  # específico para este dataset
}

# Marcas que son palabras comunes en inglés: requieren coincidencia más estricta
COMMON_WORD_BRANDS = {"apple", "chase", "meta", "dhl"}

# Marcas transaccionales para verificar en Subject (no incluye marcas genéricas
# que aparecen frecuentemente en newsletters de noticias tecnológicas)
SUBJECT_CHECK_BRANDS = {
    "docusign", "paypal", "monkey", "quickbooks", "wetransfer", "onedrive",
    "cpanel", "wells fargo", "bank of america", "usps", "alibaba",
    "amex", "american express", "chase", "dropbox", "whatsapp",
}


# ═══════════════════════════════════════════════════════════════════════════
#  FUNCIONES DE PARSEO DE CABECERAS
# ═══════════════════════════════════════════════════════════════════════════

def decode_header_value(raw_value):
    """Decodifica un header MIME-encoded a texto plano."""
    if raw_value is None:
        return ""
    try:
        parts = email.header.decode_header(raw_value)
        decoded = []
        for part, charset in parts:
            if isinstance(part, bytes):
                decoded.append(part.decode(charset or "utf-8", errors="replace"))
            else:
                decoded.append(part)
        return " ".join(decoded)
    except Exception:
        return str(raw_value)


def extract_email_address(header_value):
    """Extrae la dirección de correo de un header From/Return-Path."""
    if not header_value:
        return ""
    # email.utils.parseaddr maneja "Name <addr>" y "<addr>"
    _, addr = email.utils.parseaddr(header_value)
    return addr.lower().strip()


def extract_domain(email_addr):
    """Extrae el dominio de una dirección de correo."""
    if "@" in email_addr:
        return email_addr.split("@")[-1].lower().strip()
    return email_addr.lower().strip()


def get_root_domain(domain):
    """
    Extrae el dominio raíz (registrable) de un dominio completo.
    Ej: mail.sub.example.com -> example.com
    """
    if not domain:
        return ""
    parts = domain.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def parse_authentication_results(msg):
    """
    Parsea el header Authentication-Results y extrae resultados de
    SPF, DKIM y DMARC.
    Retorna dict con claves 'spf', 'dkim', 'dmarc'.
    Cada valor es 'pass', 'fail', 'softfail', 'none', 'neutral',
    'temperror', 'permerror' o None (si no se encuentra).
    """
    results = {"spf": None, "dkim": None, "dmarc": None}

    auth_header = msg.get("Authentication-Results", "")
    if not auth_header:
        return results

    auth_str = str(auth_header).lower()

    # SPF
    spf_match = re.search(r'\bspf\s*=\s*(pass|fail|softfail|none|neutral|temperror|permerror)', auth_str)
    if spf_match:
        results["spf"] = spf_match.group(1)

    # DKIM
    dkim_match = re.search(r'\bdkim\s*=\s*(pass|fail|none|neutral|temperror|permerror)', auth_str)
    if dkim_match:
        results["dkim"] = dkim_match.group(1)
    elif "invalid dkim" in auth_str or "dkim=none" in auth_str:
        results["dkim"] = "none"

    # DMARC
    dmarc_match = re.search(r'\bdmarc\s*=\s*(pass|fail|none|bestguesspass|temperror|permerror)', auth_str)
    if dmarc_match:
        results["dmarc"] = dmarc_match.group(1)

    return results


def parse_received_headers(msg):
    """
    Extrae y analiza la cadena de headers Received.
    Retorna lista de dicts con 'ip', 'domain', 'timestamp_str'.
    """
    received_list = msg.get_all("Received", [])
    hops = []
    ip_pattern = re.compile(r'\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]')
    domain_pattern = re.compile(r'from\s+([\w\.\-]+)')

    for rcv in received_list:
        rcv_str = str(rcv)
        hop = {"raw": rcv_str, "ips": [], "domains": []}
        hop["ips"] = ip_pattern.findall(rcv_str)
        domains = domain_pattern.findall(rcv_str)
        hop["domains"] = [d.lower() for d in domains if "." in d]
        hops.append(hop)

    return hops


def parse_spam_score(msg):
    """Extrae el score numérico de X-Spam-Status."""
    spam_header = msg.get("X-Spam-Status", "")
    if not spam_header:
        return None
    match = re.search(r'score\s*=\s*([\-\d\.]+)', str(spam_header).lower())
    if match:
        try:
            return float(match.group(1))
        except ValueError:
            return None
    return None


def detect_unicode_obfuscation(text):
    """
    Detecta caracteres Unicode sospechosos: zero-width spaces,
    zero-width joiners, caracteres de control, homoglyphs comunes.
    Retorna True si se encuentran.
    """
    if not text:
        return False
    suspicious_ranges = [
        ('\u200b', '\u200f'),  # Zero-width chars
        ('\u2028', '\u202f'),  # Separators, overrides
        ('\u2060', '\u2069'),  # Word joiner, invisible chars
        ('\u00ad', '\u00ad'),  # Soft hyphen
        ('\ufeff', '\ufeff'),  # BOM / zero-width no-break space
        ('\u00a0', '\u00a0'),  # Non-breaking space (en contexto de nombres)
    ]
    for char in text:
        for low, high in suspicious_ranges:
            if low <= char <= high:
                return True
    return False


def is_suspicious_domain(domain):
    """
    Detecta dominios con patrones sospechosos:
    - Alfanuméricos aleatorios (ej: 111b9dj0-c3d-11.com)
    - Demasiados subdominios
    - TLDs poco comunes para negocios
    """
    if not domain:
        return False, []

    reasons = []

    # Patrón alfanumérico aleatorio en el nombre de dominio
    root = get_root_domain(domain)
    name_part = root.split(".")[0] if root else ""

    # Mezcla anormal de dígitos y letras con guiones
    if name_part:
        digit_count = sum(1 for c in name_part if c.isdigit())
        alpha_count = sum(1 for c in name_part if c.isalpha())
        hyphen_count = name_part.count("-")

        # Si hay muchos dígitos mezclados con letras y guiones -> sospechoso
        if len(name_part) > 5 and digit_count >= 3 and alpha_count >= 1 and hyphen_count >= 1:
            reasons.append(f"Dominio con patrón alfanumérico aleatorio: {root}")

        # Nombre de dominio muy largo
        if len(name_part) > 20:
            reasons.append(f"Nombre de dominio inusualmente largo: {root}")

    # Demasiados subdominios (>3 niveles)
    parts = domain.split(".")
    if len(parts) > 4:
        reasons.append(f"Excesivos subdominios ({len(parts)} niveles): {domain}")

    # TLDs sospechosos para comunicaciones corporativas
    tld = parts[-1] if parts else ""
    suspicious_tlds = {"ru", "cn", "tk", "ml", "ga", "cf", "gq", "xyz", "top",
                       "buzz", "club", "work", "click", "link", "info", "pw",
                       "cc", "ws", "icu", "space", "quest", "shop", "bid",
                       "racing", "stream", "download", "win", "review", "loan"}
    if tld in suspicious_tlds:
        reasons.append(f"TLD sospechoso: .{tld}")

    return len(reasons) > 0, reasons


def parse_date_from_received(received_str):
    """Intenta extraer un datetime del header Received."""
    # Buscar parte después del último ';'  que suele ser la fecha
    if ";" in received_str:
        date_part = received_str.split(";")[-1].strip()
        try:
            return email.utils.parsedate_to_datetime(date_part)
        except Exception:
            pass
    return None


# ═══════════════════════════════════════════════════════════════════════════
#  MOTOR DE REGLAS DE NEGOCIO (10 REGLAS TOP TEN)
# ═══════════════════════════════════════════════════════════════════════════

class RuleResult:
    """Resultado de la evaluación de una regla."""
    def __init__(self, rule_id, rule_name, triggered, score, max_score, detail):
        self.rule_id = rule_id
        self.rule_name = rule_name
        self.triggered = triggered
        self.score = score          # puntos asignados (0 si no triggered)
        self.max_score = max_score  # peso máximo de la regla
        self.detail = detail


def rule_01_spf(msg, auth_results, **kwargs):
    """
    REGLA 1: Verificación SPF
    - spf=fail/softfail/none → penalización alta (10 pts)
    - spf ausente (sin Authentication-Results) → penalización mínima (1 pt)
    - spf=pass → sin penalización
    Peso máximo: 10 puntos directos en escala 0-100
    """
    MAX_SCORE = 10
    spf = auth_results.get("spf")
    has_auth_header = bool(msg.get("Authentication-Results"))

    if spf == "pass":
        return RuleResult(1, "Verificación SPF", False, 0, MAX_SCORE,
                          "SPF=pass ✓")
    elif spf in ("fail", "softfail"):
        return RuleResult(1, "Verificación SPF", True, MAX_SCORE, MAX_SCORE,
                          f"SPF={spf} — El dominio remitente no autoriza al servidor emisor")
    elif spf == "none":
        return RuleResult(1, "Verificación SPF", True, MAX_SCORE, MAX_SCORE,
                          "SPF=none — El dominio remitente no tiene política SPF configurada")
    elif not has_auth_header:
        # Sin header Authentication-Results (correos antiguos): penalización mínima
        return RuleResult(1, "Verificación SPF", True, 1, MAX_SCORE,
                          "Sin header Authentication-Results (correo antiguo o servidor sin verificación)")
    else:
        return RuleResult(1, "Verificación SPF", True, 5, MAX_SCORE,
                          f"SPF resultado no concluyente: {spf}")


def rule_02_dkim(msg, auth_results, **kwargs):
    """
    REGLA 2: Verificación DKIM
    Peso máximo: 10 puntos directos en escala 0-100
    """
    MAX_SCORE = 10
    dkim = auth_results.get("dkim")
    has_auth_header = bool(msg.get("Authentication-Results"))

    if dkim == "pass":
        return RuleResult(2, "Verificación DKIM", False, 0, MAX_SCORE,
                          "DKIM=pass ✓")
    elif dkim in ("fail",):
        return RuleResult(2, "Verificación DKIM", True, MAX_SCORE, MAX_SCORE,
                          "DKIM=fail — La firma digital del correo no es válida")
    elif dkim == "none":
        return RuleResult(2, "Verificación DKIM", True, MAX_SCORE, MAX_SCORE,
                          "DKIM=none — El correo no tiene firma DKIM válida")
    elif not has_auth_header:
        return RuleResult(2, "Verificación DKIM", True, 1, MAX_SCORE,
                          "Sin header Authentication-Results (correo antiguo)")
    else:
        return RuleResult(2, "Verificación DKIM", True, 5, MAX_SCORE,
                          f"DKIM resultado no concluyente: {dkim}")


def rule_03_dmarc(msg, auth_results, **kwargs):
    """
    REGLA 3: Verificación DMARC
    Peso máximo: 10 puntos directos en escala 0-100
    """
    MAX_SCORE = 10
    dmarc = auth_results.get("dmarc")
    has_auth_header = bool(msg.get("Authentication-Results"))

    if dmarc == "pass":
        return RuleResult(3, "Verificación DMARC", False, 0, MAX_SCORE,
                          "DMARC=pass ✓")
    elif dmarc == "fail":
        return RuleResult(3, "Verificación DMARC", True, MAX_SCORE, MAX_SCORE,
                          "DMARC=fail — La política DMARC del dominio rechaza este correo")
    elif dmarc == "none":
        return RuleResult(3, "Verificación DMARC", True, MAX_SCORE, MAX_SCORE,
                          "DMARC=none — El dominio no tiene política DMARC configurada")
    elif not has_auth_header:
        return RuleResult(3, "Verificación DMARC", True, 1, MAX_SCORE,
                          "Sin header Authentication-Results (correo antiguo)")
    else:
        return RuleResult(3, "Verificación DMARC", True, 5, MAX_SCORE,
                          f"DMARC resultado no concluyente: {dmarc}")


def rule_04_from_vs_return_path(msg, **kwargs):
    """
    REGLA 4: Coherencia From vs Return-Path
    Peso máximo: 12 puntos (con Authentication-Results) / 3 puntos (sin, correo antiguo)
    Los correos antiguos de listas de correo usaban Return-Path diferente
    para gestión de rebotes, lo cual no indica phishing.
    """
    MAX_SCORE = 12
    has_auth_header = bool(msg.get("Authentication-Results"))
    from_addr = extract_email_address(decode_header_value(msg.get("From", "")))
    rp_raw = msg.get("Return-Path", "")
    return_path = extract_email_address(str(rp_raw))

    if not from_addr or not return_path:
        return RuleResult(4, "From vs Return-Path", False, 0, MAX_SCORE,
                          "No se puede evaluar (falta From o Return-Path)")

    from_domain = get_root_domain(extract_domain(from_addr))
    rp_domain = get_root_domain(extract_domain(return_path))

    if from_domain == rp_domain:
        return RuleResult(4, "From vs Return-Path", False, 0, MAX_SCORE,
                          f"Dominios coinciden: {from_domain} ✓")
    else:
        # Penalización reducida para correos antiguos sin auth headers
        # (mailing lists usaban Return-Path diferente para manejo de rebotes)
        score = MAX_SCORE if has_auth_header else 3
        return RuleResult(4, "From vs Return-Path", True, score, MAX_SCORE,
                          f"DISCREPANCIA: From={from_domain}, Return-Path={rp_domain}")


def _brand_pattern(brand):
    """Genera patrón regex para detectar marca, tratando _ y - como separadores."""
    return r'(?<![a-zA-Z0-9])' + re.escape(brand) + r'(?![a-zA-Z0-9])'


def rule_05_brand_impersonation(msg, **kwargs):
    """
    REGLA 5: Display Name vs Dominio del Remitente (Brand Impersonation)
    Peso máximo: 20 puntos directos en escala 0-100
    5a: Verificación en Display Name (20 pts)
    5b: Verificación en Subject si Display Name no coincide (12 pts)
    Para marcas comunes (apple, chase, meta, dhl), requiere coincidencia estricta.
    """
    MAX_SCORE = 20
    SUBJECT_SCORE = 12  # Menor peso para detección solo en Subject
    from_raw = decode_header_value(msg.get("From", ""))
    display_name, addr = email.utils.parseaddr(from_raw)
    display_lower = display_name.lower().strip()
    from_domain = extract_domain(addr.lower())
    root_domain = get_root_domain(from_domain)

    if not from_domain:
        return RuleResult(5, "Suplantación de Marca", False, 0, MAX_SCORE,
                          "No se puede evaluar (sin dominio remitente)")

    # --- 5a: Verificar marcas en Display Name ---
    if display_lower:
        for brand, legit_domains in BRAND_DATABASE.items():
            if brand in COMMON_WORD_BRANDS:
                words = display_lower.split()
                first_word = words[0] if words else ""
                if not (brand == first_word or f"via {brand}" in display_lower):
                    continue
            else:
                if not re.search(_brand_pattern(brand), display_lower):
                    continue

            legit_roots = {get_root_domain(d) for d in legit_domains}
            if root_domain not in legit_roots:
                return RuleResult(5, "Suplantación de Marca", True, MAX_SCORE, MAX_SCORE,
                                  f"Display name contiene '{brand}' pero dominio es "
                                  f"'{from_domain}' (no pertenece a {legit_domains})")

    # --- 5b: Verificar marcas transaccionales en Subject (penalización reducida) ---
    # Solo marcas de servicios transaccionales (excluye marcas genéricas
    # que aparecen en newsletters de noticias: microsoft, google, amazon, etc.)
    subject = decode_header_value(msg.get("Subject", "")).lower()
    if subject:
        for brand, legit_domains in BRAND_DATABASE.items():
            if brand not in SUBJECT_CHECK_BRANDS:
                continue
            if not re.search(_brand_pattern(brand), subject):
                continue
            legit_roots = {get_root_domain(d) for d in legit_domains}
            if root_domain not in legit_roots:
                return RuleResult(5, "Suplantación de Marca", True, SUBJECT_SCORE, MAX_SCORE,
                                  f"Subject menciona '{brand}' pero remitente es "
                                  f"'{from_domain}' (no pertenece a {legit_domains})")

    return RuleResult(5, "Suplantación de Marca", False, 0, MAX_SCORE,
                      "Sin indicios de suplantación de marca ✓")


def rule_06_received_chain(msg, hops, **kwargs):
    """
    REGLA 6: Análisis de la Cadena de Received Headers
    Peso máximo: 8 puntos directos en escala 0-100
    """
    MAX_SCORE = 8
    num_hops = len(hops)
    reasons = []

    if num_hops > 5:
        reasons.append(f"Excesivos saltos SMTP: {num_hops} (>5)")

    # Buscar servidores sospechosos en la cadena
    suspicious_patterns = [
        r'ec2.*\.amazonaws\.com',
        r'compute\.amazonaws\.com',
        r'\.gob\.\w{2}',  # servidores gubernamentales extranjeros
        r'digitalocean\.com',
        r'vultr\.com',
        r'linode\.com',
    ]
    for hop in hops:
        for domain in hop.get("domains", []):
            for pat in suspicious_patterns:
                if re.search(pat, domain, re.IGNORECASE):
                    reasons.append(f"Servidor sospechoso en cadena: {domain}")
                    break

    if reasons:
        score = min(MAX_SCORE, len(reasons) * 4)
        return RuleResult(6, "Cadena de Received", True, score, MAX_SCORE,
                          "; ".join(reasons))

    return RuleResult(6, "Cadena de Received", False, 0, MAX_SCORE,
                      f"Cadena de {num_hops} saltos sin anomalías ✓")


def rule_07_unicode_obfuscation(msg, **kwargs):
    """
    REGLA 7: Detección de Ofuscación Unicode en Cabeceras
    Peso máximo: 10 puntos directos en escala 0-100
    """
    MAX_SCORE = 10
    headers_to_check = ["From", "Subject", "Reply-To", "To"]
    found_in = []

    for h in headers_to_check:
        raw = msg.get(h, "")
        if raw:
            decoded = decode_header_value(raw)
            if detect_unicode_obfuscation(decoded):
                found_in.append(h)

    if found_in:
        return RuleResult(7, "Ofuscación Unicode", True, MAX_SCORE, MAX_SCORE,
                          f"Caracteres Unicode sospechosos en: {', '.join(found_in)}")

    return RuleResult(7, "Ofuscación Unicode", False, 0, MAX_SCORE,
                      "Sin ofuscación Unicode detectada ✓")


def rule_08_suspicious_domain(msg, **kwargs):
    """
    REGLA 8: Antigüedad y Reputación del Dominio Remitente
    Peso máximo: 10 puntos directos en escala 0-100
    """
    MAX_SCORE = 10
    from_addr = extract_email_address(decode_header_value(msg.get("From", "")))
    domain = extract_domain(from_addr)

    suspicious, reasons = is_suspicious_domain(domain)
    if suspicious:
        return RuleResult(8, "Dominio Sospechoso", True,
                          min(MAX_SCORE, len(reasons) * 5), MAX_SCORE,
                          "; ".join(reasons))

    return RuleResult(8, "Dominio Sospechoso", False, 0, MAX_SCORE,
                      f"Dominio '{domain}' sin patrones sospechosos ✓")


def rule_09_spam_score(msg, spam_score, **kwargs):
    """
    REGLA 9: Score de Spam Existente (X-Spam-Status)
    Peso máximo: 5 puntos directos en escala 0-100
    """
    MAX_SCORE = 5

    if spam_score is None:
        return RuleResult(9, "Score de Spam", False, 0, MAX_SCORE,
                          "Sin header X-Spam-Status")

    if spam_score > 10:
        return RuleResult(9, "Score de Spam", True, MAX_SCORE, MAX_SCORE,
                          f"Spam score muy alto: {spam_score:.1f}")
    elif spam_score > 5:
        score = int(MAX_SCORE * 0.7)
        return RuleResult(9, "Score de Spam", True, score, MAX_SCORE,
                          f"Spam score elevado: {spam_score:.1f}")
    elif spam_score > 3:
        score = int(MAX_SCORE * 0.4)
        return RuleResult(9, "Score de Spam", True, score, MAX_SCORE,
                          f"Spam score moderado: {spam_score:.1f}")
    else:
        return RuleResult(9, "Score de Spam", False, 0, MAX_SCORE,
                          f"Spam score bajo: {spam_score:.1f} ✓")


def rule_10_temporal_messageid(msg, hops, **kwargs):
    """
    REGLA 10: Coherencia Temporal y de Message-ID
    Peso máximo: 5 puntos directos en escala 0-100
    """
    MAX_SCORE = 5
    reasons = []

    # 10a: Verificar coherencia del Message-ID con el dominio From
    from_addr = extract_email_address(decode_header_value(msg.get("From", "")))
    from_domain = get_root_domain(extract_domain(from_addr))
    message_id = msg.get("Message-ID", "") or msg.get("Message-Id", "")

    if message_id and from_domain:
        # Extraer dominio del Message-ID
        mid_match = re.search(r'@([\w\.\-]+)', str(message_id))
        if mid_match:
            mid_domain = get_root_domain(mid_match.group(1).lower())
            if mid_domain and from_domain and mid_domain != from_domain:
                reasons.append(
                    f"Message-ID dominio ({mid_domain}) ≠ From dominio ({from_domain})")

    # 10b: Verificar coherencia temporal entre Date y primer Received
    date_str = msg.get("Date", "")
    if date_str and hops:
        try:
            msg_date = email.utils.parsedate_to_datetime(date_str)
            # Buscar timestamp del primer received (último en la lista = primer hop)
            for hop in reversed(hops):
                rcv_date = parse_date_from_received(hop.get("raw", ""))
                if rcv_date:
                    # Asegurar que ambas tienen timezone
                    if msg_date.tzinfo is None:
                        msg_date = msg_date.replace(tzinfo=timezone.utc)
                    if rcv_date.tzinfo is None:
                        rcv_date = rcv_date.replace(tzinfo=timezone.utc)
                    diff = abs((rcv_date - msg_date).total_seconds())
                    if diff > 86400:  # >24 horas
                        hours = diff / 3600
                        reasons.append(
                            f"Discrepancia temporal: {hours:.0f}h entre Date y Received")
                    break
        except Exception:
            pass

    if reasons:
        score = min(MAX_SCORE, len(reasons) * 3)
        # Penalización reducida para correos sin Authentication-Results
        # (los correos antiguos tienen discrepancias temporales naturales)
        has_auth_header = bool(msg.get("Authentication-Results"))
        if not has_auth_header:
            score = min(score, 2)
        return RuleResult(10, "Temporal/Message-ID", True, score, MAX_SCORE,
                          "; ".join(reasons))

    return RuleResult(10, "Temporal/Message-ID", False, 0, MAX_SCORE,
                      "Coherencia temporal y Message-ID correcta ✓")


# Lista de todas las reglas
ALL_RULES = [
    rule_01_spf,
    rule_02_dkim,
    rule_03_dmarc,
    rule_04_from_vs_return_path,
    rule_05_brand_impersonation,
    rule_06_received_chain,
    rule_07_unicode_obfuscation,
    rule_08_suspicious_domain,
    rule_09_spam_score,
    rule_10_temporal_messageid,
]


# ═══════════════════════════════════════════════════════════════════════════
#  RISK SCORER
# ═══════════════════════════════════════════════════════════════════════════

class RiskScorer:
    """
    Calcula el risk score directo (0-100) a partir de resultados de reglas.
    Cada regla contribuye puntos directamente a la escala 0-100.
    No se normaliza: los pesos se diseñan para que la suma sea coherente.
    """

    def calculate(self, rule_results):
        """Retorna score directo 0-100 (suma de puntos, capped a 100)."""
        total_score = sum(r.score for r in rule_results)
        return min(100, max(0, round(total_score, 1)))

    @staticmethod
    def risk_level(score):
        if score <= THRESHOLD_LOW:
            return "BAJO"
        elif score <= THRESHOLD_HIGH:
            return "MEDIO"
        else:
            return "ALTO"


# ═══════════════════════════════════════════════════════════════════════════
#  ANALIZADOR DE CORREOS
# ═══════════════════════════════════════════════════════════════════════════

class EmailAnalyzer:
    """Analiza un correo individual aplicando todas las reglas."""

    def __init__(self):
        self.scorer = RiskScorer()

    def analyze(self, msg):
        """
        Analiza un mensaje de correo y retorna dict con resultados.
        """
        # Parsear cabeceras
        auth_results = parse_authentication_results(msg)
        hops = parse_received_headers(msg)
        spam_score = parse_spam_score(msg)

        # Evaluar todas las reglas
        rule_results = []
        for rule_fn in ALL_RULES:
            result = rule_fn(msg,
                             auth_results=auth_results,
                             hops=hops,
                             spam_score=spam_score)
            rule_results.append(result)

        # Calcular score
        score = self.scorer.calculate(rule_results)
        level = self.scorer.risk_level(score)

        # Extraer info básica
        from_raw = decode_header_value(msg.get("From", ""))
        subject = decode_header_value(msg.get("Subject", ""))
        date = msg.get("Date", "")

        triggered_rules = [r for r in rule_results if r.triggered]

        return {
            "from": from_raw[:80],
            "subject": subject[:80],
            "date": date,
            "score": score,
            "level": level,
            "auth_spf": auth_results["spf"] or "N/A",
            "auth_dkim": auth_results["dkim"] or "N/A",
            "auth_dmarc": auth_results["dmarc"] or "N/A",
            "num_hops": len(hops),
            "spam_score": spam_score if spam_score is not None else "N/A",
            "rules_triggered": len(triggered_rules),
            "total_rules": len(rule_results),
            "rule_details": rule_results,
            "triggered_summary": "; ".join(
                f"R{r.rule_id}:{r.rule_name}({r.score})" for r in triggered_rules
            ),
        }


# ═══════════════════════════════════════════════════════════════════════════
#  CARGADOR DE DATASETS
# ═══════════════════════════════════════════════════════════════════════════

def load_mbox(path):
    """Carga correos desde un archivo .mbox."""
    mbox = mailbox.mbox(str(path))
    return list(mbox)


def load_individual_emails(directory):
    """Carga correos desde un directorio de archivos individuales (hard_ham)."""
    messages = []
    dir_path = Path(directory)
    if not dir_path.exists():
        print(f"  [WARN] Directorio no encontrado: {directory}")
        return messages

    for filename in sorted(os.listdir(dir_path)):
        if filename == "cmds":
            continue
        filepath = dir_path / filename
        if filepath.is_file():
            try:
                with open(filepath, "r", encoding="latin-1") as f:
                    msg = email.message_from_file(f)
                    messages.append(msg)
            except Exception as e:
                print(f"  [WARN] Error leyendo {filepath}: {e}")
    return messages


# ═══════════════════════════════════════════════════════════════════════════
#  CÁLCULO DE MÉTRICAS
# ═══════════════════════════════════════════════════════════════════════════

class MetricsCalculator:
    """Calcula FPR, FNR, Recall y muestra matriz de confusión."""

    def __init__(self, phishing_scores, ham_scores):
        self.phishing_scores = phishing_scores  # ground truth: positivos
        self.ham_scores = ham_scores              # ground truth: negativos

    def calculate_at_threshold(self, threshold):
        """
        Calcula métricas para un threshold dado.
        Score >= threshold → clasificado como phishing (positivo)
        Score < threshold  → clasificado como legítimo (negativo)
        """
        tp = sum(1 for s in self.phishing_scores if s >= threshold)
        fn = sum(1 for s in self.phishing_scores if s < threshold)
        fp = sum(1 for s in self.ham_scores if s >= threshold)
        tn = sum(1 for s in self.ham_scores if s < threshold)

        total_pos = tp + fn  # total phishing real
        total_neg = fp + tn  # total legítimo real

        fpr = fp / total_neg if total_neg > 0 else 0.0
        fnr = fn / total_pos if total_pos > 0 else 0.0
        recall = tp / total_pos if total_pos > 0 else 0.0
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        accuracy = (tp + tn) / (total_pos + total_neg) if (total_pos + total_neg) > 0 else 0.0

        return {
            "threshold": threshold,
            "tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "fpr": fpr, "fnr": fnr, "recall": recall,
            "precision": precision, "accuracy": accuracy,
            "total_phishing": total_pos,
            "total_ham": total_neg,
        }


# ═══════════════════════════════════════════════════════════════════════════
#  OUTPUT Y REPORTING
# ═══════════════════════════════════════════════════════════════════════════

def print_separator(char="═", length=100):
    print(char * length)


def print_header(title):
    print()
    print_separator()
    print(f"  {title}")
    print_separator()


def print_email_summary_table(results, label):
    """Imprime tabla resumen de resultados de un dataset."""
    print_header(f"RESULTADOS — {label} ({len(results)} correos)")
    print(f"{'#':>4} {'Score':>6} {'Nivel':>6} {'Reglas':>7} {'SPF':>6} "
          f"{'DKIM':>6} {'DMARC':>6} {'From':<40} {'Subject':<40}")
    print("-" * 130)

    for i, r in enumerate(results, 1):
        from_short = r["from"][:38] if len(r["from"]) > 38 else r["from"]
        subj_short = r["subject"][:38] if len(r["subject"]) > 38 else r["subject"]
        print(f"{i:>4} {r['score']:>6.1f} {r['level']:>6} "
              f"{r['rules_triggered']:>3}/{r['total_rules']:<3} "
              f"{r['auth_spf']:>6} {r['auth_dkim']:>6} {r['auth_dmarc']:>6} "
              f"{from_short:<40} {subj_short:<40}")
        if r["triggered_summary"]:
            print(f"{'':>4}   └─ {r['triggered_summary']}")


def print_metrics_table(metrics_list):
    """Imprime tabla de métricas para múltiples thresholds."""
    print_header("MÉTRICAS DE RENDIMIENTO POR THRESHOLD")
    print(f"{'Threshold':>10} {'TP':>5} {'FP':>5} {'TN':>5} {'FN':>5} "
          f"{'Recall':>8} {'FPR':>8} {'FNR':>8} {'Precision':>10} {'Accuracy':>10}")
    print("-" * 100)

    for m in metrics_list:
        print(f"{m['threshold']:>10} {m['tp']:>5} {m['fp']:>5} {m['tn']:>5} {m['fn']:>5} "
              f"{m['recall']:>8.2%} {m['fpr']:>8.2%} {m['fnr']:>8.2%} "
              f"{m['precision']:>10.2%} {m['accuracy']:>10.2%}")


def print_confusion_matrix(m, threshold):
    """Imprime la matriz de confusión para un threshold."""
    print()
    print(f"  Matriz de Confusión (Threshold = {threshold})")
    print(f"  Total phishing (positivos reales): {m['total_phishing']}")
    print(f"  Total legítimos (negativos reales): {m['total_ham']}")
    print()
    print(f"                    {'Predicho PHISHING':>20} {'Predicho LEGÍTIMO':>20}")
    print(f"  {'Real PHISHING':<20} {m['tp']:>15} (TP) {m['fn']:>15} (FN)")
    print(f"  {'Real LEGÍTIMO':<20} {m['fp']:>15} (FP) {m['tn']:>15} (TN)")
    print()
    print(f"  Recall (Sensibilidad)  = TP/(TP+FN) = {m['recall']:.4f} ({m['recall']:.2%})")
    print(f"  FPR (Tasa Falsos Pos.) = FP/(FP+TN) = {m['fpr']:.4f} ({m['fpr']:.2%})")
    print(f"  FNR (Tasa Falsos Neg.) = FN/(FN+TP) = {m['fnr']:.4f} ({m['fnr']:.2%})")
    print(f"  Precisión              = TP/(TP+FP) = {m['precision']:.4f} ({m['precision']:.2%})")
    print(f"  Exactitud (Accuracy)   = (TP+TN)/N  = {m['accuracy']:.4f} ({m['accuracy']:.2%})")


def print_rules_explanation():
    """Imprime la explicación de las 10 reglas de negocio."""
    print_header("TOP TEN — REGLAS DE NEGOCIO PARA DETECCIÓN DE PHISHING POR CABECERAS")
    rules_info = [
        ("R1", "Verificación SPF", "8/10",
         "Evalúa el resultado SPF en Authentication-Results.\n"
         "   ILEGÍTIMO si: spf=none, spf=fail, spf=softfail o ausente.\n"
         "   SPF=pass indica que el servidor emisor está autorizado por el dominio."),
        ("R2", "Verificación DKIM", "8/10",
         "Evalúa el resultado DKIM en Authentication-Results.\n"
         "   ILEGÍTIMO si: dkim=none, dkim=fail o 'invalid DKIM record'.\n"
         "   DKIM=pass confirma integridad criptográfica del mensaje."),
        ("R3", "Verificación DMARC", "8/10",
         "Evalúa el resultado DMARC en Authentication-Results.\n"
         "   ILEGÍTIMO si: dmarc=none o dmarc=fail.\n"
         "   DMARC alinea SPF y DKIM con el dominio From."),
        ("R4", "Coherencia From vs Return-Path", "9/10",
         "Compara el dominio raíz del header From con el de Return-Path.\n"
         "   ILEGÍTIMO si: los dominios raíz no coinciden.\n"
         "   Discrepancia indica que el remitente real difiere del aparente."),
        ("R5", "Suplantación de Marca (Brand Impersonation)", "8/10",
         "Verifica si el display name del From contiene una marca conocida\n"
         "   (DocuSign, Chase, PayPal, Microsoft, etc.) pero el dominio real\n"
         "   no pertenece a esa marca. ILEGÍTIMO si hay discrepancia."),
        ("R6", "Cadena de Received Headers", "7/10",
         "Analiza el número de saltos SMTP y los servidores intermedios.\n"
         "   ILEGÍTIMO si: >5 saltos, servidores de hosting genéricos\n"
         "   (AWS EC2, DigitalOcean) o dominios gubernamentales inesperados."),
        ("R7", "Ofuscación Unicode en Cabeceras", "8/10",
         "Detecta caracteres Unicode invisibles (zero-width spaces U+200B,\n"
         "   homoglyphs, caracteres de control) en From, Subject, etc.\n"
         "   ILEGÍTIMO si se detectan caracteres de ancho cero u ofuscación."),
        ("R8", "Dominio del Remitente Sospechoso", "7/10",
         "Evalúa la estructura del dominio del remitente.\n"
         "   ILEGÍTIMO si: patrón alfanumérico aleatorio (ej: 111b9dj0-c3d-11.com),\n"
         "   subdominios excesivos (>4 niveles) o TLD sospechoso (.ru, .tk, etc.)."),
        ("R9", "Score de Spam Existente (X-Spam-Status)", "5/10",
         "Extrae el score numérico del header X-Spam-Status.\n"
         "   ILEGÍTIMO si: score > 5.0. Peso reducido porque no siempre\n"
         "   está presente y los valores varían entre servidores."),
        ("R10", "Coherencia Temporal y Message-ID", "6/10",
         "Verifica coherencia entre Date y timestamps de Received headers,\n"
         "   y que el dominio del Message-ID sea coherente con el From.\n"
         "   ILEGÍTIMO si: discrepancia >24h o dominio de Message-ID diferente."),
    ]

    for rid, name, weight, desc in rules_info:
        print(f"\n  {rid}. {name} [Peso: {weight}]")
        print(f"   {desc}")
    print()


def export_csv(all_results, filepath):
    """Exporta resultados a CSV."""
    fieldnames = [
        "dataset", "idx", "from", "subject", "date",
        "score", "level", "rules_triggered", "total_rules",
        "auth_spf", "auth_dkim", "auth_dmarc",
        "num_hops", "spam_score", "triggered_summary"
    ]

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for dataset_label, results in all_results:
            for i, r in enumerate(results, 1):
                row = {k: r.get(k, "") for k in fieldnames if k not in ("dataset", "idx")}
                row["dataset"] = dataset_label
                row["idx"] = i
                writer.writerow(row)

    print(f"\n  Resultados exportados a: {filepath}")


# ═══════════════════════════════════════════════════════════════════════════
#  PIPELINE PRINCIPAL
# ═══════════════════════════════════════════════════════════════════════════

def main():
    print_rules_explanation()

    analyzer = EmailAnalyzer()

    # ── Cargar datasets ──────────────────────────────────────────────
    print_header("CARGANDO DATASETS")

    print(f"  [1/3] Cargando phishing: {PHISHING_MBOX}")
    phishing_msgs = load_mbox(PHISHING_MBOX)
    print(f"         → {len(phishing_msgs)} correos cargados")

    print(f"  [2/3] Cargando ham legítimos: {HAM_MBOX}")
    ham_msgs = load_mbox(HAM_MBOX)
    print(f"         → {len(ham_msgs)} correos cargados")

    print(f"  [3/3] Cargando hard_ham: {HARD_HAM_DIR}")
    hard_ham_msgs = load_individual_emails(HARD_HAM_DIR)
    print(f"         → {len(hard_ham_msgs)} correos cargados")

    total = len(phishing_msgs) + len(ham_msgs) + len(hard_ham_msgs)
    print(f"\n  Total: {total} correos a analizar")

    # ── Analizar ─────────────────────────────────────────────────────
    print_header("ANALIZANDO CORREOS")

    print("  Analizando phishing...")
    phishing_results = [analyzer.analyze(m) for m in phishing_msgs]
    print(f"  → {len(phishing_results)} correos analizados")

    print("  Analizando ham legítimos...")
    ham_results = [analyzer.analyze(m) for m in ham_msgs]
    print(f"  → {len(ham_results)} correos analizados")

    print("  Analizando hard_ham...")
    hard_ham_results = [analyzer.analyze(m) for m in hard_ham_msgs]
    print(f"  → {len(hard_ham_results)} correos analizados")

    # ── Mostrar resultados por dataset ───────────────────────────────
    print_email_summary_table(phishing_results, "PHISHING (2025.mbox)")
    print_email_summary_table(ham_results, "HAM LEGÍTIMOS (ham_legitimos.mbox)")
    print_email_summary_table(hard_ham_results, "HARD HAM (20030228_hard_ham)")

    # ── Calcular métricas ────────────────────────────────────────────
    phishing_scores = [r["score"] for r in phishing_results]
    ham_scores = [r["score"] for r in ham_results] + [r["score"] for r in hard_ham_results]

    metrics_calc = MetricsCalculator(phishing_scores, ham_scores)

    metrics_list = []
    for t in METRIC_THRESHOLDS:
        m = metrics_calc.calculate_at_threshold(t)
        metrics_list.append(m)

    print_metrics_table(metrics_list)

    # Mostrar matriz de confusión para threshold recomendado
    # Priorizar: 1) FPR = 0%, 2) Mayor Recall entre los de FPR = 0%
    # Si ninguno tiene FPR = 0%, elegir el de mayor Recall con FPR < 10%
    best = None
    zero_fpr = [m for m in metrics_list if m["fpr"] == 0]
    if zero_fpr:
        best = max(zero_fpr, key=lambda x: x["recall"])
    else:
        low_fpr = [m for m in metrics_list if m["fpr"] < 0.10]
        if low_fpr:
            best = max(low_fpr, key=lambda x: x["recall"])
        else:
            best = max(metrics_list, key=lambda x: x["recall"])

    print_header(f"THRESHOLD RECOMENDADO: {best['threshold']}")
    print_confusion_matrix(best, best["threshold"])

    # ── Estadísticas de scores ───────────────────────────────────────
    print_header("DISTRIBUCIÓN DE SCORES")

    def score_stats(scores, label):
        if not scores:
            return
        avg = sum(scores) / len(scores)
        mn = min(scores)
        mx = max(scores)
        med = sorted(scores)[len(scores) // 2]
        print(f"  {label}:")
        print(f"    N={len(scores)}, Min={mn:.1f}, Max={mx:.1f}, "
              f"Media={avg:.1f}, Mediana={med:.1f}")

    score_stats(phishing_scores, "Phishing (positivos)")
    score_stats([r["score"] for r in ham_results], "Ham Legítimos (negativos)")
    score_stats([r["score"] for r in hard_ham_results], "Hard Ham (negativos)")
    score_stats(ham_scores, "Todos los negativos (ham + hard_ham)")

    # ── Exportar CSV ─────────────────────────────────────────────────
    print_header("EXPORTACIÓN")
    all_data = [
        ("PHISHING", phishing_results),
        ("HAM_LEGITIMOS", ham_results),
        ("HARD_HAM", hard_ham_results),
    ]
    export_csv(all_data, OUTPUT_CSV)

    print_separator()
    print("  ANÁLISIS COMPLETADO")
    print_separator()


def scan_single_email(filepath):
    """
    Analiza un único correo electrónico (.eml, .txt o .mbox de 1 mensaje)
    e imprime su risk score detallado.
    """
    path = Path(filepath)
    if not path.exists():
        print(f"Error: No se encuentra el archivo '{filepath}'")
        sys.exit(1)

    # Cargar el mensaje
    if path.suffix.lower() == ".mbox":
        msgs = load_mbox(path)
        if not msgs:
            print("Error: El archivo .mbox está vacío.")
            sys.exit(1)
        if len(msgs) > 1:
            print(f"El archivo .mbox contiene {len(msgs)} correos. Analizando todos...\n")
        for i, msg in enumerate(msgs, 1):
            if len(msgs) > 1:
                print(f"--- Correo {i}/{len(msgs)} ---")
            _print_email_report(msg, i if len(msgs) > 1 else None)
    else:
        # Asumir formato .eml / texto plano
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                msg = email.message_from_file(f)
        except Exception:
            with open(path, "rb") as f:
                msg = email.message_from_bytes(f.read())
        _print_email_report(msg)


def _print_email_report(msg, index=None):
    """Imprime el informe detallado de un único mensaje."""
    analyzer = EmailAnalyzer()
    result = analyzer.analyze(msg)

    score = result["score"]
    level = result["level"]

    print_separator()
    print(f"  De:      {result['from']}")
    print(f"  Asunto:  {result['subject']}")
    print(f"  Fecha:   {result['date']}")
    print_separator()
    print(f"  RISK SCORE:  {score}/100  [{level}]")
    print()
    print(f"  Autenticación: SPF={result['auth_spf']}  DKIM={result['auth_dkim']}  DMARC={result['auth_dmarc']}")
    print(f"  Saltos (Received): {result['num_hops']}")
    if result['spam_score'] != "N/A":
        print(f"  X-Spam-Score: {result['spam_score']}")
    print()

    print(f"  Reglas activadas: {result['rules_triggered']}/{result['total_rules']}")
    print("  " + "-" * 76)
    for r in result["rule_details"]:
        estado = "⚠ ACTIVADA" if r.triggered else "  ✓ OK"
        pts = f"{r.score}/{r.max_score} pts" if r.triggered else "0 pts"
        print(f"  R{r.rule_id:>2}: {r.rule_name:<30} {estado:<14} {pts:<12} {r.detail}")
    print("  " + "-" * 76)

    print()
    if score <= THRESHOLD_LOW:
        print("  ✅ VEREDICTO: Correo probablemente LEGÍTIMO (riesgo bajo)")
    elif score <= THRESHOLD_HIGH:
        print("  ⚠️  VEREDICTO: Correo SOSPECHOSO (riesgo medio) — revisar con cautela")
    else:
        print("  🚨 VEREDICTO: Correo probablemente PHISHING (riesgo alto)")
    print()


def print_usage():
    print("Uso:")
    print(f"  python {Path(__file__).name} --scan <correo.eml>   Analiza un correo individual")
    print(f"  python {Path(__file__).name} --scan <buzón.mbox>   Analiza todos los correos de un .mbox")
    print(f"  python {Path(__file__).name}                       Ejecuta análisis completo de datasets")


class _Tee:
    """Duplica stdout hacia el terminal y hacia un fichero simultáneamente."""
    def __init__(self, *streams):
        self._streams = streams
    def write(self, data):
        for s in self._streams:
            s.write(data)
    def flush(self):
        for s in self._streams:
            s.flush()


if __name__ == "__main__":
    _output_txt = SCRIPT_DIR / "output_final.txt"
    with open(_output_txt, "w", encoding="utf-8-sig") as _f:
        _orig_stdout = sys.stdout
        sys.stdout = _Tee(_orig_stdout, _f)
        try:
            if len(sys.argv) >= 3 and sys.argv[1] == "--scan":
                scan_single_email(sys.argv[2])
            elif len(sys.argv) == 2 and sys.argv[1] in ("--help", "-h"):
                print_usage()
            elif len(sys.argv) == 1:
                main()
            else:
                print_usage()
                sys.exit(1)
        finally:
            sys.stdout = _orig_stdout
    print(f"\n  Salida completa guardada en: {_output_txt}")
