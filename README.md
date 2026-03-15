# Herramienta de Detección de Phishing por Cabeceras de Correo

Analiza cabeceras de correo electrónico aplicando **10 reglas de negocio (Top Ten)** para generar un **Risk Score (0-100)** por mensaje y calcular métricas de rendimiento (FPR, FNR, Recall).

---

## Requisitos

- Python 3.7 o superior
- Sin dependencias externas (solo stdlib de Python)

---

## Configuración de rutas

Antes de ejecutar el análisis completo, verifica las rutas en la sección `CONFIGURACIÓN` del script:

```python
PHISHING_MBOX   = SCRIPT_DIR / "2025.mbox"
HAM_MBOX        = SCRIPT_DIR / "ham_legitimos.mbox"
HARD_HAM_DIR    = Path(r"c:\Users\manue\Downloads\20030228_hard_ham\hard_ham")
OUTPUT_CSV      = SCRIPT_DIR / "phishing_analysis_results.csv"
```

Modifica estas rutas si tus datasets están en ubicaciones distintas.

---

## Modos de uso

### 1. Análisis completo de datasets

Ejecuta el análisis sobre los tres datasets configurados (phishing, ham legítimo y hard ham), muestra tablas resumen, métricas por umbral, matriz de confusión, distribución de scores y exporta los resultados a CSV.

```bash
python phishing_detector.py
```

**Salida:**
- Tabla resumen por dataset con score y veredicto de cada correo
- Tabla de métricas (FPR, FNR, Recall) para múltiples umbrales: `10, 15, 20, 25, 30, 35, 40, 50`
- Matriz de confusión para el threshold recomendado
- Distribución estadística de scores (min, max, media, mediana)
- Archivo CSV: `phishing_analysis_results.csv`

---

### 2. Analizar un correo individual (.eml)

Analiza un único correo en formato `.eml` o texto plano y muestra el desglose regla a regla junto con el veredicto final.

```bash
python phishing_detector.py --scan correo.eml
```

**Ejemplo:**
```bash
python phishing_detector.py --scan C:\correos\sospechoso.eml
```

**Salida por correo:**
```
══════════════════════════════════════════════════════════════
  De:      attacker@ejemplo-falso.com
  Asunto:  Urgent: Verify your PayPal account
  Fecha:   Mon, 10 Mar 2025 14:32:00 +0000
══════════════════════════════════════════════════════════════
  RISK SCORE:  78/100  [ALTO]

  Autenticación: SPF=fail  DKIM=none  DMARC=fail
  Reglas activadas: 5/10
  ────────────────────────────────────────────────────────────
   R 1: SPF / DKIM / DMARC          ⚠ ACTIVADA    25/25 pts  SPF=fail, DKIM=none
   R 5: Suplantación de Marca       ⚠ ACTIVADA    20/20 pts  Display name contiene 'paypal'...
  ...
  ────────────────────────────────────────────────────────────

  🚨 VEREDICTO: Correo probablemente PHISHING (riesgo alto)
```

---

### 3. Analizar todos los correos de un archivo .mbox

Analiza cada mensaje contenido en un archivo `.mbox` e imprime el informe individual de cada uno.

```bash
python phishing_detector.py --scan buzón.mbox
```

**Ejemplo:**
```bash
python phishing_detector.py --scan C:\correos\mis_correos.mbox
```

---

### 4. Mostrar ayuda

Muestra un resumen de los modos de uso disponibles.

```bash
python phishing_detector.py --help
python phishing_detector.py -h
```

---

## Interpretación del Risk Score

| Score       | Nivel  | Veredicto                                      |
|-------------|--------|------------------------------------------------|
| 0 – 15      | BAJO   | ✅ Correo probablemente **legítimo**            |
| 16 – 40     | MEDIO  | ⚠️  Correo **sospechoso** — revisar con cautela |
| 41 – 100    | ALTO   | 🚨 Correo probablemente **phishing**            |

---

## Datasets soportados

| Tipo                         | Formato                        |
|------------------------------|--------------------------------|
| Phishing / Ham legítimo      | Archivo `.mbox`                |
| Hard Ham (SpamAssassin)      | Directorio de correos sueltos  |
| Correo individual            | `.eml` / texto plano / `.mbox` |

---

## Salida CSV

El análisis completo exporta `phishing_analysis_results.csv` con una fila por correo analizado que incluye: dataset de origen, score, nivel de riesgo, resultados de autenticación (SPF/DKIM/DMARC), número de saltos y detalle de reglas activadas.
