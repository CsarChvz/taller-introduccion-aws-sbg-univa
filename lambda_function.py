"""Detector Seguro de Datos y Sentimiento con IA (Lambda + IAM + Comprehend).

Plantilla práctica para estudiantes de Inteligencia Artificial y Ciberseguridad.
No requiere librerías externas (boto3 ya viene incluido en AWS Lambda Python 3.12).
"""

import json
import boto3

comprehend = boto3.client("comprehend")


def enmascarar_pii(texto: str, entidades: list[dict]) -> str:
    """Reemplaza cada dato personal detectado de derecha a izquierda sin solapar índices."""
    protegido = texto
    ultimo_inicio = len(protegido) + 1

    for ent in sorted(entidades, key=lambda e: e["BeginOffset"], reverse=True):
        inicio, fin = ent["BeginOffset"], ent["EndOffset"]
        tipo = ent.get("Type", "PII")
        if 0 <= inicio < fin <= len(protegido) and fin <= ultimo_inicio:
            protegido = f"{protegido[:inicio]}[DATO_PROTEGIDO:{tipo}]{protegido[fin:]}"
            ultimo_inicio = inicio

    return protegido


def lambda_handler(event: dict, context) -> dict:
    """Analiza sentimiento y datos sensibles (PII) en español y oculta valores en logs."""
    texto = event.get("texto", "").strip()
    if not texto:
        return {"error": "Envía un JSON con la clave 'texto' no vacía."}

    texto_sentimiento = texto.encode("utf-8")[:4500].decode("utf-8", errors="ignore")

    sentimiento = comprehend.detect_sentiment(Text=texto_sentimiento, LanguageCode="es")
    pii = comprehend.detect_pii_entities(Text=texto, LanguageCode="es")

    entidades = pii.get("Entities", [])
    tipos_detectados = sorted({e.get("Type", "PII") for e in entidades})
    nivel_riesgo = "ALTO" if entidades else "BAJO"
    texto_protegido = enmascarar_pii(texto, entidades)

    # Auditoría segura en CloudWatch Logs: nunca imprime texto original ni datos personales
    print(json.dumps({
        "evento": "ANALISIS_COMPLETADO",
        "nivel_riesgo": nivel_riesgo,
        "sentimiento": sentimiento["Sentiment"],
        "total_datos_sensibles": len(entidades),
        "tipos_detectados": tipos_detectados,
    }, ensure_ascii=False))

    return {
        "sentimiento": sentimiento["Sentiment"],
        "nivel_riesgo": nivel_riesgo,
        "total_datos_sensibles": len(entidades),
        "tipos_detectados": tipos_detectados,
        "texto_protegido": texto_protegido,
    }
