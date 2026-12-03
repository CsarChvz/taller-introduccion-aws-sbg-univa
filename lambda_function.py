"""Detector Seguro con IA Generativa (Lambda + IAM + Amazon Bedrock Nova Micro).

Plantilla práctica para estudiantes de Inteligencia Artificial y Ciberseguridad.
Enmascara datos sensibles (DLP) ANTES de enviar el texto a Amazon Bedrock,
clasifica el sentimiento con IA Generativa y audita en CloudWatch sin fugas de PII.
"""

import json
import re
import boto3

bedrock = boto3.client("bedrock-runtime")
MODEL_ID = "us.amazon.nova-micro-v1:0"

PATRONES_PII = [
    ("TARJETA", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("TELEFONO", re.compile(r"(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{2,3}\)?[\s-]?)?\d{4}[\s-]?\d{4}\b")),
]


def enmascarar_pii(texto: str) -> tuple[str, list[str]]:
    """Oculta datos personales con etiquetas seguras antes de consultar al modelo de IA."""
    protegido = texto
    tipos_detectados: list[str] = []

    for tipo, patron in PATRONES_PII:
        if patron.search(protegido):
            tipos_detectados.append(tipo)
            protegido = patron.sub(f"[DATO_PROTEGIDO:{tipo}]", protegido)

    return protegido, tipos_detectados


def analizar_con_bedrock(texto_seguro: str) -> dict:
    """Consulta Amazon Bedrock (Nova Micro) usando únicamente texto ya sanitizado."""
    prompt = (
        "Analiza el siguiente mensaje de soporte en español. "
        "Responde SOLO un JSON válido sin markdown con las claves: "
        '"sentimiento" (POSITIVO, NEGATIVO o NEUTRAL) y "resumen" (máximo 12 palabras).\n'
        f"Mensaje: {texto_seguro}"
    )
    resp = bedrock.converse(
        modelId=MODEL_ID,
        messages=[{"role": "user", "content": [{"text": prompt}]}],
        inferenceConfig={"maxTokens": 120, "temperature": 0.0},
    )
    salida = resp["output"]["message"]["content"][0]["text"].strip()
    try:
        return json.loads(salida)
    except json.JSONDecodeError:
        return {"sentimiento": "ANALIZADO", "resumen": salida[:120]}


def lambda_handler(event: dict, context) -> dict:
    """Flujo completo: DLP -> Amazon Bedrock -> Auditoría segura en CloudWatch Logs."""
    texto = event.get("texto", "").strip()
    if not texto:
        return {"error": "Envía un JSON con la clave 'texto' no vacía."}

    texto_protegido, tipos_detectados = enmascarar_pii(texto)
    nivel_riesgo = "ALTO" if tipos_detectados else "BAJO"
    ia = analizar_con_bedrock(texto_protegido)

    # Auditoría segura en CloudWatch Logs: nunca imprime texto original ni PII
    print(json.dumps({
        "evento": "ANALISIS_COMPLETADO",
        "modelo": MODEL_ID,
        "nivel_riesgo": nivel_riesgo,
        "sentimiento": ia.get("sentimiento", "DESCONOCIDO"),
        "tipos_pii_bloqueados": tipos_detectados,
    }, ensure_ascii=False))

    return {
        "nivel_riesgo": nivel_riesgo,
        "tipos_pii_bloqueados": tipos_detectados,
        "sentimiento_ia": ia.get("sentimiento", "DESCONOCIDO"),
        "resumen_ia": ia.get("resumen", ""),
        "texto_protegido": texto_protegido,
    }
