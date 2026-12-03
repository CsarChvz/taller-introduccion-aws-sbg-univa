# Taller Introducción a AWS -> IA y Ciberseguridad

## Guía del Ejercicio Práctico: Detector Seguro de Datos y Sentimiento con IA

Guía paso a paso para estudiantes de **Inteligencia Artificial (IA)** y **Ciberseguridad** del taller **"Cómo iniciar en AWS" (AWS Student Builder Group UNIVA)**.

- **Duración:** 15 a 20 minutos.
- **Formato:** 100% manual en la Consola de AWS (solo 3 pasos).
- **Requisitos locales:** Ninguno (todo ocurre en el navegador, sin instalar Python ni librerías).
- **Costo:** **\$0 USD** dentro de la Capa Gratuita de AWS.

---

## 1. ¿Qué aprende cada carrera?

| Carrera | Conceptos y servicios que practica | Qué se lleva del ejercicio |
| :--- | :--- | :--- |
| **Inteligencia Artificial** | **AWS Lambda** (cómputo serverless) + **Amazon Comprehend** (`detect_sentiment` y `detect_pii_entities` en español). | Cómo consumir modelos de NLP listos para producción mediante una API en Python (`boto3`), sin entrenar modelos ni pagar GPUs. |
| **Ciberseguridad** | **AWS IAM** (*Deny by Default* y *Mínimo Privilegio*), **DLP** (enmascaramiento de datos sensibles) y **CloudWatch Logs** (auditoría sin fuga de datos). | Ver en vivo cómo IAM bloquea un servicio sin permiso, habilitar solo `ComprehendReadOnly` (nunca `AdministratorAccess`) y registrar logs sin exponer datos personales. |

---

## 2. Flujo del ejercicio

```mermaid
flowchart LR
    A["1. JSON de prueba (consola Lambda)"] --> B["2. AWS Lambda (Python 3.12) + Rol IAM (ComprehendReadOnly)"]
    B -->|"Texto en español (es)"| C["3. Amazon Comprehend (Sentimiento + PII)"]
    C -->|"Entidades detectadas"| B
    B -->|"Texto enmascarado"| D["4. Respuesta segura + CloudWatch Logs (sin PII)"]
```

---

## 3. Capa Gratuita (Costo \$0)

| Servicio | Límite gratuito | Consumo de este ejercicio |
| :--- | :--- | :--- |
| **AWS Lambda** | **Always Free:** 1,000,000 de peticiones y 400,000 GB-seg/mes. | ~5 a 10 ejecuciones (\$0). |
| **AWS IAM** | **Always Free:** Roles y políticas sin costo. | 1 rol (\$0). |
| **Amazon CloudWatch Logs** | **Always Free:** 5 GB de logs al mes. | Unos pocos KB (\$0). |
| **Amazon Comprehend** | **12 meses gratis / créditos Free Plan:** 50,000 unidades (5 millones de caracteres) por API al mes. | ~500 caracteres por prueba (\$0). |

> **Advertencia importante:** En Amazon Comprehend **no** crees *Custom Models* ni *Real-Time Endpoints* (esos sí cobran por hora). Las APIs estándar que usa esta plantilla (`detect_sentiment` y `detect_pii_entities`) entran directo en la Capa Gratuita.

---

## 4. Requisitos previos

1. Cuenta activa de AWS.
2. En la esquina superior derecha de la Consola de AWS, selecciona la región **`us-east-1` (N. Virginia)** y quédate ahí durante todo el taller.
3. Tener a la mano los archivos de plantilla:
   - [`lambda_function.py`](file:///Users/csarchvz/Documents/GitHub/Personal%20Repos/taller-aws-ia-ciberseguridad/plantilla/lambda_function.py)
   - [`eventos_prueba.json`](file:///Users/csarchvz/Documents/GitHub/Personal%20Repos/taller-aws-ia-ciberseguridad/plantilla/eventos_prueba.json)

---

## 5. Paso a paso manual (3 pasos)

### Paso 1: Crear la función AWS Lambda y pegar el código de IA
1. En el buscador superior de AWS, escribe **Lambda** y entra al servicio.
2. Haz clic en **Create function**.
3. Deja marcada la opción **Author from scratch**:
   - **Function name:** `detector-ia-seguro`
   - **Runtime:** `Python 3.12`
   - **Permissions:** deja la opción por defecto (*Create a new role with basic Lambda permissions*).
4. Haz clic en **Create function**.
5. Ve a **Configuration** → **General configuration** → **Edit**, cambia el **Timeout** de `3 sec` a **`10 sec`** y haz clic en **Save**.
6. Regresa a la pestaña **Code**, abre `lambda_function.py`, borra el código inicial y pega el siguiente código (es el contenido de [`lambda_function.py`](file:///Users/csarchvz/Documents/GitHub/Personal%20Repos/taller-aws-ia-ciberseguridad/plantilla/lambda_function.py)):

```python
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
```

7. Haz clic en el botón **Deploy** (espera a que aparezca el mensaje verde de éxito).

---

### Paso 2: Demostración de Ciberseguridad — Bloqueo por defecto y Mínimo Privilegio (IAM)

#### A. Comprueba que AWS bloquea todo por defecto (*Deny by Default*)
1. En Lambda, ve a la pestaña **Test**.
2. En **Event JSON**, pega este texto de prueba (con datos ficticios):
   ```json
   {
     "texto": "Hola soporte, estoy muy molesto porque mi pago falló. Soy Carlos Mendoza, mi correo es carlos.mendoza.demo@example.com, mi teléfono es +52 33 1234 5678 y mi tarjeta de prueba es 4111-1111-1111-1234."
   }
   ```
3. Haz clic en **Test**.
4. **Resultado esperado:** Verás un error rojo **`AccessDeniedException`**.
   - *¿Por qué falló?* Porque en AWS, por seguridad, una Lambda nueva **solo tiene permiso para escribir logs**; no tiene permiso para llamar a Amazon Comprehend.

#### B. Otorga únicamente el permiso necesario (*Principio de Mínimo Privilegio*)
1. Ve a **Configuration** → **Permissions**.
2. Bajo **Execution role**, haz clic en el enlace azul del **Role name** (se abrirá **IAM** en otra pestaña).
3. En IAM, haz clic en **Add permissions** → **Attach policies**.
4. En el buscador escribe `ComprehendReadOnly`.
5. Marca la casilla de **`ComprehendReadOnly`** y haz clic en **Add permissions**.
   - *Nota de ciberseguridad:* Aquí podríamos haber puesto `AdministratorAccess` y también funcionaría, pero sería una mala práctica grave. Con `ComprehendReadOnly` la función solo puede leer/analizar texto en Comprehend y nada más.
6. Cierra la pestaña de IAM y vuelve a la pestaña de **Lambda**.

---

### Paso 3: Prueba de IA, Enmascaramiento DLP y Auditoría en CloudWatch

#### A. Prueba con datos sensibles (PII)
1. Vuelve a la pestaña **Test** en Lambda y haz clic de nuevo en **Test** (con el mismo JSON del Paso 2).
2. **Resultado esperado (verde):**
   - `sentimiento`: `"NEGATIVE"`
   - `nivel_riesgo`: `"ALTO"`
   - `total_datos_sensibles`: `4`
   - `tipos_detectados`: `["CREDIT_DEBIT_NUMBER", "EMAIL", "NAME", "PHONE"]`
   - `texto_protegido`: verás el texto original con cada dato reemplazado por `[DATO_PROTEGIDO:NAME]`, `[DATO_PROTEGIDO:EMAIL]`, `[DATO_PROTEGIDO:PHONE]` y `[DATO_PROTEGIDO:CREDIT_DEBIT_NUMBER]`.

#### B. Prueba con texto limpio
1. Cambia el **Event JSON** por el segundo ejemplo de [`eventos_prueba.json`](file:///Users/csarchvz/Documents/GitHub/Personal%20Repos/taller-aws-ia-ciberseguridad/plantilla/eventos_prueba.json):
   ```json
   {
     "texto": "Excelente taller de AWS en UNIVA. Aprendimos a combinar Inteligencia Artificial y Ciberseguridad usando servicios serverless en la capa gratuita."
   }
   ```
2. Haz clic en **Test**.
3. **Resultado esperado:** `sentimiento: "POSITIVE"`, `nivel_riesgo: "BAJO"`, `total_datos_sensibles: 0` y `texto_protegido` sin cambios.

#### C. Auditoría segura en CloudWatch Logs
1. Ve a la pestaña **Monitor** → haz clic en **View CloudWatch logs**.
2. Entra al *Log stream* más reciente.
3. Busca la línea `{"evento": "ANALISIS_COMPLETADO", ...}`.
4. **Lección clave:** El log confirma qué pasó, el nivel de riesgo y el sentimiento, **pero nunca guarda el correo ni la tarjeta en los logs**.

---

## 6. Reto extra opcional (3 minutos, si sobra tiempo)
- **Para IA:** Cambia `"LanguageCode": "es"` o prueba agregar `detect_key_phrases` para extraer palabras clave de una reseña.
- **Para Ciberseguridad:** Escribe tu propia prueba con una contraseña ficticia o dirección física y verifica si Comprehend la detecta como `ADDRESS` o `PASSWORD` para enmascararla.

---

## 7. Solución rápida de errores comunes

| Error | Causa | Cómo resolverlo |
| :--- | :--- | :--- |
| `Task timed out after 3.00 seconds` | El Timeout quedó en 3 segundos. | Ve a **Configuration → General configuration → Edit** y pon **Timeout** en `10 sec`. |
| Sigue saliendo `AccessDeniedException` | La política `ComprehendReadOnly` no se guardó o editaste otro rol. | Verifica en **Configuration → Permissions** que bajo *Resource summary* aparezca `Amazon Comprehend`. |
| El cambio en el código no se refleja al probar | Faltó pulsar el botón **Deploy**. | En la pestaña **Code**, presiona **Deploy** antes de ir a **Test**. |

---

## 8. Limpieza de recursos (en 2 minutos)

Para dejar tu cuenta limpia y en **\$0**:
1. En **Lambda**: selecciona `detector-ia-seguro` → **Actions → Delete**.
2. En **IAM → Roles**: busca el rol `detector-ia-seguro-role-...`, selecciónalo y haz clic en **Delete**.
3. En **CloudWatch → Log groups**: marca `/aws/lambda/detector-ia-seguro` → **Actions → Delete log group(s)**.
