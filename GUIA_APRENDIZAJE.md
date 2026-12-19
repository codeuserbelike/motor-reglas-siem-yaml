# Guía de Aprendizaje — Detection-as-Code y Motor SIEM YAML

Resumen conceptual para preparar entrevistas de **SOC Analyst / Detection Engineering** a partir de este proyecto.

## 1. Conceptos Clave

- **Detection-as-Code (DaC):** Trata las reglas del SIEM como código fuente versionado en Git, revisado mediante Pull Requests y validado automáticamente en CI antes de pasar a producción.
- **Reglas estilo Sigma en YAML:** Separan la lógica de detección del motor subyacente usando bloques estándar (`logsource`, `mitre`, `detection`, `falsepositives`, `remediation`). Al usar `yaml.safe_load`, se evita la ejecución arbitraria de objetos inseguros.
- **Correlación Stateless vs Stateful:**
  - *Stateless:* Evalúa un evento individual de alto impacto (ej. deshabilitar CloudTrail o adjuntar `AdministratorAccess`).
  - *Stateful (ventana deslizante):* Agrupa eventos por entidad (`group_by`) durante un intervalo (`timeframe_minutes`) y dispara alerta al superar un umbral. Usar `distinct_count` en **Password Spraying** (`T1110`) distingue ataques multiusuario desde una misma IP frente a errores repetidos de un solo usuario (*brute force* o fallo de digitación).
- **Escenarios clave cubiertos:**
  - **Manipulación de auditoría (`T1562`, Defense Evasion):** Desactivar o borrar trazas en CloudTrail busca ocultar actividad posterior.
  - **Fatiga de MFA (`T1621`, Credential Access):** Enviar múltiples solicitudes push seguidas espera que el usuario apruebe una por agotamiento.
  - **Túnel DNS (`T1071`, Defense Evasion):** Subdominios largos y de alta entropía permiten encubrir tráfico sobre consultas DNS permitidas.
- **Pruebas unitarias anti-falsos positivos en CI:** Cada regla se prueba con casos maliciosos y casos borde benignos (typos de un solo usuario, VPN corporativa, dominios largos legítimos) junto a `--validate-only` y análisis estático con `bandit`.

## 2. Preguntas y Respuestas de Entrevista (9 Q&A)

1. **¿Por qué adoptar Detection-as-Code en un SOC en lugar de editar reglas manualmente en la consola del SIEM?**
   Porque aporta trazabilidad en Git, revisión por pares, pruebas automatizadas de regresión contra falsos positivos y despliegues reproducibles.

2. **¿Qué ventaja ofrece un formato declarativo como Sigma frente a consultas propietarias?**
   Permite describir detecciones de forma agnóstica al proveedor y reutilizarlas entre distintos motores SIEM sin reescribir la lógica base.

3. **¿Cuándo usar una regla stateless frente a una stateful?**
   *Stateless* para acciones críticas que nunca deberían ocurrir sin cambio aprobado; *stateful* para comportamientos que solo son anómalos por volumen o frecuencia en una ventana temporal.

4. **¿Cómo diferencias Password Spraying de un usuario olvidando su clave en una regla SIEM?**
   Agregando por `source_ip` con `distinct_count` sobre `username`: un usuario equivocado suma 1 cuenta distinta, mientras que un spray supera el umbral de múltiples cuentas en minutos.

5. **¿Por qué la alta entropía y longitud de subdominio ayudan a detectar túneles DNS?**
   Los nombres legítimos suelen ser cortos o legibles; los datos codificados en subdominios elevan la longitud total y la entropía de Shannon.

6. **¿Qué mitigación práctica frena la fatiga de MFA (`T1621`) además de alertar en el SIEM?**
   Habilitar *number matching*, limitar intentos push por ventana y forzar revocación de sesión al detectar ráfagas de rechazos.

7. **¿Por qué las alertas sobre CloudTrail (`StopLogging`, `DeleteTrail`) tienen severidad CRITICAL?**
   Porque comprometen la visibilidad de todo el entorno nube e impiden investigar movimientos posteriores si no se restauran de inmediato.

8. **¿Qué papel cumplen los casos borde benignos en las pruebas unitarias de reglas?**
   Evitan la fatiga de alertas verificando que cambios en umbrales o expresiones regulares no disparen falsos positivos sobre operación normal.

9. **¿Por qué el reporte HTML aplica escape estricto (`html.escape`) sobre los campos de las alertas?**
   Porque la telemetría proviene de fuentes externas no confiables y un atacante podría inyectar etiquetas HTML/JS (XSS) al revisarse el reporte en el navegador del analista.
