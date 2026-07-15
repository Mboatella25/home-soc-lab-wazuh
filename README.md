# Home SOC Lab — Detección de técnicas MITRE ATT&CK con Wazuh + Sysmon

## Objetivo del proyecto

Montar, de cero y documentado paso a paso, un mini-SOC (Security Operations Center) casero que permita simular técnicas de ataque reales (mapeadas a MITRE ATT&CK) y verificar si un SIEM open-source es capaz de detectarlas — el mismo ciclo de trabajo que sigue un analista de detección y respuesta.

El proyecto se divide en fases. Este documento cubre las dos primeras:

- **Fase 0 — Entorno**: levantar la infraestructura del lab (máquina víctima instrumentada + SIEM).
- **Fase 1 — Ingesta de logs**: conectar la máquina víctima al SIEM y verificar que los eventos de seguridad llegan correctamente.

Fases siguientes (Fase 2: simulación de ataques con Atomic Red Team, Fase 3: detección y escritura de reglas, Fase 4: triage de un caso de phishing) se documentarán a medida que se completen.

## Por qué este proyecto

La mayoría de proyectos de portfolio en ciberseguridad se centran en el lado ofensivo (explotar una máquina vulnerable). Este proyecto cubre el lado defensivo — diseño de un pipeline de detección real con un SIEM/XDR, generación de eventos con un sensor de nivel de sistema (Sysmon) y verificación de la cadena de ingesta — que es el trabajo diario de un equipo de CERT/SOC: análisis de alertas, correlación con MITRE ATT&CK, y gestión del ciclo de vida de una alerta de seguridad.

## Arquitectura

```mermaid
flowchart LR
    subgraph VM["VM Windows 10 x86_64 (UTM · Emulate)"]
        A[Sysmon<br/>config SwiftOnSecurity] -->|Event ID 1, 3, 11...| B[Wazuh Agent]
    end
    subgraph HOST["Mac host (Apple Silicon M4)"]
        C[Wazuh Manager] --> D[Wazuh Indexer]
        C --> E[Wazuh Dashboard]
    end
    B -->|puerto 1514/1515<br/>IP LAN del host| C
    E -->|https://localhost| F([Analista])
```

**Componentes y por qué se eligieron:**

| Componente | Elección | Motivo |
|---|---|---|
| Hipervisor | UTM (QEMU) | Gratuito, nativo en Apple Silicon, permite tanto virtualización nativa como emulación x86 |
| Máquina víctima | Windows 10 x86_64 | Generador de eventos de endpoint; ver sección de obstáculos sobre por qué no se usó ARM64 |
| Sensor de endpoint | Sysmon + config de SwiftOnSecurity | Estándar de facto en la industria para telemetría de procesos, red y ficheros; la config de SwiftOnSecurity es el ruleset de referencia más usado en labs SOC reales |
| SIEM/XDR | Wazuh (single-node, Docker) | Open-source, gratuito, con soporte nativo de reglas MITRE ATT&CK — mismo tipo de herramienta que Microsoft Sentinel/Splunk, que son las que se piden en ofertas de prácticas de CERT/SOC (ej. Mapfre) |
| Despliegue del SIEM | Docker Desktop en el Mac host | Evita levantar una tercera VM solo para el manager; arranque reproducible con `docker-compose` |

## Fase 0 — Entorno

### Decisión de diseño: por qué Windows 10 x86_64 (emulado) y no Windows 11 ARM64 (virtualizado)

El plan inicial era usar Windows 11 ARM64 en modo "Virtualize" (virtualización nativa de Apple Silicon, más rápida). En la práctica, esta combinación falló de forma persistente en UTM:

1. **Bus IDE no soportado en hardware ARM64**: al montar el ISO de drivers VirtIO con interfaz IDE, QEMU fallaba al arrancar (`Bus 'ide.0' not found`) — el hardware virtual ARM64 de UTM no expone un bus IDE (es hardware heredado de PC x86). Solución aplicada: cambiar la interfaz a USB.
2. **Pantalla en negro / error de SPICE**: una vez resuelto el bus, la VM arrancaba pero la pantalla se quedaba en negro con un error interno de conexión a SPICE. Se probaron tres tarjetas de vídeo distintas (`virtio-ramfb-gl`, `virtio-gpu-pci`, `virtio-ramfb`) sin éxito — problema conocido y recurrente en combinaciones UTM + Windows ARM64.

**Decisión**: en vez de seguir depurando un problema de drivers gráficos con retorno incierto, se pivotó a **Windows 10 x86_64 en modo "Emulate"**. Es más lento de CPU (emulación en vez de virtualización nativa), pero el hardware que emula QEMU para PC estándar (Intel ICH9-based PC, disco IDE/SATA, tarjeta de vídeo VGA) es mucho más maduro y no presentó ninguno de estos problemas. Para el propósito del lab (generar eventos de endpoint, no rendimiento) esta pérdida de velocidad es irrelevante.

Esta decisión — y el proceso de aislar la causa raíz probando cada capa (bus de disco → interfaz → tarjeta de vídeo → arquitectura) — es en sí misma parte del valor del ejercicio: es el mismo tipo de troubleshooting sistemático que se aplica al depurar por qué un sensor no reporta en un entorno real.

Detalle adicional resuelto durante la instalación: el firmware UEFI no encontraba automáticamente el medio de arranque y caía a la **UEFI Shell**; se resolvió interrumpiendo el arranque con la tecla `Esc` para acceder al **Boot Manager** y seleccionar manualmente la unidad de CD-ROM con el instalador.

### Configuración final de la VM

- UTM, modo **Emulate**, hardware **Intel ICH9-based PC (2009, x86_64)**
- 8192 MiB RAM, 4 núcleos de CPU, 64 GB de disco
- Windows 10 Pro (instalación sin clave de producto, edición evaluación)

### Instalación de Sysmon

1. Descarga de Sysmon (Microsoft Sysinternals) y de la configuración de referencia de [SwiftOnSecurity](https://github.com/SwiftOnSecurity/sysmon-config).
2. Instalación con:
   ```powershell
   .\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
   ```
3. Verificación en el Visor de eventos (`Aplicaciones y servicios → Microsoft → Windows → Sysmon → Operational`): eventos de creación de procesos (Event ID 1), conexiones de red y creación de ficheros confirmados desde el primer minuto.

## Fase 1 — Ingesta de logs

### Despliegue del SIEM

```bash
git clone https://github.com/wazuh/wazuh-docker.git -b v4.12.0
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

Tres contenedores desplegados: `wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`. Dashboard accesible en `https://localhost`.

### Conexión del agente

La VM de Windows y el manager de Wazuh corren en máquinas distintas (VM vs. host), por lo que la comunicación no puede usar `localhost` — se usó la IP del host en la red local (`ipconfig getifaddr en0` en macOS) como dirección del manager:

```powershell
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.12.0-1.msi -OutFile $env:tmp\wazuh-agent
msiexec.exe /i $env:tmp\wazuh-agent /q WAZUH_MANAGER='<IP_LAN_DEL_HOST>'
NET START WazuhSvc
```

Verificado como **Active** en el listado de agentes del dashboard.

### Obstáculo resuelto: el canal de Sysmon no se ingería por defecto

La configuración por defecto del agente Wazuh para Windows solo recolecta los canales de log estándar (`Application`, `Security`, `System`) — **no** el canal específico de Sysmon. Los eventos del agente llegaban al dashboard (verificable buscando `ossec`), pero no había ningún evento de Sysmon.

**Solución**: edición manual de `C:\Program Files (x86)\ossec-agent\ossec.conf` para añadir el canal como fuente adicional:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Tras reiniciar el servicio (`NET STOP WazuhSvc` / `NET START WazuhSvc`) y generar actividad de prueba, los eventos aparecieron correctamente en el dashboard buscando por el nombre completo del canal (`Microsoft-Windows-Sysmon`).

## Estado actual

Pipeline de extremo a extremo verificado y funcionando:

**VM Windows (Sysmon) → Agente Wazuh → Manager → Indexer → Dashboard**

Con eventos reales de creación de procesos, red y ficheros llegando, indexados y consultables.

## Próximos pasos (Fase 2 en adelante)

- Simulación de técnicas MITRE ATT&CK con [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) (PowerShell ofuscado, volcado de credenciales, tareas programadas, inyección de procesos, C2).
- Para cada técnica: verificar si Wazuh la detecta de forma nativa; si no, escribir una regla de detección propia.
- Caso práctico de análisis de phishing con IOCs y VirusTotal.
- Tabla final de cobertura de detección (técnica → detectada / regla escrita → evidencia).

## Evidencias

| Captura | Descripción |
|---|---|
| `screenshots/01-sysmon-event-viewer.png` | Visor de eventos de Windows mostrando el canal Microsoft-Windows-Sysmon/Operational con eventos capturados |
| `screenshots/02-wazuh-agent-active.png` | Listado de agentes en el dashboard de Wazuh, mostrando la VM de Windows conectada y activa |
| `screenshots/03-wazuh-discover-sysmon.png` | Búsqueda en Threat Hunting/Discover mostrando eventos de Sysmon ingeridos correctamente |

![Sysmon Event Viewer](screenshots/01-sysmon-event-viewer.png)
![Wazuh Agent Active](screenshots/02-wazuh-agent-active.png)
![Wazuh Discover Sysmon](screenshots/03-wazuh-discover-sysmon.png)
