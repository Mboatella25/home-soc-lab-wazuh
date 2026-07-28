# Home SOC Lab — Detección de técnicas MITRE ATT&CK con Wazuh + Sysmon

## Objetivo del proyecto

Montar, de cero y documentado paso a paso, un mini-SOC (Security Operations Center) casero que permita simular técnicas de ataque reales (mapeadas a MITRE ATT&CK) y verificar si un SIEM open-source es capaz de detectarlas — el mismo ciclo de trabajo que sigue un analista de detección y respuesta.

El proyecto se divide en fases. Este documento cubre las dos primeras:

- **Fase 0 — Entorno**: levantar la infraestructura del lab (máquina víctima instrumentada + SIEM).
- **Fase 1 — Ingesta de logs**: conectar la máquina víctima al SIEM y verificar que los eventos de seguridad llegan correctamente.

- **Fase 2 — Simulación de ataques y análisis de detección**: ejecución de técnicas MITRE ATT&CK con Atomic Red Team, evaluación de la cobertura de detección nativa de Wazuh, y análisis manual de falsos positivos y huecos de correlación.

Fases siguientes (Fase 3: detección y escritura de reglas, Fase 4: triage de un caso de phishing) se documentarán a medida que se completen.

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

## Fase 2 — Simulación de ataques con Atomic Red Team y análisis de detección

### Objetivo de la fase

Con el pipeline de ingesta ya verificado (Fase 1), el siguiente paso de un ejercicio de *detection engineering* es el que de verdad importa: no basta con lanzar comandos y contar cuántas alertas aparecen — hay que **verificar qué detecta el SIEM, con qué regla y con qué nivel de severidad, investigar cada alerta hasta confirmar si es un verdadero o un falso positivo, y documentar los huecos de cobertura que queden**. Esa disciplina de analizar antes de concluir es exactamente el trabajo diario de un analista SOC/CERT (Tier 1-2) y es el eje de esta fase.

Herramienta usada para simular las técnicas: [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) (Invoke-AtomicRedTeam), el framework de emulación de adversarios de Red Canary basado directamente en MITRE ATT&CK — cada test está mapeado a una técnica y sub-técnica concretas.

```powershell
Set-ExecutionPolicy -Scope CurrentUser -Force RemoteSigned
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
```

### Metodología de trabajo

Antes de ejecutar cualquier test, se inspeccionó su definición YAML (`Select-String -Pattern "name:|supported_platforms"`) para confirmar qué hace exactamente y en qué plataforma corre — un mismo número de test no es estable entre técnicas ni implica una acción trivial. Esta comprobación evitó ejecutar a ciegas, entre otros, un test que en realidad descargaba y ejecutaba Mimikatz real (ver más abajo).

Para cada técnica, el análisis en Wazuh se hizo campo a campo desde el panel *Threat Hunting → Discover*, usando el filtrado por la barra lateral de "Available fields" (más fiable que la búsqueda libre, que en Wazuh requiere comodines explícitos, p. ej. `*ipconfig*`) para aislar la alerta relevante y leer su `rule.description`, `rule.level` y los campos `data.win.eventdata.*` asociados.

### Cobertura de detección — técnica por técnica

| Técnica (MITRE ATT&CK) | Test ejecutado | ¿Detectada? | Regla Wazuh (ID / nivel) | Observaciones |
|---|---|---|---|---|
| **T1082** — System Information Discovery | `systeminfo` | ✅ Sí | Regla genérica de ejecución de proceso (nivel 3) | Detección básica, sin regla específica para la técnica |
| **T1057** — Process Discovery | Test #2, `tasklist` (Windows) | ✅ Sí | Regla genérica de ejecución de proceso (nivel 3) | El Test #1 original (`ps`) no aplica a Windows; se confirmó en el YAML antes de ejecutar |
| **T1016** — System Network Configuration Discovery | Cadena `ipconfig /all & netsh interface show interface & arp -a & nbtstat -n & net config` | ⚠️ Detectada de forma parcial | Reglas de nivel 3-4 por cada comando individual | Ver hueco de correlación detallado más abajo |
| **T1059.001** — PowerShell (comando codificado en Base64) | Comando `-EncodedCommand` construido manualmente | ✅ Sí, con alta precisión | **Regla 92057** — "Powershell.exe spawned a powershell process which executed a base64 encoded command" (**nivel 12**) | Detección correcta y específica; ver caso de estudio de falso positivo asociado más abajo |
| **T1059.001** — PowerShell (test oficial #1, "Mimikatz") | Test #1 de Atomic Red Team | 🛡️ Bloqueado por Windows Defender antes de ejecutarse | — | El propio test intentaba descargar y ejecutar Mimikatz real desde el repositorio PowerSploit; Defender lo bloqueó con "Access is denied", confirmado también en `Get-MpThreatDetection` |
| **T1547.001** — Registry Run Keys / Startup Folder | Añadir clave de persistencia en el registro | ✅ Sí | Regla 92217 "Executable dropped in Windows root folder" (nivel 6), regla 92302 "Registry entry to be executed on next boot" (nivel 6) | Detección correcta de la técnica; ver además el falso positivo de "Base64-like pattern" que se solapó con este test |
| **T1218.005** — Mshta (emulación de la técnica usada por el grupo FIN7) | Test #2 | 🛡️ Bloqueado por Windows Defender (detección por comportamiento) | — | Ver análisis de por qué este bloqueo es en sí mismo un resultado válido, más abajo |

**Nota sobre los dos bloqueos de Defender**: en ambos casos se decidió explícitamente no desactivar Windows Defender ni forzar la ejecución. La exclusión de carpeta ya configurada (`C:\AtomicRedTeam`) solo evita el bloqueo por **escaneo de archivos**, no el bloqueo por **detección de comportamiento** — el motor de Defender siguió bloqueando la cadena `mshta → vbscript → PowerShell` (patrón de FIN7) y la descarga/ejecución de Mimikatz porque ambas coinciden con comportamientos maliciosos conocidos, independientemente de la carpeta de origen. Tratar ese bloqueo como un hallazgo documentado — "esta capa de defense-in-depth funcionó" — es más honesto y más valioso para un portfolio que forzar la ejecución solo para tener una alerta que mostrar.

### Escala de severidad de reglas en Wazuh (0-15)

Para poder leer la tabla anterior con criterio:

- **0-3 — Informativo/rutina**: eventos de sistema normales, sin relevancia de seguridad por sí solos.
- **4-7 — Relevancia baja/media**: comportamiento a vigilar pero no necesariamente malicioso (cambios de configuración, ejecución de utilidades del sistema).
- **8-11 — Indicador de ataque**: patrón que coincide con una técnica conocida (p. ej. comandos de reconocimiento, cambios de registro sospechosos).
- **12-15 — Severidad alta/crítica**: indicador de compromiso con alta confianza (p. ej. ejecución de código ofuscado, malware confirmado).

### Casos de estudio: análisis de falsos positivos

Ejecutar tests y contar alertas no es análisis — el valor real está en investigar cada alerta hasta decidir, con evidencia, si es un verdadero o un falso positivo. Tres casos documentados en detalle:

**1. `cleanmgr.exe` y `GenericProvider.dll` — falso positivo de "Executable dropped"**

Durante un periodo de inactividad (sin ningún test en marcha), el dashboard mostró 28 alertas de nivel 15 con la descripción "Executable file dropped in folder commonly used by malware", todas concentradas en la misma ventana horaria. La investigación del proceso padre (`cleanmgr.exe`, la utilidad legítima de Liberador de espacio en disco de Windows) y del fichero (`GenericProvider.dll` en una carpeta temporal `%TEMP%\{GUID}\`) confirmó que se trataba del mantenimiento automático programado de Windows, no de actividad maliciosa. Es un ejemplo de regla genérica y de alta severidad (nivel 15) que necesita contexto adicional del analista para no generar fatiga de alertas.

**2. `__PSScriptPolicyTest_*.ps1` — artefacto interno de PowerShell**

Al ejecutar el comando `-EncodedCommand` del test T1059.001, apareció además un fichero `__PSScriptPolicyTest_*.ps1` en la carpeta Temp. No es un artefacto de ataque: es un fichero temporal que PowerShell genera internamente para validar la política de ejecución de scripts antes de correr un comando, efecto colateral esperado del propio test y no un hallazgo independiente.

**3. Regla 92041 "Value added to registry key has Base64-like pattern" — falso positivo por heurística imprecisa**

Al ejecutar el test de persistencia T1547.001, la ruta del propio ejecutable (`C:\AtomicRedTeam.exe`) disparó la regla 92041 (nivel 10, "Value added to registry key has Base64-like pattern") simplemente por la forma del string, sin que hubiera contenido codificado real. Este caso se usó deliberadamente como contraste con la regla 92057 (nivel 12) del punto anterior, que sí detectó correctamente un comando Base64 real: la comparación entre ambas ilustra el trade-off clásico de *precision vs. recall* en detection engineering — una heurística amplia detecta más casos pero genera más ruido; una regla específica es más precisa pero puede no cubrir variantes.

### Hueco de detección identificado: correlación de comandos de reconocimiento encadenados

Al ejecutar T1016 como una única línea de comandos encadenados (`ipconfig /all & netsh interface show interface & arp -a & nbtstat -n & net config`), cada comando individual disparó únicamente una regla genérica de nivel 3-4 — no existe en la configuración out-of-the-box de Wazuh una **regla de correlación** que eleve la severidad cuando un mismo proceso padre no interactivo (`PowerShell → cmd.exe`) ejecuta varios comandos de reconocimiento distintos en una ventana de tiempo corta. Es un patrón de comportamiento mucho más indicativo de reconocimiento automatizado que cualquiera de los comandos por separado, y es exactamente el tipo de hueco que un ejercicio de *gap analysis* estilo DeTT&CT está pensado para sacar a la luz: cobertura de detección a nivel de técnica individual, pero no a nivel de cadena de comportamiento (TTP chaining).

## Estado actual

Pipeline de extremo a extremo verificado y funcionando:

**VM Windows (Sysmon) → Agente Wazuh → Manager → Indexer → Dashboard**

Con eventos reales de creación de procesos, red y ficheros llegando, indexados y consultables, y una primera ronda de simulación de 7 técnicas MITRE ATT&CK evaluada, con 3 falsos positivos investigados y 1 hueco de correlación documentado.

## Próximos pasos (Fase 3 en adelante)

- Para las técnicas con cobertura parcial o nula (T1016 a nivel de cadena), escribir una regla de correlación propia en Wazuh.
- Caso práctico de análisis de phishing con IOCs y VirusTotal.
- Tabla final de cobertura de detección ampliada con reglas propias añadidas.

## Evidencias

| Captura | Descripción |
|---|---|
| `screenshots/01-sysmon-event-viewer.png` | Visor de eventos de Windows mostrando el canal Microsoft-Windows-Sysmon/Operational con eventos capturados |
| `screenshots/02-wazuh-agent-active.png` | Listado de agentes en el dashboard de Wazuh, mostrando la VM de Windows conectada y activa |
| `screenshots/03-wazuh-discover-sysmon.png` | Búsqueda en Threat Hunting/Discover mostrando eventos de Sysmon ingeridos correctamente |
| `screenshots/04-t1016-discovery-chain-detalle.png` | Detalle del evento T1016 mostrando el `parentCommandLine` completo con la cadena de comandos de reconocimiento encadenados |
| `screenshots/05-t1016-net-exe-tabla.png` | Vista de tabla del evento `net.exe` asociado a T1016, con hashes y ruta del binario |
| `screenshots/06-falso-positivo-executable-dropped-volumen.png` | Volumen de 28 alertas "Executable file dropped" (nivel 15) generadas por el falso positivo de `cleanmgr.exe` |
| `screenshots/07-t1059-encodedcommand-deteccion.png` | Detección de la regla 92057 (nivel 12) para el comando PowerShell codificado, junto al ruido de falsos positivos asociado |
| `screenshots/08-t1547-base64-pattern-falso-positivo.png` | Regla 92041 "Value added to registry key has Base64-like pattern" (nivel 10) disparada como falso positivo durante el test de persistencia T1547.001 |

![Sysmon Event Viewer](screenshots/01-sysmon-event-viewer.png)
![Wazuh Agent Active](screenshots/02-wazuh-agent-active.png)
![Wazuh Discover Sysmon](screenshots/03-wazuh-discover-sysmon.png)
![T1016 Discovery Chain Detalle](screenshots/04-t1016-discovery-chain-detalle.png)
![T1016 net.exe Tabla](screenshots/05-t1016-net-exe-tabla.png)
![Falso positivo Executable Dropped Volumen](screenshots/06-falso-positivo-executable-dropped-volumen.png)
![T1059 EncodedCommand Deteccion](screenshots/07-t1059-encodedcommand-deteccion.png)
![T1547 Base64 Pattern Falso Positivo](screenshots/08-t1547-base64-pattern-falso-positivo.png)
