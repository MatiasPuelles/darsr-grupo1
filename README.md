# darsr-grupo1 — Migración Segura On-Premise a AWS (Empresa INKA)

Sistema de Gobernanza Activa, Cumplimiento Normativo (ISO/IEC 27001:2022) y Compliance-as-Code para la migración de la plataforma transaccional de **Empresa INKA** hacia **Amazon Web Services (AWS)** — **Grupo 1**.

- **Institución:** Instituto Profesional INACAP – Sede La Serena
- **Asignatura:** Diseño de Arquitectura de Redes Seguras (Docente: Marcos Rodríguez Cerda)
- **Sistema Publicado (Cloudflare Pages):** `https://darsr-grupo1-qdq.pages.dev`
- **Infraestructura AWS (`us-east-1`):**
  - `VPC-INKA-GN`: `vpc-026534f7ae206b623` (`10.1.0.0/16`)
  - `SUBRED-PUBLICA-G1`: `subnet-04250e05bdf48a50b` (`10.1.1.0/24`) — `EC2-Web-G1` (`10.1.1.162` / `184.195.178.30`)
  - `SUBRED-PRIVADA-G1`: `subnet-018bf6410a537b3ba` (`10.1.2.0/24`) — `EC2-DB-G1` (`10.1.2.85`, sin IP pública)

## Estructura del Repositorio

- `index.html`: Aplicación web SPA con los 9 módulos obligatorios del SGSI, cálculo automático de indicadores, importación/exportación JSON y generación automática del informe técnico en PDF.
- `data/proyecto-grupo1.json`: Base de conocimiento, inventario, hallazgos `H-G1-01` a `H-G1-04`, Matriz de Responsabilidad Compartida, Declaración de Aplicabilidad (SoA) y evidencias técnicas.
- `scripts/auditoria_inka_g1.py`: Script de auditoría automatizada (Python + AWS CLI + verificación TLS/puertos) que genera salida JSON compatible con el módulo de Compliance Check.

## Ejecución del Script de Auditoría

```bash
python3 scripts/auditoria_inka_g1.py > data/resultado_auditoria.json
```
