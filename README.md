# NovaSubnet AI

Herramienta de planificación de direccionamiento IPv4 mediante **VLSM** para el departamento de Sistemas de **NovaLogic S.L.**

**Acceso directo:** https://ivanpercar.github.io/novasubnet-ai/

## Funcionalidades

- Calculadora VLSM guiada en 3 pasos, con validación de cada dato mientras se escribe.
- Resultados en vista sencilla (tarjetas) y vista técnica (tabla completa).
- Mapa visual del espacio IP y propuesta de VLAN editable.
- Explicación paso a paso de cada subred.
- Verificación automática: sin solapamientos, dentro del bloque y con la máscara mínima.
- Exportación a CSV, PDF y portapapeles.
- Tour guiado completo, modo claro y oscuro, y diseño adaptado a móvil.

## Uso

No requiere instalación. Abre la dirección anterior o descarga el repositorio y abre `index.html` en el navegador.

Los datos no se envían a ningún servidor: los cálculos se realizan en el navegador.

## Pruebas

```bash
node app.js --test
```

## Tecnología

HTML5, CSS3 y JavaScript sin dependencias. El informe PDF usa [jsPDF](https://github.com/parallax/jsPDF) y [jsPDF-AutoTable](https://github.com/simonbengtsson/jsPDF-AutoTable) (licencia MIT).
