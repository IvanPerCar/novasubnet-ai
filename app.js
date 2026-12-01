/* =====================================================================
 * NovaSubnet AI – Herramienta inteligente de subnetting y planificación
 * NovaLogic S.L. · Departamento de Sistemas
 *
 * Estructura del archivo:
 *   1. Motor IPv4 (funciones puras, sin acceso al DOM)
 *   2. Validación de datos de entrada
 *   3. Algoritmo VLSM y verificación de la planificación
 *   4. Escenarios y pruebas automáticas
 *   5. Interfaz de usuario (solo se ejecuta en el navegador)
 *
 * Todas las direcciones IPv4 se representan como enteros sin signo
 * (0 … 4 294 967 295). Para las máscaras se usan operaciones bit a bit
 * seguidas de ">>> 0" (que convierte el resultado a entero sin signo de
 * 32 bits). Los tamaños de bloque se calculan con potencias de 2 normales
 * (2 ** n), porque 2^32 no cabe en un entero de 32 bits.
 * ===================================================================== */
'use strict';

/* =====================================================================
 * 1. MOTOR IPv4
 * ===================================================================== */

const IPV4_TOTAL = 4294967296; // 2^32 direcciones

/** Paleta de colores para departamentos (se asigna por orden de entrada). */
const DEPT_COLORS = [
  '#3b82f6', '#10b981', '#f59e0b', '#a855f7', '#ef4444',
  '#06b6d4', '#ec4899', '#84cc16', '#f97316', '#6366f1',
  '#14b8a6', '#eab308'
];
const LINK_COLOR = '#94a3b8';

/**
 * Convierte una cadena "a.b.c.d" en un entero sin signo.
 * Devuelve null si el formato no es válido. Se rechazan los ceros a la
 * izquierda ("192.168.01.0") porque algunas herramientas los interpretan
 * como octal y el resultado sería ambiguo.
 */
function parseIPv4(str) {
  if (typeof str !== 'string') return null;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(str.trim());
  if (!m) return null;
  let value = 0;
  for (let i = 1; i <= 4; i++) {
    const part = m[i];
    if (part.length > 1 && part[0] === '0') return null;
    const n = Number(part);
    if (n > 255) return null;
    value = value * 256 + n; // aritmética normal: sin desbordamientos de signo
  }
  return value;
}

/** Convierte un entero sin signo en notación decimal con puntos. */
function ipToString(n) {
  return [
    Math.floor(n / 16777216) % 256,
    Math.floor(n / 65536) % 256,
    Math.floor(n / 256) % 256,
    n % 256
  ].join('.');
}

/** Máscara de red (entero sin signo) a partir de un prefijo CIDR 0-32. */
function prefixToMask(prefix) {
  if (prefix === 0) return 0;
  return (0xFFFFFFFF << (32 - prefix)) >>> 0;
}

/** Wildcard (máscara inversa), útil para ACL y OSPF. */
function prefixToWildcard(prefix) {
  return (~prefixToMask(prefix)) >>> 0;
}

/** Número total de direcciones de un bloque /prefix. */
function blockSize(prefix) {
  return 2 ** (32 - prefix);
}

/** Hosts utilizables en IPv4 tradicional (se reservan red y broadcast). */
function usableHosts(prefix) {
  return prefix <= 30 ? blockSize(prefix) - 2 : 0;
}

/** Dirección de red que contiene a ip con el prefijo indicado. */
function networkAddress(ip, prefix) {
  return (ip & prefixToMask(prefix)) >>> 0;
}

/** Dirección de broadcast de la red. */
function broadcastAddress(network, prefix) {
  return network + blockSize(prefix) - 1;
}

/** Representación binaria por octetos: 10101100.00010000.00000000.00000000 */
function toBinaryDotted(n) {
  return ipToString(n).split('.').map(o => Number(o).toString(2).padStart(8, '0')).join('.');
}

/**
 * Prefijo mínimo (subred más pequeña) capaz de alojar "hosts" equipos.
 * Se buscan los bits de host h tales que 2^h - 2 >= hosts (red y broadcast
 * reservadas). El mínimo son 2 bits (/30): 4 direcciones, 2 utilizables.
 * Devuelve -1 si ni siquiera un /0 sería suficiente.
 */
function prefixForHosts(hosts) {
  let hostBits = 2;
  while (2 ** hostBits - 2 < hosts) {
    hostBits++;
    if (hostBits > 32) return -1;
  }
  return 32 - hostBits;
}

/**
 * Hosts finales aplicando el crecimiento:
 *   ceil(hosts × (1 + pct / 100))
 * Se calcula con enteros (porcentaje escalado ×100, admite 2 decimales)
 * para evitar errores de coma flotante: en JavaScript 50 × 1.1 da
 * 55.000000000000014 y Math.ceil devolvería 56 en lugar de 55.
 */
function applyGrowth(hosts, pct) {
  const scaledPct = Math.round(pct * 100);          // 20 % -> 2000
  const numerator = hosts * (10000 + scaledPct);    // entero exacto
  return Math.floor((numerator + 9999) / 10000);    // división entera hacia arriba
}

/** ¿Se solapan dos rangos [network, broadcast]? */
function rangesOverlap(a, b) {
  return a.network <= b.broadcast && b.network <= a.broadcast;
}

/**
 * Descompone un rango arbitrario [start, end] en el menor número de
 * bloques CIDR alineados. Se usa para expresar el espacio libre.
 */
function rangeToCidrs(start, end) {
  const out = [];
  let cur = start;
  while (cur <= end) {
    // Mayor bloque alineado en "cur" que no sobrepasa "end"
    let bits = 0;
    while (bits < 32) {
      const size = 2 ** (bits + 1);
      if (cur % size !== 0 || cur + size - 1 > end) break;
      bits++;
    }
    out.push({ network: cur, prefix: 32 - bits, size: 2 ** bits });
    cur += 2 ** bits;
  }
  return out;
}

/* =====================================================================
 * 2. VALIDACIÓN DE LOS DATOS DE ENTRADA
 * ===================================================================== */

/** Límites de entrada (protegen la interfaz y el rendimiento). */
const MAX_DEPARTMENTS = 250;
const MAX_NAME_LENGTH = 60;
const MAX_LINKS = 64;
const MAX_GROWTH = 1000;

/** «1 problema», «3 problemas»… */
function plural(n, singular, pluralForm) {
  return `${fmtNumber(n)} ${n === 1 ? singular : pluralForm}`;
}

/** Normaliza un nombre para detectar duplicados ("  Soporte  ti" = "soporte ti"). */
function normalizeName(name) {
  return String(name).trim().replace(/\s+/g, ' ').toLocaleLowerCase('es');
}

/**
 * Convierte un valor de entrada en texto limpio.
 * Solo se admiten cadenas y números finitos; cualquier otro tipo
 * (objetos, listas, booleanos, NaN, Infinity…) devuelve null = no válido.
 */
function inputText(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return null;
}

/** Recorta y limpia un texto antes de mostrarlo dentro de un mensaje de error. */
function shortText(str, max = 40) {
  const clean = String(str).replace(/[\u0000-\u001F\u007F]/g, '�');
  return clean.length > max ? clean.slice(0, max) + '…' : clean;
}

/**
 * Valida toda la entrada. No calcula nada: solo comprueba tipos, formatos,
 * rangos y coherencia, y devuelve los valores ya convertidos a número.
 *
 * input = {
 *   network: '172.16.0.0', prefix: '22', growth: 20, routerLinks: 2,
 *   departments: [{ name: 'Desarrollo', hosts: '120', position: 1 }, ...]
 * }
 * "position" es opcional: el número de fila que ve el usuario en pantalla.
 */
function validateInput(input) {
  const errors = [];
  const warnings = [];
  const data = input && typeof input === 'object' ? input : {};

  // --- Dirección de red ---
  const netStr = inputText(data.network);
  let base = null;
  if (netStr === null) {
    errors.push('La dirección de red tiene un formato no válido.');
  } else if (netStr === '') {
    errors.push('Falta la dirección de red (paso 1).');
  } else if (netStr.includes('/')) {
    errors.push(`En «Dirección de red» escribe solo la dirección, y el número que va tras la barra en «Tamaño del bloque». Ejemplo: 192.168.1.0 y 24.`);
  } else {
    base = parseIPv4(netStr);
    if (base === null) {
      errors.push(`«${shortText(netStr)}» no es una dirección IPv4 válida. Debe tener cuatro números del 0 al 255 separados por puntos (por ejemplo, 192.168.1.0) y sin ceros a la izquierda.`);
    }
  }

  // --- Prefijo CIDR ---
  const prefixRaw = inputText(data.prefix);
  const prefixStr = prefixRaw === null ? null : prefixRaw.replace(/^\//, '').trim();
  let prefix = null;
  if (prefixStr === null) {
    errors.push('El tamaño del bloque (prefijo) tiene un formato no válido.');
  } else if (prefixStr === '') {
    errors.push('Falta el tamaño del bloque o prefijo CIDR (paso 1).');
  } else if (/^-\d+$/.test(prefixStr)) {
    errors.push(`El prefijo /${shortText(prefixStr)} está fuera del rango permitido (de 0 a 32).`);
  } else if (!/^\d+$/.test(prefixStr)) {
    errors.push(`El prefijo «${shortText(prefixStr)}» no es un número entero. Escribe un número del 0 al 32, por ejemplo 24.`);
  } else if (Number(prefixStr) > 32) {
    errors.push(`El prefijo /${shortText(prefixStr, 12)} está fuera del rango permitido (de 0 a 32).`);
  } else {
    prefix = Number(prefixStr);
    if (prefix > 30) {
      errors.push(`Con un prefijo /${prefix} no quedan direcciones para equipos (el mínimo útil es /30). Usa un número menor, por ejemplo 24.`);
    }
  }

  // --- Coherencia dirección / prefijo: no puede haber bits de host activos ---
  if (base !== null && prefix !== null) {
    const net = networkAddress(base, prefix);
    if (net !== base) {
      errors.push(`La dirección ${netStr} no es el inicio de un bloque /${prefix}. La dirección de red correcta es ${ipToString(net)}/${prefix}.`);
    }
    const first = Math.floor(base / 16777216);
    if (first === 0 || first === 127 || first >= 224) {
      warnings.push(`El bloque ${netStr} pertenece a un rango especial (0.x.x.x, 127.x.x.x de loopback o 224.x.x.x en adelante, multidifusión/reservado). Comprueba que sea intencionado.`);
    }
  }

  // --- Crecimiento (admite coma decimal: 12,5) ---
  const growthRaw = inputText(data.growth);
  const growthStr = growthRaw === null ? null : growthRaw.replace(',', '.');
  let growth = null;
  if (growthStr === null) {
    errors.push('El porcentaje de crecimiento tiene un formato no válido.');
  } else if (growthStr === '') {
    errors.push('Falta el porcentaje de crecimiento (paso 3).');
  } else if (!/^-?\d+(\.\d+)?$/.test(growthStr)) {
    errors.push(`El crecimiento «${shortText(growthStr)}» no es un número. Escribe un porcentaje, por ejemplo 20 o 12,5.`);
  } else {
    growth = Number(growthStr);
    if (growth < 0 || growth > MAX_GROWTH) {
      errors.push(`El crecimiento debe estar entre 0 % y ${MAX_GROWTH} % (has indicado ${shortText(growthRaw, 12)} %).`);
      growth = null;
    } else if (/\.\d{3,}$/.test(growthStr)) {
      warnings.push(`El crecimiento se ha redondeado a dos decimales (${fmtNumber(Math.round(growth * 100) / 100)} %).`);
    }
  }

  // --- Enlaces entre routers (vacío = 0) ---
  const linksStr = inputText(data.routerLinks);
  let links = 0;
  if (linksStr === null) {
    errors.push('El número de enlaces entre routers tiene un formato no válido.');
  } else if (linksStr !== '' && (!/^\d+$/.test(linksStr) || Number(linksStr) > MAX_LINKS)) {
    errors.push(`El número de enlaces entre routers debe ser un número entero entre 0 y ${MAX_LINKS} (has indicado «${shortText(linksStr, 12)}»).`);
  } else {
    links = linksStr === '' ? 0 : Number(linksStr);
  }

  // --- Departamentos ---
  const deps = Array.isArray(data.departments) ? data.departments : [];
  const parsedDeps = [];
  if (deps.length === 0) {
    errors.push('Añade al menos un departamento (paso 2).');
  } else if (deps.length > MAX_DEPARTMENTS) {
    errors.push(`Hay ${deps.length} departamentos y el máximo permitido es ${MAX_DEPARTMENTS}.`);
  }
  const seen = new Map();
  deps.slice(0, MAX_DEPARTMENTS).forEach((d, i) => {
    const pos = d && typeof d === 'object' && Number.isInteger(d.position) ? d.position : i + 1;
    const label = `Departamento nº ${pos}`;
    if (!d || typeof d !== 'object' || Array.isArray(d)) {
      errors.push(`${label}: los datos no son válidos.`);
      return;
    }
    const nameRaw = inputText(d.name);
    const name = nameRaw === null ? null : nameRaw.replace(/\s+/g, ' ');
    const hostsStr = inputText(d.hosts);
    let ok = true;

    if (name === null) {
      errors.push(`${label}: el nombre no es válido.`);
      ok = false;
    } else if (name === '') {
      errors.push(`${label}: falta el nombre.`);
      ok = false;
    } else if (/[\u0000-\u001F\u007F]/.test(name)) {
      errors.push(`${label}: el nombre contiene caracteres no permitidos.`);
      ok = false;
    } else if (name.length > MAX_NAME_LENGTH) {
      errors.push(`${label}: el nombre es demasiado largo (máximo ${MAX_NAME_LENGTH} caracteres).`);
      ok = false;
    } else {
      const key = normalizeName(name);
      if (seen.has(key)) {
        errors.push(`El departamento «${shortText(name)}» está repetido (filas ${seen.get(key)} y ${pos}). Cada departamento debe tener un nombre distinto.`);
        ok = false;
      } else {
        seen.set(key, pos);
      }
    }

    const who = name ? `«${shortText(name)}»` : label;
    if (hostsStr === null) {
      errors.push(`${who}: el número de equipos no es válido.`);
      ok = false;
    } else if (hostsStr === '') {
      errors.push(`${who}: falta el número de equipos.`);
      ok = false;
    } else if (/^-\d+([.,]\d+)?$/.test(hostsStr)) {
      errors.push(`${who}: el número de equipos no puede ser negativo (${shortText(hostsStr, 12)}).`);
      ok = false;
    } else if (!/^\d+$/.test(hostsStr)) {
      errors.push(`${who}: el número de equipos debe ser un número entero sin decimales («${shortText(hostsStr, 20)}» no es válido).`);
      ok = false;
    } else if (Number(hostsStr) === 0) {
      errors.push(`${who}: el número de equipos debe ser mayor que cero.`);
      ok = false;
    } else if (Number(hostsStr) > IPV4_TOTAL - 2) {
      errors.push(`${who}: ${shortText(hostsStr, 14)} equipos supera la capacidad de todo el espacio IPv4.`);
      ok = false;
    }

    if (ok) parsedDeps.push({ name, hosts: Number(hostsStr), order: i, position: pos });
  });

  return { errors, warnings, base, prefix, growth, links, departments: parsedDeps };
}

/** Número con formato español sin depender del navegador (válido también en Node). */
function fmtNumber(n) {
  return Number(n).toLocaleString('es-ES', { maximumFractionDigits: 2 });
}

/* =====================================================================
 * 3. ALGORITMO VLSM
 * ===================================================================== */

/**
 * Asigna bloques con "primer ajuste alineado" (first fit).
 * Las peticiones deben llegar ordenadas de mayor a menor tamaño: así cada
 * bloque empieza siempre en un múltiplo de su tamaño sin dejar huecos.
 * Aun así se comprueba explícitamente la alineación y el solapamiento,
 * de modo que la función sería correcta con cualquier orden.
 */
function allocateBlocks(sortedRequests, base, totalSize) {
  const placed = [];
  const blockEnd = base + totalSize - 1;
  for (const req of sortedRequests) {
    let candidate = base; // base está alineada al bloque principal
    let assigned = null;
    while (candidate + req.size - 1 <= blockEnd) {
      const range = { network: candidate, broadcast: candidate + req.size - 1 };
      const conflict = placed.find(p => rangesOverlap(p, range));
      if (!conflict) { assigned = candidate; break; }
      // Saltar al siguiente múltiplo del tamaño tras el bloque en conflicto
      candidate = Math.ceil((conflict.broadcast + 1) / req.size) * req.size;
    }
    if (assigned === null) return { ok: false, failed: req, placed };
    placed.push({ ...req, network: assigned, broadcast: assigned + req.size - 1 });
  }
  return { ok: true, placed };
}

/**
 * Comprobaciones independientes de una planificación ya calculada.
 * Se ejecutan siempre tras el cálculo y también en las pruebas.
 */
function verifyPlan(subnets, base, totalSize) {
  const checks = [];
  const end = base + totalSize - 1;

  // 1. Dentro del bloque original
  const outside = subnets.filter(s => s.network < base || s.broadcast > end);
  checks.push({
    id: 'inside', name: 'Todas las subredes están dentro del bloque original',
    ok: outside.length === 0,
    detail: outside.length ? `Fuera de rango: ${outside.map(s => s.name).join(', ')}` : `${subnets.length} subredes entre ${ipToString(base)} y ${ipToString(end)}`
  });

  // 2. Sin solapamientos (comparación por pares)
  const overlaps = [];
  for (let i = 0; i < subnets.length; i++) {
    for (let j = i + 1; j < subnets.length; j++) {
      if (rangesOverlap(subnets[i], subnets[j])) overlaps.push(`${subnets[i].name} ↔ ${subnets[j].name}`);
    }
  }
  checks.push({
    id: 'overlap', name: 'No existen subredes solapadas',
    ok: overlaps.length === 0,
    detail: overlaps.length ? `Solapamientos: ${overlaps.join('; ')}` : `${subnets.length * (subnets.length - 1) / 2} pares comprobados`
  });

  // 3. Alineación: la dirección de red es múltiplo del tamaño del bloque
  const misaligned = subnets.filter(s => s.network % s.size !== 0 || networkAddress(s.network, s.prefix) !== s.network);
  checks.push({
    id: 'aligned', name: 'Cada dirección de red está alineada con su máscara',
    ok: misaligned.length === 0,
    detail: misaligned.length ? `Mal alineadas: ${misaligned.map(s => s.name).join(', ')}` : 'Red AND máscara = red en todas las subredes'
  });

  // 4. Capacidad suficiente para los hosts con crecimiento
  const short = subnets.filter(s => s.usable < s.finalHosts);
  checks.push({
    id: 'capacity', name: 'Cada subred tiene capacidad para sus hosts con crecimiento',
    ok: short.length === 0,
    detail: short.length ? `Capacidad insuficiente: ${short.map(s => s.name).join(', ')}` : 'Hosts disponibles ≥ hosts necesarios en todas'
  });

  // 5. Máscara mínima: con un bit menos de host no cabría (no se desperdicia)
  const oversized = subnets.filter(s => s.prefix < 30 && usableHosts(s.prefix + 1) >= s.finalHosts);
  checks.push({
    id: 'minimal', name: 'Se ha elegido la máscara mínima necesaria',
    ok: oversized.length === 0,
    detail: oversized.length ? `Sobredimensionadas: ${oversized.map(s => s.name).join(', ')}` : 'Ninguna subred cabría en un prefijo más largo'
  });

  // 6. Enlaces entre routers: /30 con exactamente 2 hosts utilizables
  const links = subnets.filter(s => s.kind === 'link');
  const badLinks = links.filter(s => s.prefix !== 30 || s.usable !== 2);
  checks.push({
    id: 'links', name: 'Enlaces entre routers: /30 con 2 hosts utilizables',
    ok: badLinks.length === 0,
    detail: links.length === 0 ? 'No se han solicitado enlaces entre routers' : (badLinks.length ? `Incorrectos: ${badLinks.map(s => s.name).join(', ')}` : `${plural(links.length, 'enlace /30 correcto', 'enlaces /30 correctos')}`)
  });

  // 7. Coherencia interna de cada subred (red < primera ≤ última < broadcast)
  const incoherent = subnets.filter(s =>
    !(s.network < s.first && s.first <= s.last && s.last < s.broadcast) ||
    s.broadcast - s.network + 1 !== s.size ||
    s.usable !== s.size - 2);
  checks.push({
    id: 'coherent', name: 'Red, rango de hosts y broadcast son coherentes',
    ok: incoherent.length === 0,
    detail: incoherent.length ? `Incoherentes: ${incoherent.map(s => s.name).join(', ')}` : 'red < primera ≤ última < broadcast'
  });

  return checks;
}

/**
 * Punto de entrada del cálculo VLSM.
 * Devuelve { ok, errors, warnings, result }. Si hay cualquier error,
 * result es null: nunca se devuelve una planificación "aparente".
 */
function calculateVLSM(input) {
  const v = validateInput(input);
  if (v.errors.length) return { ok: false, errors: v.errors, warnings: v.warnings, result: null };

  const totalSize = blockSize(v.prefix);
  const errors = [];

  // Pasos 2-4: hosts con crecimiento y máscara mínima de cada departamento
  const requests = v.departments.map(d => {
    const finalHosts = applyGrowth(d.hosts, v.growth);
    const prefix = prefixForHosts(finalHosts);
    return {
      kind: 'dept', name: d.name, order: d.order,
      originalHosts: d.hosts, finalHosts, required: finalHosts + 2,
      prefix, size: prefix >= 0 ? blockSize(prefix) : Infinity,
      color: DEPT_COLORS[d.order % DEPT_COLORS.length]
    };
  });

  // Enlaces punto a punto entre routers: 2 hosts, sin crecimiento (ver informe)
  for (let k = 1; k <= v.links; k++) {
    requests.push({
      kind: 'link', name: `Enlace routers ${k} (R${k}–R${k + 1})`, order: 1000 + k,
      originalHosts: 2, finalHosts: 2, required: 4,
      prefix: 30, size: 4, color: LINK_COLOR
    });
  }

  // Cada petición, por sí sola, debe caber en el bloque
  for (const r of requests) {
    if (r.prefix < 0 || r.size > totalSize) {
      errors.push(`Bloque de red insuficiente: «${shortText(r.name)}» necesita ${fmtNumber(r.finalHosts)} equipos (${r.prefix >= 0 ? 'un /' + r.prefix + ' de ' + fmtNumber(r.size) + ' direcciones' : 'más que todo el espacio IPv4'}), pero el bloque /${v.prefix} solo tiene ${fmtNumber(totalSize)} direcciones (${fmtNumber(usableHosts(v.prefix))} para equipos).`);
    }
  }

  // Suma total de direcciones: si supera el bloque, no hay solución posible
  const totalRequired = requests.reduce((acc, r) => acc + r.size, 0);
  if (!errors.length && totalRequired > totalSize) {
    const minPrefix = 32 - Math.ceil(Math.log2(totalRequired));
    errors.push(`Bloque de red insuficiente: las subredes necesitan ${fmtNumber(totalRequired)} direcciones en total y ${ipToString(v.base)}/${v.prefix} solo tiene ${fmtNumber(totalSize)}. Necesitas como mínimo un bloque /${minPrefix} (o reducir equipos o margen).`);
  }
  if (errors.length) return { ok: false, errors, warnings: v.warnings, result: null };

  // Paso 5: ordenar de mayor a menor (estable: a igual tamaño, departamentos
  // antes que enlaces y se respeta el orden en que se introdujeron)
  const sorted = [...requests].sort((a, b) =>
    b.size - a.size || (a.kind === b.kind ? 0 : a.kind === 'dept' ? -1 : 1) || a.order - b.order);

  // Paso 6: asignación alineada
  const alloc = allocateBlocks(sorted, v.base, totalSize);
  if (!alloc.ok) {
    return { ok: false, errors: [`Bloque de red insuficiente: no queda un hueco libre de ${fmtNumber(alloc.failed.size)} direcciones para «${shortText(alloc.failed.name)}».`], warnings: v.warnings, result: null };
  }

  // Paso 9: datos completos de cada subred
  const subnets = alloc.placed.map((p, idx) => {
    const usable = usableHosts(p.prefix);
    return {
      ...p,
      seq: idx + 1,
      mask: prefixToMask(p.prefix),
      wildcard: prefixToWildcard(p.prefix),
      first: p.network + 1,
      last: p.broadcast - 1,
      usable,
      spare: usable - p.finalHosts
    };
  });

  // Pasos 7-8: verificación independiente
  const checks = verifyPlan(subnets, v.base, totalSize);
  const failed = checks.filter(c => !c.ok);
  if (failed.length) {
    return { ok: false, errors: failed.map(c => `Error de cálculo – ${c.name}: ${c.detail}`), warnings: v.warnings, result: null };
  }

  // Espacio libre (huecos entre subredes, expresados como bloques CIDR)
  const byAddr = [...subnets].sort((a, b) => a.network - b.network);
  const free = [];
  let cursor = v.base;
  for (const s of byAddr) {
    if (s.network > cursor) free.push({ start: cursor, end: s.network - 1 });
    cursor = s.broadcast + 1;
  }
  if (cursor <= v.base + totalSize - 1) free.push({ start: cursor, end: v.base + totalSize - 1 });
  free.forEach(f => { f.size = f.end - f.start + 1; f.cidrs = rangeToCidrs(f.start, f.end); });

  const allocated = subnets.reduce((a, s) => a + s.size, 0);
  const depts = subnets.filter(s => s.kind === 'dept');

  return {
    ok: true,
    errors: [],
    warnings: v.warnings,
    result: {
      base: v.base, prefix: v.prefix, totalSize,
      mask: prefixToMask(v.prefix),
      broadcast: broadcastAddress(v.base, v.prefix),
      growth: v.growth,
      links: v.links,
      subnets, byAddr, free, checks,
      allocated,
      freeAddresses: totalSize - allocated,
      usagePct: allocated / totalSize * 100,
      originalHostsTotal: depts.reduce((a, s) => a + s.originalHosts, 0),
      finalHostsTotal: depts.reduce((a, s) => a + s.finalHosts, 0),
      usableTotal: subnets.reduce((a, s) => a + s.usable, 0),
      generatedAt: new Date()
    }
  };
}

/* =====================================================================
 * 4. ESCENARIOS Y PRUEBAS AUTOMÁTICAS
 * ===================================================================== */

/** Datos de entrada (no resultados) del escenario NovaLogic. */
const NOVALOGIC_SCENARIO = {
  network: '172.16.0.0',
  prefix: '22',
  growth: 20,
  routerLinks: 2,
  departments: [
    { name: 'Desarrollo', hosts: '120' },
    { name: 'Comercial', hosts: '60' },
    { name: 'Invitados / WiFi visitantes', hosts: '50' },
    { name: 'Soporte TI', hosts: '30' },
    { name: 'Administración', hosts: '25' },
    { name: 'Dirección', hosts: '12' }
  ]
};

/**
 * Cada prueba devuelve { pass, detail }. Los valores "esperados" de las
 * pruebas 1 y 2 están calculados a mano (oráculo independiente) y sirven
 * para contrastar el algoritmo; nunca se usan como resultado de la app.
 */
const TEST_CASES = [
  {
    id: 1,
    title: 'PRUEBA 1 · Escenario NovaLogic 172.16.0.0/22 con 20 % de crecimiento',
    run() {
      const r = calculateVLSM(NOVALOGIC_SCENARIO);
      if (!r.ok) return { pass: false, detail: 'El cálculo falló: ' + r.errors.join(' ') };
      // Oráculo calculado a mano: ceil(h·1,2) + 2 → potencia de 2
      const expected = [
        ['Desarrollo', 144, '172.16.0.0', 24],
        ['Comercial', 72, '172.16.1.0', 25],
        ['Invitados / WiFi visitantes', 60, '172.16.1.128', 26],
        ['Soporte TI', 36, '172.16.1.192', 26],
        ['Administración', 30, '172.16.2.0', 27],
        ['Dirección', 15, '172.16.2.32', 27],
        ['Enlace routers 1 (R1–R2)', 2, '172.16.2.64', 30],
        ['Enlace routers 2 (R2–R3)', 2, '172.16.2.68', 30]
      ];
      const got = r.result.subnets;
      if (got.length !== expected.length) return { pass: false, detail: `Se esperaban ${expected.length} subredes y hay ${got.length}.` };
      for (let i = 0; i < expected.length; i++) {
        const [name, hosts, net, pfx] = expected[i];
        const s = got[i];
        if (s.name !== name || s.finalHosts !== hosts || ipToString(s.network) !== net || s.prefix !== pfx) {
          return { pass: false, detail: `Discrepancia en ${name}: obtenido ${s.name} ${s.finalHosts} hosts ${ipToString(s.network)}/${s.prefix}.` };
        }
      }
      if (r.result.allocated !== 584) return { pass: false, detail: `Direcciones asignadas ${r.result.allocated} ≠ 584.` };
      return { pass: true, detail: '8 subredes correctas (6 departamentos + 2 enlaces /30); 584 de 1024 direcciones asignadas (57,03 %).' };
    }
  },
  {
    id: 2,
    title: 'PRUEBA 2 · 192.168.1.0/24 con departamentos que caben',
    run() {
      const r = calculateVLSM({
        network: '192.168.1.0', prefix: '24', growth: 0, routerLinks: 1,
        departments: [{ name: 'Ventas', hosts: '50' }, { name: 'RRHH', hosts: '25' }, { name: 'Almacén', hosts: '10' }]
      });
      if (!r.ok) return { pass: false, detail: 'Debería caber y falló: ' + r.errors.join(' ') };
      const got = r.result.subnets.map(s => `${s.name}=${ipToString(s.network)}/${s.prefix}`).join(', ');
      const exp = 'Ventas=192.168.1.0/26, RRHH=192.168.1.64/27, Almacén=192.168.1.96/28, Enlace routers 1 (R1–R2)=192.168.1.112/30';
      return got === exp
        ? { pass: true, detail: got }
        : { pass: false, detail: `Obtenido: ${got}` };
    }
  },
  {
    id: 3,
    title: 'PRUEBA 3 · 192.168.1.0/28 con más hosts de los que caben',
    run() {
      const r = calculateVLSM({
        network: '192.168.1.0', prefix: '28', growth: 0, routerLinks: 0,
        departments: [{ name: 'Oficina', hosts: '10' }, { name: 'Taller', hosts: '8' }]
      });
      if (r.ok) return { pass: false, detail: 'Se generó una planificación cuando no debería caber.' };
      const msg = r.errors.join(' ');
      return /insuficiente/i.test(msg)
        ? { pass: true, detail: 'Rechazado correctamente: ' + msg }
        : { pass: false, detail: 'Rechazado pero con un mensaje inesperado: ' + msg };
    }
  },
  {
    id: 4,
    title: 'PRUEBA 4 · Dirección IP inválida',
    run() {
      const invalid = ['192.168.300.0', '10.0.0', 'abc.def.ghi.jkl', '192.168.01.0', ''];
      const accepted = invalid.filter(ip => calculateVLSM({
        network: ip, prefix: '24', growth: 0, routerLinks: 0, departments: [{ name: 'A', hosts: '10' }]
      }).ok);
      return accepted.length === 0
        ? { pass: true, detail: `Rechazadas: ${invalid.map(i => i === '' ? '(vacía)' : i).join(', ')}` }
        : { pass: false, detail: `Aceptadas por error: ${accepted.join(', ')}` };
    }
  },
  {
    id: 5,
    title: 'PRUEBA 5 · Las subredes asignadas no se solapan',
    run() {
      const r = calculateVLSM(NOVALOGIC_SCENARIO);
      if (!r.ok) return { pass: false, detail: 'El cálculo falló.' };
      const s = r.result.subnets;
      let pairs = 0;
      for (let i = 0; i < s.length; i++) {
        for (let j = i + 1; j < s.length; j++) {
          pairs++;
          if (rangesOverlap(s[i], s[j])) return { pass: false, detail: `${s[i].name} se solapa con ${s[j].name}` };
        }
      }
      // Control negativo: el detector sí debe encontrar un solapamiento real
      const fake = [{ ...s[0] }, { ...s[1], network: s[0].network + 4, broadcast: s[0].network + 4 + s[1].size - 1 }];
      const det = verifyPlan(fake, r.result.base, r.result.totalSize).find(c => c.id === 'overlap');
      if (det.ok) return { pass: false, detail: 'El detector no encontró un solapamiento provocado a propósito.' };
      return { pass: true, detail: `${pairs} pares comprobados sin solapamientos; el detector identifica correctamente un solapamiento provocado.` };
    }
  },
  {
    id: 6,
    title: 'PRUEBA 6 · Las /30 de enlaces entre routers tienen 2 hosts utilizables',
    run() {
      const r = calculateVLSM(NOVALOGIC_SCENARIO);
      if (!r.ok) return { pass: false, detail: 'El cálculo falló.' };
      const links = r.result.subnets.filter(s => s.kind === 'link');
      if (links.length < 2) return { pass: false, detail: `Solo hay ${links.length} enlaces.` };
      const bad = links.filter(l => l.prefix !== 30 || l.usable !== 2 || l.last - l.first + 1 !== 2);
      return bad.length === 0
        ? { pass: true, detail: links.map(l => `${ipToString(l.network)}/30 → ${ipToString(l.first)} y ${ipToString(l.last)}`).join(' · ') }
        : { pass: false, detail: `Enlaces incorrectos: ${bad.map(b => b.name).join(', ')}` };
    }
  },
  {
    id: 7,
    title: 'PRUEBA 7 · Redondeo del crecimiento sin errores de coma flotante',
    run() {
      // 50 × 1,1 = 55 exacto (en coma flotante sería 55.000000000000014 → 56)
      const cases = [[50, 10, 55], [12, 20, 15], [120, 20, 144], [25, 20, 30], [7, 0, 7], [3, 50, 5], [100, 12.5, 113]];
      const bad = cases.filter(([h, p, e]) => applyGrowth(h, p) !== e);
      return bad.length === 0
        ? { pass: true, detail: cases.map(([h, p, e]) => `${h}·(1+${p}%)→${e}`).join(', ') }
        : { pass: false, detail: bad.map(([h, p, e]) => `${h} con ${p}% dio ${applyGrowth(h, p)} (esperado ${e})`).join('; ') };
    }
  },
  {
    id: 8,
    title: 'PRUEBA 8 · Validaciones: duplicados, hosts ≤ 0, prefijo fuera de rango y bits de host',
    run() {
      const baseIn = { network: '10.0.0.0', prefix: '24', growth: 0, routerLinks: 0 };
      const scenarios = [
        ['duplicado', { ...baseIn, departments: [{ name: 'Ventas', hosts: '10' }, { name: ' ventas ', hosts: '5' }] }],
        ['hosts negativos', { ...baseIn, departments: [{ name: 'A', hosts: '-5' }] }],
        ['hosts = 0', { ...baseIn, departments: [{ name: 'A', hosts: '0' }] }],
        ['prefijo 33', { ...baseIn, prefix: '33', departments: [{ name: 'A', hosts: '5' }] }],
        ['nombre vacío', { ...baseIn, departments: [{ name: '  ', hosts: '5' }] }],
        ['bits de host', { ...baseIn, network: '10.0.0.5', departments: [{ name: 'A', hosts: '5' }] }]
      ];
      const leaked = scenarios.filter(([, inp]) => calculateVLSM(inp).ok).map(([n]) => n);
      return leaked.length === 0
        ? { pass: true, detail: `Rechazados correctamente: ${scenarios.map(s => s[0]).join(', ')}` }
        : { pass: false, detail: `Aceptados por error: ${leaked.join(', ')}` };
    }
  },
  {
    id: 9,
    title: 'PRUEBA 9 · Límites IPv4 (bloques en el extremo superior y /0)',
    run() {
      const r1 = calculateVLSM({ network: '255.255.255.0', prefix: '24', growth: 0, routerLinks: 0, departments: [{ name: 'A', hosts: '126' }, { name: 'B', hosts: '62' }] });
      if (!r1.ok) return { pass: false, detail: 'Falló el bloque 255.255.255.0/24.' };
      const lastB = r1.result.subnets[1];
      if (ipToString(lastB.broadcast) !== '255.255.255.191') return { pass: false, detail: `Broadcast obtenido ${ipToString(lastB.broadcast)}.` };
      const mask0 = prefixToMask(0), mask32 = prefixToMask(32);
      if (mask0 !== 0 || mask32 !== 4294967295 || ipToString(prefixToMask(22)) !== '255.255.252.0') return { pass: false, detail: 'Máscaras límite incorrectas.' };
      return { pass: true, detail: '255.255.255.0/24 sin desbordamientos; /0 → 0.0.0.0, /32 → 255.255.255.255, /22 → 255.255.252.0.' };
    }
  },
  {
    id: 10,
    title: 'PRUEBA 10 · Texto y valores absurdos en los campos numéricos',
    run() {
      const baseIn = { network: '192.168.1.0', prefix: '24', growth: 0, routerLinks: '0', departments: [{ name: 'A', hosts: '10' }] };
      const attacks = [
        ['prefijo «abc»', { prefix: 'abc' }], ['prefijo «24abc»', { prefix: '24abc' }], ['prefijo «1e1»', { prefix: '1e1' }],
        ['prefijo «99999999999999999999»', { prefix: '99999999999999999999' }], ['prefijo «２４» (ancho completo)', { prefix: '２４' }],
        ['equipos «diez»', { departments: [{ name: 'A', hosts: 'diez' }] }], ['equipos «12.5»', { departments: [{ name: 'A', hosts: '12.5' }] }],
        ['equipos «1e3»', { departments: [{ name: 'A', hosts: '1e3' }] }], ['equipos «0x10»', { departments: [{ name: 'A', hosts: '0x10' }] }],
        ['equipos «Infinity»', { departments: [{ name: 'A', hosts: 'Infinity' }] }], ['equipos «9…9» (40 cifras)', { departments: [{ name: 'A', hosts: '9'.repeat(40) }] }],
        ['equipos objeto', { departments: [{ name: 'A', hosts: { valueOf: () => 10 } }] }], ['departamento null', { departments: [null] }],
        ['crecimiento «veinte»', { growth: 'veinte' }], ['crecimiento true', { growth: true }], ['crecimiento NaN', { growth: NaN }],
        ['crecimiento «-5»', { growth: '-5' }], ['enlaces «dos»', { routerLinks: 'dos' }], ['enlaces 2.5', { routerLinks: 2.5 }],
        ['red como objeto', { network: { toString: () => '10.0.0.0' } }], ['entrada vacía', null]
      ];
      const leaked = [];
      for (const [label, patch] of attacks) {
        let r;
        try { r = calculateVLSM(patch === null ? null : { ...baseIn, ...patch }); } catch (e) { leaked.push(`${label} (excepción: ${e.message})`); continue; }
        if (r.ok) leaked.push(label);
        else if (!r.errors.length || r.errors.some(m => /undefined|\[object|\/Infinity|\/NaN|(^|[^«\w])NaN|(^|[^«\w])Infinity/.test(m))) leaked.push(`${label} (mensaje defectuoso)`);
      }
      // Casos válidos que deben aceptarse aunque tengan formato «humano»
      const valid = [['prefijo «/24»', { prefix: '/24' }], ['prefijo « 24 »', { prefix: ' 24 ' }], ['crecimiento «12,5»', { growth: '12,5' }], ['enlaces vacío = 0', { routerLinks: '' }]];
      const rejected = valid.filter(([, patch]) => !calculateVLSM({ ...baseIn, ...patch }).ok).map(v => v[0]);
      return leaked.length || rejected.length
        ? { pass: false, detail: [leaked.length ? 'Aceptados o mal gestionados: ' + leaked.join(', ') : '', rejected.length ? 'Rechazados por error: ' + rejected.join(', ') : ''].filter(Boolean).join(' · ') }
        : { pass: true, detail: `${attacks.length} entradas maliciosas rechazadas con mensajes claros; ${valid.length} formatos humanos aceptados (/24, espacios, coma decimal, vacío).` };
    }
  },
  {
    id: 11,
    title: 'PRUEBA 11 · Nombres peligrosos: HTML/JavaScript, nombres reservados y duplicados',
    run() {
      const xss = '<img src=x onerror=alert(1)>"\'&';
      const escaped = esc(xss);
      if (/[<>"']/.test(escaped)) return { pass: false, detail: 'El escapado de HTML deja caracteres peligrosos.' };
      const reserved = ['constructor', '__proto__', 'toString', 'hasOwnProperty', xss];
      const r = calculateVLSM({ network: '10.0.0.0', prefix: '24', growth: 0, routerLinks: '0', departments: reserved.map(n => ({ name: n, hosts: '5' })) });
      if (!r.ok) return { pass: false, detail: 'Nombres reservados rechazados: ' + r.errors.join(' ') };
      if (r.result.subnets.map(x => x.name).sort().join('|') !== [...reserved].sort().join('|')) return { pass: false, detail: 'Los nombres se han alterado.' };
      const dup = calculateVLSM({ network: '10.0.0.0', prefix: '24', growth: 0, routerLinks: '0', departments: [{ name: 'Ventas', hosts: '5' }, { name: '  VENTAS ', hosts: '5' }] });
      const ctrl = calculateVLSM({ network: '10.0.0.0', prefix: '24', growth: 0, routerLinks: '0', departments: [{ name: 'A\u0000B', hosts: '5' }] });
      const long = calculateVLSM({ network: '10.0.0.0', prefix: '24', growth: 0, routerLinks: '0', departments: [{ name: 'x'.repeat(61), hosts: '5' }] });
      if (dup.ok || ctrl.ok || long.ok) return { pass: false, detail: 'Se aceptó un nombre duplicado, con caracteres de control o demasiado largo.' };
      return { pass: true, detail: 'HTML escapado; «constructor», «__proto__», «toString» funcionan como nombres normales; duplicados, caracteres de control y nombres de más de 60 caracteres se rechazan.' };
    }
  },
  {
    id: 12,
    title: 'PRUEBA 12 · Protección contra inyección de fórmulas en CSV',
    run() {
      const cases = [['=HYPERLINK("http://x")', "'=HYPERLINK(\"http://x\")"], ['+cmd', "'+cmd"], ['-2+3', "'-2+3"], ['@SUM(A1)', "'@SUM(A1)"], ['Ventas', 'Ventas'], [120, '120']];
      const bad = cases.filter(([i, o]) => safeSpreadsheetText(i) !== o);
      return bad.length === 0
        ? { pass: true, detail: 'Los textos que empiezan por = + - @ se neutralizan; los números y nombres normales no cambian.' }
        : { pass: false, detail: 'Sin neutralizar: ' + bad.map(b => b[0]).join(', ') };
    }
  },
  {
    id: 13,
    title: 'PRUEBA 13 · 500 escenarios aleatorios verificados con un mapa de bits independiente',
    run() {
      let seed = 20260101;
      const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
      let planned = 0, rejected = 0;
      for (let i = 0; i < 500; i++) {
        const prefix = 18 + Math.floor(rnd() * 11);            // /18 … /28
        const size = blockSize(prefix);
        const base = Math.floor(rnd() * (IPV4_TOTAL / size)) * size;
        const deps = Array.from({ length: 1 + Math.floor(rnd() * 6) }, (_, k) => ({ name: 'D' + k, hosts: String(1 + Math.floor(rnd() * size / 3)) }));
        const growth = [0, 10, 20, 30, 50][Math.floor(rnd() * 5)];
        const links = Math.floor(rnd() * 3);
        const r = calculateVLSM({ network: ipToString(base), prefix: String(prefix), growth, routerLinks: String(links), departments: deps });
        // Capacidad esperada: con bloques potencia de 2 asignados de mayor a menor, cabe si la suma no supera el bloque
        const sizes = deps.map(d => { const f = applyGrowth(Number(d.hosts), growth); let s = 4; while (s - 2 < f) s *= 2; return s; });
        const fits = sizes.every(x => x <= size) && sizes.reduce((a, b) => a + b, 0) + links * 4 <= size;
        if (r.ok !== fits) return { pass: false, detail: `Escenario ${i + 1}: ${ipToString(base)}/${prefix} se esperaba ${fits ? 'válido' : 'rechazo'}.` };
        if (!r.ok) { rejected++; continue; }
        const used = new Uint8Array(size);
        for (const sn of r.result.subnets) {
          if (sn.network < base || sn.broadcast >= base + size || sn.network % sn.size) return { pass: false, detail: `Escenario ${i + 1}: ${sn.name} fuera de rango o desalineada.` };
          for (let a = sn.network - base; a <= sn.broadcast - base; a++) {
            if (used[a]) return { pass: false, detail: `Escenario ${i + 1}: solapamiento en ${sn.name}.` };
            used[a] = 1;
          }
        }
        planned++;
      }
      return { pass: true, detail: `${planned} planificaciones sin solapamientos ni salidas del bloque; ${rejected} rechazos por capacidad, todos correctos.` };
    }
  }
];

/** Ejecuta todas las pruebas y captura excepciones como fallos. */
function runAllTests() {
  return TEST_CASES.map(t => {
    try {
      return { id: t.id, title: t.title, ...t.run() };
    } catch (e) {
      return { id: t.id, title: t.title, pass: false, detail: 'Excepción: ' + e.message };
    }
  });
}

/* Exportación para Node.js (permite ejecutar las pruebas con "node app.js --test") */
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    parseIPv4, ipToString, prefixToMask, blockSize, usableHosts, prefixForHosts,
    applyGrowth, calculateVLSM, verifyPlan, runAllTests, NOVALOGIC_SCENARIO
  };
  if (typeof require !== 'undefined' && require.main === module && process.argv.includes('--test')) {
    const res = runAllTests();
    res.forEach(r => console.log(`${r.pass ? '✔ SUPERADA' : '✘ FALLIDA '}  ${r.title}\n    ${r.detail}`));
    const passed = res.filter(r => r.pass).length;
    console.log(`\n${passed}/${res.length} pruebas superadas`);
    process.exitCode = passed === res.length ? 0 : 1;
  }
}

/* =====================================================================
 * 5. INTERFAZ DE USUARIO
 * ===================================================================== */
if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', initApp);
}

/** Estado de la aplicación (única fuente de verdad para la interfaz). */
const state = {
  network: '',
  prefix: '',
  growthPreset: '20',
  growthCustom: '',
  routerLinks: '0',
  departments: [],
  result: null,     // último cálculo correcto
  errors: [],       // errores del último intento
  warnings: [],
  dirty: false,     // datos modificados tras el último cálculo
  vlans: Object.create(null), // nombre normalizado -> { id, vname } (sin prototipo)
  tests: null,
  view: 'simple'    // vista de resultados: 'simple' | 'tech'
};

const STORAGE_KEY = 'novasubnet.form.v1';
const TOUR_KEY = 'novasubnet.tourDone.v1';
const GROWTH_PRESETS = ['0', '10', '20', '30', '50', 'custom'];

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const fmt = n => Number(n).toLocaleString('es-ES');
const fmtPct = (n, d = 2) => Number(n).toLocaleString('es-ES', { minimumFractionDigits: d, maximumFractionDigits: d });
const isMobileNav = () => window.innerWidth <= 900;

/** Escapa texto antes de insertarlo como HTML (los nombres los escribe el usuario). */
function esc(str) {
  return String(str).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function currentGrowth() {
  return state.growthPreset === 'custom' ? state.growthCustom : state.growthPreset;
}

/** Crecimiento como número (admite coma decimal) o NaN si no es válido. */
function growthNumber() {
  const str = String(currentGrowth()).trim().replace(',', '.');
  return /^\d+(\.\d+)?$/.test(str) && Number(str) <= MAX_GROWTH ? Number(str) : NaN;
}

/** Fila totalmente vacía (sin nombre ni hosts): se ignora al calcular. */
const isBlankDept = d => !String(d.name).trim() && !String(d.hosts).trim();

function buildInput() {
  return {
    network: state.network,
    prefix: state.prefix,
    growth: currentGrowth(),
    routerLinks: state.routerLinks,
    departments: state.departments
      .map((d, i) => ({ name: d.name, hosts: d.hosts, position: i + 1, blank: isBlankDept(d) }))
      .filter(d => !d.blank)
      .map(({ name, hosts, position }) => ({ name, hosts, position }))
  };
}

let deptUid = 0;
function newDept(name = '', hosts = '') {
  return { uid: ++deptUid, name, hosts: String(hosts) };
}

/* ---------- Guardado automático en el navegador (comodidad opcional) ---------- */
function storageGet(key) {
  try { return window.localStorage.getItem(key); } catch { return null; }
}
function storageSet(key, value) {
  try { window.localStorage.setItem(key, value); } catch { /* almacenamiento no disponible */ }
}

let saveTimer = null;
function snapshotForm() {
  return JSON.parse(JSON.stringify({
    network: state.network, prefix: state.prefix,
    growthPreset: state.growthPreset, growthCustom: state.growthCustom,
    routerLinks: state.routerLinks,
    departments: state.departments.map(d => ({ name: d.name, hosts: d.hosts })),
    vlans: state.vlans
  }));
}

function saveForm() {
  if (tour.active && tour.loadedExample) return; // el ejemplo del tour es temporal
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    storageSet(STORAGE_KEY, JSON.stringify(snapshotForm()));
  }, 300);
}

/** Recupera el último formulario. Devuelve true si había datos válidos guardados. */
function loadForm() {
  const raw = storageGet(STORAGE_KEY);
  if (!raw) return false;
  try {
    return applyFormData(JSON.parse(raw));
  } catch {
    return false;
  }
}

/** Vuelca unos datos de formulario (guardados o instantánea) en el estado. */
function applyFormData(d) {
  {
    if (!d || !Array.isArray(d.departments)) return false;
    const vlans = Object.create(null);
    if (d.vlans && typeof d.vlans === 'object') {
      Object.entries(d.vlans).forEach(([k, v]) => {
        if (v && typeof v === 'object' && typeof k === 'string' && k.length <= 200) {
          vlans[k] = { id: String(v.id ?? '').slice(0, 6), vname: String(v.vname ?? '').slice(0, 32) };
        }
      });
    }
    Object.assign(state, {
      network: String(inputText(d.network) ?? '').slice(0, 40),
      prefix: String(inputText(d.prefix) ?? '').slice(0, 4),
      growthPreset: GROWTH_PRESETS.includes(String(d.growthPreset)) ? String(d.growthPreset) : '20',
      growthCustom: String(inputText(d.growthCustom) ?? '').slice(0, 8),
      routerLinks: String(inputText(d.routerLinks) ?? '0').slice(0, 3),
      // Datos guardados no fiables: solo objetos, textos acotados y como máximo MAX_DEPARTMENTS filas
      departments: d.departments.filter(x => x && typeof x === 'object').slice(0, MAX_DEPARTMENTS)
        .map(x => newDept(String(inputText(x.name) ?? '').slice(0, MAX_NAME_LENGTH), String(inputText(x.hosts) ?? '').slice(0, 15))),
      vlans
    });
    if (!state.departments.length) state.departments.push(newDept());
    return true;
  }
}

/* ---------- Inicialización ---------- */
function initApp() {
  const restored = loadForm();
  if (!restored) state.departments = [newDept()];
  bindNavigation();
  bindCalculator();
  bindExport();
  bindTour();
  initTheme();
  $('#btn-run-tests').addEventListener('click', () => { renderTests(true); });
  $('#vlan-body').addEventListener('input', onVlanEdit);
  syncFormFromState();
  // Si el usuario ya tenía una planificación válida, se recalcula al abrir
  if (restored && calculateVLSM(buildInput()).ok) runCalculation(true);
  else renderAll();
  renderTests(false);
  // Primera visita: tour de bienvenida automático
  if (!storageGet(TOUR_KEY)) setTimeout(startTour, 700);
}

/* ---------- Navegación ---------- */
const SECTION_TITLES = {
  dashboard: ['Inicio', 'Resumen de tu planificación y accesos rápidos'],
  calculator: ['Calculadora VLSM', 'Paso 1 · Introduce tus datos y calcula'],
  planning: ['Mapa de red y VLAN', 'Paso 2 · Revisa el reparto del espacio IP'],
  export: ['Exportar resultados', 'Paso 3 · Descarga o copia tu planificación'],
  explain: ['Explicación de subnetting', 'Cómo se ha calculado cada subred'],
  validation: ['Validaciones', 'Comprobaciones automáticas y pruebas'],
  about: ['Acerca de', 'Información sobre NovaSubnet AI']
};

function showSection(id, anchor, instant = false) {
  $$('.section').forEach(s => s.classList.toggle('active', s.id === 'sec-' + id));
  $$('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.section === id));
  const [title, sub] = SECTION_TITLES[id] || ['', ''];
  $('#page-title').textContent = title;
  $('#page-sub').textContent = sub;
  if (!tour.active) document.body.classList.remove('nav-open');
  const behavior = instant ? 'instant' : 'smooth';
  const target = anchor ? document.getElementById(anchor) : null;
  if (target) target.scrollIntoView({ behavior, block: 'start' });
  else window.scrollTo({ top: 0, behavior });
}

function bindNavigation() {
  $$('.nav-item').forEach(b => b.addEventListener('click', () => showSection(b.dataset.section)));
  $('#menu-toggle').addEventListener('click', () => document.body.classList.toggle('nav-open'));
  $('#nav-backdrop').addEventListener('click', () => document.body.classList.remove('nav-open'));
  document.addEventListener('click', e => {
    const go = e.target.closest('[data-goto]');
    if (go) showSection(go.dataset.goto, go.dataset.anchor);
  });
  document.addEventListener('click', e => {
    if (e.target.closest('[data-action="load-example"]')) { loadNovaLogic(); showSection('calculator', 'results-card'); }
  });
  // Accesos rápidos del dashboard
  $('#qa-new').addEventListener('click', () => { newPlanning(); showSection('calculator'); });
  $('#qa-novalogic').addEventListener('click', () => { loadNovaLogic(); showSection('calculator', 'results-card'); });
  $('#qa-calc').addEventListener('click', () => {
    const ok = runCalculation();
    showSection('calculator', ok ? 'results-card' : 'calc-form');
  });
  $('#qa-results').addEventListener('click', () => {
    if (!state.result) toast('Todavía no hay resultados. Completa los 3 pasos y pulsa «Calcular mi red».', 'warn');
    showSection('calculator', state.result ? 'results-card' : null);
  });
}

/* ---------- Calculadora (asistente de 3 pasos) ---------- */
function bindCalculator() {
  $('#in-network').addEventListener('input', e => {
    const value = e.target.value;
    const m = /^\s*([\d.]+)\s*\/\s*(\d{1,2})\s*$/.exec(value);
    if (m) { // "192.168.1.0/24" pegado de golpe
      state.network = m[1];
      state.prefix = m[2];
      e.target.value = m[1];
      $('#in-prefix').value = m[2];
    } else {
      state.network = value;
    }
    markDirty();
  });
  $('#in-prefix').addEventListener('input', e => { state.prefix = e.target.value; markDirty(); });
  $('#in-links').addEventListener('input', e => { state.routerLinks = e.target.value; markDirty(); });
  $('#in-growth-custom').addEventListener('input', e => { state.growthCustom = e.target.value; markDirty(); });

  // Ejemplos de red con un clic
  $('#presets').addEventListener('click', e => {
    const b = e.target.closest('.preset');
    if (!b) return;
    state.network = b.dataset.net;
    state.prefix = b.dataset.prefix;
    $('#in-network').value = state.network;
    $('#in-prefix').value = state.prefix;
    markDirty();
    toast(`Red ${state.network}/${state.prefix} seleccionada. Ahora añade los departamentos (paso 2).`, 'info');
  });

  // Corrección sugerida cuando la dirección tiene bits de host
  $('#msg-network').addEventListener('click', e => {
    const b = e.target.closest('[data-fix]');
    if (!b) return;
    state.network = b.dataset.fix;
    $('#in-network').value = state.network;
    markDirty();
  });

  // Crecimiento: botones segmentados
  $('#growth-seg').addEventListener('click', e => {
    const b = e.target.closest('button[data-growth]');
    if (!b) return;
    state.growthPreset = b.dataset.growth;
    syncGrowth();
    if (state.growthPreset === 'custom') $('#in-growth-custom').focus();
    markDirty();
  });

  // Botones − / + de enlaces entre routers
  $$('.stepper [data-step]').forEach(b => b.addEventListener('click', () => {
    const n = Math.max(0, Math.min(64, (parseInt(state.routerLinks, 10) || 0) + Number(b.dataset.step)));
    state.routerLinks = String(n);
    $('#in-links').value = n;
    markDirty();
  }));

  $('#btn-add-dept').addEventListener('click', () => addDept(''));
  $('#suggest').addEventListener('click', e => {
    const b = e.target.closest('[data-name]');
    if (b) addDept(b.dataset.name);
  });

  // Delegación de eventos para la lista dinámica de departamentos
  const list = $('#dept-list');
  list.addEventListener('input', e => {
    const row = e.target.closest('.dept-row');
    if (!row) return;
    const d = state.departments.find(x => x.uid === Number(row.dataset.uid));
    if (!d) return;
    if (e.target.classList.contains('dept-name')) d.name = e.target.value;
    if (e.target.classList.contains('dept-hosts')) d.hosts = e.target.value;
    markDirty();
  });
  // Intro en el nombre → salta a hosts; Intro en hosts → siguiente fila o nueva
  list.addEventListener('keydown', e => {
    if (e.key !== 'Enter') return;
    const row = e.target.closest('.dept-row');
    if (!row) return;
    e.preventDefault();
    if (e.target.classList.contains('dept-name')) { $('.dept-hosts', row).focus(); return; }
    const next = row.nextElementSibling;
    if (next && next.classList.contains('dept-row')) $('.dept-name', next).focus();
    else addDept('');
  });
  list.addEventListener('click', e => {
    const btn = e.target.closest('.dept-del');
    if (!btn) return;
    const uid = Number(btn.closest('.dept-row').dataset.uid);
    state.departments = state.departments.filter(x => x.uid !== uid);
    renderDeptList();
    markDirty();
  });

  $('#calc-form').addEventListener('submit', e => {
    e.preventDefault();
    const ok = runCalculation();
    const target = ok ? $('#results-card') : $('#error-box');
    target.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
  $('#btn-load-novalogic').addEventListener('click', () => {
    loadNovaLogic();
    $('#results-card').scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
  $('#btn-reset').addEventListener('click', newPlanning);

  // Pestañas de resultados
  $$('.tabs .tab').forEach(t => t.addEventListener('click', () => setView(t.dataset.view)));

  // Desplegar el detalle de cada subred
  $('#results-body').addEventListener('click', e => {
    const row = e.target.closest('tr.subnet-row');
    if (!row) return;
    const detail = row.nextElementSibling;
    const open = !detail.hidden;
    detail.hidden = open;
    row.classList.toggle('open', !open);
    row.setAttribute('aria-expanded', String(!open));
  });
  $('#results-body').addEventListener('keydown', e => {
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('tr.subnet-row')) {
      e.preventDefault();
      e.target.click();
    }
  });
  $('#btn-expand-all').addEventListener('click', () => {
    const rows = $$('#results-body tr.subnet-row');
    const anyClosed = rows.some(r => !r.classList.contains('open'));
    rows.forEach(r => {
      r.classList.toggle('open', anyClosed);
      r.setAttribute('aria-expanded', String(anyClosed));
      r.nextElementSibling.hidden = !anyClosed;
    });
    $('#btn-expand-all').textContent = anyClosed ? 'Contraer todo' : 'Desplegar todo';
  });
}

/** Añade un departamento (reutiliza una fila vacía si la hay) y coloca el cursor donde toca. */
function addDept(name) {
  if (state.departments.length >= MAX_DEPARTMENTS) {
    toast(`Has llegado al máximo de ${MAX_DEPARTMENTS} departamentos.`, 'warn');
    return;
  }
  if (name && state.departments.some(d => normalizeName(d.name) === normalizeName(name))) {
    toast(`«${name}» ya está en la lista.`, 'warn');
    return;
  }
  const blank = name ? state.departments.find(isBlankDept) : null;
  let target;
  if (blank) { blank.name = name; target = blank; }
  else { target = newDept(name); state.departments.push(target); }
  renderDeptList();
  markDirty();
  const row = $(`#dept-list .dept-row[data-uid="${target.uid}"]`);
  if (row) $(name ? '.dept-hosts' : '.dept-name', row).focus();
}

function setView(view) {
  state.view = view;
  $$('.tabs .tab').forEach(t => {
    const on = t.dataset.view === view;
    t.classList.toggle('active', on);
    t.setAttribute('aria-selected', String(on));
  });
  $('#view-simple').hidden = view !== 'simple';
  $('#view-tech').hidden = view !== 'tech';
}

function syncGrowth() {
  $$('#growth-seg button').forEach(b => {
    const on = b.dataset.growth === state.growthPreset;
    b.classList.toggle('active', on);
    b.setAttribute('aria-checked', String(on));
  });
  $('#growth-custom-wrap').hidden = state.growthPreset !== 'custom';
}

function syncFormFromState() {
  $('#in-network').value = state.network;
  $('#in-prefix').value = state.prefix;
  $('#in-links').value = state.routerLinks;
  $('#in-growth-custom').value = state.growthCustom;
  if (Number(state.routerLinks) > 0) $('#advanced').open = true;
  syncGrowth();
  renderDeptList();
  liveValidate();
}

function renderDeptList() {
  const list = $('#dept-list');
  if (!state.departments.length) {
    list.innerHTML = '<p class="empty-hint">No hay departamentos todavía. Pulsa «Añadir departamento» o usa una sugerencia.</p>';
  } else {
    list.innerHTML = state.departments.map((d, i) => `
      <div class="dept-row" data-uid="${d.uid}">
        <span class="dept-swatch" style="--c:${DEPT_COLORS[i % DEPT_COLORS.length]}">${i + 1}</span>
        <input class="dept-name" type="text" placeholder="Ej. Contabilidad" value="${esc(d.name)}" aria-label="Nombre del departamento ${i + 1}" maxlength="60" enterkeyhint="next">
        <input class="dept-hosts" type="text" inputmode="numeric" maxlength="12" autocomplete="off" placeholder="Ej. 25" value="${esc(d.hosts)}" aria-label="Número de equipos del departamento ${i + 1}" enterkeyhint="next">
        <span class="dept-final" title="Equipos incluyendo el margen de crecimiento"></span>
        <button type="button" class="icon-btn dept-del" title="Eliminar departamento" aria-label="Eliminar departamento ${i + 1}">
          <svg viewBox="0 0 24 24"><path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14"/></svg>
        </button>
        <small class="dept-msg"></small>
      </div>`).join('');
  }
  $('#dept-count').textContent = state.departments.filter(d => !isBlankDept(d)).length;
  updateDeptMeta();
}

/** Vista previa en vivo: equipos con margen y avisos por fila. */
function updateDeptMeta() {
  const g = growthNumber();
  const counts = Object.create(null);
  state.departments.forEach(d => {
    const k = normalizeName(d.name);
    if (k) counts[k] = (counts[k] || 0) + 1;
  });
  $$('#dept-list .dept-row').forEach(row => {
    const d = state.departments.find(x => x.uid === Number(row.dataset.uid));
    if (!d) return;
    const out = $('.dept-final', row);
    const msg = $('.dept-msg', row);
    const h = String(d.hosts).trim();
    const name = String(d.name).trim();
    const hostsOk = /^\d+$/.test(h) && Number(h) > 0 && Number(h) <= IPV4_TOTAL - 2;
    let problem = '';
    if (/^-/.test(h)) problem = 'El número de equipos no puede ser negativo.';
    else if (h !== '' && !/^\d+$/.test(h)) problem = `«${shortText(h, 15)}» no es válido: escribe un número entero, sin letras ni decimales.`;
    else if (h !== '' && Number(h) === 0) problem = 'Debe haber al menos 1 equipo.';
    else if (h !== '' && !hostsOk) problem = 'Ese número supera la capacidad de todo el espacio IPv4.';
    else if (name.length > MAX_NAME_LENGTH) problem = `El nombre es demasiado largo (máximo ${MAX_NAME_LENGTH} caracteres).`;
    else if (name && counts[normalizeName(name)] > 1) problem = 'Este nombre está repetido: cada departamento debe tener un nombre distinto.';
    else if (h !== '' && !name) problem = 'Falta el nombre del departamento.';
    else if (name && h === '') problem = 'Falta el número de equipos.';
    row.classList.toggle('invalid', !!problem);
    msg.textContent = problem;
    out.textContent = hostsOk && Number.isFinite(g) ? '→ ' + fmt(applyGrowth(Number(h), g)) : '';
  });
  $('#dept-count').textContent = state.departments.filter(d => !isBlankDept(d)).length;
}

function setFieldMsg(input, msgEl, level, html) {
  msgEl.innerHTML = html;
  msgEl.className = 'field-msg ' + level;
  input.classList.toggle('is-error', level === 'error');
  input.classList.toggle('is-ok', level === 'ok');
}

/** Validación mientras se escribe: mensajes bajo cada campo y estado del botón calcular. */
function liveValidate() {
  const netIn = $('#in-network');
  const pIn = $('#in-prefix');
  const netStr = String(state.network).trim();
  const pStr = String(state.prefix).trim();
  const ip = netStr ? parseIPv4(netStr) : null;
  const pClean = pStr.replace(/^\//, '');
  const p = /^\d{1,2}$/.test(pClean) && Number(pClean) <= 32 ? Number(pClean) : null;

  // Dirección de red
  if (!netStr) setFieldMsg(netIn, $('#msg-network'), '', 'Ejemplo: 192.168.1.0');
  else if (ip === null) setFieldMsg(netIn, $('#msg-network'), 'error', 'Formato no válido: escribe cuatro números del 0 al 255 separados por puntos.');
  else if (p !== null && networkAddress(ip, p) !== ip) {
    const fix = ipToString(networkAddress(ip, p));
    setFieldMsg(netIn, $('#msg-network'), 'warn', `Con /${p} la red debe empezar en <b>${fix}</b>. <button type="button" class="link-btn" data-fix="${fix}">Usar ${fix}</button>`);
  } else setFieldMsg(netIn, $('#msg-network'), 'ok', '✓ Dirección válida');

  // Prefijo
  if (!pStr) setFieldMsg(pIn, $('#msg-prefix'), '', 'Un número del 0 al 30. Ejemplo: 24');
  else if (/^\d+$/.test(pClean) && p === null) setFieldMsg(pIn, $('#msg-prefix'), 'error', `/${shortText(pClean, 6)} no existe: el prefijo va de 0 a 32 (lo habitual es entre 16 y 28).`);
  else if (p === null) setFieldMsg(pIn, $('#msg-prefix'), 'error', `«${shortText(pStr, 10)}» no es válido: escribe solo un número, por ejemplo 24.`);
  else if (p > 30) setFieldMsg(pIn, $('#msg-prefix'), 'error', `Con /${p} no caben equipos. Usa un número menor (por ejemplo 24).`);
  else setFieldMsg(pIn, $('#msg-prefix'), 'ok', `✓ /${p} = ${fmt(blockSize(p))} direcciones (hasta ${fmt(usableHosts(p))} equipos)`);

  // Ejemplo de red seleccionado
  $$('#presets .preset').forEach(b => b.classList.toggle('active', b.dataset.net === netStr && b.dataset.prefix === pStr));

  // Barra de progreso del asistente
  const netOk = ip !== null && p !== null && p <= 30 && networkAddress(ip, p) === ip;
  const netBad = (netStr && ip === null) || (pStr && (p === null || p > 30)) || (ip !== null && p !== null && networkAddress(ip, p) !== ip);
  const filled = state.departments.filter(d => !isBlankDept(d));
  const deptBad = $$('#dept-list .dept-row.invalid').length > 0 || filled.some(d => !String(d.name).trim() || !String(d.hosts).trim());
  const deptOk = filled.length > 0 && !deptBad;
  const growthOk = Number.isFinite(growthNumber());
  const wizardState = [
    netOk ? 'done' : netBad ? 'problem' : 'current',
    deptOk ? 'done' : deptBad ? 'problem' : (netOk ? 'current' : ''),
    growthOk ? 'done' : 'problem'
  ];
  const labels = { done: 'Completado', problem: 'Revisar', current: 'Ahora', '': 'Pendiente' };
  const calcState = state.result && !state.dirty ? 'done' : (netOk && deptOk && growthOk ? 'current' : '');
  [...wizardState, calcState].forEach((st, idx) => {
    const li = $(`#wizard li[data-wz="${idx + 1}"]`);
    li.className = st;
    $('small', li).textContent = idx === 3 && st === 'done' ? 'Calculado' : labels[st];
  });

  // Indicador "¿está todo listo?"
  const box = $('#readiness');
  const empty = !netStr && !pStr && state.departments.every(isBlankDept);
  if (empty) {
    box.innerHTML = '<span class="ready idle">Completa los 3 pasos para poder calcular.</span>';
    return;
  }
  const r = calculateVLSM(buildInput());
  if (r.ok) {
    box.innerHTML = `<span class="ready ok">✓ Todo listo: tu plan cabe y usará ${r.result.usagePct < 1 ? 'menos del 1 %' : 'el ' + fmtPct(r.result.usagePct, 0) + ' %'} del bloque.</span>`;
  } else {
    box.innerHTML = `<span class="ready pending">Falta algo: ${esc(r.errors[0])}${r.errors.length > 1 ? ` <small>(y ${plural(r.errors.length - 1, 'problema más', 'problemas más')})</small>` : ''}</span>`;
  }
}

function markDirty() {
  updateDeptMeta();
  liveValidate();
  saveForm();
  if (state.result || state.errors.length) {
    state.dirty = true;
    renderStatus();
  }
}

function newPlanning() {
  Object.assign(state, {
    network: '', prefix: '', growthPreset: '20', growthCustom: '', routerLinks: '0',
    departments: [newDept()], result: null, errors: [], warnings: [], dirty: false, vlans: Object.create(null)
  });
  $('#advanced').open = false;
  syncFormFromState();
  renderAll();
  saveForm();
  toast('Formulario vacío: empieza por el paso 1.', 'info');
}

function loadNovaLogic(quiet = false) {
  const sc = NOVALOGIC_SCENARIO;
  Object.assign(state, {
    network: sc.network, prefix: sc.prefix,
    growthPreset: String(sc.growth), growthCustom: '',
    routerLinks: String(sc.routerLinks),
    departments: sc.departments.map(d => newDept(d.name, d.hosts))
  });
  syncFormFromState();
  saveForm();
  if (runCalculation(true) && !quiet) toast('Escenario NovaLogic cargado y calculado.', 'ok');
}

/** Ejecuta el algoritmo y actualiza toda la interfaz. Devuelve true si es válido. */
function runCalculation(silent = false) {
  const r = calculateVLSM(buildInput());
  state.errors = r.errors;
  state.warnings = r.warnings;
  state.result = r.ok ? r.result : null; // sin resultado si hay errores
  state.dirty = false;
  if (r.ok) ensureVlans();
  renderAll();
  if (!silent) {
    if (r.ok) toast(`¡Listo! Se han calculado ${r.result.subnets.length} subredes.`, 'ok');
    else toast(`Revisa los datos: ${r.errors.length === 1 ? 'hay 1 problema' : `hay ${r.errors.length} problemas`} que corregir.`, 'error');
  }
  return r.ok;
}

/* ---------- Renderizado general ---------- */
function renderAll() {
  renderErrors();
  renderResults();
  renderDashboard();
  renderSpaceMap();
  renderVlans();
  renderExplanation();
  renderChecks();
  renderExportState();
  renderStatus();
  liveValidate();
}

function planStatus() {
  if (state.errors.length) return { cls: 'error', text: 'Con errores' };
  if (!state.result) return { cls: 'idle', text: 'Sin calcular' };
  if (state.dirty) return { cls: 'warn', text: 'Datos modificados · recalcular' };
  return { cls: 'ok', text: 'Planificación válida' };
}

function renderStatus() {
  const st = planStatus();
  $$('.status-pill').forEach(p => { p.className = p.className.replace(/\b(idle|ok|warn|error)\b/g, '').trim() + ' ' + st.cls; p.querySelector('span').textContent = st.text; });
  const stat = $('#stat-status');
  if (stat) {
    stat.textContent = st.text;
    stat.className = 'stat-value status-text ' + st.cls;
  }
  $('#dirty-banner').hidden = !(state.dirty && state.result);
}

function renderErrors() {
  const box = $('#error-box');
  if (!state.errors.length && !state.warnings.length) { box.hidden = true; box.innerHTML = ''; return; }
  box.hidden = false;
  box.innerHTML =
    (state.errors.length ? `<div class="alert alert-error"><strong>Antes de calcular, corrige esto:</strong><ul>${state.errors.map(e => `<li>${esc(e)}</li>`).join('')}</ul></div>` : '') +
    (state.warnings.length ? `<div class="alert alert-warn"><strong>Avisos:</strong><ul>${state.warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul></div>` : '');
}

function noResultHtml(msg = 'Todavía no hay una planificación calculada.') {
  return `<div class="empty-state">
    <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 8v4M12 16h.01"/></svg>
    <p>${msg}</p>
    <div class="empty-actions">
      <button class="btn btn-primary" data-goto="calculator">Ir a la calculadora</button>
    </div></div>`;
}

/* ---------- Tabla de resultados ---------- */
function renderResults() {
  const res = state.result;
  const card = $('#results-card');
  if (!res) {
    $('#results-summary').innerHTML = '';
    const msg = state.errors.length ? 'Corrige los datos marcados en rojo para obtener resultados.' : 'Completa los 3 pasos y pulsa «Calcular mi red».';
    $('#results-body').innerHTML = `<tr><td colspan="11" class="empty-cell">${msg}</td></tr>`;
    $('#results-simple').innerHTML = `<div class="empty-state"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 8v4M12 16h.01"/></svg><p>${msg}</p></div>`;
    $('#next-steps').hidden = true;
    card.classList.add('is-empty');
    return;
  }
  card.classList.remove('is-empty');
  $('#next-steps').hidden = false;
  renderSimpleResults(res);
  $('#results-summary').innerHTML = `
    <div class="chip"><b>Bloque</b> ${ipToString(res.base)}/${res.prefix}</div>
    <div class="chip"><b>Máscara</b> ${ipToString(res.mask)}</div>
    <div class="chip"><b>Crecimiento</b> ${fmtPct(res.growth, 0)} %</div>
    <div class="chip"><b>Subredes</b> ${res.subnets.length}</div>
    <div class="chip"><b>Asignado</b> ${fmt(res.allocated)} / ${fmt(res.totalSize)} (${fmtPct(res.usagePct)} %)</div>
    <div class="chip"><b>Libre</b> ${fmt(res.freeAddresses)} direcciones</div>`;

  $('#results-body').innerHTML = res.subnets.map(s => {
    const vlan = s.kind === 'dept' ? state.vlans[normalizeName(s.name)] : null;
    return `
    <tr class="subnet-row ${s.kind}" tabindex="0" aria-expanded="false" style="--c:${s.color}">
      <td class="col-name"><span class="caret">▸</span><span class="dot"></span>${esc(s.name)}${s.kind === 'link' ? ' <span class="tag">Enlace</span>' : ''}</td>
      <td class="num">${fmt(s.originalHosts)}</td>
      <td class="num">${fmt(s.finalHosts)}</td>
      <td class="mono">${ipToString(s.network)}</td>
      <td class="mono">${ipToString(s.mask)}</td>
      <td class="mono">/${s.prefix}</td>
      <td class="mono">${ipToString(s.first)}</td>
      <td class="mono">${ipToString(s.last)}</td>
      <td class="mono">${ipToString(s.broadcast)}</td>
      <td class="num">${fmt(s.usable)}</td>
      <td class="num">${fmt(s.spare)}</td>
    </tr>
    <tr class="detail-row" hidden>
      <td colspan="11">
        <div class="detail-grid" style="--c:${s.color}">
          <div><span>Tipo</span>${s.kind === 'link' ? 'Enlace punto a punto entre routers' : 'Subred de departamento'}</div>
          <div><span>Orden de asignación</span>#${s.seq} (de mayor a menor tamaño)</div>
          <div><span>Direcciones totales</span>${fmt(s.size)} (2<sup>${32 - s.prefix}</sup>)</div>
          <div><span>Direcciones necesarias</span>${fmt(s.finalHosts)} hosts + 2 = ${fmt(s.required)}</div>
          <div><span>Wildcard</span><code>${ipToString(s.wildcard)}</code></div>
          <div><span>% del bloque</span>${fmtPct(s.size / res.totalSize * 100)} %</div>
          <div><span>Aprovechamiento</span>${fmtPct(s.finalHosts / s.usable * 100, 1)} % de los hosts útiles</div>
          <div><span>VLAN</span>${vlan ? `${esc(vlan.id)} · ${esc(vlan.vname)}` : 'No aplica (enlace L3)'}</div>
          <div class="wide"><span>Red en binario</span><code>${toBinaryDotted(s.network)}</code></div>
          <div class="wide"><span>Máscara en binario</span><code>${maskBinaryHtml(s.prefix)}</code></div>
          <div class="wide"><span>Rango completo</span><code>${ipToString(s.network)} – ${ipToString(s.broadcast)}</code></div>
        </div>
      </td>
    </tr>`;
  }).join('');
  $('#btn-expand-all').textContent = 'Desplegar todo';
}

/** Máscara en binario con los bits de red resaltados. */
function maskBinaryHtml(prefix) {
  const bits = toBinaryDotted(prefixToMask(prefix));
  let count = 0;
  return bits.split('').map(ch => {
    if (ch === '.') return '.';
    count++;
    return count <= prefix ? `<b class="bit-net">${ch}</b>` : `<i class="bit-host">${ch}</i>`;
  }).join('');
}

/* ---------- Dashboard ---------- */
function renderDashboard() {
  const res = state.result;
  $('#dash-empty').hidden = !!res;
  $('#dash-content').hidden = !res;
  const validDeps = state.departments.filter(d => String(d.name).trim() !== '');
  const reqHosts = state.departments.reduce((a, d) => a + (/^\d+$/.test(String(d.hosts).trim()) ? Number(d.hosts) : 0), 0);

  $('#stat-block').textContent = res ? `${ipToString(res.base)}/${res.prefix}` : (state.network && state.prefix ? `${state.network}/${state.prefix}` : '—');
  $('#stat-block-sub').textContent = res ? `${fmt(res.totalSize)} direcciones · máscara ${ipToString(res.mask)}` : 'Sin bloque calculado';
  $('#stat-depts').textContent = res ? res.subnets.filter(s => s.kind === 'dept').length : validDeps.length;
  $('#stat-depts-sub').textContent = res ? (res.links ? `y ${plural(res.links, 'enlace entre routers', 'enlaces entre routers')}` : 'sin enlaces entre routers') : 'en el formulario';
  $('#stat-hosts').textContent = fmt(res ? res.originalHostsTotal : reqHosts);
  $('#stat-hosts-sub').textContent = res ? `${fmt(res.finalHostsTotal)} con ${fmtPct(res.growth, 0)} % de crecimiento` : 'hosts originales';
  $('#stat-subnets').textContent = res ? res.subnets.length : 0;
  $('#stat-subnets-sub').textContent = res ? `${fmt(res.usableTotal)} hosts utilizables en total` : 'pendiente de cálculo';
  $('#stat-usage').textContent = res ? fmtPct(res.usagePct) + ' %' : '0 %';
  $('#stat-usage-bar').style.width = res ? Math.min(100, res.usagePct) + '%' : '0';
  $('#stat-usage-sub').textContent = res ? `${fmt(res.allocated)} asignadas · ${fmt(res.freeAddresses)} libres` : 'sin datos';

  // Mini tabla de resumen
  const mini = $('#dash-mini');
  if (!res) {
    mini.innerHTML = noResultHtml('Carga el escenario NovaLogic o crea una nueva planificación para ver el resumen.');
  } else {
    mini.innerHTML = `
      ${spaceBarHtml(res, true)}
      <ul class="mini-list">${res.subnets.map(s => `
        <li style="--c:${s.color}"><span class="dot"></span><span class="mini-name">${esc(s.name)}</span>
        <code>${ipToString(s.network)}/${s.prefix}</code><span class="muted">${fmt(s.usable)} hosts</span></li>`).join('')}
      </ul>`;
  }
}

/* ---------- Mapa visual del espacio IP ---------- */
function spaceBarHtml(res, compact = false) {
  const segs = [];
  let cursor = res.base;
  const push = (kind, start, size, s) => segs.push({ kind, start, size, s });
  for (const s of res.byAddr) {
    if (s.network > cursor) push('free', cursor, s.network - cursor);
    push(s.kind, s.network, s.size, s);
    cursor = s.broadcast + 1;
  }
  const end = res.base + res.totalSize;
  if (cursor < end) push('free', cursor, end - cursor);

  return `<div class="space-bar ${compact ? 'compact' : ''}" role="img" aria-label="Distribución del bloque ${ipToString(res.base)}/${res.prefix}">
    ${segs.map(g => {
      const pct = g.size / res.totalSize * 100;
      const title = g.kind === 'free'
        ? `Libre: ${ipToString(g.start)} – ${ipToString(g.start + g.size - 1)} (${fmt(g.size)} direcciones)`
        : `${g.s.name}: ${ipToString(g.s.network)}/${g.s.prefix} (${fmt(g.size)} direcciones)`;
      return `<div class="seg ${g.kind}" style="flex-grow:${g.size};--c:${g.s ? g.s.color : 'transparent'}" title="${esc(title)}">
        ${!compact && pct >= 7 && g.kind !== 'free' ? `<span>/${g.s.prefix}</span>` : ''}${!compact && pct >= 7 && g.kind === 'free' ? '<span>libre</span>' : ''}</div>`;
    }).join('')}
  </div>
  <div class="space-scale"><span>${ipToString(res.base)}</span><span>${ipToString(res.broadcast)}</span></div>`;
}

function renderSpaceMap() {
  const res = state.result;
  const wrap = $('#space-map');
  if (!res) { wrap.innerHTML = noResultHtml(); return; }

  // Mapa de bloques: cada celda representa la unidad mínima (4 direcciones = /30)
  // hasta un máximo de 256 celdas; si el bloque es mayor se agrupa.
  const minUnit = Math.min(...res.subnets.map(s => s.size), ...res.free.flatMap(f => f.cidrs.map(c => c.size)));
  let unit = minUnit;
  while (res.totalSize / unit > 256) unit *= 2;
  const cells = [];
  for (let a = res.base; a < res.base + res.totalSize; a += unit) {
    const s = res.byAddr.find(x => x.network <= a + unit - 1 && x.broadcast >= a);
    cells.push(s
      ? `<div class="cell ${s.kind}" style="--c:${s.color}" title="${esc(s.name)} · ${ipToString(s.network)}/${s.prefix}"></div>`
      : `<div class="cell free" title="Libre · ${ipToString(a)}"></div>`);
  }

  wrap.innerHTML = `
    <div class="map-head">
      <div><span class="muted">Bloque total</span><strong>${ipToString(res.base)}/${res.prefix}</strong></div>
      <div><span class="muted">Direcciones</span><strong>${fmt(res.totalSize)}</strong></div>
      <div><span class="muted">Asignadas</span><strong>${fmt(res.allocated)} (${fmtPct(res.usagePct)} %)</strong></div>
      <div><span class="muted">Libres</span><strong>${fmt(res.freeAddresses)} (${fmtPct(100 - res.usagePct)} %)</strong></div>
    </div>
    <h4 class="sub-h">Barra proporcional</h4>
    ${spaceBarHtml(res)}
    <h4 class="sub-h">Mapa de bloques <small>(cada celda = ${fmt(unit)} direcciones)</small></h4>
    <div class="cell-grid">${cells.join('')}</div>
    <div class="legend">
      ${res.subnets.map(s => `<div class="legend-item ${s.kind}" style="--c:${s.color}"><span class="sw"></span><div><b>${esc(s.name)}</b><small>${ipToString(s.network)}/${s.prefix} · ${fmt(s.size)} dir. · ${fmtPct(s.size / res.totalSize * 100)} %</small></div></div>`).join('')}
      <div class="legend-item free"><span class="sw"></span><div><b>Espacio libre</b><small>${fmt(res.freeAddresses)} dir. · ${fmtPct(100 - res.usagePct)} %</small></div></div>
    </div>
    <h4 class="sub-h">Espacio libre disponible para futuras subredes</h4>
    ${res.free.length ? `<div class="free-list">${res.free.flatMap(f => f.cidrs).map(c => `<code class="free-chip">${ipToString(c.network)}/${c.prefix} <small>(${fmt(c.size)})</small></code>`).join('')}</div>` : '<p class="muted">El bloque está completamente asignado.</p>'}`;
}

/* ---------- Planificación de VLAN ---------- */
function defaultVlanName(name) {
  return 'VLAN_' + name.normalize('NFD').replace(/[̀-ͯ]/g, '').toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 24);
}

/** Conserva las VLAN editadas y propone 10, 20, 30… para las nuevas. */
function ensureVlans() {
  const depts = state.result.subnets.filter(s => s.kind === 'dept').sort((a, b) => a.order - b.order);
  const used = new Set();
  const next = Object.create(null);
  depts.forEach(d => {
    const key = normalizeName(d.name);
    if (state.vlans[key]) { next[key] = state.vlans[key]; used.add(Number(next[key].id)); }
  });
  depts.forEach((d, i) => {
    const key = normalizeName(d.name);
    if (next[key]) return;
    let id = (i + 1) * 10;
    while (used.has(id) && id <= 4094) id += 10;
    if (id > 4094) { id = 2; while (used.has(id)) id++; } // muchas VLAN: primer ID libre
    used.add(id);
    next[key] = { id: String(id), vname: defaultVlanName(d.name) };
  });
  state.vlans = next;
}

function vlanIssues() {
  const issues = Object.create(null);
  if (!state.result) return issues;
  const validId = v => /^\d{1,4}$/.test(String(v.id).trim()) && Number(v.id) >= 1 && Number(v.id) <= 4094;
  const counts = new Map(); // se cuenta por valor numérico: "010" y "10" son la misma VLAN
  Object.values(state.vlans).forEach(v => { if (validId(v)) counts.set(Number(v.id), (counts.get(Number(v.id)) || 0) + 1); });
  Object.entries(state.vlans).forEach(([key, v]) => {
    const name = String(v.vname).trim();
    if (!validId(v)) issues[key] = { level: 'error', msg: 'El ID debe ser un número entre 1 y 4094' };
    else if (counts.get(Number(v.id)) > 1) issues[key] = { level: 'error', msg: 'ID repetido' };
    else if (!name) issues[key] = { level: 'error', msg: 'Falta el nombre' };
    else if (!/^[A-Za-z0-9_.-]+$/.test(name)) issues[key] = { level: 'warn', msg: 'Usa solo letras sin tilde, números, «-» o «_»' };
    else if (Number(v.id) === 1) issues[key] = { level: 'warn', msg: 'La VLAN 1 es la nativa por defecto' };
    else if (Number(v.id) >= 1002 && Number(v.id) <= 1005) issues[key] = { level: 'warn', msg: 'Reservada por Cisco (1002-1005)' };
  });
  return issues;
}

function renderVlans() {
  const body = $('#vlan-body');
  const res = state.result;
  if (!res) {
    body.innerHTML = `<tr><td colspan="6" class="empty-cell">Calcula una planificación para proponer las VLAN.</td></tr>`;
    $('#vlan-summary').textContent = '';
    return;
  }
  const depts = res.subnets.filter(s => s.kind === 'dept').sort((a, b) => a.order - b.order);
  const links = res.subnets.filter(s => s.kind === 'link');
  body.innerHTML = depts.map(s => {
    const key = normalizeName(s.name);
    const v = state.vlans[key];
    return `<tr data-key="${esc(key)}" style="--c:${s.color}">
      <td><input class="vlan-id" type="text" inputmode="numeric" maxlength="4" autocomplete="off" value="${esc(v.id)}" aria-label="ID VLAN de ${esc(s.name)}"></td>
      <td><input class="vlan-name" type="text" maxlength="32" value="${esc(v.vname)}" aria-label="Nombre VLAN de ${esc(s.name)}"></td>
      <td><span class="dot"></span>${esc(s.name)}</td>
      <td class="mono">${ipToString(s.network)}/${s.prefix}</td>
      <td class="mono">${ipToString(s.first)}</td>
      <td class="vlan-state"></td>
    </tr>`;
  }).join('') + links.map(s => `<tr class="link-row" style="--c:${s.color}">
      <td class="muted">—</td><td class="muted">Enlace L3 (sin VLAN de acceso)</td>
      <td><span class="dot"></span>${esc(s.name)}</td>
      <td class="mono">${ipToString(s.network)}/30</td>
      <td class="mono">${ipToString(s.first)}</td>
      <td><span class="badge ok">Punto a punto</span></td></tr>`).join('');
  refreshVlanStates();
}

function refreshVlanStates() {
  const issues = vlanIssues();
  $$('#vlan-body tr[data-key]').forEach(tr => {
    const iss = issues[tr.dataset.key];
    $('.vlan-state', tr).innerHTML = iss ? `<span class="badge ${iss.level}">${esc(iss.msg)}</span>` : '<span class="badge ok">Correcta</span>';
    tr.classList.toggle('has-error', !!iss && iss.level === 'error');
  });
  const errs = Object.values(issues).filter(i => i.level === 'error').length;
  $('#vlan-summary').innerHTML = errs
    ? `<span class="badge error">${errs} VLAN con errores</span>`
    : '<span class="badge ok">Todas las VLAN son válidas</span>';
}

function onVlanEdit(e) {
  const tr = e.target.closest('tr[data-key]');
  if (!tr) return;
  const v = state.vlans[tr.dataset.key];
  if (!v) return;
  if (e.target.classList.contains('vlan-id')) v.id = e.target.value.trim().slice(0, 4);
  if (e.target.classList.contains('vlan-name')) v.vname = e.target.value.replace(/[\u0000-\u001F\u007F]/g, '').slice(0, 32);
  refreshVlanStates();
  renderResults(); // el detalle desplegable muestra la VLAN
  saveForm();
}

/* ---------- Vista sencilla de resultados (para usuarios sin experiencia) ---------- */
function renderSimpleResults(res) {
  $('#results-simple').innerHTML = res.subnets.map(s => {
    const usedPct = Math.min(100, s.finalHosts / s.usable * 100);
    const vlan = s.kind === 'dept' ? state.vlans[normalizeName(s.name)] : null;
    const rows = s.kind === 'link'
      ? `<div class="sc-row"><span>IP del router A</span><b class="mono">${ipToString(s.first)}</b></div>
         <div class="sc-row"><span>IP del router B</span><b class="mono">${ipToString(s.last)}</b></div>
         <div class="sc-row"><span>Máscara</span><b class="mono">${ipToString(s.mask)}</b></div>`
      : `<div class="sc-row"><span>IP para los equipos</span><b class="mono">${ipToString(s.first)} → ${ipToString(s.last)}</b></div>
         <div class="sc-row"><span>Puerta de enlace sugerida</span><b class="mono">${ipToString(s.first)}</b></div>
         <div class="sc-row"><span>Máscara</span><b class="mono">${ipToString(s.mask)}</b></div>
         ${vlan ? `<div class="sc-row"><span>VLAN</span><b>${esc(vlan.id)}</b></div>` : ''}`;
    const cap = s.kind === 'link'
      ? 'Conexión punto a punto: 2 direcciones, una por router.'
      : `${fmt(s.finalHosts)} equipos previstos de ${fmt(s.usable)} posibles · quedan ${fmt(s.spare)} libres`;
    return `<article class="simple-card ${s.kind}" style="--c:${s.color}">
      <header><span class="dot"></span><h4>${esc(s.name)}</h4><span class="tag">${ipToString(s.network)}/${s.prefix}</span></header>
      ${rows}
      <div class="sc-cap"><div class="sc-bar"><i style="width:${usedPct}%"></i></div><small>${cap}</small></div>
    </article>`;
  }).join('');
}

/* ---------- Explicación educativa ---------- */
function renderExplanation() {
  const res = state.result;
  const wrap = $('#explain-steps');
  if (!res) { wrap.innerHTML = noResultHtml('Calcula una planificación para ver la explicación paso a paso con sus números reales.'); return; }

  const g = res.growth;
  const intro = `
    <div class="card explain-intro">
      <h3>Resumen del cálculo de este bloque</h3>
      <ol class="steps">
        <li>El bloque de partida es <code>${ipToString(res.base)}/${res.prefix}</code>: ${32 - res.prefix} bits de host → 2<sup>${32 - res.prefix}</sup> = <b>${fmt(res.totalSize)}</b> direcciones, de <code>${ipToString(res.base)}</code> a <code>${ipToString(res.broadcast)}</code>.</li>
        <li>A cada departamento se le aplica un crecimiento del <b>${fmtPct(g, g % 1 ? 2 : 0)} %</b>: hosts finales = ⌈hosts × ${fmtPct(1 + g / 100, g % 1 ? 4 : 2)}⌉.</li>
        <li>Se suman 2 direcciones (red y broadcast) y se busca la potencia de 2 inmediatamente igual o superior.</li>
        <li>Las subredes se ordenan de <b>mayor a menor</b> y se asignan consecutivamente desde <code>${ipToString(res.base)}</code>. Así cada subred empieza en un múltiplo de su tamaño y no quedan huecos.</li>
        <li>Total asignado: <b>${fmt(res.allocated)}</b> de ${fmt(res.totalSize)} direcciones (${fmtPct(res.usagePct)} %). Quedan ${fmt(res.freeAddresses)} libres para crecer.</li>
      </ol>
    </div>`;

  const cards = res.subnets.map(s => {
    const hostBits = 32 - s.prefix;
    const prevOk = s.prefix < 30 ? usableHosts(s.prefix + 1) : null;
    const isLink = s.kind === 'link';
    const growthLine = isLink
      ? 'Es un enlace punto a punto: solo hay 2 routers, así que no se aplica crecimiento → <b>2 hosts</b>.'
      : `${fmt(s.originalHosts)} × (1 + ${fmtPct(g, g % 1 ? 2 : 0)}/100) = ${fmtPct(s.originalHosts * (1 + g / 100), 2)} → redondeando hacia arriba: <b>${fmt(s.finalHosts)} hosts</b>.`;
    const reason = isLink
      ? 'Un /30 es la subred más pequeña con hosts útiles en IPv4 tradicional: 4 direcciones − 2 reservadas = 2 hosts, exactamente uno para cada extremo del enlace.'
      : (prevOk !== null
        ? `Con /${s.prefix} hay 2<sup>${hostBits}</sup> − 2 = <b>${fmt(s.usable)}</b> hosts útiles ≥ ${fmt(s.finalHosts)} ✔. Con /${s.prefix + 1} solo habría 2<sup>${hostBits - 1}</sup> − 2 = ${fmt(prevOk)} &lt; ${fmt(s.finalHosts)} ✘. Por eso /${s.prefix} es la máscara más ajustada.`
        : `/30 es el bloque mínimo con hosts útiles y basta para ${fmt(s.finalHosts)} hosts.`);
    const offset = s.network - res.base;
    return `
    <article class="card explain-card" style="--c:${s.color}">
      <header><span class="dot"></span><h3>${esc(s.name)}</h3><code>${ipToString(s.network)}/${s.prefix}</code></header>
      <ol class="explain-list">
        <li><span>Hosts solicitados</span><div><b>${fmt(s.originalHosts)}</b></div></li>
        <li><span>Hosts con crecimiento</span><div>${growthLine}</div></li>
        <li><span>Direcciones necesarias</span><div>${fmt(s.finalHosts)} + 2 (red y broadcast) = <b>${fmt(s.required)}</b>. Potencia de 2 ≥ ${fmt(s.required)} → 2<sup>${hostBits}</sup> = <b>${fmt(s.size)}</b>.</div></li>
        <li><span>Máscara seleccionada</span><div><code>${ipToString(s.mask)}</code><br><code class="bin">${maskBinaryHtml(s.prefix)}</code></div></li>
        <li><span>Prefijo CIDR</span><div>32 − ${hostBits} bits de host = <b>/${s.prefix}</b></div></li>
        <li><span>Dirección de red</span><div><code>${ipToString(s.network)}</code> — inicio del bloque + ${fmt(offset)} (asignada en el puesto #${s.seq}; ${fmt(s.network)} es múltiplo de ${fmt(s.size)} ✔)</div></li>
        <li><span>Primera IP utilizable</span><div><code>${ipToString(s.first)}</code> (red + 1)</div></li>
        <li><span>Última IP utilizable</span><div><code>${ipToString(s.last)}</code> (broadcast − 1)</div></li>
        <li><span>Broadcast</span><div><code>${ipToString(s.broadcast)}</code> (red + ${fmt(s.size)} − 1)</div></li>
        <li><span>¿Por qué esta máscara?</span><div>${reason} Sobran ${fmt(s.spare)} direcciones de host.</div></li>
      </ol>
    </article>`;
  }).join('');
  wrap.innerHTML = intro + `<div class="explain-grid">${cards}</div>`;
}

/* ---------- Validaciones y pruebas ---------- */
function renderChecks() {
  const wrap = $('#checks-list');
  if (state.errors.length) {
    wrap.innerHTML = `<ul class="check-list">${state.errors.map(e => `<li class="fail"><span class="ic">✘</span><div><b>Error de entrada</b><small>${esc(e)}</small></div></li>`).join('')}</ul>`;
    return;
  }
  if (!state.result) { wrap.innerHTML = noResultHtml('No hay planificación que verificar.'); return; }
  wrap.innerHTML = `<ul class="check-list">${state.result.checks.map(c => `
    <li class="${c.ok ? 'pass' : 'fail'}"><span class="ic">${c.ok ? '✔' : '✘'}</span><div><b>${esc(c.name)}</b><small>${esc(c.detail)}</small></div></li>`).join('')}
    ${state.warnings.map(w => `<li class="warn"><span class="ic">!</span><div><b>Aviso</b><small>${esc(w)}</small></div></li>`).join('')}</ul>`;
}

function renderTests(notify) {
  const t0 = performance.now();
  const results = runAllTests();
  const ms = performance.now() - t0;
  state.tests = results;
  const passed = results.filter(r => r.pass).length;
  $('#tests-summary').innerHTML = `<span class="badge ${passed === results.length ? 'ok' : 'error'}">${passed}/${results.length} superadas</span><small class="muted">en ${fmtPct(ms, 1)} ms</small>`;
  $('#tests-list').innerHTML = results.map(r => `
    <li class="${r.pass ? 'pass' : 'fail'}"><span class="ic">${r.pass ? '✔' : '✘'}</span>
      <div><b>${esc(r.title)}</b><small>${esc(r.detail)}</small></div>
      <span class="badge ${r.pass ? 'ok' : 'error'}">${r.pass ? 'Superada' : 'Fallida'}</span></li>`).join('');
  if (notify) toast(`Pruebas ejecutadas: ${passed}/${results.length} superadas.`, passed === results.length ? 'ok' : 'error');
}

/* ---------- Exportación ---------- */
const EXPORT_HEADERS = ['Departamento', 'Tipo', 'VLAN', 'Hosts originales', 'Hosts con crecimiento', 'Dirección de red', 'Máscara decimal', 'Prefijo CIDR', 'Primera IP utilizable', 'Última IP utilizable', 'Broadcast', 'Hosts disponibles', 'Hosts sobrantes'];

function exportRows() {
  return state.result.subnets.map(s => {
    const v = s.kind === 'dept' ? state.vlans[normalizeName(s.name)] : null;
    return [
      s.name, s.kind === 'link' ? 'Enlace entre routers' : 'Departamento', v ? v.id : 'No aplica',
      s.originalHosts, s.finalHosts, ipToString(s.network), ipToString(s.mask), '/' + s.prefix,
      ipToString(s.first), ipToString(s.last), ipToString(s.broadcast), s.usable, s.spare
    ];
  });
}

function requireResult() {
  if (!state.result) { toast('No hay resultados que exportar. Calcula primero una planificación válida.', 'warn'); return false; }
  if (state.dirty) toast('Atención: se exporta el último cálculo, pero has cambiado datos desde entonces. Vuelve a calcular si quieres incluirlos.', 'warn');
  return true;
}

function bindExport() {
  $('#btn-csv').addEventListener('click', exportCSV);
  $('#btn-pdf').addEventListener('click', exportPDF);
  $('#btn-copy').addEventListener('click', copyTable);
  $('#btn-copy-inline').addEventListener('click', copyTable);
}

function renderExportState() {
  const has = !!state.result;
  ['#btn-csv', '#btn-pdf', '#btn-copy', '#btn-copy-inline'].forEach(id => { $(id).disabled = !has; });
  $('#export-info').innerHTML = has
    ? `Se exportará el bloque <code>${ipToString(state.result.base)}/${state.result.prefix}</code> con ${state.result.subnets.length} subredes y ${fmtPct(state.result.growth, 0)} % de crecimiento.`
    : 'Calcula una planificación válida para habilitar la exportación.';
  const pdfOk = typeof window !== 'undefined' && window.jspdf && window.jspdf.jsPDF;
  $('#pdf-lib-state').innerHTML = pdfOk
    ? '<span class="badge ok">Listo</span> El PDF se crea directamente en tu navegador.'
    : '<span class="badge warn">Sin conexión</span> Se abrirá un informe para imprimir: en la ventana de impresión elige «Guardar como PDF».';
}

function downloadFile(content, filename, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function fileStamp() {
  const d = new Date();
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}_${p(d.getHours())}${p(d.getMinutes())}`;
}

/**
 * Evita la «inyección de fórmulas» (CSV injection): un nombre como
 * =HYPERLINK(...) o +cmd|... se ejecutaría como fórmula al abrirlo en Excel.
 * Se antepone un apóstrofo a los textos que empiezan por = + - @ o tabulador.
 * Los números (hosts, crecimiento) no se modifican.
 */
function safeSpreadsheetText(value) {
  if (typeof value === 'number') return String(value);
  const s = String(value);
  return /^[=+\-@\t\r]/.test(s) ? "'" + s : s;
}

/** CSV con separador ";" y BOM UTF-8 para que Excel en español lo abra bien. */
function exportCSV() {
  if (!requireResult()) return;
  const res = state.result;
  const cell = v => {
    const s = safeSpreadsheetText(v);
    return /[";\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const lines = [
    ['NovaLogic S.L.', 'NovaSubnet AI'],
    ['Bloque de red', `${ipToString(res.base)}/${res.prefix}`],
    ['Crecimiento (%)', res.growth],
    ['Fecha', new Date().toLocaleString('es-ES')],
    [],
    EXPORT_HEADERS,
    ...exportRows(),
    [],
    ['Direcciones totales', res.totalSize],
    ['Direcciones asignadas', res.allocated],
    ['Direcciones libres', res.freeAddresses],
    ['Uso del bloque (%)', fmtPct(res.usagePct)],
    ['Bloques libres', res.free.flatMap(f => f.cidrs).map(c => `${ipToString(c.network)}/${c.prefix}`).join(' ')]
  ];
  downloadFile('﻿' + lines.map(l => l.map(cell).join(';')).join('\r\n'), `NovaSubnet_${fileStamp()}.csv`, 'text/csv;charset=utf-8');
  toast('CSV descargado.', 'ok');
}

/** Copia la tabla en formato TSV (se pega directamente en Excel, Calc o Word). */
async function copyTable() {
  if (!requireResult()) return;
  const text = [EXPORT_HEADERS, ...exportRows()].map(r => r.map(c => safeSpreadsheetText(c).replace(/[\t\r\n]+/g, ' ')).join('\t')).join('\n');
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // Alternativa para navegadores sin API de portapapeles (p. ej. file://)
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    if (!ok) { toast('El navegador no ha permitido copiar. Usa «Descargar CSV» en su lugar.', 'error'); return; }
  }
  toast('Tabla copiada. Pégala en Excel, Word o un correo con Ctrl+V (⌘+V en Mac).', 'ok');
}

function reportSummaryLines(res) {
  const depts = res.subnets.filter(s => s.kind === 'dept');
  return [
    `Bloque de red: ${ipToString(res.base)}/${res.prefix} (máscara ${ipToString(res.mask)}, ${fmt(res.totalSize)} direcciones)`,
    `Crecimiento aplicado: ${fmtPct(res.growth, res.growth % 1 ? 2 : 0)} % por departamento`,
    `Departamentos: ${depts.length} · Enlaces entre routers (/30): ${res.links}`,
    `Hosts solicitados: ${fmt(res.originalHostsTotal)} · con crecimiento: ${fmt(res.finalHostsTotal)} · utilizables asignados: ${fmt(res.usableTotal)}`,
    `Direcciones asignadas: ${fmt(res.allocated)} (${fmtPct(res.usagePct)} %) · libres: ${fmt(res.freeAddresses)}`,
    `Bloques libres: ${res.free.flatMap(f => f.cidrs).map(c => `${ipToString(c.network)}/${c.prefix}`).join(', ') || 'ninguno'}`,
    `Verificaciones: ${res.checks.filter(c => c.ok).length}/${res.checks.length} superadas (sin solapamientos, dentro del bloque, máscaras mínimas)`
  ];
}

function exportPDF() {
  if (!requireResult()) return;
  const res = state.result;
  const date = new Date().toLocaleString('es-ES');
  const hasLib = window.jspdf && window.jspdf.jsPDF;
  if (!hasLib) { printableReport(res, date); return; }
  try {
    buildPdf(res, date);
  } catch (err) {
    console.error('Error al generar el PDF con jsPDF:', err);
    printableReport(res, date);
  }
}

/** Genera el PDF con jsPDF (separado para poder recuperarse si falla). */
function buildPdf(res, date) {
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF({ orientation: 'landscape', unit: 'mm', format: 'a4' });
  const W = doc.internal.pageSize.getWidth();

  // Cabecera
  doc.setFillColor(11, 18, 32);
  doc.rect(0, 0, W, 28, 'F');
  doc.setTextColor(56, 189, 248);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('NovaSubnet AI', 14, 13);
  doc.setTextColor(226, 232, 240);
  doc.setFontSize(10);
  doc.setFont('helvetica', 'normal');
  doc.text('NovaLogic S.L. - Informe de planificación de direccionamiento IPv4 (VLSM)', 14, 21);
  doc.text(`Generado: ${date}`, W - 14, 21, { align: 'right' });

  // Resumen
  doc.setTextColor(20, 20, 20);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('Resumen de la planificación', 14, 38);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  let y = 45;
  reportSummaryLines(res).forEach(line => {
    const wrapped = doc.splitTextToSize('• ' + line.replace(/·/g, '|'), W - 28);
    doc.text(wrapped, 14, y);
    y += wrapped.length * 5;
  });

  // Tabla completa
  const head = [EXPORT_HEADERS.filter(h => h !== 'Tipo')];
  const body = exportRows().map(r => r.filter((_, i) => i !== 1).map(c => String(c).replace(/[–—]/g, '-')));
  if (typeof doc.autoTable === 'function') {
    doc.autoTable({
      head, body, startY: y + 3,
      styles: { fontSize: 7.5, cellPadding: 1.6 },
      headStyles: { fillColor: [14, 116, 144], textColor: 255 },
      alternateRowStyles: { fillColor: [241, 245, 249] },
      didParseCell: data => {
        if (data.section === 'body' && data.column.index === 0) {
          const s = res.subnets[data.row.index];
          const hex = s.color.replace('#', '');
          data.cell.styles.textColor = [parseInt(hex.slice(0, 2), 16) * 0.7, parseInt(hex.slice(2, 4), 16) * 0.7, parseInt(hex.slice(4, 6), 16) * 0.7];
          data.cell.styles.fontStyle = 'bold';
        }
      }
    });
  } else {
    // Sin el plugin autotable: tabla dibujada manualmente
    const colW = (W - 28) / head[0].length;
    doc.setFontSize(6.5);
    y += 4;
    const drawRow = (row, bold) => {
      doc.setFont('helvetica', bold ? 'bold' : 'normal');
      row.forEach((c, i) => doc.text(doc.splitTextToSize(String(c), colW - 1), 14 + i * colW, y));
      y += bold ? 8 : 5;
    };
    drawRow(head[0], true);
    body.forEach(r => drawRow(r, false));
  }

  // Pie de página en cada hoja
  const pages = doc.getNumberOfPages();
  for (let i = 1; i <= pages; i++) {
    doc.setPage(i);
    doc.setFontSize(8);
    doc.setTextColor(120);
    doc.text(`NovaSubnet AI - NovaLogic S.L. - Página ${i} de ${pages}`, W / 2, doc.internal.pageSize.getHeight() - 6, { align: 'center' });
  }
  doc.save(`NovaSubnet_Informe_${fileStamp()}.pdf`);
  toast('Informe PDF generado.', 'ok');
}

/** Alternativa sin librerías: informe HTML imprimible (Guardar como PDF). */
function printableReport(res, date) {
  const rows = exportRows();
  const html = `<!doctype html><html lang="es"><head><meta charset="utf-8"><title>Informe NovaSubnet AI</title>
  <style>
    body{font-family:Arial,Helvetica,sans-serif;color:#111;margin:24px;font-size:12px}
    h1{margin:0;color:#0e7490}h2{font-size:15px;margin:18px 0 6px}
    .head{border-bottom:3px solid #0e7490;padding-bottom:8px;margin-bottom:12px}
    table{border-collapse:collapse;width:100%;font-size:10.5px}
    th,td{border:1px solid #cbd5e1;padding:4px 6px;text-align:left}
    th{background:#0e7490;color:#fff}tr:nth-child(even) td{background:#f1f5f9}
    td.m{font-family:Consolas,monospace}
    @page{size:A4 landscape;margin:12mm}
  </style></head><body>
  <div class="head"><h1>NovaSubnet AI</h1><div><b>NovaLogic S.L.</b> · Informe de planificación de direccionamiento IPv4 (VLSM)</div><div>Fecha de generación: ${esc(date)}</div></div>
  <h2>Resumen de la planificación</h2><ul>${reportSummaryLines(res).map(l => `<li>${esc(l)}</li>`).join('')}</ul>
  <h2>Tabla de direccionamiento</h2>
  <table><thead><tr>${EXPORT_HEADERS.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead>
  <tbody>${rows.map(r => `<tr>${r.map((c, i) => `<td class="${i >= 5 && i <= 10 ? 'm' : ''}">${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody></table>
  </body></html>`;
  const w = window.open('', '_blank');
  if (!w) { toast('El navegador ha bloqueado la ventana del informe. Permite las ventanas emergentes para este sitio e inténtalo de nuevo.', 'error'); return; }
  w.document.open();
  w.document.write(html);
  w.document.close();
  w.focus();
  setTimeout(() => { try { w.print(); } catch { /* el usuario puede imprimir manualmente */ } }, 300);
  toast('Informe imprimible abierto: en la ventana de impresión elige «Guardar como PDF».', 'info');
}

/* ---------- Notificaciones ---------- */
function toast(msg, type = 'info') {
  const box = $('#toasts');
  while (box.children.length >= 3) box.firstElementChild.remove(); // no acumular avisos
  const el = document.createElement('div');
  el.className = 'toast ' + type;
  el.setAttribute('role', 'status');
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 300); }, 3800);
}

/* =====================================================================
 * 6. TOUR GUIADO
 * Recorre, capítulo a capítulo, cada parámetro y opción de la aplicación.
 * - Si no hay ninguna planificación, carga temporalmente el ejemplo
 *   NovaLogic para enseñar los resultados con datos reales y, al salir,
 *   devuelve el formulario exactamente como estaba.
 * - Se puede abrir desde cualquier sección («Guía de esta sección»).
 * Los textos son constantes del programa (HTML seguro, no datos del usuario).
 * ===================================================================== */
const TOUR_CHAPTERS = [
  { id: 'welcome', name: 'Bienvenida' },
  { id: 'dashboard', name: 'Pantalla de inicio' },
  { id: 'calculator', name: 'Calculadora: datos' },
  { id: 'results', name: 'Calculadora: resultados' },
  { id: 'planning', name: 'Mapa de red y VLAN' },
  { id: 'export', name: 'Exportar' },
  { id: 'explain', name: 'Explicación' },
  { id: 'validation', name: 'Validaciones' },
  { id: 'end', name: 'Final' }
];

const TOUR_STEPS = [
  /* ---------- Bienvenida ---------- */
  {
    chapter: 'welcome',
    title: '👋 Bienvenido a NovaSubnet AI',
    html: () => `<p>Esta herramienta reparte las <b>direcciones IP</b> de una red entre los departamentos de una empresa, de forma automática y sin errores.</p>
      <p>Te voy a enseñar <b>cada parte y cada opción</b>. Puedes avanzar con los botones o con las flechas <kbd>←</kbd> <kbd>→</kbd> del teclado, y saltar a cualquier capítulo con el selector de arriba.</p>
      ${tour.loadedExample ? '<span class="tip">Para enseñarte los resultados con datos reales he cargado el ejemplo NovaLogic. Al salir del tour recuperarás tus datos tal como estaban.</span>' : ''}`
  },
  {
    chapter: 'welcome', section: 'dashboard', target: '.nav', mobileTarget: '#menu-toggle',
    title: 'El menú principal',
    html: () => `<p>Desde aquí vas a cada parte del programa:</p>
      <ul><li><b>Inicio</b>: resumen de tu red.</li>
      <li><b>1 · Calculadora VLSM</b>: donde introduces los datos y calculas.</li>
      <li><b>2 · Mapa de red y VLAN</b>: el reparto en colores y las VLAN.</li>
      <li><b>3 · Exportar</b>: descargar CSV, PDF o copiar la tabla.</li>
      <li><b>Explicación, Validaciones y Acerca de</b>: para aprender y comprobar.</li></ul>
      ${isMobileNav() ? '<span class="tip">En el móvil, el menú se abre con este botón.</span>' : '<span class="tip">Los números 1, 2 y 3 indican el orden de uso recomendado.</span>'}`
  },
  {
    chapter: 'welcome', section: 'dashboard', target: '.top-actions',
    title: 'La barra superior',
    html: () => `<ul><li><b>Indicador de estado</b>: «Sin calcular» (gris), «Planificación válida» (verde), «Datos modificados · recalcular» (naranja) o «Con errores» (rojo).</li>
      <li><b>Botón sol/luna</b>: cambia entre modo claro y modo oscuro.</li>
      <li><b>Tour guiado</b>: vuelve a abrir esta guía cuando quieras.</li></ul>`
  },

  /* ---------- Inicio ---------- */
  {
    chapter: 'dashboard', section: 'dashboard', target: '#quick-actions',
    title: 'Accesos rápidos',
    html: () => `<ul><li><b>Nueva planificación</b>: deja el formulario en blanco para empezar desde cero.</li>
      <li><b>Cargar escenario NovaLogic</b>: rellena y calcula un ejemplo completo de empresa.</li>
      <li><b>Calcular subredes</b>: calcula con los datos que ya tengas escritos.</li>
      <li><b>Ver resultados</b>: te lleva directamente a las direcciones calculadas.</li></ul>`
  },
  {
    chapter: 'dashboard', section: 'dashboard', target: '#dash-stats',
    title: 'Indicadores de tu red',
    html: () => `<p>Tras calcular, el inicio muestra un resumen:</p>
      <ul><li><b>Bloque de red</b>: el rango total que se reparte.</li>
      <li><b>Departamentos</b> y <b>equipos solicitados</b> (con y sin margen).</li>
      <li><b>Subredes calculadas</b>: una por departamento más los enlaces entre routers.</li>
      <li><b>Espacio utilizado</b>: qué parte del bloque está ocupada.</li>
      <li><b>Estado</b>: si la planificación es válida.</li></ul>`
  },

  /* ---------- Calculadora: datos ---------- */
  {
    chapter: 'calculator', section: 'calculator', target: '#wizard',
    title: 'Tu progreso',
    html: () => `<p>Esta barra te dice en qué paso estás. Cada paso se pone en <b>verde</b> cuando sus datos son correctos y en <b>rojo</b> si hay algo que corregir. Cuando los tres están en verde, ya puedes calcular.</p>`
  },
  {
    chapter: 'calculator', section: 'calculator', target: '#calc-head-actions',
    title: 'Ejemplo y empezar de cero',
    html: () => `<ul><li><b>Cargar ejemplo NovaLogic</b>: rellena todos los campos con el caso de la empresa y lo calcula.</li>
      <li><b>Empezar de cero</b>: borra el formulario para crear tu propia planificación.</li></ul>
      <span class="tip">No te preocupes por perder datos: el formulario se guarda solo en este navegador.</span>`
  },
  {
    chapter: 'calculator', section: 'calculator', target: '#presets',
    title: 'Paso 1 · Ejemplos de red',
    html: () => `<p>Si no sabes qué red usar, pulsa una de estas tarjetas y se rellenarán los dos campos de abajo:</p>
      <ul><li><b>Oficina pequeña</b>: hasta 254 equipos.</li><li><b>Empresa mediana</b>: hasta 1022 equipos.</li><li><b>Empresa grande</b>: hasta 65.534 equipos.</li></ul>`
  },
  {
    chapter: 'calculator', section: 'calculator', target: '#field-network',
    title: 'Paso 1 · Dirección de red',
    html: () => `<p>Es la <b>primera dirección</b> del bloque. Se escribe como cuatro números del 0 al 255 separados por puntos, por ejemplo <code>192.168.1.0</code>.</p>
      <p>Debajo aparece un mensaje: <b>verde</b> si es correcta, <b>rojo</b> si el formato está mal. Si escribes una dirección que no es el inicio del bloque (ej. <code>192.168.1.7</code>), te propondrá la correcta con un botón «Usar…».</p>`
  },
  {
    chapter: 'calculator', section: 'calculator', target: '#field-prefix',
    title: 'Paso 1 · Tamaño del bloque (prefijo)',
    html: () => `<p>El número que va después de la barra «/». Indica cuántas direcciones tiene el bloque:</p>
      <ul><li><code>/24</code> → 256 direcciones (254 equipos)</li><li><code>/22</code> → 1024 direcciones (1022 equipos)</li><li><code>/16</code> → 65.536 direcciones</li></ul>
      <span class="tip">Regla fácil: cuanto MÁS PEQUEÑO es el número, MÁS grande es la red.</span>`
  },
  {
    chapter: 'calculator', section: 'calculator', target: '#field-network .help',
    title: 'Botones de ayuda «?»',
    html: () => `<p>Siempre que veas un <b>?</b> junto a un campo, pasa el ratón por encima (o tócalo en el móvil) y verás una explicación sencilla de qué tienes que poner.</p>`
  },
  {
    chapter: 'calculator', section: 'calculator', target: '#dept-list',
    title: 'Paso 2 · Lista de departamentos',
    html: () => `<p>Cada fila es un departamento de equipos que tendrá su propia subred:</p>
      <ul><li><b>Número de color</b>: identifica al departamento en tablas y mapas.</li>
      <li><b>Nombre del departamento</b>: por ejemplo «Contabilidad» o «WiFi invitados». No se puede repetir.</li>
      <li><b>Nº de equipos</b>: cuántos dispositivos necesitan IP ahora mismo.</li>
      <li><b>Con margen</b>: los equipos sumando el crecimiento (se calcula solo).</li>
      <li><b>Papelera</b>: elimina el departamento.</li></ul>
      <span class="tip">Si un dato está mal, la fila se marca en rojo y te explica el motivo.</span>`
  },
  {
    chapter: 'calculator', section: 'calculator', target: '#dept-tools',
    title: 'Paso 2 · Añadir departamentos rápidamente',
    html: () => `<ul><li><b>Añadir departamento</b>: crea una fila vacía nueva.</li>
      <li><b>Sugerencias</b>: añaden un departamento con el nombre ya escrito; solo tienes que poner el número de equipos.</li>
      <li>Pulsando <kbd>Intro</kbd> en el número de equipos pasas al siguiente departamento o se crea uno nuevo.</li></ul>
      <span class="tip">Las filas que dejes totalmente vacías se ignoran al calcular.</span>`
  },
  {
    chapter: 'calculator', section: 'calculator', target: '#growth-seg',
    title: 'Paso 3 · Margen de crecimiento',
    html: () => `<p>Reserva sitio para equipos futuros. Cada opción multiplica los equipos de todos los departamentos:</p>
      <ul><li><b>0 %</b>: justo lo necesario, sin margen.</li><li><b>10 %</b>: poco crecimiento.</li>
      <li><b>20 % ★</b>: la opción recomendada si no estás seguro.</li><li><b>30 %</b> y <b>50 %</b>: empresas que van a crecer mucho.</li>
      <li><b>Otro</b>: escribe tu propio porcentaje (admite decimales).</li></ul>
      <p>Ejemplo: 25 equipos con un 20 % → 25 × 1,2 = <b>30 equipos</b>.</p>`
  },
  {
    chapter: 'calculator', section: 'calculator', target: '#advanced',
    before: () => { $('#advanced').open = true; },
    title: 'Opciones avanzadas · enlaces entre routers',
    html: () => `<p>Solo hacen falta si la empresa tiene <b>varios routers conectados entre sí</b>. Cada conexión recibe una mini-red <code>/30</code> con 2 direcciones útiles, una para cada router.</p>
      <p>Usa los botones <b>−</b> y <b>+</b> para indicar cuántas conexiones hay. Si no lo sabes, déjalo en <b>0</b>.</p>`
  },
  {
    chapter: 'calculator', section: 'calculator', target: '#form-actions',
    title: 'Comprobar y calcular',
    html: () => `<ul><li><b>Recuadro de estado</b>: antes de pulsar nada te dice si todo está listo (verde) o qué falta (naranja).</li>
      <li><b>Calcular mi red</b>: ejecuta el cálculo. Si hay algún error, aparece una lista con lo que hay que corregir y no se genera ningún resultado incorrecto.</li></ul>`
  },

  /* ---------- Calculadora: resultados ---------- */
  {
    chapter: 'results', section: 'calculator', target: '#results-summary',
    before: () => setView('simple'),
    title: 'Resumen del resultado',
    html: () => `<p>Estas etiquetas resumen el cálculo: <b>bloque</b> usado, <b>máscara</b>, <b>crecimiento</b> aplicado, número de <b>subredes</b>, direcciones <b>asignadas</b> y direcciones que quedan <b>libres</b>.</p>`
  },
  {
    chapter: 'results', section: 'calculator', target: '#results-simple .simple-card',
    before: () => setView('simple'),
    title: 'Vista sencilla · tarjeta de un departamento',
    html: () => `<p>Cada tarjeta te dice cómo configurar los equipos de ese departamento:</p>
      <ul><li><b>IP para los equipos</b>: el rango de direcciones que puedes asignar.</li>
      <li><b>Puerta de enlace sugerida</b>: la IP del router de ese departamento.</li>
      <li><b>Máscara</b>: la que debes poner en cada equipo.</li>
      <li><b>VLAN</b>: la red virtual asignada al departamento.</li>
      <li><b>Barra</b>: cuánto espacio ocupan los equipos previstos y cuántas IP quedan libres.</li></ul>`
  },
  {
    chapter: 'results', section: 'calculator', target: '.tabs',
    title: 'Vista sencilla y vista técnica',
    html: () => `<p>Con estas pestañas cambias la forma de ver los resultados:</p>
      <ul><li><b>Vista sencilla</b>: tarjetas fáciles de leer.</li><li><b>Vista técnica</b>: la tabla profesional completa.</li></ul>`
  },
  {
    chapter: 'results', section: 'calculator', target: '#tech-table',
    before: () => setView('tech'),
    title: 'Vista técnica · la tabla',
    html: () => `<p>Columnas de la tabla:</p>
      <ul><li><b>Hosts originales / con crecimiento</b>: equipos pedidos y equipos con margen.</li>
      <li><b>Dirección de red, máscara y prefijo</b>: identifican la subred.</li>
      <li><b>Primera y última IP utilizable</b>: el rango para equipos.</li>
      <li><b>Broadcast</b>: dirección reservada para avisos a toda la subred.</li>
      <li><b>Hosts disponibles / sobrantes</b>: capacidad total y huecos libres.</li></ul>
      <span class="tip">Pulsa cualquier fila para desplegar sus detalles (binario, wildcard, VLAN…).</span>`
  },
  {
    chapter: 'results', section: 'calculator', target: '#tech-actions',
    before: () => setView('tech'),
    title: 'Botones de la tabla',
    html: () => `<ul><li><b>Desplegar todo</b>: abre (o cierra) los detalles de todas las filas a la vez.</li>
      <li><b>Copiar tabla</b>: la copia para pegarla en Excel, Word o un correo.</li></ul>`
  },
  {
    chapter: 'results', section: 'calculator', target: '#next-steps',
    before: () => setView('simple'),
    title: '¿Y ahora qué?',
    html: () => `<p>Tras calcular, estos botones te llevan al siguiente paso: ver el <b>mapa</b>, <b>descargar</b> los resultados o <b>entender</b> cómo se ha calculado.</p>`
  },

  /* ---------- Mapa y VLAN ---------- */
  {
    chapter: 'planning', section: 'planning', target: '#space-map .map-head',
    title: 'Datos del bloque',
    html: () => `<p>El tamaño total del bloque y cuántas direcciones están <b>asignadas</b> y cuántas siguen <b>libres</b> para el futuro.</p>`
  },
  {
    chapter: 'planning', section: 'planning', target: '#space-map .space-bar',
    title: 'Barra proporcional',
    html: () => `<p>Toda la red dibujada como una barra. Cada <b>color</b> es un departamento y su anchura es proporcional a su tamaño. Las zonas <b>rayadas grises</b> son enlaces entre routers y las <b>rayadas claras</b>, espacio libre.</p>
      <span class="tip">Pasa el ratón por encima de un bloque para ver su dirección exacta.</span>`
  },
  {
    chapter: 'planning', section: 'planning', target: '#space-map .cell-grid',
    title: 'Mapa de bloques',
    html: () => `<p>La misma información en cuadrícula: cada cuadrado es un trozo de la red. Es muy útil para ver que <b>ningún departamento pisa a otro</b> y dónde queda espacio libre.</p>`
  },
  {
    chapter: 'planning', section: 'planning', target: '#space-map .legend',
    title: 'Leyenda y espacio libre',
    html: () => `<p>La <b>leyenda</b> identifica cada color con su departamento, su subred y su porcentaje del bloque. Debajo se listan los <b>bloques libres</b> que podrías usar para nuevos departamentos.</p>`
  },
  {
    chapter: 'planning', section: 'planning', target: '#vlan-card',
    title: 'Planificación de VLAN',
    html: () => `<p>Cada departamento recibe una <b>VLAN</b> (red virtual) para separar su tráfico en los switches. Se proponen 10, 20, 30…</p>
      <ul><li><b>ID VLAN</b>: puedes cambiarlo (de 1 a 4094).</li><li><b>Nombre</b>: el que se configurará en el switch.</li>
      <li><b>Estado</b>: avisa si un ID está repetido, fuera de rango o reservado.</li></ul>
      <span class="tip">Los cambios aparecen también en los resultados y en las exportaciones.</span>`
  },

  /* ---------- Exportar ---------- */
  {
    chapter: 'export', section: 'export', target: '#export-csv',
    title: 'Descargar CSV',
    html: () => `<p>Descarga un archivo de hoja de cálculo con <b>todas las direcciones, máscaras y VLAN</b>. Se abre con doble clic en Excel o LibreOffice Calc.</p>`
  },
  {
    chapter: 'export', section: 'export', target: '#export-pdf',
    title: 'Descargar informe PDF',
    html: () => `<p>Genera un <b>informe profesional</b> con el nombre de la empresa, el bloque, el crecimiento, un resumen, la tabla completa y la fecha. Ideal para entregar o imprimir.</p>`
  },
  {
    chapter: 'export', section: 'export', target: '#export-copy',
    title: 'Copiar tabla',
    html: () => `<p>Copia la tabla al portapapeles. Después pulsa <kbd>Ctrl</kbd>+<kbd>V</kbd> (o <kbd>⌘</kbd>+<kbd>V</kbd> en Mac) en Excel, Word o un correo.</p>`
  },

  /* ---------- Explicación ---------- */
  {
    chapter: 'explain', section: 'explain', target: '#theory-card',
    title: 'Conceptos básicos',
    html: () => `<p>Cuatro ideas clave explicadas de forma sencilla: qué es la <b>máscara</b>, por qué se reservan <b>2 direcciones</b>, cómo se elige el <b>tamaño</b> de cada subred y qué es <b>VLSM</b>.</p>`
  },
  {
    chapter: 'explain', section: 'explain', target: '#explain-steps .explain-card',
    title: 'El cálculo de cada departamento, paso a paso',
    html: () => `<p>Para cada departamento verás los <b>10 pasos</b> del cálculo con los números reales: equipos pedidos, margen, direcciones necesarias, máscara, prefijo, dirección de red, primera y última IP, broadcast y <b>por qué</b> se eligió esa máscara.</p>
      <span class="tip">Útil para revisar y justificar cada decisión del cálculo.</span>`
  },

  /* ---------- Validaciones ---------- */
  {
    chapter: 'validation', section: 'validation', target: '#checks-card',
    title: 'Verificación de tu planificación',
    html: () => `<p>Después de cada cálculo, el programa <b>comprueba por su cuenta</b> que no haya subredes solapadas, que todo quepa en el bloque, que las máscaras sean las mínimas y que los enlaces /30 sean correctos. Un ✔ verde significa que está todo bien.</p>`
  },
  {
    chapter: 'validation', section: 'validation', target: '#tests-card',
    title: 'Pruebas automáticas',
    html: () => `<p>Escenarios de prueba que demuestran que el algoritmo funciona (red válida, red demasiado pequeña, IP inválida…). Pulsa <b>Ejecutar pruebas</b> para repetirlas cuando quieras.</p>`
  },

  /* ---------- Final ---------- */
  {
    chapter: 'end', final: true,
    title: '🎉 ¡Ya conoces toda la aplicación!',
    html: () => `<p>Recuerda el camino: <b>1</b> escribe tu red, <b>2</b> añade los departamentos, <b>3</b> elige el margen y pulsa <b>Calcular mi red</b>.</p>
      <p>Puedes repetir el tour con el botón <b>Tour guiado</b> o abrir la guía de una sola sección con <b>«Guía de esta sección»</b>.</p>`
  }
];

const tour = { active: false, i: 0, target: null, snapshot: null, loadedExample: false, origin: 'dashboard', originScroll: 0 };

function bindTour() {
  ['#btn-tour', '#btn-tour-hero'].forEach(id => $(id).addEventListener('click', () => startTour()));
  // Botones «Guía de esta sección»
  document.addEventListener('click', e => {
    const b = e.target.closest('[data-tour-chapter]');
    if (b) startTour(b.dataset.tourChapter);
  });
  const sel = $('#tour-chapter');
  sel.innerHTML = TOUR_CHAPTERS.map(c => `<option value="${c.id}">${c.name}</option>`).join('');
  sel.addEventListener('change', () => tourGo(TOUR_STEPS.findIndex(s => s.chapter === sel.value)));

  $('#tour-next').addEventListener('click', () => tourGo(tour.i + 1));
  $('#tour-prev').addEventListener('click', () => tourGo(tour.i - 1));
  $('#tour-skip').addEventListener('click', () => endTour());
  $('#tour-extra').addEventListener('click', e => {
    const b = e.target.closest('[data-tour-action]');
    if (!b) return;
    if (b.dataset.tourAction === 'example') {
      endTour(true); // conservar el ejemplo
      if (!state.result) loadNovaLogic();
      showSection('calculator', 'results-card');
    } else {
      endTour();
      newPlanning();
      showSection('calculator');
      $('#in-network').focus();
    }
  });
  document.addEventListener('keydown', e => {
    if (!tour.active) return;
    if (e.key === 'Escape') { endTour(); return; }
    if (e.target instanceof Element && e.target.matches('select, input')) return; // no robar las flechas
    if (e.key === 'ArrowRight') tourGo(tour.i + 1);
    else if (e.key === 'ArrowLeft') tourGo(tour.i - 1);
  });
  window.addEventListener('resize', positionTour);
  window.addEventListener('scroll', positionTour, { passive: true });
}

/** Inicia el tour completo o desde un capítulo concreto. */
function startTour(chapter) {
  // Recordar dónde estaba el usuario para devolverle allí al salir
  const current = $('.section.active');
  tour.origin = current ? current.id.replace('sec-', '') : 'dashboard';
  tour.originScroll = window.scrollY;
  tour.loadedExample = false;
  tour.snapshot = null;
  if (!state.result) {
    // Guardar lo que haya escrito el usuario y usar el ejemplo para mostrar resultados reales
    tour.snapshot = snapshotForm();
    tour.loadedExample = true;
    tour.active = true; // evita que el ejemplo sustituya los datos guardados
    loadNovaLogic(true);
  }
  tour.active = true;
  $('#tour').hidden = false;
  document.body.style.overflow = '';
  const start = chapter ? Math.max(0, TOUR_STEPS.findIndex(s => s.chapter === chapter)) : 0;
  tourGo(start);
}

/** Cierra el tour. Si se cargó el ejemplo temporalmente, restaura los datos del usuario. */
function endTour(keepExample = false) {
  tour.active = false;
  $('#tour').hidden = true;
  document.body.classList.remove('nav-open');
  storageSet(TOUR_KEY, '1');
  setView('simple');
  if (tour.loadedExample && !keepExample && tour.snapshot) {
    applyFormData(tour.snapshot);
    Object.assign(state, { result: null, errors: [], warnings: [], dirty: false });
    syncFormFromState();
    if (calculateVLSM(buildInput()).ok) runCalculation(true);
    else renderAll();
    toast('Tour terminado. Tus datos se han restaurado.', 'info');
  }
  if (keepExample) saveForm();
  else {
    showSection(tour.origin, null, true);
    window.scrollTo({ top: tour.originScroll, behavior: 'instant' });
  }
  tour.loadedExample = false;
  tour.snapshot = null;
}

function tourGo(i) {
  if (i < 0) return;
  if (i >= TOUR_STEPS.length) { endTour(); return; }
  tour.i = i;
  const st = TOUR_STEPS[i];
  const last = i === TOUR_STEPS.length - 1;
  document.body.classList.remove('nav-open');
  if (st.section) showSection(st.section, null, true);
  if (st.before) st.before();

  let target = st.target ? $(st.target) : null;
  if (target && st.mobileTarget && isMobileNav()) target = $(st.mobileTarget);
  tour.target = target;

  const chapterSteps = TOUR_STEPS.filter(s => s.chapter === st.chapter);
  const posInChapter = chapterSteps.indexOf(st) + 1;
  $('#tour-chapter').value = st.chapter;
  $('#tour-count').textContent = `${posInChapter} de ${chapterSteps.length} · total ${i + 1}/${TOUR_STEPS.length}`;
  $('#tour-bar').style.width = ((i + 1) / TOUR_STEPS.length * 100) + '%';
  $('#tour-title').textContent = st.title;
  $('#tour-text').innerHTML = st.html();
  $('#tour-extra').innerHTML = st.final
    ? `<button type="button" class="btn btn-primary btn-sm" data-tour-action="example">Probar con el ejemplo NovaLogic</button>
       <button type="button" class="btn btn-ghost btn-sm" data-tour-action="own">Crear mi propia red</button>`
    : '';
  $('#tour-prev').disabled = i === 0;
  $('#tour-next').textContent = i === 0 ? 'Empezar →' : last ? 'Terminar' : 'Siguiente →';
  $('#tour-skip').hidden = last;

  scrollTourTarget(target);
  requestAnimationFrame(positionTour);
  setTimeout(positionTour, 350); // tras animaciones y desplazamientos
  $('#tour-pop').focus({ preventScroll: true });
}

/** Desplaza la página para que el elemento quede visible junto al cuadro del tour. */
function scrollTourTarget(target) {
  if (!target || target.closest('.sidebar, .topbar')) return;
  const r = target.getBoundingClientRect();
  if (!r.height) return;
  const vh = window.innerHeight;
  let top;
  if (window.innerWidth < 680) top = r.top + window.scrollY - 76;                 // móvil: arriba, el cuadro va abajo
  else if (r.height > vh - 260) top = r.top + window.scrollY - 90;               // elemento alto: desde arriba
  else top = r.top + window.scrollY - Math.max(90, (vh - r.height) / 2 - 120);    // centrado dejando sitio
  window.scrollTo({ top: Math.max(0, top), behavior: 'instant' });
}

/** Coloca el foco sobre el elemento y el cuadro de texto donde haya sitio. */
function positionTour() {
  if (!tour.active) return;
  const spot = $('#tour-spot');
  const pop = $('#tour-pop');
  const shade = $('#tour-shade');
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const r = tour.target ? tour.target.getBoundingClientRect() : null;
  const visible = r && r.width > 0 && r.height > 0 && r.right > 0 && r.left < vw && r.bottom > 0 && r.top < vh;

  pop.style.left = '';
  pop.style.top = '';
  if (!visible) {
    spot.hidden = true;
    shade.classList.add('solid');
    pop.className = 'tour-pop center';
    return;
  }
  shade.classList.remove('solid');
  spot.hidden = false;
  const pad = 8;
  const top = Math.max(r.top - pad, 4);
  const left = Math.max(r.left - pad, 4);
  const bottom = Math.min(r.bottom + pad, vh - 4);
  const right = Math.min(r.right + pad, vw - 4);
  Object.assign(spot.style, {
    top: top + 'px', left: left + 'px',
    width: (right - left) + 'px', height: Math.max(0, bottom - top) + 'px'
  });

  if (vw < 680) { pop.className = 'tour-pop dock'; return; }
  pop.className = 'tour-pop';
  const pw = pop.offsetWidth;
  const ph = pop.offsetHeight;
  const gap = 16;
  let px;
  let py;
  if (vw - right > pw + gap) { px = right + gap; py = Math.min(Math.max(top, 76), vh - ph - 12); }      // a la derecha
  else if (vh - bottom > ph + gap) py = bottom + gap;                                                  // debajo
  else if (top - 70 > ph + gap) py = top - gap - ph;                                                   // encima
  else if (left > pw + gap) { px = left - gap - pw; py = Math.min(Math.max(top, 76), vh - ph - 12); }   // a la izquierda
  else { pop.className = 'tour-pop dock'; return; }
  if (px === undefined) px = Math.min(Math.max(left, 12), vw - pw - 12);
  pop.style.left = px + 'px';
  pop.style.top = py + 'px';
}

/* =====================================================================
 * 7. TEMA CLARO / OSCURO
 * ===================================================================== */
const THEME_KEY = 'novasubnet.theme';
const ICON_MOON = '<svg viewBox="0 0 24 24"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>';
const ICON_SUN = '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const btn = $('#btn-theme');
  btn.innerHTML = theme === 'dark' ? ICON_SUN : ICON_MOON;
  btn.setAttribute('aria-label', theme === 'dark' ? 'Cambiar a modo claro' : 'Cambiar a modo oscuro');
}

function initTheme() {
  const saved = storageGet(THEME_KEY);
  applyTheme(saved === 'dark' ? 'dark' : 'light');
  $('#btn-theme').addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    storageSet(THEME_KEY, next);
  });
}
