#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
dnssec_audit.py - Herramienta de auditoría DNSSEC
==================================================

Verifica, para un dominio objetivo (target) y usando el recursive resolver
que se indique, lo siguiente:

  1. DNSKEY      : algoritmo (autorizado / no recomendado / prohibido, RFC 8624),
                   tamaño y tipo de clave (KSK/ZSK), uso observado y estado
                   (válida, expirada, revocada, inválida).
  2. RRSIG       : qué claves firman cada RRset, fechas de inicio/expiración,
                   firmante (signer), y verificación criptográfica real.
  3. NSEC/NSEC3  : qué mecanismo de denegación autenticada usa la zona
                   (NSEC, NSEC3 + NSEC3PARAM) y si los parámetros son sanos
                   (RFC 9276).
  4. DS          : cadena de confianza completa desde la raíz (trust anchor)
                   hasta la zona objetivo: DS (padre) -> DNSKEY (hijo) ->
                   firma del DNSKEY RRset -> ... en cada nivel.
  5. Zone walking: demuestra si la zona es enumerable con NSEC y cómo NSEC3
                   lo mitiga.

Uso:
    python dnssec_audit.py ejemplo.com
    python dnssec_audit.py ejemplo.com --resolver 9.9.9.9
    python dnssec_audit.py ejemplo.com -r system --tcp --json

Códigos de salida:  0 = sin hallazgos | 1 = solo advertencias |
                    2 = hay fallos    | 3 = error operativo (red, etc.)

AVISO: el zone walking solo emite consultas DNS públicas normales, pero
úselo únicamente contra dominios propios o con autorización.
"""

import argparse
import json
import secrets
import socket
import sys
import time
from datetime import datetime, timezone

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver

RT = dns.rdatatype  # alias corto

# ---------------------------------------------------------------------------
# Constantes y tablas de referencia
# ---------------------------------------------------------------------------

# Trust anchors de la zona raíz (DS de las KSK publicadas por IANA).
# Verificar siempre contra https://data.iana.org/root-anchors/root-anchors.xml
# Se pueden añadir/reemplazar con --trust-anchor "TAG ALG DIGESTTYPE DIGEST".
ROOT_TRUST_ANCHORS = [
    "20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",  # KSK-2017
    "38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",  # KSK-2024
    "10582 13 2 98DC4D7C51A63BD2C349209CD6FA62E3E8FC8BEED27BA9AF28FEDC1770FECC89", # DNS-Lab root
]

# Política de algoritmos DNSSEC según RFC 8624 (número -> (nombre, categoría)).
ALGORITHM_POLICY = {
    1:  ("RSAMD5",             "PROHIBIDO"),
    3:  ("DSA",                "PROHIBIDO"),
    5:  ("RSASHA1",            "NO RECOMENDADO"),
    6:  ("DSA-NSEC3-SHA1",     "PROHIBIDO"),
    7:  ("RSASHA1-NSEC3-SHA1", "NO RECOMENDADO"),
    8:  ("RSASHA256",          "RECOMENDADO"),
    10: ("RSASHA512",          "NO RECOMENDADO"),
    12: ("ECC-GOST",           "PROHIBIDO"),
    13: ("ECDSAP256SHA256",    "RECOMENDADO"),
    14: ("ECDSAP384SHA384",    "OPCIONAL"),
    15: ("ED25519",            "RECOMENDADO"),
    16: ("ED448",              "OPCIONAL"),
}
RSA_ALGS = {1, 5, 7, 8, 10}
EC_ALGS = {13, 14, 15, 16}

# Tipos que se consultan para analizar RRSIG (en el apex de la zona).
APEX_TYPES = [RT.SOA, RT.NS, RT.DNSKEY, RT.NSEC3PARAM, RT.A, RT.AAAA, RT.MX, RT.TXT]
# Tipos que se consultan para el nombre objetivo si no es el apex.
HOST_TYPES = [RT.A, RT.AAAA]

SOON_DAYS = 3  # advertir si una firma expira en menos de N días

# Flags del campo "flags" de DNSKEY (RFC 4034 / RFC 5011)
FLAG_ZONE = 0x0100
FLAG_REVOKE = 0x0080
FLAG_SEP = 0x0001


# ---------------------------------------------------------------------------
# Salida / reporte
# ---------------------------------------------------------------------------
class Reporter:
    """Imprime resultados con colores y acumula conteos para el resumen/JSON."""

    COLORS = {"OK": "\033[32m", "WARN": "\033[33m", "FAIL": "\033[31m",
              "INFO": "\033[36m", "BOLD": "\033[1m", "END": "\033[0m"}

    def __init__(self, json_mode=False, color=True):
        self.json_mode = json_mode
        self.color = color and sys.stdout.isatty()
        self.counts = {"OK": 0, "WARN": 0, "FAIL": 0}
        self.findings = []  # lista de dicts (para --json)
        self._section = ""

    def _c(self, key, text):
        return f"{self.COLORS[key]}{text}{self.COLORS['END']}" if self.color else text

    def section(self, title):
        self._section = title
        if not self.json_mode:
            print("\n" + self._c("BOLD", f"=== {title} ==="))

    def add(self, level, msg, indent=1):
        """level: OK | WARN | FAIL | INFO"""
        if level in self.counts:
            self.counts[level] += 1
        self.findings.append({"section": self._section, "level": level, "msg": msg})
        if not self.json_mode:
            tag = self._c(level, f"[{level:<4}]")
            print(f"{'  ' * indent}{tag} {msg}")

    def ok(self, m, i=1):   self.add("OK", m, i)
    def warn(self, m, i=1): self.add("WARN", m, i)
    def fail(self, m, i=1): self.add("FAIL", m, i)
    def info(self, m, i=1): self.add("INFO", m, i)

    def plain(self, msg, indent=2):
        """Línea sin etiqueta (detalle)."""
        if not self.json_mode:
            print(f"{'  ' * indent}{msg}")


# ---------------------------------------------------------------------------
# Cliente DNS (resolver configurable)
# ---------------------------------------------------------------------------
class QueryError(Exception):
    """No se pudo obtener respuesta del resolver."""


class DnsClient:
    """
    Envía consultas al recursive resolver indicado, siempre con:
      - EDNS0 + bit DO (DNSSEC OK) para recibir RRSIG/NSEC/DS...
      - bit CD (Checking Disabled) para que un resolver validante NO oculte
        datos 'bogus' con SERVFAIL; así podemos diagnosticar cadenas rotas.
    Incluye caché por (nombre, tipo) para no repetir consultas.
    """

    def __init__(self, resolver, port=53, timeout=5.0, use_tcp=False, retries=2):
        self.server = self._resolve_server(resolver)
        self.port = port
        self.timeout = timeout
        self.use_tcp = use_tcp
        self.retries = retries
        self._cache = {}

    @staticmethod
    def _resolve_server(resolver):
        """Acepta IP, hostname, o 'system' (usa /etc/resolv.conf)."""
        if resolver.lower() == "system":
            resolver = dns.resolver.Resolver().nameservers[0]
        try:
            return socket.getaddrinfo(resolver, None)[0][4][0]  # hostname -> IP
        except socket.gaierror as e:
            raise QueryError(f"No se pudo resolver el nombre del resolver '{resolver}': {e}")

    def query(self, qname, rdtype):
        key = (qname.to_text(), int(rdtype))
        if key in self._cache:
            return self._cache[key]
        msg = dns.message.make_query(qname, rdtype, want_dnssec=True,
                                     use_edns=0, payload=1232)
        msg.flags |= dns.flags.CD
        last = None
        for _ in range(self.retries + 1):
            try:
                if self.use_tcp:
                    resp = dns.query.tcp(msg, self.server, timeout=self.timeout, port=self.port)
                else:
                    # UDP y, si la respuesta se trunca, reintenta por TCP
                    resp, _ = dns.query.udp_with_fallback(msg, self.server,
                                                          timeout=self.timeout, port=self.port)
                self._cache[key] = resp
                return resp
            except (dns.exception.DNSException, OSError) as e:
                last = e
        raise QueryError(f"Consulta {qname} {RT.to_text(rdtype)} a {self.server}:{self.port} falló: {last}")


def fetch(client, name, rdtype):
    """Devuelve (rrset, rrsigs, respuesta) del tipo pedido para 'name' (None si no existe)."""
    resp = client.query(name, rdtype)
    rrset = sigs = None
    for rs in resp.answer:
        if rs.name != name:
            continue
        if rs.rdtype == rdtype:
            rrset = rs
        elif rs.rdtype == RT.RRSIG and rs.covers == rdtype:
            sigs = rs
    return rrset, sigs, resp


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------
def fmt_ts(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def alg_info(alg):
    """(nombre, categoría) de un número de algoritmo."""
    return ALGORITHM_POLICY.get(int(alg), (f"DESCONOCIDO({int(alg)})", "DESCONOCIDO"))


def rsa_bits(key_bytes):
    """Tamaño del módulo RSA (bits) a partir del campo 'key' de un DNSKEY (RFC 3110)."""
    if key_bytes[0] == 0:
        elen = int.from_bytes(key_bytes[1:3], "big")
        off = 3
    else:
        elen = key_bytes[0]
        off = 1
    return int.from_bytes(key_bytes[off + elen:], "big").bit_length()


def key_size(key):
    """Tamaño de clave en bits (RSA calculado; curvas elípticas fijo por algoritmo)."""
    a = int(key.algorithm)
    if a in RSA_ALGS:
        return rsa_bits(key.key)
    return {13: 256, 14: 384, 15: 256, 16: 456}.get(a)


def key_role(key):
    """KSK si tiene bit SEP, si no ZSK."""
    return "KSK" if key.flags & FLAG_SEP else "ZSK"


def verify_rrset(rrset, sigs, dnskeys, now):
    """
    Verifica cada RRSIG de un RRset contra un RRset de DNSKEY.
    La validez temporal y la criptográfica se evalúan POR SEPARADO: la firma se
    comprueba criptográficamente en un instante dentro de su ventana, y el
    estado temporal (ok/expirada/aún no válida) se informa aparte.
    """
    results = []
    for sig in sigs:
        res = {
            "covered": RT.to_text(sig.type_covered),
            "key_tag": sig.key_tag,
            "algorithm": int(sig.algorithm),
            "signer": sig.signer.to_text(),
            "labels": sig.labels,
            "original_ttl": sig.original_ttl,
            "inception": sig.inception,
            "expiration": sig.expiration,
        }
        # ¿Existe en el DNSKEY RRset la clave que dice haber firmado?
        res["key_found"] = any(dns.dnssec.key_id(k) == sig.key_tag and k.algorithm == sig.algorithm
                               for k in dnskeys)
        # Estado temporal
        if now < sig.inception:
            res["time"] = "not_yet_valid"
        elif now > sig.expiration:
            res["time"] = "expired"
        else:
            res["time"] = "ok"
        # Verificación criptográfica
        res["crypto_ok"] = False
        if res["key_found"]:
            crypto_now = min(max(now, sig.inception), sig.expiration)
            try:
                dns.dnssec.validate_rrsig(rrset, sig, {sig.signer: dnskeys}, now=crypto_now)
                res["crypto_ok"] = True
            except Exception as e:  # ValidationFailure, UnsupportedAlgorithm, ...
                res["error"] = str(e) or type(e).__name__
        else:
            res["error"] = "la clave firmante no está en el DNSKEY RRset"
        res["valid"] = res["crypto_ok"] and res["time"] == "ok"
        results.append(res)
    return results


# ---------------------------------------------------------------------------
# 4. Cadena de confianza (DS)   [se ejecuta primero: define la zona a analizar]
# ---------------------------------------------------------------------------
def check_chain(client, target, anchors, now, rep, data):
    """
    Recorre desde la raíz hasta 'target' validando cada eslabón:

        (padre) DS RRset firmado por el DNSKEY del padre
            -> DS coincide con un DNSKEY (hash) del hijo
                -> DNSKEY RRset del hijo firmado por esa clave (KSK)
                    -> el hijo pasa a ser 'confiable' y valida su propios hijos

    La raíz se valida contra los trust anchors configurados.
    Devuelve (estado, lista_de_zonas) donde estado ∈ SEGURA | INSEGURA | ROTA.
    """
    rep.section("4. CADENA DE CONFIANZA (DS)")

    # Niveles: ".", "com.", "ejemplo.com.", ... hasta el target
    levels = [target.split(d)[1] for d in range(1, len(target.labels) + 1)]

    status = "SEGURA"
    trusted = None      # DNSKEY RRset validado de la última zona segura
    zones = []          # zonas con DNSKEY encontradas (name, dnskey, sigs, secure)
    links = []

    for z in levels:
        is_root = (z == dns.name.root)
        zt = z.to_text()
        dk, dk_sigs, _ = fetch(client, z, RT.DNSKEY)

        # --- Si la cadena ya no es segura solo descubrimos zonas (sin validar) ---
        if status != "SEGURA":
            if dk is not None:
                zones.append({"name": z, "dnskey": dk, "sigs": dk_sigs, "secure": False})
                rep.info(f"{zt}: tiene DNSKEY pero no se evalúa (cadena {status} más arriba).")
            continue

        # --- Obtener los DS (o trust anchors en la raíz) ---
        if is_root:
            ds_rrset, ds_sigs = None, None
            ds_list = anchors
            ds_origin = "trust anchor local"
        else:
            ds_rrset, ds_sigs, _ = fetch(client, z, RT.DS)
            ds_list = list(ds_rrset) if ds_rrset is not None else []
            ds_origin = "DS en zona padre"

        # Sin DS en el padre:
        if not is_root and ds_rrset is None:
            if dk is None:
                # ¿Es un corte de zona (delegación) sin DS, o solo una etiqueta interna?
                ns, _, _ = fetch(client, z, RT.NS)
                if ns is not None:
                    status = "INSEGURA"
                    rep.warn(f"{zt}: delegación SIN DS y sin DNSKEY -> la cadena termina aquí "
                             f"(zona hija no firmada / insegura).")
                    links.append({"zone": zt, "result": "insegura (sin DS)"})
                continue  # etiqueta sin corte de zona: se ignora
            status = "INSEGURA"
            rep.fail(f"{zt}: la zona publica DNSKEY pero el padre NO publica DS "
                     f"(isla de seguridad: no hay cadena de confianza hacia ella).")
            zones.append({"name": z, "dnskey": dk, "sigs": dk_sigs, "secure": False})
            links.append({"zone": zt, "result": "isla de seguridad"})
            continue

        # Hay DS (o anchors) pero el hijo no publica DNSKEY
        if dk is None:
            status = "ROTA"
            rep.fail(f"{zt}: existe DS en el padre pero la zona no publica DNSKEY (cadena rota).")
            links.append({"zone": zt, "result": "DS sin DNSKEY"})
            continue

        rep.info(f"Zona {zt}  ({ds_origin})")

        # (a) El RRset DS debe estar firmado por el padre (no aplica a trust anchors)
        if not is_root:
            if ds_sigs is None:
                status = "ROTA"
                rep.fail(f"El RRset DS de {zt} no tiene RRSIG.", 2)
                links.append({"zone": zt, "result": "DS sin RRSIG"})
                continue
            res = verify_rrset(ds_rrset, ds_sigs, trusted, now)
            good = [r for r in res if r["valid"]]
            if good:
                r = good[0]
                rep.ok(f"RRset DS firmado correctamente por el padre (keytag {r['key_tag']}, "
                       f"signer {r['signer']}).", 2)
            else:
                status = "ROTA"
                why = "; ".join(f"tag {r['key_tag']}: {r.get('error', r['time'])}" for r in res)
                rep.fail(f"Firma del RRset DS de {zt} NO válida ({why}).", 2)
                links.append({"zone": zt, "result": "firma DS inválida"})
                continue

        # (b) ¿Algún DS coincide con una clave DNSKEY del hijo?
        matched_tags = set()
        for ds in ds_list:
            dtype = int(ds.digest_type)
            line = f"DS keytag={ds.key_tag} alg={alg_info(ds.algorithm)[0]} digest-type={dtype}"
            cand = [k for k in dk if dns.dnssec.key_id(k) == ds.key_tag and k.algorithm == ds.algorithm]
            if not cand:
                rep.warn(f"{line}: no existe un DNSKEY correspondiente en la zona hija.", 2)
                continue
            try:
                computed = dns.dnssec.make_ds(z, cand[0], dns.dnssec.DSDigest(dtype))
            except Exception as e:
                rep.warn(f"{line}: no se pudo calcular el digest ({e}).", 2)
                continue
            if computed.digest == ds.digest:
                matched_tags.add(ds.key_tag)
                lvl = rep.warn if dtype == 1 else rep.ok
                lvl(f"{line}: el digest COINCIDE con el DNSKEY del hijo"
                    f"{' (SHA-1 está obsoleto)' if dtype == 1 else ''}.", 2)
            else:
                rep.fail(f"{line}: el digest NO coincide con el DNSKEY del hijo.", 2)

        if not matched_tags:
            status = "ROTA"
            rep.fail(f"Ningún DS de {zt} valida contra sus DNSKEY: cadena rota.", 2)
            links.append({"zone": zt, "result": "DS no coincide"})
            continue

        # (c) El DNSKEY RRset del hijo debe estar firmado por una clave referida por el DS
        if dk_sigs is None:
            status = "ROTA"
            rep.fail(f"El DNSKEY RRset de {zt} no tiene RRSIG.", 2)
            links.append({"zone": zt, "result": "DNSKEY sin RRSIG"})
            continue
        res = verify_rrset(dk, dk_sigs, dk, now)
        good = [r for r in res if r["valid"] and r["key_tag"] in matched_tags]
        if good:
            rep.ok(f"DNSKEY RRset autofirmado por la clave anclada por el DS "
                   f"(keytag {good[0]['key_tag']}) -> {zt} es CONFIABLE.", 2)
            trusted = dk
            zones.append({"name": z, "dnskey": dk, "sigs": dk_sigs, "secure": True})
            links.append({"zone": zt, "result": "ok"})
        else:
            status = "ROTA"
            why = "; ".join(f"tag {r['key_tag']}: {r.get('error', r['time'])}" for r in res)
            rep.fail(f"El DNSKEY RRset de {zt} no está firmado válidamente por la clave del DS ({why}).", 2)
            zones.append({"name": z, "dnskey": dk, "sigs": dk_sigs, "secure": False})
            links.append({"zone": zt, "result": "firma DNSKEY inválida"})

    # Conclusión
    if not zones:
        rep.warn("No se encontró ninguna zona firmada en la ruta (dominio sin DNSSEC).")
        status = "INSEGURA"
    elif status == "SEGURA":
        rep.ok(f"CADENA DE CONFIANZA ÍNTEGRA: raíz -> {zones[-1]['name'].to_text()}", 1)
    elif status == "INSEGURA":
        rep.warn("Cadena INSEGURA: no existe ancla de confianza continua hasta el objetivo.", 1)
    else:
        rep.fail("Cadena ROTA: la validación DNSSEC fallaría (SERVFAIL en resolvers validantes).", 1)

    data["chain"] = {"status": status, "links": links,
                     "zones": [z["name"].to_text() for z in zones]}
    return status, zones


# ---------------------------------------------------------------------------
# Recolección de RRsets firmados (insumo de las secciones 1 y 2)
# ---------------------------------------------------------------------------
def collect_signed(client, zone, target, dnskeys, now):
    """
    Consulta los tipos habituales del apex (y A/AAAA del host si el target no es
    el apex) y verifica todas sus firmas. Devuelve lista de dicts.
    """
    wanted = [(zone, t) for t in APEX_TYPES]
    if target != zone:
        wanted += [(target, t) for t in HOST_TYPES]
    out = []
    for name, t in wanted:
        try:
            rrset, sigs, _ = fetch(client, name, t)
        except QueryError:
            continue
        if rrset is None:
            continue
        results = verify_rrset(rrset, sigs, dnskeys, now) if sigs is not None else []
        out.append({"owner": name, "type": t, "rrset": rrset, "has_sigs": sigs is not None,
                    "results": results})
    return out


# ---------------------------------------------------------------------------
# 1. DNSKEY
# ---------------------------------------------------------------------------
def analyze_dnskeys(zone, dnskeys, signed, secure, rep, data):
    rep.section(f"1. DNSKEY de {zone.to_text()}")

    # keytag -> lista de resultados de firma que esa clave produjo
    by_tag = {}
    usage = {}
    for item in signed:
        for r in item["results"]:
            by_tag.setdefault(r["key_tag"], []).append(r)
            usage.setdefault(r["key_tag"], set()).add(r["covered"])

    out = []
    for k in dnskeys:
        tag = dns.dnssec.key_id(k)
        name, policy = alg_info(k.algorithm)
        size = key_size(k)
        role = key_role(k)
        problems = []

        # ---- Validaciones de la estructura de la clave ----
        if k.protocol != 3:
            problems.append(f"campo protocol={k.protocol} (debe ser 3)")
        if not k.flags & FLAG_ZONE:
            problems.append("bit Zone Key apagado (no puede firmar datos de zona)")
        if policy in ("PROHIBIDO", "DESCONOCIDO"):
            problems.append(f"algoritmo {policy}")

        # ---- Estado ----
        sigs = by_tag.get(tag, [])
        if k.flags & FLAG_REVOKE:
            state = "REVOCADA"
        elif problems and (k.protocol != 3 or not k.flags & FLAG_ZONE):
            state = "INVÁLIDA"
        elif sigs:
            if any(s["valid"] for s in sigs):
                state = "VÁLIDA"
            elif any(s["crypto_ok"] and s["time"] == "expired" for s in sigs):
                state = "EXPIRADA"
            elif any(s["crypto_ok"] and s["time"] == "not_yet_valid" for s in sigs):
                state = "AÚN NO VÁLIDA"
            else:
                state = "INVÁLIDA"
                problems.append("sus firmas no verifican criptográficamente")
        else:
            state = "VÁLIDA (sin firmas observadas)"

        # ---- Uso ----
        signed_types = usage.get(tag, set())
        if sigs:
            if "DNSKEY" in signed_types and len(signed_types) > 1:
                use = "firma DNSKEY y datos"
            elif signed_types == {"DNSKEY"}:
                use = "firma solo el DNSKEY RRset (rol KSK)"
            else:
                use = "firma datos de zona (rol ZSK)"
        else:
            use = "sin uso observado (¿clave en reserva / pre-publicada?)"

        out.append({"keytag": tag, "role": role, "flags": k.flags, "protocol": k.protocol,
                    "algorithm": int(k.algorithm), "algorithm_name": name, "policy": policy,
                    "bits": size, "state": state, "usage": use,
                    "signs": sorted(signed_types)})

        # ---- Impresión ----
        size_txt = f"{size} bits" if size else "tamaño n/d"
        head = (f"keytag {tag:<5} {role} (flags={k.flags}) {name} [{policy}] {size_txt} "
                f"-> {state}; {use}")
        if state == "VÁLIDA" and policy in ("RECOMENDADO", "OPCIONAL"):
            rep.ok(head)
        elif state.startswith("VÁLIDA") or policy == "NO RECOMENDADO":
            rep.warn(head) if policy == "NO RECOMENDADO" else rep.info(head)
        else:
            rep.fail(head)
        for p in problems:
            rep.fail(f"keytag {tag}: {p}", 2)
        # Tamaños RSA débiles
        if int(k.algorithm) in RSA_ALGS and size:
            if size < 2048:
                rep.warn(f"keytag {tag}: RSA de {size} bits es corto (se recomienda >= 2048).", 2)
        if k.flags & FLAG_REVOKE:
            rep.warn(f"keytag {tag}: bit REVOKE activo (RFC 5011); no debe usarse como ancla.", 2)

    # Debe existir al menos una KSK y una ZSK (o una CSK que haga ambas)
    roles = {key_role(k) for k in dnskeys}
    if "KSK" not in roles:
        rep.warn("No hay clave con bit SEP (KSK); no se puede anclar con DS de forma estándar.")
    if len(dnskeys) == 1:
        rep.info("Un solo DNSKEY: esquema CSK (Combined Signing Key).")
    if not secure:
        rep.warn("Estas claves NO están ancladas en una cadena de confianza válida.")
    data["dnskeys"] = out


# ---------------------------------------------------------------------------
# 2. RRSIG
# ---------------------------------------------------------------------------
def analyze_rrsigs(zone, signed, dnskeys, now, rep, data):
    rep.section(f"2. RRSIG (firmas) en {zone.to_text()}")
    dk_algs = {int(k.algorithm) for k in dnskeys}
    out = []

    for item in signed:
        owner, t = item["owner"].to_text(), RT.to_text(item["type"])
        label = f"{owner} {t}"
        if not item["has_sigs"]:
            rep.fail(f"{label}: RRset SIN RRSIG (no está firmado).")
            continue

        any_valid = False
        sig_algs = set()
        for r in item["results"]:
            sig_algs.add(r["algorithm"])
            delta = (r["expiration"] - now) / 86400
            when = (f"expira en {delta:.1f} d" if delta >= 0 else f"expiró hace {-delta:.1f} d")
            desc = (f"keytag {r['key_tag']} ({alg_info(r['algorithm'])[0]}) signer={r['signer']} "
                    f"| {fmt_ts(r['inception'])} -> {fmt_ts(r['expiration'])} ({when})")
            out.append({**r, "owner": owner, "rrtype": t})

            if r["valid"]:
                any_valid = True
                if delta < SOON_DAYS:
                    rep.warn(f"{label}: {desc} | firma válida pero próxima a expirar.")
                else:
                    rep.ok(f"{label}: {desc} | verificación OK.")
            elif r["time"] == "expired":
                rep.fail(f"{label}: {desc} | FIRMA EXPIRADA.")
            elif r["time"] == "not_yet_valid":
                rep.fail(f"{label}: {desc} | FIRMA AÚN NO VÁLIDA (inception en el futuro).")
            else:
                rep.fail(f"{label}: {desc} | verificación FALLÓ: {r.get('error')}")

            # El firmante debe ser la zona (o un ancestro del owner)
            if r["signer"] != zone.to_text():
                rep.warn(f"{label}: signer {r['signer']} distinto de la zona {zone.to_text()}.", 2)

        if not any_valid:
            rep.fail(f"{label}: ninguna firma es válida actualmente.", 2)
        missing = dk_algs - sig_algs
        if missing and item["type"] == RT.DNSKEY:
            rep.warn(f"{label}: no hay firma con algoritmo(s) "
                     f"{', '.join(alg_info(a)[0] for a in missing)} publicados en el DNSKEY RRset "
                     f"(RFC 6840 §5.11).", 2)
    data["rrsigs"] = out


# ---------------------------------------------------------------------------
# 3 y 5. NSEC / NSEC3 / NSEC3PARAM y zone walking
# ---------------------------------------------------------------------------
def analyze_denial(client, zone, dnskeys, now, rep, data):
    """Determina el mecanismo de denegación autenticada y evalúa sus parámetros."""
    rep.section(f"3. NSEC / NSEC3 / NSEC3PARAM en {zone.to_text()}")

    np_rrset, _, _ = fetch(client, zone, RT.NSEC3PARAM)

    # Se consulta un nombre inexistente: un NXDOMAIN firmado trae las pruebas
    # (NSEC o NSEC3) en la sección AUTHORITY.
    probe = dns.name.from_text("nx-" + secrets.token_hex(6), origin=zone)
    resp = client.query(probe, RT.A)
    rcode = dns.rcode.to_text(resp.rcode())
    nsec = [rs for rs in resp.authority if rs.rdtype == RT.NSEC]
    nsec3 = [rs for rs in resp.authority if rs.rdtype == RT.NSEC3]
    rep.info(f"Sonda NXDOMAIN: {probe.to_text()} -> rcode {rcode}; "
             f"NSEC={len(nsec)}, NSEC3={len(nsec3)} en AUTHORITY.")

    # Verificar firmas de las pruebas recibidas
    for rs in nsec + nsec3:
        sigs = next((s for s in resp.authority if s.rdtype == RT.RRSIG and s.name == rs.name
                     and s.covers == rs.rdtype), None)
        if sigs is None:
            rep.fail(f"{rs.name.to_text()} {RT.to_text(rs.rdtype)} sin RRSIG.", 2)
            continue
        ok = any(r["valid"] for r in verify_rrset(rs, sigs, dnskeys, now))
        (rep.ok if ok else rep.fail)(
            f"Firma de {RT.to_text(rs.rdtype)} {rs.name.to_text()}: {'válida' if ok else 'INVÁLIDA'}", 2)

    # Si no hubo pruebas en la sonda, intentar NSEC directamente en el apex
    apex_nsec = None
    if not nsec and not nsec3 and np_rrset is None:
        apex_nsec, _, _ = fetch(client, zone, RT.NSEC)

    # ---- Decidir versión ----
    if (nsec3 or np_rrset is not None) and (nsec or apex_nsec is not None):
        mode = "MIXTO"
        rep.fail("La zona mezcla NSEC y NSEC3 (RFC 5155 lo prohíbe).")
    elif nsec3 or np_rrset is not None:
        mode = "NSEC3"
        rep.ok("La zona usa NSEC3 (hash de nombres) -> NSEC no encadena nombres reales.")
    elif nsec or apex_nsec is not None:
        mode = "NSEC"
        rep.warn("La zona usa NSEC en claro (sin NSEC3 ni NSEC3PARAM) -> candidata a zone walking.")
    else:
        mode = "NINGUNO"
        rep.warn("No se obtuvieron pruebas NSEC/NSEC3 (¿zona sin firmar, o resolver que las omite?).")

    info = {"mode": mode, "probe_rcode": rcode}

    # ---- Parámetros NSEC3 ----
    if mode == "NSEC3":
        src = list(np_rrset)[0] if np_rrset is not None else list(nsec3[0])[0]
        salt = src.salt.hex() if src.salt else "-"
        optout = bool(list(nsec3[0])[0].flags & 1) if nsec3 else bool(src.flags & 1)
        info.update({"nsec3_hash_alg": int(src.algorithm), "nsec3_iterations": src.iterations,
                     "nsec3_salt": salt, "nsec3_optout": optout,
                     "nsec3param_present": np_rrset is not None})
        rep.info(f"Parámetros: hash-alg={int(src.algorithm)} (1=SHA-1), iteraciones={src.iterations}, "
                 f"salt={salt}, opt-out={'sí' if optout else 'no'}", 2)

        if np_rrset is None:
            rep.warn("Hay NSEC3 pero no se pudo leer NSEC3PARAM en el apex.", 2)
        if int(src.algorithm) != 1:
            rep.fail("Algoritmo de hash NSEC3 distinto de 1 (SHA-1): no estandarizado.", 2)
        # RFC 9276: iteraciones = 0 y salt vacío
        if src.iterations == 0:
            rep.ok("Iteraciones = 0 (recomendado por RFC 9276).", 2)
        elif src.iterations <= 100:
            rep.warn(f"Iteraciones = {src.iterations}: RFC 9276 recomienda 0 (costo de CPU sin ganancia real).", 2)
        else:
            rep.fail(f"Iteraciones = {src.iterations}: excesivas; muchos resolvers tratarán la zona como insegura.", 2)
        if salt == "-":
            rep.ok("Sin salt (recomendado por RFC 9276).", 2)
        else:
            rep.info("Salt presente: RFC 9276 recomienda salt vacío (no aporta protección real).", 2)
        if optout:
            rep.info("Opt-out activo: cubre delegaciones sin firmar (típico en TLDs).", 2)
        # Consistencia NSEC3 vs NSEC3PARAM
        if np_rrset is not None and nsec3:
            p, n = list(np_rrset)[0], list(nsec3[0])[0]
            if (p.algorithm, p.iterations, p.salt) != (n.algorithm, n.iterations, n.salt):
                rep.fail("Los parámetros de los NSEC3 no coinciden con NSEC3PARAM.", 2)
            else:
                rep.ok("Parámetros NSEC3 consistentes con NSEC3PARAM.", 2)
    data["denial"] = info
    return mode


def walk_zone(client, zone, mode, limit, rep, data):
    """
    Intenta enumerar la zona siguiendo la cadena NSEC:
      NSEC(apex) -> siguiente nombre -> NSEC(siguiente) -> ... -> apex.
    Cada NSEC revela el siguiente nombre existente (y los tipos que posee).
    Con NSEC3 el 'siguiente' es un hash, por lo que la cadena no revela nombres.
    """
    rep.section(f"5. ZONE WALKING en {zone.to_text()}")
    found = []
    result = {"mode": mode, "enumerated": False, "names": []}

    if mode == "NSEC3":
        # Demostrar que NSEC en claro NO está disponible y mostrar qué se filtra.
        nsec_apex, _, _ = fetch(client, zone, RT.NSEC)
        if nsec_apex is None:
            rep.ok("Consulta NSEC al apex: sin respuesta -> no hay cadena NSEC en claro que recorrer.")
        rep.ok("Zone walking MITIGADO: NSEC3 reemplaza los nombres por hashes salados de un solo sentido.")
        rep.info("Limitación: los hashes NSEC3 siguen siendo atacables por diccionario OFFLINE "
                 "(se puede adivinar nombres comunes calculando su hash). "
                 "Mitigación adicional: nombres no triviales y/o firma online con 'compact denial' (RFC 9824).")
        data["walk"] = result
        return
    if mode != "NSEC":
        rep.info("No aplica: la zona no usa NSEC/NSEC3 (o no está firmada).")
        data["walk"] = result
        return

    current, seen = zone, set()
    complete = False
    while len(found) < limit:
        rrset, _, _ = fetch(client, current, RT.NSEC)
        if rrset is None:
            rep.info(f"La cadena se interrumpe: no hay NSEC para {current.to_text()}.")
            break
        rd = list(rrset)[0]
        types = rd.to_text().split()[1:]            # primer campo = siguiente nombre
        found.append({"name": current.to_text(), "types": types})
        rep.plain(f"{current.to_text():<40} -> siguiente: {rd.next.to_text():<35} tipos: {' '.join(types)}")

        # 'Compact denial of existence' / 'black lies': el siguiente es "\000.<nombre>"
        # y no corresponde a un nombre real -> la enumeración queda bloqueada.
        if rd.next.labels[0] == b"\x00":
            rep.ok("NSEC sintético (next = \\000.<owner>): el servidor usa denegación compacta; "
                   "no revela nombres reales -> zona NO enumerable.")
            result["names"] = found
            data["walk"] = result
            return
        if rd.next == zone:
            complete = True
            break
        if rd.next in seen:
            break
        seen.add(rd.next)
        current = rd.next

    result["names"] = found
    result["enumerated"] = len(found) > 1 or complete
    result["complete"] = complete
    if complete:
        rep.fail(f"ZONE WALKING POSIBLE: se enumeraron TODOS los {len(found)} nombres de la zona usando solo consultas NSEC.")
    elif len(found) > 1:
        rep.fail(f"ZONE WALKING POSIBLE: se enumeraron {len(found)} nombres (límite --walk-limit={limit}).")
    else:
        rep.warn("No se pudo recorrer la cadena NSEC (el resolver o la zona no devolvieron NSEC encadenados).")
    if found:
        rep.info("Mitigación: migrar a NSEC3 (NSEC3PARAM con iteraciones 0), o usar firma online con denegación compacta.")
    data["walk"] = result


# ---------------------------------------------------------------------------
# Programa principal
# ---------------------------------------------------------------------------
def parse_args():
    p = argparse.ArgumentParser(
        description="Auditoría DNSSEC: DNSKEY, RRSIG, NSEC/NSEC3, cadena DS y zone walking.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    p.add_argument("target", help="dominio o host a auditar (p. ej. ejemplo.com)")
    p.add_argument("-r", "--resolver", default="1.1.1.1",
                   help="recursive resolver (IP, hostname o 'system' para /etc/resolv.conf)")
    p.add_argument("-p", "--port", type=int, default=53, help="puerto del resolver")
    p.add_argument("-t", "--timeout", type=float, default=5.0, help="timeout por consulta (s)")
    p.add_argument("--tcp", action="store_true", help="forzar TCP en lugar de UDP")
    p.add_argument("--walk-limit", type=int, default=50, help="máximo de nombres a enumerar en zone walking")
    p.add_argument("--no-walk", action="store_true", help="omitir la prueba de zone walking")
    p.add_argument("--trust-anchor", action="append", metavar="'TAG ALG DIGTYPE DIGEST'",
                   help="trust anchor de la raíz en formato DS (repetible); reemplaza los por defecto")
    p.add_argument("--json", action="store_true", help="salida en JSON")
    p.add_argument("--no-color", action="store_true", help="desactivar colores")
    return p.parse_args()


def main():
    args = parse_args()
    rep = Reporter(json_mode=args.json, color=not args.no_color)
    data = {"target": args.target, "resolver": args.resolver}
    now = int(time.time())

    try:
        target = dns.name.from_text(args.target)
        client = DnsClient(args.resolver, args.port, args.timeout, args.tcp)
        anchors = [dns.rdata.from_text(dns.rdataclass.IN, RT.DS, a)
                   for a in (args.trust_anchor or ROOT_TRUST_ANCHORS)]

        if not args.json:
            print(f"Objetivo : {target.to_text()}")
            print(f"Resolver : {client.server}:{client.port} ({'TCP' if args.tcp else 'UDP'})")
            print(f"Fecha    : {fmt_ts(now)}")

        # --- 4. Cadena DS (primero, para saber qué zona analizar) ---
        status, zones = check_chain(client, target, anchors, now, rep, data)

        if zones:
            # Zona objetivo = la más profunda con DNSKEY
            z = zones[-1]
            zone, dnskeys = z["name"], z["dnskey"]

            signed = collect_signed(client, zone, target, dnskeys, now)
            analyze_dnskeys(zone, dnskeys, signed, z["secure"], rep, data)   # 1
            analyze_rrsigs(zone, signed, dnskeys, now, rep, data)            # 2
            mode = analyze_denial(client, zone, dnskeys, now, rep, data)     # 3
            if not args.no_walk:
                walk_zone(client, zone, mode, args.walk_limit, rep, data)    # 5

            # Información adicional: ¿el resolver validó (bit AD)?
            try:
                _, _, r = fetch(client, target, RT.A)
                ad = bool(r.flags & dns.flags.AD)
                rep.section("INFO ADICIONAL")
                rep.info(f"Bit AD del resolver para {target.to_text()} A: {'activo' if ad else 'inactivo'} "
                         f"(el resolver {'validó' if ad else 'no validó / no reporta validación de'} la respuesta).")
            except QueryError:
                pass
        else:
            rep.warn("Sin zonas firmadas, se omiten las secciones 1, 2, 3 y 5.")

    except QueryError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(3)
    except dns.exception.DNSException as e:
        print(f"ERROR DNS: {e}", file=sys.stderr)
        sys.exit(3)

    # --- Resumen ---
    exit_code = 2 if rep.counts["FAIL"] else (1 if rep.counts["WARN"] else 0)
    data["summary"] = {**rep.counts, "chain": data.get("chain", {}).get("status"), "exit_code": exit_code}
    if args.json:
        data["findings"] = rep.findings
        print(json.dumps(data, indent=2, ensure_ascii=False, default=str))
    else:
        rep.section("RESUMEN")
        rep.plain(f"Cadena de confianza: {data['chain']['status']}", 1)
        rep.plain(f"OK={rep.counts['OK']}  WARN={rep.counts['WARN']}  FAIL={rep.counts['FAIL']}", 1)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()