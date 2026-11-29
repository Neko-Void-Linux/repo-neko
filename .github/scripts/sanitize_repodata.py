#!/usr/bin/env python3
"""
sanitize_repodata.py - Blindaje contra corrupción de stage.plist y saneamiento de repodata en XBPS

Modos:
  --pre    : Ejecutado tras sembrar/descargar el repodata base. Si stage.plist existe de una corrida
             previa rota, promueve los paquetes a index.plist, purga shlibs de sistema no permitidas
             en paquetes de aplicación, y elimina stage.plist.
  --post   : Ejecutado tras xbps-rindex -a y antes de firmar. Si xbps-rindex desvió paquetes a
             stage.plist por Inconsistent shlibs, los promueve a index.plist, purga shlibs espurias
             y elimina stage.plist para que xbps-rindex --sign firme un índice 100% íntegro.
  --verify       : Ejecutado en Control de Calidad Final. Verifica que stage.plist NO exista en el repodata
                   y que los paquetes .xbps locales estén registrados en index.plist con la versión correcta.
  --write-pubkey : Genera <md5_fingerprint>.plist en formato XML/PEM válido de XBPS desde una clave pública PEM.
"""

import argparse
import base64
import hashlib
import io
import os
import pathlib
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tarfile
from typing import Dict, Optional, Set, Tuple

FORBIDDEN_BASE_SHLIBS: Set[str] = {
    "libc.so.6",
    "ld-linux-x86-64.so.2",
    "ld-linux.so.2",
    "ld-linux-aarch64.so.1",
    "ld-linux-armhf.so.3",
    "ld-musl-x86_64.so.1",
    "ld-musl-aarch64.so.1",
    "ld-musl-armhf.so.1",
    "ld-musl-i386.so.1",
    "libdl.so.2",
    "libm.so.6",
    "libpthread.so.0",
    "libresolv.so.2",
    "librt.so.1",
    "libutil.so.1",
    "libnsl.so.1",
    "libanl.so.1",
    "libBrokenLocale.so.1",
    "libthread_db.so.1",
    "libmvec.so.1",
    "libc_malloc_debug.so.0",
    "libgcc_s.so.1",
    "libstdc++.so.6",
}

SYSTEM_CORE_PACKAGES: Set[str] = {
    "glibc",
    "glibc-32bit",
    "musl",
    "gcc-libs",
    "gcc-libs-32bit",
    "libgcc",
}


def read_repodata_members(repodata_path: pathlib.Path) -> Dict[str, bytes]:
    members = {}
    with tarfile.open(repodata_path, "r:*") as t:
        for m in t.getmembers():
            f = t.extractfile(m)
            if f:
                members[m.name] = f.read()
    return members


def write_repodata_members(repodata_path: pathlib.Path, members: Dict[str, bytes]) -> None:
    if "index-meta.plist" not in members:
        members["index-meta.plist"] = plistlib.dumps({"type": 0})

    # Intenta zstd primero; si el entorno no soporta zstd en tarfile, usa gzip (totalmente compatible con xbps)
    write_modes = ["w:zst", "w:gz"]
    last_err: Optional[Exception] = None

    for mode in write_modes:
        try:
            with tarfile.open(repodata_path, mode) as t:
                for name, data in members.items():
                    ti = tarfile.TarInfo(name)
                    ti.size = len(data)
                    t.addfile(ti, io.BytesIO(data))
            return
        except (ValueError, tarfile.CompressionError) as e:
            last_err = e
            continue

    if last_err:
        raise last_err


def load_plist_safe(raw_bytes: bytes) -> dict:
    if not raw_bytes or not raw_bytes.strip():
        return {}
    try:
        data = plistlib.loads(raw_bytes)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def sanitize_pkg_entry(pkgname: str, entry: dict) -> bool:
    if pkgname in SYSTEM_CORE_PACKAGES:
        return False

    modified = False
    prov = entry.get("shlib-provides")
    if isinstance(prov, list):
        cleaned = [
            s for s in prov
            if s not in FORBIDDEN_BASE_SHLIBS
            and not s.startswith("libnss_")
            and not s.startswith("ld-linux")
            and not s.startswith("ld-musl")
        ]
        if len(cleaned) != len(prov):
            modified = True
            if cleaned:
                entry["shlib-provides"] = cleaned
            else:
                del entry["shlib-provides"]
    return modified


def process_repodata(binpkgs_dir: pathlib.Path, arch: str, mode: str) -> bool:
    repodata_file = binpkgs_dir / f"{arch}-repodata"
    if not repodata_file.is_file():
        print(f"[{mode.upper()}] Repodata {repodata_file.name} no encontrado en {binpkgs_dir}. Omitiendo.")
        return False

    members = read_repodata_members(repodata_file)
    if "index.plist" not in members:
        print(f"[{mode.upper()}] Archivo index.plist no encontrado dentro de {repodata_file.name}.")
        return False

    index_data = load_plist_safe(members["index.plist"])
    stage_data = load_plist_safe(members.get("stage.plist", b""))

    modified = False
    promoted_count = 0

    # 1. Promover paquetes atrapados en stage.plist hacia index.plist
    if stage_data:
        print(f"[{mode.upper()}] ¡Se detectaron {len(stage_data)} paquetes en stage.plist! Promoviendo a index.plist...")
        for pkg, entry in stage_data.items():
            pkgver = entry.get("pkgver", pkg)
            sanitize_pkg_entry(pkg, entry)
            index_data[pkg] = entry
            promoted_count += 1
            print(f"  -> Promovido a index.plist: {pkg} ({pkgver})")
        modified = True

    # 2. Purgar shlib-provides del sistema en paquetes de aplicación
    purged_pkgs = []
    for pkg, entry in index_data.items():
        if sanitize_pkg_entry(pkg, entry):
            purged_pkgs.append(pkg)
            modified = True

    if purged_pkgs:
        print(f"[{mode.upper()}] Shlibs del sistema purgadas en {len(purged_pkgs)} paquetes: {', '.join(purged_pkgs)}")

    if "index-meta.plist" not in members:
        modified = True

    if modified or "stage.plist" in members:
        meta_bytes = members.get("index-meta.plist") or plistlib.dumps({"type": 0})
        new_members = {
            "index.plist": plistlib.dumps(index_data),
            "index-meta.plist": meta_bytes,
        }

        write_repodata_members(repodata_file, new_members)
        print(f"[{mode.upper()}] ✅ Repodata saneado con éxito: {len(index_data)} paquetes en index.plist, 0 en stage.plist.")

        marker = pathlib.Path("/tmp/.repodata-repaired")
        try:
            marker.touch()
        except Exception:
            pass

        github_output = os.environ.get("GITHUB_OUTPUT")
        if github_output and os.path.exists(github_output):
            try:
                with open(github_output, "a") as gh_out:
                    gh_out.write("repodata_repaired=true\n")
            except Exception:
                pass

        return True
    else:
        print(f"[{mode.upper()}] Repodata limpio: 0 en stage.plist, {len(index_data)} paquetes consistentes en index.plist.")
        return False


def verify_repodata(binpkgs_dir: pathlib.Path, arch: str) -> bool:
    repodata_file = binpkgs_dir / f"{arch}-repodata"
    if not repodata_file.is_file():
        print(f"[CONTROL DE CALIDAD] ❌ No existe el archivo de índice {repodata_file}")
        return False

    members = read_repodata_members(repodata_file)

    # 1. Verificar ausencia de paquetes atrapados en stage.plist
    if "stage.plist" in members:
        stage_data = load_plist_safe(members["stage.plist"])
        if stage_data:
            print(f"[CONTROL DE CALIDAD] ❌ ERROR CRÍTICO: stage.plist contiene {len(stage_data)} paquetes no publicados en index.plist:")
            for pkg, entry in stage_data.items():
                print(f"   - {pkg}: {entry.get('pkgver', 'desconocido')}")
            return False

    # 2. Verificar existencia de index.plist
    if "index.plist" not in members:
        print("[CONTROL DE CALIDAD] ❌ ERROR: index.plist no está presente en el repodata.")
        return False

    index_data = load_plist_safe(members["index.plist"])
    print(f"[CONTROL DE CALIDAD] Total de paquetes registrados en index.plist: {len(index_data)}")

    # 3. Mapear binarios locales en el directorio
    local_files = list(binpkgs_dir.glob(f"*.{arch}.xbps"))
    print(f"[CONTROL DE CALIDAD] Total de archivos .{arch}.xbps en el directorio: {len(local_files)}")

    pkg_to_local = {}
    for f in local_files:
        m = re.match(rf"^(.+)-([^-]+_[0-9]+)\.{re.escape(arch)}\.xbps$", f.name)
        if m:
            pname, pver = m.group(1), m.group(2)
            pkgver = f"{pname}-{pver}"
            if pname not in pkg_to_local:
                pkg_to_local[pname] = []
            pkg_to_local[pname].append((pkgver, f.name))

    discrepancies = []
    # Comprobar que los binarios locales estén representados en index.plist
    for pname, file_list in pkg_to_local.items():
        if pname not in index_data:
            discrepancies.append(f"Paquete local '{pname}' ({file_list[-1][1]}) no está registrado en index.plist")
        else:
            idx_pkgver = index_data[pname].get("pkgver")
            if not any(item[0] == idx_pkgver for item in file_list):
                discrepancies.append(
                    f"Versión de '{pname}' en index.plist ({idx_pkgver}) no coincide con los binarios locales ({[f[0] for f in file_list]})"
                )

    if discrepancies:
        print(f"[CONTROL DE CALIDAD] ❌ Se detectaron {len(discrepancies)} discrepancias entre los binarios y el índice:")
        for d in discrepancies:
            print(f"   ❌ {d}")
        return False

    print(f"[CONTROL DE CALIDAD] ✅ Validación exitosa: 0 paquetes en stage.plist, 100% de coherencia en index.plist ({len(index_data)} paquetes).")
    return True


def prune_orphans(binpkgs_dir: pathlib.Path, arch: str, delete_remote: bool = True) -> int:
    """
    Elimina archivos .xbps y sus firmas que no correspondan a la versión activa registrada en index.plist.
    Si delete_remote es True y GH_REPO / GITHUB_TOKEN están disponibles, también los elimina de GitHub Releases.
    """
    repodata_file = binpkgs_dir / f"{arch}-repodata"
    if not repodata_file.is_file():
        print(f"[PODA] Repodata {repodata_file.name} no encontrado en {binpkgs_dir}. Omitiendo.")
        return 0

    members = read_repodata_members(repodata_file)
    if "index.plist" not in members:
        print(f"[PODA] Archivo index.plist no encontrado dentro de {repodata_file.name}.")
        return 0

    index_data = load_plist_safe(members["index.plist"])
    valid_pkgvers = {entry.get("pkgver") for entry in index_data.values() if "pkgver" in entry}

    gh_repo = os.environ.get("GH_REPO")
    repo_tag = os.environ.get("REPO_TAG", "stable")
    gh_token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")

    can_delete_remote = bool(delete_remote and gh_repo and gh_token)

    pruned_count = 0
    local_files = list(binpkgs_dir.glob(f"*.{arch}.xbps"))
    for f in sorted(local_files):
        m = re.match(rf"^(.+)-([^-]+_[0-9]+)\.{re.escape(arch)}\.xbps$", f.name)
        if not m:
            continue
        pname, pver = m.group(1), m.group(2)
        pkgver = f"{pname}-{pver}"

        # Si no es la versión activa registrada en index.plist
        if pkgver not in valid_pkgvers:
            print(f"🗑️ [PODA GLOBAL] Versión huérfana/obsoleta detectada: {f.name}")
            # Eliminar localmente archivo y firmas
            for target in [f, f.with_name(f.name + ".sig2"), f.with_name(f.name + ".sig")]:
                if target.is_file():
                    try:
                        target.unlink()
                    except Exception as e:
                        print(f"WARN: Error al borrar local {target}: {e}")

            # Eliminar asset remoto de GitHub Release si corresponde
            if can_delete_remote:
                for asset in [f.name, f.name + ".sig2"]:
                    try:
                        subprocess.run(
                            ["gh", "release", "delete-asset", repo_tag, asset, "--yes", "--repo", gh_repo],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            check=False,
                        )
                    except Exception:
                        pass
            pruned_count += 1

    # Detectar y purgar firmas huérfanas (.sig2 / .sig) sin .xbps asociado o obsoletas
    sig_files = list(binpkgs_dir.glob(f"*.{arch}.xbps.sig2")) + list(binpkgs_dir.glob(f"*.{arch}.xbps.sig"))
    for sf in sorted(sig_files):
        base_xbps_name = sf.name.rsplit(".", 1)[0]
        m = re.match(rf"^(.+)-([^-]+_[0-9]+)\.{re.escape(arch)}\.xbps$", base_xbps_name)
        if not m:
            continue
        pname, pver = m.group(1), m.group(2)
        pkgver = f"{pname}-{pver}"
        base_xbps_path = sf.with_name(base_xbps_name)

        if pkgver not in valid_pkgvers or not base_xbps_path.is_file():
            print(f"🗑️ [PODA GLOBAL] Firma huérfana/obsoleta detectada: {sf.name}")
            try:
                sf.unlink()
            except Exception as e:
                print(f"WARN: Error al borrar firma local {sf}: {e}")
            if can_delete_remote:
                try:
                    subprocess.run(
                        ["gh", "release", "delete-asset", repo_tag, sf.name, "--yes", "--repo", gh_repo],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                except Exception:
                    pass
            pruned_count += 1

    print(f"[PODA GLOBAL] ✅ Total de archivos obsoletos podados: {pruned_count}")
    return pruned_count


def rsa_pubkey_fingerprint(pub_bytes: bytes) -> Optional[Tuple[str, int]]:
    """Calcula fingerprint MD5 RFC 4253 / XBPS y bits desde una clave pública RSA PKCS#8 PEM."""
    try:
        lines = [
            ln.strip()
            for ln in pub_bytes.splitlines()
            if ln.strip() and not ln.startswith(b"-----")
        ]
        spki_der = base64.b64decode(b"".join(lines))

        def read_tlv(buf: bytes, pos: int) -> Tuple[int, bytes, int]:
            tag = buf[pos]
            pos += 1
            length = buf[pos]
            pos += 1
            if length & 0x80:
                nbytes = length & 0x7F
                length = int.from_bytes(buf[pos:pos + nbytes], "big")
                pos += nbytes
            return tag, buf[pos:pos + length], pos + length

        def to_mpint(raw_int: bytes) -> bytes:
            val = int.from_bytes(raw_int, "big")
            if val == 0:
                return b""
            out = val.to_bytes((val.bit_length() + 7) // 8, "big")
            return (b"\x00" + out) if (out[0] & 0x80) else out

        def ssh_str(data: bytes) -> bytes:
            return struct.pack(">I", len(data)) + data

        tag, seq_val, _ = read_tlv(spki_der, 0)
        if tag != 0x30:
            return None
        _, _, p = read_tlv(seq_val, 0)
        tag, bitstr, _ = read_tlv(seq_val, p)
        if tag != 0x03 or not bitstr or bitstr[0] != 0:
            return None
        tag, rsa_seq, _ = read_tlv(bitstr[1:], 0)
        if tag != 0x30:
            return None
        t_n, n_bytes, p2 = read_tlv(rsa_seq, 0)
        t_e, e_bytes, _ = read_tlv(rsa_seq, p2)
        if t_n != 0x02 or t_e != 0x02:
            return None

        bits = int.from_bytes(n_bytes, "big").bit_length()
        wire = ssh_str(b"ssh-rsa") + ssh_str(to_mpint(e_bytes)) + ssh_str(to_mpint(n_bytes))
        digest = hashlib.md5(wire).hexdigest()
        fp = ":".join(digest[i:i + 2] for i in range(0, 32, 2))
        return fp, bits
    except Exception:
        return None


def write_pubkey_plist(
    pubkey_file: pathlib.Path,
    signed_by: str,
    install_dir: Optional[pathlib.Path] = None,
    out_dir: Optional[pathlib.Path] = None,
) -> bool:
    """Genera e instala <fp>.plist con public-key PEM completo y XML bien formado."""
    if not pubkey_file.is_file():
        print(f"ERROR: Clave pública no encontrada: {pubkey_file}", file=sys.stderr)
        return False

    pub_bytes = pubkey_file.read_bytes()
    parsed = rsa_pubkey_fingerprint(pub_bytes)
    fp = ""
    bits = 0

    if parsed is not None:
        fp, bits = parsed
    elif shutil.which("ssh-keygen"):
        p1 = subprocess.run(
            ["ssh-keygen", "-i", "-m", "PKCS8", "-f", str(pubkey_file)],
            capture_output=True,
        )
        p2 = subprocess.run(
            ["ssh-keygen", "-lf", "-", "-E", "md5"],
            input=p1.stdout,
            capture_output=True,
        )
        parts = p2.stdout.decode("utf-8", errors="replace").strip().split()
        if parts and parts[0].isdigit():
            bits = int(parts[0])
        if len(parts) > 1:
            fp = parts[1].removeprefix("MD5:")

    if not fp:
        lines = [
            ln.strip()
            for ln in pub_bytes.splitlines()
            if ln.strip() and not ln.startswith(b"-----")
        ]
        der = base64.b64decode(b"".join(lines))
        md5_hex = hashlib.md5(der).hexdigest()
        fp = ":".join(md5_hex[i:i + 2] for i in range(0, 32, 2))
        bits = bits or 4096

    payload = plistlib.dumps(
        {
            "public-key": pub_bytes,
            "public-key-size": bits or 4096,
            "signature-by": signed_by,
        },
        fmt=plistlib.FMT_XML,
    )

    dots_name = f"{fp.replace(':', '.')}.plist"
    colons_name = f"{fp}.plist"

    if install_dir is not None:
        install_dir.mkdir(parents=True, exist_ok=True)
        for name in (colons_name, dots_name):
            dst = install_dir / name
            dst.write_bytes(payload)
            os.chmod(dst, 0o644)
        print(f"Clave pública {colons_name} ({dots_name}) instalada en {install_dir}")

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / dots_name
        out_file.write_bytes(payload)
        os.chmod(out_file, 0o644)
        print(f"Clave pública exportada en {out_file}")

    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="XBPS Repodata Sanitizer & Stage Promotor")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--pre", action="store_true", help="Saneamiento pre-index y promoción de stage heredado")
    group.add_argument("--post", action="store_true", help="Promoción post-index de stage.plist hacia index.plist")
    group.add_argument("--verify", action="store_true", help="Validación estricta de index.plist y ausencia de stage.plist")
    group.add_argument("--prune-orphans", action="store_true", help="Elimina archivos .xbps locales y remotos que no estén en index.plist")
    group.add_argument("--write-pubkey", action="store_true", help="Genera .plist válido de XBPS desde una clave pública PEM")

    parser.add_argument("--dir", default=".", help="Directorio que contiene el repodata y los .xbps (default: .)")
    parser.add_argument("--arch", default="x86_64", help="Arquitectura objetivo (default: x86_64)")
    parser.add_argument("--pubkey-file", help="Ruta al archivo PEM de clave pública (--write-pubkey)")
    parser.add_argument("--signed-by", default="javierc", help="Valor de signature-by (--write-pubkey)")
    parser.add_argument("--install-dir", help="Directorio destino para instalar <fp>.plist (--write-pubkey)")
    parser.add_argument("--out-dir", help="Directorio donde exportar <fp>.plist para release (--write-pubkey)")

    args = parser.parse_args()
    binpkgs_dir = pathlib.Path(args.dir).resolve()

    if args.pre:
        process_repodata(binpkgs_dir, args.arch, "pre")
        sys.exit(0)
    elif args.post:
        process_repodata(binpkgs_dir, args.arch, "post")
        sys.exit(0)
    elif args.verify:
        success = verify_repodata(binpkgs_dir, args.arch)
        sys.exit(0 if success else 1)
    elif args.prune_orphans:
        prune_orphans(binpkgs_dir, args.arch)
        sys.exit(0)
    elif args.write_pubkey:
        if not args.pubkey_file:
            parser.error("--write-pubkey requiere --pubkey-file")
        ok = write_pubkey_plist(
            pathlib.Path(args.pubkey_file),
            args.signed_by,
            install_dir=pathlib.Path(args.install_dir) if args.install_dir else None,
            out_dir=pathlib.Path(args.out_dir) if args.out_dir else None,
        )
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
