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
from typing import Dict, List, Optional, Set, Tuple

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


def _parse_xbps_filename(filename: str, arch: str) -> Optional[Tuple[str, str]]:
    """Extrae (pkgname, pkgver) de '<pkgname>-<ver>_<rev>.<arch>.xbps'."""
    m = re.match(rf"^(.+)-([^-]+_[0-9]+)\.{re.escape(arch)}\.xbps$", filename)
    if not m:
        return None
    pname, pver = m.group(1), m.group(2)
    return pname, f"{pname}-{pver}"


def collect_valid_pkgnames(templates_dir: pathlib.Path) -> Set[str]:
    """Recopila nombres válidos de paquetes y subpaquetes desde neko-pkgs."""
    valid: Set[str] = set()
    skip = {".git", ".github", "xbps-triggers"}
    if not templates_dir.is_dir():
        return valid

    for entry in templates_dir.iterdir():
        if entry.name in skip:
            continue
        if entry.is_symlink():
            valid.add(entry.name)
            valid.add(f"{entry.name}-dbg")
            continue
        if not entry.is_dir():
            continue
        tpl = entry / "template"
        if not tpl.is_file():
            continue
        txt = tpl.read_text(encoding="utf-8", errors="replace")
        m = re.search(r'^pkgname=["\']?([^\s"\']+)', txt, re.M)
        pname = m.group(1) if m else entry.name
        valid.add(pname)
        valid.add(f"{pname}-dbg")
        for sm in re.finditer(r'^([A-Za-z0-9_.+-]+)_package\s*\(\)', txt, re.M):
            sp = sm.group(1)
            valid.add(sp)
            valid.add(f"{sp}-dbg")
        msub = re.search(r'^subpackages=["\']([^"\']+)["\']', txt, re.M)
        if msub:
            expanded = msub.group(1).replace("${pkgname}", pname).replace("${sourcepkg}", pname)
            for sp in expanded.split():
                valid.add(sp)
                valid.add(f"{sp}-dbg")
    return valid


def resolve_valid_pkgnames(templates_dir: Optional[pathlib.Path]) -> Optional[Set[str]]:
    """Resuelve nombres válidos con umbral mínimo de seguridad para evitar purgas por checkout vacío."""
    if templates_dir is None:
        return None
    valid = collect_valid_pkgnames(templates_dir)
    if len(valid) < 20:
        print(
            f"[PODA] Advertencia: {templates_dir} solo devolvió {len(valid)} paquetes; omitiendo purga por plantilla.",
            file=sys.stderr,
        )
        return None
    return valid


def _delete_remote_asset(gh_repo: str, repo_tag: str, asset_name: str) -> None:
    try:
        subprocess.run(
            ["gh", "release", "delete-asset", repo_tag, asset_name, "--yes", "--repo", gh_repo],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except Exception:
        pass


def process_repodata(
    binpkgs_dir: pathlib.Path,
    arch: str,
    mode: str,
    templates_dir: Optional[pathlib.Path] = None,
) -> bool:
    valid_pkgnames = resolve_valid_pkgnames(templates_dir) if mode == "pre" else None
    if valid_pkgnames is not None:
        for f in sorted(binpkgs_dir.glob(f"*.{arch}.xbps")):
            parsed = _parse_xbps_filename(f.name, arch)
            if parsed and parsed[0] not in valid_pkgnames:
                print(f"[PRE] Eliminando binario huérfano sin plantilla en neko-pkgs: {f.name}")
                for target in (f, f.with_name(f.name + ".sig2"), f.with_name(f.name + ".sig")):
                    if target.is_file():
                        try:
                            target.unlink()
                        except Exception as e:
                            print(f"WARN: Error al borrar local {target}: {e}")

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

    # 1.5. Purgar entradas de paquetes cuya plantilla ya no existe en neko-pkgs
    if valid_pkgnames is not None:
        removed_pkgs = [pkg for pkg in list(index_data.keys()) if pkg not in valid_pkgnames]
        for pkg in removed_pkgs:
            pkgver = index_data[pkg].get("pkgver", pkg)
            del index_data[pkg]
            modified = True
            print(f"[{mode.upper()}] 🗑️ Eliminando del índice paquete sin plantilla: {pkg} ({pkgver})")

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
        parsed = _parse_xbps_filename(f.name, arch)
        if parsed:
            pname, pkgver = parsed
            pkg_to_local.setdefault(pname, []).append((pkgver, f.name))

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


def detect_orphans_in_assets(
    assets_file: pathlib.Path, arch: str, templates_dir: pathlib.Path
) -> List[str]:
    """Lista los assets .xbps cuyo paquete ya no existe en neko-pkgs."""
    valid_pkgnames = resolve_valid_pkgnames(templates_dir)
    if valid_pkgnames is None or not assets_file.is_file():
        return []
    orphans: List[str] = []
    for raw in assets_file.read_text(encoding="utf-8", errors="replace").splitlines():
        name = raw.strip()
        if not name:
            continue
        parsed = _parse_xbps_filename(name, arch)
        if parsed and parsed[0] not in valid_pkgnames:
            orphans.append(name)
    return orphans


def prune_orphans(
    binpkgs_dir: pathlib.Path,
    arch: str,
    delete_remote: bool = True,
    templates_dir: Optional[pathlib.Path] = None,
) -> int:
    """
    Elimina archivos .xbps y sus firmas que no correspondan a la versión activa
    en index.plist o cuya plantilla haya sido eliminada de neko-pkgs.
    """
    valid_pkgnames = resolve_valid_pkgnames(templates_dir)
    repodata_file = binpkgs_dir / f"{arch}-repodata"
    valid_pkgvers: Optional[Set[str]] = None

    if repodata_file.is_file():
        members = read_repodata_members(repodata_file)
        if "index.plist" not in members:
            print(f"[PODA] Archivo index.plist no encontrado dentro de {repodata_file.name}.")
            return 0
        index_data = load_plist_safe(members["index.plist"])
        if valid_pkgnames is not None:
            removed_pkgs = [pkg for pkg in list(index_data.keys()) if pkg not in valid_pkgnames]
            if removed_pkgs:
                for pkg in removed_pkgs:
                    print(f"🗑️ [PODA GLOBAL] Purgando de index.plist paquete sin plantilla: {pkg}")
                    del index_data[pkg]
                new_members = {
                    "index.plist": plistlib.dumps(index_data),
                    "index-meta.plist": members.get("index-meta.plist") or plistlib.dumps({"type": 0}),
                }
                write_repodata_members(repodata_file, new_members)
                try:
                    pathlib.Path("/tmp/.repodata-repaired").touch()
                except Exception:
                    pass
        valid_pkgvers = {entry.get("pkgver") for entry in index_data.values() if "pkgver" in entry}
    elif valid_pkgnames is None:
        print(f"[PODA] Repodata {repodata_file.name} no encontrado en {binpkgs_dir}. Omitiendo.")
        return 0

    gh_repo = os.environ.get("GH_REPO")
    repo_tag = os.environ.get("REPO_TAG", "stable")
    gh_token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    can_delete_remote = bool(delete_remote and gh_repo and gh_token)

    def _is_obsolete(pname: str, pkgver: str) -> bool:
        if valid_pkgnames is not None and pname not in valid_pkgnames:
            return True
        if valid_pkgvers is not None and pkgver not in valid_pkgvers:
            return True
        return False

    pruned_count = 0
    deleted_remote: Set[str] = set()
    local_files = list(binpkgs_dir.glob(f"*.{arch}.xbps"))
    for f in sorted(local_files):
        parsed = _parse_xbps_filename(f.name, arch)
        if not parsed:
            continue
        pname, pkgver = parsed
        if _is_obsolete(pname, pkgver):
            print(f"🗑️ [PODA GLOBAL] Versión huérfana/obsoleta detectada: {f.name}")
            for target in (f, f.with_name(f.name + ".sig2"), f.with_name(f.name + ".sig")):
                if target.is_file():
                    try:
                        target.unlink()
                    except Exception as e:
                        print(f"WARN: Error al borrar local {target}: {e}")
            if can_delete_remote and gh_repo:
                for asset in (f.name, f.name + ".sig2"):
                    _delete_remote_asset(gh_repo, repo_tag, asset)
                    deleted_remote.add(asset)
            pruned_count += 1

    sig_files = list(binpkgs_dir.glob(f"*.{arch}.xbps.sig2")) + list(binpkgs_dir.glob(f"*.{arch}.xbps.sig"))
    for sf in sorted(sig_files):
        base_xbps_name = sf.name.rsplit(".", 1)[0]
        parsed = _parse_xbps_filename(base_xbps_name, arch)
        if not parsed:
            continue
        pname, pkgver = parsed
        base_xbps_path = sf.with_name(base_xbps_name)
        if _is_obsolete(pname, pkgver) or not base_xbps_path.is_file():
            print(f"🗑️ [PODA GLOBAL] Firma huérfana/obsoleta detectada: {sf.name}")
            try:
                sf.unlink()
            except Exception as e:
                print(f"WARN: Error al borrar firma local {sf}: {e}")
            if can_delete_remote and gh_repo and sf.name not in deleted_remote:
                _delete_remote_asset(gh_repo, repo_tag, sf.name)
                deleted_remote.add(sf.name)
            pruned_count += 1

    # También purgar assets remotos eliminados localmente en --pre antes de compilar
    if can_delete_remote and gh_repo:
        try:
            res = subprocess.run(
                ["gh", "release", "view", repo_tag, "--repo", gh_repo, "--json", "assets", "--jq", ".assets[].name"],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0:
                for asset in res.stdout.splitlines():
                    asset = asset.strip()
                    if not asset or asset in deleted_remote:
                        continue
                    base = asset[:-5] if asset.endswith(".sig2") else (asset[:-4] if asset.endswith(".sig") else asset)
                    parsed = _parse_xbps_filename(base, arch)
                    if parsed and _is_obsolete(parsed[0], parsed[1]):
                        print(f"🗑️ [PODA REMOTA] Eliminando asset obsoleto del release: {asset}")
                        _delete_remote_asset(gh_repo, repo_tag, asset)
                        deleted_remote.add(asset)
                        pruned_count += 1
        except Exception:
            pass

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
    group.add_argument("--has-orphans", action="store_true", help="Detecta si existen paquetes en assets sin plantilla activa en neko-pkgs")
    group.add_argument("--write-pubkey", action="store_true", help="Genera .plist válido de XBPS desde una clave pública PEM")

    parser.add_argument("--dir", default=".", help="Directorio que contiene el repodata y los .xbps (default: .)")
    parser.add_argument("--arch", default="x86_64", help="Arquitectura objetivo (default: x86_64)")
    parser.add_argument("--templates-dir", help="Directorio neko-pkgs para podar paquetes eliminados o renombrados")
    parser.add_argument("--assets-file", help="Archivo con listado de assets publicados (--has-orphans)")
    parser.add_argument("--no-remote", action="store_true", help="No eliminar assets remotos en GitHub Releases")
    parser.add_argument("--pubkey-file", help="Ruta al archivo PEM de clave pública (--write-pubkey)")
    parser.add_argument("--signed-by", default="javierc", help="Valor de signature-by (--write-pubkey)")
    parser.add_argument("--install-dir", help="Directorio destino para instalar <fp>.plist (--write-pubkey)")
    parser.add_argument("--out-dir", help="Directorio donde exportar <fp>.plist para release (--write-pubkey)")

    args = parser.parse_args()
    binpkgs_dir = pathlib.Path(args.dir).resolve()
    templates_dir = pathlib.Path(args.templates_dir).resolve() if args.templates_dir else None

    if args.pre:
        process_repodata(binpkgs_dir, args.arch, "pre", templates_dir=templates_dir)
        sys.exit(0)
    elif args.post:
        process_repodata(binpkgs_dir, args.arch, "post")
        sys.exit(0)
    elif args.verify:
        success = verify_repodata(binpkgs_dir, args.arch)
        sys.exit(0 if success else 1)
    elif args.prune_orphans:
        prune_orphans(
            binpkgs_dir,
            args.arch,
            delete_remote=not args.no_remote,
            templates_dir=templates_dir,
        )
        sys.exit(0)
    elif args.has_orphans:
        if not args.assets_file or templates_dir is None:
            parser.error("--has-orphans requiere --assets-file y --templates-dir")
        orphans = detect_orphans_in_assets(pathlib.Path(args.assets_file), args.arch, templates_dir)
        if orphans:
            print(f"Paquetes huérfanos sin plantilla en neko-pkgs: {', '.join(orphans)}")
        print(f"has_orphans:{'true' if orphans else 'false'}")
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
