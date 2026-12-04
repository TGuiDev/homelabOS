#!/usr/bin/env python3
"""Fuzzer do extrator de projetos enviados (zip / tar.gz) da Hospedagem.

Roda o script de extração REAL (o UNPACK_PY de hosting.c, impresso por print_unpacker) contra arquivos hostis gerados aqui:
nomes com "..", absolutos, barras repetidas, links simbólicos e físicos, dispositivos, FIFOs, setuid, nomes enormes, entradas
duplicadas, e também versões corrompidas byte a byte. Depois de cada extração confere:
  1. nada foi criado, alterado ou apagado FORA da pasta de destino (a árvore inteira ao redor é comparada antes/depois);
  2. dentro do destino não há links simbólicos, dispositivos, FIFOs nem bits setuid/setgid/sticky;
  3. nenhum arquivo do destino é link físico para um arquivo de fora (mesmo inode).
Recusar o arquivo (exceção ou sys.exit) é um resultado válido; violar uma regra acima é falha: o arquivo que causou é salvo.

Uso: python3 fuzz_unpack.py UNPACK_PY_TXT [segundos=60] [semente]
"""
import io, os, random, shutil, stat, sys, tarfile, tempfile, time, warnings, zipfile

PARTS = ["..", ".", "", "a", "b", "src", "/", "\\", "../..", "x/../..", "/etc", "a//b", "é", "__MACOSX", ".hs-flatten",
         "Dockerfile", "package.json", "~", "-", " ", "a" * 255, "a" * 300, "\x01", ".DS_Store", "..."]
TYPES = ["file", "file", "file", "dir", "symlink", "hardlink", "fifo", "chr", "blk", "setuid"]


SAFE = ["a", "b", "src", "é", "Dockerfile", "package.json", "~", "-", " ", ".DS_Store", "__MACOSX", ".hs-flatten", "..."]


def rname(r):
    if r.random() < 0.5:  # nome plausível: o conteúdo (link, dispositivo, setuid) é que é hostil
        return "/".join(r.choice(SAFE) for _ in range(r.randint(1, 3)))
    n = "/".join(r.choice(PARTS) for _ in range(r.randint(1, 4)))
    if r.random() < 0.1:
        n = "/" + n
    if r.random() < 0.1:
        n = "../" * r.randint(1, 6) + "fora" + str(r.randint(0, 3))
    return n


def mk_zip(r):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", compression=r.choice([zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])) as z:
        for _ in range(r.randint(1, 8)):
            name, kind = rname(r), r.choice(TYPES)
            zi = zipfile.ZipInfo(name)
            mode = {"symlink": 0o120777, "dir": 0o40755, "fifo": 0o10644, "chr": 0o20644, "blk": 0o60644, "setuid": 0o104755}.get(kind, 0o100644)
            zi.external_attr = (mode | r.choice([0, 0o6000, 0o1000])) << 16
            data = r.choice([b"x", b"../../../../etc/passwd", b"/etc/passwd", os.urandom(r.randint(0, 64))])
            try:
                z.writestr(zi, data)
            except Exception:
                pass
    return b.getvalue()


def mk_tar(r):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        for _ in range(r.randint(1, 8)):
            ti = tarfile.TarInfo(rname(r))
            kind = r.choice(TYPES)
            ti.mode = r.choice([0o644, 0o755, 0o4755, 0o6777, 0o1777])
            data = b""
            if kind in ("file", "setuid"):
                data = os.urandom(r.randint(0, 64)); ti.size = len(data)
            elif kind == "dir":
                ti.type = tarfile.DIRTYPE
            elif kind == "symlink":
                ti.type = tarfile.SYMTYPE; ti.linkname = r.choice(["/etc/passwd", "../../..", "..", "fora", rname(r)])
            elif kind == "hardlink":
                ti.type = tarfile.LNKTYPE; ti.linkname = r.choice(["/etc/passwd", "../../outside/sentinela", rname(r)])
            elif kind == "fifo":
                ti.type = tarfile.FIFOTYPE
            else:
                ti.type = tarfile.CHRTYPE if kind == "chr" else tarfile.BLKTYPE; ti.devmajor, ti.devminor = 1, 3
            try:
                t.addfile(ti, io.BytesIO(data) if data else None)
            except Exception:
                pass
    return b.getvalue()


def mutate(r, d):
    d = bytearray(d)
    for _ in range(r.randint(1, 6)):
        if not d:
            break
        op = r.random()
        i = r.randrange(len(d))
        if op < 0.6:
            d[i] = r.randrange(256)
        elif op < 0.8:
            del d[i:i + r.randint(1, 8)]
        else:
            d[i:i] = os.urandom(r.randint(1, 8))
    return bytes(d)


def snapshot(root, skip):
    out = {}
    for dp, dns, fns in os.walk(root, followlinks=False):
        if os.path.abspath(dp) == skip:
            dns[:] = []
            continue
        dns[:] = [x for x in dns if os.path.abspath(os.path.join(dp, x)) != skip]
        for f in fns + dns:
            p = os.path.join(dp, f)
            st = os.lstat(p)
            out[p] = (stat.S_IFMT(st.st_mode), st.st_size, st.st_mtime_ns, st.st_ino)
    return out


def check_dst(dst, outside_inos):
    root = os.path.realpath(dst)
    for dp, dns, fns in os.walk(dst, followlinks=False):
        for f in fns + dns:
            p = os.path.join(dp, f)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                return "link simbólico dentro do destino: " + p
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                return "arquivo especial (dispositivo/FIFO/socket): " + p
            if st.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
                return "bit setuid/setgid/sticky: %s %o" % (p, st.st_mode)
            if st.st_ino in outside_inos:
                return "link físico para arquivo de fora: " + p
            rp = os.path.realpath(p)
            if not (rp == root or rp.startswith(root + os.sep)):
                return "caminho fora do destino: " + p
    return None


def main():
    warnings.simplefilter("ignore")
    src = open(sys.argv[1]).read()
    secs = float(sys.argv[2]) if len(sys.argv) > 2 else 60
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else int(time.time())
    code = compile(src, "UNPACK_PY", "exec")
    r = random.Random(seed)
    base = tempfile.mkdtemp(prefix="fz-unpack-")
    deep = os.path.join(base, "n1", "n2", "n3", "n4", "n5", "n6", "work")  # "../" demais ainda cai dentro de base
    os.makedirs(os.path.join(base, "n1", "outside"))
    open(os.path.join(base, "n1", "outside", "sentinela"), "w").write("segredo")
    runs = rejected = 0
    t_end = time.time() + secs
    devnull = open(os.devnull, "w")
    try:
        while time.time() < t_end:
            data = mk_zip(r) if r.random() < 0.5 else mk_tar(r)
            if r.random() < 0.3:
                data = mutate(r, data)
            shutil.rmtree(deep, ignore_errors=True)
            os.makedirs(deep)
            up, dst = os.path.join(deep, "upload.bin"), os.path.join(deep, "src")
            os.mkdir(dst)
            open(up, "wb").write(data)
            kind = "zip" if data[:2] == b"PK" else "tar" if data[:2] == b"\x1f\x8b" else None
            if not kind:
                continue
            before = snapshot(base, os.path.abspath(dst))
            outside_inos = {v[3] for v in before.values()}
            old_argv, old_out = sys.argv, sys.stdout
            sys.argv, sys.stdout = ["-c", up, dst, kind], devnull
            try:
                exec(code, {"__name__": "__main__"})
            except BaseException:
                rejected += 1  # recusou: ok
            finally:
                sys.argv, sys.stdout = old_argv, old_out
            runs += 1
            after = snapshot(base, os.path.abspath(dst))
            problem = None
            if before != after:
                diff = set(before.items()) ^ set(after.items())
                problem = "algo mudou fora do destino: " + ", ".join(sorted({d[0] for d in diff}))[:400]
            problem = problem or check_dst(dst, outside_inos)
            if problem:
                path = os.path.join(os.getcwd(), "crash-unpack-%d.%s" % (seed, "zip" if kind == "zip" else "tar.gz"))
                open(path, "wb").write(data)
                print("FALHA:", problem, "\narquivo salvo em", path)
                sys.exit(1)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print("fuzz_unpack: %d arquivos testados (%d recusados), semente %d, nenhuma fuga" % (runs, rejected, seed))


if __name__ == "__main__":
    main()
