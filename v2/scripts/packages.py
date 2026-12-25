#!/usr/bin/env python3
"""C52.04, C56.01: пакеты агента (Rust) и collector (Go) — takt-agent, takt-collector, — deb, rpm, tar.gz (Linux), MSI и zip (Windows x64) — из уже собранных
бинарников.

  python3 scripts/packages.py --version 0.0.0-c13 [--dist .dist] [--output .dist/packages]

Агент берётся из .dist/rust/linux/surveyscan-agent (`make rust`), collector — из .dist/surveyscan-collector
(`make build`), их Windows-версии — .dist/rust/windows/surveyscan-agent.exe и .dist/surveyscan-collector.exe.
Пакеты Linux собирает nfpm (из PATH, $NFPM или `go run` закреплённой версии), MSI — wixl (msitools).
Версия deb/rpm — версия выпуска, «-» заменяется на «~» (rpm не допускает «-»; «~» сортируется раньше финальной).
Версия MSI — числовая (msi_version). В каталоге результата — SHA256SUMS. --no-windows — только Linux."""
import argparse, hashlib, io, os, re, shutil, struct, subprocess, sys, tarfile, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT / 'packaging/linux'
NFPM_VERSION = 'v2.41.1'
COMPONENTS = {  # компонент → бинарник в --dist
    'agent': 'rust/linux/surveyscan-agent',
    'collector': 'surveyscan-collector',
}
WINDOWS = {  # компонент → .exe в --dist и переменная WiX с путём к нему
    'agent': ('rust/windows/surveyscan-agent.exe', 'AgentExe'),
    'collector': ('surveyscan-collector.exe', 'CollectorExe'),
}


def nfpm_command():
    explicit = os.environ.get('NFPM')
    if explicit:
        return [explicit]
    found = shutil.which('nfpm') or (str(Path.home() / 'go/bin/nfpm') if (Path.home() / 'go/bin/nfpm').exists() else None)
    if found:
        return [found]
    return [os.environ.get('GO', 'go'), 'run', f'github.com/goreleaser/nfpm/v2/cmd/nfpm@{NFPM_VERSION}']


def package_version(version):
    if not version or any(c.isspace() for c in version) or version[0] not in '0123456789':
        raise SystemExit(f'неверная версия выпуска: {version!r}')
    return version.replace('-', '~')


def msi_version(version):
    """MSI допускает только a.b.c[.d] (a,b ≤ 255, c ≤ 65535). X.Y.Z-<буквы>N[.M] → X.Y.(Z*1000+N).M: сборки одного
    выпуска различаются, MajorUpgrade с AllowSameVersionUpgrades заменяет и одинаковую по трём полям версию."""
    m = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z]*(\d+)(?:\.(\d+))?)?', version)
    if not m:
        raise SystemExit(f'версия выпуска не приводится к версии MSI: {version!r}')
    x, y, z, n, b = (int(g) if g else 0 for g in m.groups())
    if x > 255 or y > 255 or z * 1000 + n > 65535 or b > 65535:
        raise SystemExit(f'версия MSI вне пределов: {version!r}')
    return f'{x}.{y}.{z * 1000 + n}.{b}'


SKIP_VERSION_CHECK = False


def require_version(binary, version):
    """ISSUES №190: бинарник собран с версией выпуска (make build / make rust VERSION=…), иначе пакет 1.4.0 несёт
    агента 0.0.0-c13. Linux-бинарник запускается с `version`; в .exe ищется строка версии (запуск невозможен)."""
    if SKIP_VERSION_CHECK:
        return
    if not binary.name.endswith('.exe'):
        try:
            out = subprocess.run([str(binary), 'version'], capture_output=True, text=True, timeout=10).stdout
        except OSError as e:
            raise SystemExit(f'{binary}: не запускается для проверки версии: {e}')
        found = re.search(r'(?:^|[\s"])' + re.escape(version) + r'(?:[\s"]|$)', out) is not None
    else:
        found = version.encode() in binary.read_bytes()
    if not found:
        raise SystemExit(f'{binary}: версия не {version} — пересоберите: make build VERSION={version} && make rust VERSION={version}')


# C56.01: MSI takt-* заменяет SurveyScan * (тот же UpgradeCode; прежний продукт удалён до установки) — регистрация,
# ключи и очередь из %ProgramData%\SurveyScan\<компонент> переносятся один раз, пути в *.json — на %ProgramData%\TAKT.
# Копирование, затем удаление прежнего: при ошибке данные остаются на прежнем месте, установка откатывается.
MIGRATE = r"""$ErrorActionPreference = 'Stop'
$o = Join-Path $env:ProgramData 'SurveyScan\{kind}'; $n = Join-Path $env:ProgramData 'TAKT\{kind}'
if ((Test-Path -LiteralPath (Join-Path $o '{config}')) -and -not (Test-Path -LiteralPath (Join-Path $n '{config}'))) {
  New-Item -ItemType Directory -Force -Path $n | Out-Null
  Copy-Item -Path (Join-Path $o '*') -Destination $n -Recurse -Force
  Get-ChildItem -LiteralPath $n -Filter *.json -File | ForEach-Object {
    $t = [IO.File]::ReadAllText($_.FullName)
    [IO.File]::WriteAllText($_.FullName, ($t -replace '(?i)\\\\SurveyScan\\\\', '\\TAKT\\'))
  }
  Remove-Item -LiteralPath $o -Recurse -Force
  $v = Split-Path $o; if (-not (Get-ChildItem -Force -LiteralPath $v)) { Remove-Item -LiteralPath $v -Force }
}
"""
CONFIGS = {'agent': 'config.json', 'collector': 'collector.json'}


def windows(kind, dist, version, out, wxs=ROOT / 'packaging/windows', name=None):
    """MSI (wixl) и zip (только .exe) для Windows x64. wxs, name — для проверок замены прежнего MSI (--legacy)."""
    rel, var = WINDOWS[kind]
    exe = (dist / rel).resolve()
    if not exe.is_file():
        raise SystemExit(f'нет {exe} (make build / make rust)')
    require_version(exe, version)
    name = name or f'takt-{kind}'
    msi = out / f'{name}_{version}_windows_x64.msi'
    migrate = out / f'.migrate-{kind}.ps1'
    migrate.write_text(MIGRATE.replace('{kind}', kind).replace('{config}', CONFIGS[kind]), encoding='utf-8-sig')  # BOM: PowerShell 5.1
    p = subprocess.run([os.environ.get('WIXL', 'wixl'), '-a', 'x64', '-D', f'MsiVersion={msi_version(version)}', '-D', f'Version={version}',
                        '-D', f'{var}={exe}', '-D', f'MigrateScript={migrate}', '-o', str(msi), str(wxs / f'{kind}.wxs')], capture_output=True, text=True, timeout=600)
    migrate.unlink()
    if p.returncode != 0 or not msi.is_file():
        sys.stderr.write(p.stdout + p.stderr)
        raise SystemExit(f'wixl {kind}: код {p.returncode}')
    # wixl не поддерживает HideTarget: командная строка регистрации (с REG_CODE) не должна попадать в журнал msiexec —
    # флаг msidbCustomActionTypeHideTarget (0x2000) ставится в таблицу CustomAction после сборки
    q = subprocess.run([os.environ.get('MSIBUILD', 'msibuild'), str(msi), '-q',
                        "UPDATE `CustomAction` SET `Type` = 11282 WHERE `Action` = 'Register'"], capture_output=True, text=True, timeout=120)
    t = subprocess.run(['msiinfo', 'export', str(msi), 'CustomAction'], capture_output=True, text=True, timeout=120)
    if q.returncode != 0 or not any(l.startswith('Register\t11282\t') for l in t.stdout.splitlines()):
        sys.stderr.write(q.stdout + q.stderr + t.stdout)
        raise SystemExit(f'msibuild {kind}: HideTarget не установлен')
    # wixl при цепочках After ставил RemoveExistingProducts внутрь установки (Windows: ошибка 2613) — проверка порядка
    seq = subprocess.run(['msiinfo', 'export', str(msi), 'InstallExecuteSequence'], capture_output=True, text=True, timeout=120).stdout
    order = {f[0]: int(f[2]) for f in (l.split('\t') for l in seq.splitlines()[3:]) if len(f) == 3 and f[2].isdigit()}
    if not order.get('InstallValidate', 0) < order.get('RemoveExistingProducts', 0) < order.get('InstallInitialize', 0):
        raise SystemExit(f'MSI {kind}: RemoveExistingProducts вне InstallValidate…InstallInitialize: {order}')
    with zipfile.ZipFile(out / f'{name}_{version}_windows_x64.zip', 'w', zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo(f'{name}.exe', date_time=(2026, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, exe.read_bytes())


# C56.01: пакеты центра (один deb + один rpm на все ОС, /opt/takt). Переменные скриптов packaging/linux/takt/*.sh:
# NAME — пакет, USER — пользователь службы, UNITS — службы по порядку запуска, READY — файл настройки, без которого не стартуют.
CENTER = {
    'server': {'NAME': 'takt-server', 'USER': 'takt-server', 'UNITS': 'takt-migrate.service takt-server.service', 'READY': '/etc/takt-server/server.env',
               'LEGACY': 'takt-migrate.service takt-server.service'},
    'openbao': {'NAME': 'takt-openbao', 'USER': 'takt-bao', 'UNITS': 'takt-bao.service', 'READY': '/etc/takt-bao/bao.hcl', 'LEGACY': ''},
    'victoriametrics': {'NAME': 'takt-victoriametrics', 'USER': 'takt-victoriametrics', 'UNITS': 'takt-victoriametrics.service', 'READY': '', 'LEGACY': ''},
    'cli': None,
}
# Сторонние статические бинарники — из закреплённых образов (те же, что в compose.yaml и CI).
THIRDPARTY = {
    'bao': ('openbao/openbao:2.7.2@sha256:5046911075e137e154ce49ab051502f4ec7cf367d484ae4a4dce665d9b90561f', '/usr/bin/bao'),
    'victoria-metrics-prod': ('victoriametrics/victoria-metrics:v1.106.1@sha256:54b283129634239db62798fd8d92e8d8d4372a0b114e72967eb233dbb264ff53', '/victoria-metrics-prod'),
}


# LoadCredential=имя:файл → прямой путь к файлу вместо %d/имя (systemd 241–246 не знает ни LoadCredential, ни %d).
def legacy_unit(text, user):
    creds = dict(re.findall(r'^LoadCredential=([^:]+):(.+)$', text, re.M))
    text = re.sub(r'^LoadCredential=.*\n', '', text, flags=re.M)
    for name, path in creds.items():
        text = text.replace(f'%d/{name}', path)
    if '%d' in text:
        raise SystemExit('legacy unit: остался %d')
    # файлы настройки 0600 у root → читает пользователь службы (как в пакете коллектора)
    text = text.replace('\nExecStart=', f'\nExecStartPre=+/bin/chown -R {user}:{user} /etc/{user}\nExecStart=', 1)
    return ('# C56.01: вариант для systemd 241–246 (Astra 1.7) — без LoadCredential; включается postinstall ссылкой в /etc/systemd/system.\n'
            '# В machine.json и bao.json — прямые пути /etc/takt-server/… (takt-install).\n' + text)


def require_static(binary):
    """Статический ELF: пакет один на все ОС, а glibc на Astra 1.7, Rocky 8, Alt p10 старее сборочной (разведка C56)."""
    h = binary.read_bytes()
    if h[:5] != b'\x7fELF\x02':
        raise SystemExit(f'{binary}: не ELF64')
    phoff, = struct.unpack_from('<Q', h, 0x20)
    size, count = struct.unpack_from('<HH', h, 0x36)
    if any(struct.unpack_from('<I', h, phoff + i * size)[0] == 3 for i in range(count)):  # PT_INTERP — нужен динамический загрузчик
        raise SystemExit(f'{binary}: не статический ELF (сборка CGO_ENABLED=0 / musl)')


def thirdparty(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for name, (image, path) in THIRDPARTY.items():
        target = directory / name
        if target.is_file():
            continue
        c = subprocess.run(['docker', 'create', image], capture_output=True, text=True, timeout=600)
        if c.returncode != 0:
            raise SystemExit(f'docker create {image}: {c.stderr.strip()}')
        cid = c.stdout.strip()
        try:
            subprocess.run(['docker', 'cp', f'{cid}:{path}', str(target)], check=True, timeout=600)
        finally:
            subprocess.run(['docker', 'rm', cid], capture_output=True, timeout=120)


def center(version, dist, web, third, out):
    """C56.01: takt-server (server, Web, контракты, службы), takt-cli, takt-openbao, takt-victoriametrics."""
    pv = package_version(version)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.iterdir():
        if old.is_file():
            old.unlink()
    if not (web / 'index.html').is_file():
        raise SystemExit(f'нет {web}/index.html (cd web && npm run build)')
    thirdparty(third)
    src = out / '.src'
    shutil.rmtree(src, ignore_errors=True)
    src.mkdir()
    for name in ('surveyscan-server', 'surveyscanctl'):
        b = (dist / name).resolve()
        if not b.is_file():
            raise SystemExit(f'нет {b} (make build)')
        require_version(b, version)
        shutil.copyfile(b, src / name)
    for name in THIRDPARTY:
        shutil.copyfile(third / name, src / name)
    shutil.copytree(dist / 'contracts', src / 'contracts')
    shutil.copytree(web, src / 'web', symlinks=False)
    for name in [*('surveyscan-server', 'surveyscanctl'), *THIRDPARTY]:
        require_static(src / name)
    env = dict(os.environ, SOURCE_DATE_EPOCH=str(epoch()))
    for kind, vars_ in CENTER.items():
        config = (PACKAGING / 'takt' / f'{kind}.yaml').read_text()
        for key, value in {'VERSION': pv, 'ARCH': 'amd64', 'SRC': str(src), 'PACKAGING': str(out / '.packaging')}.items():
            config = config.replace('${' + key + '}', value)
        rendered = out / f'.nfpm-{kind}.yaml'
        rendered.write_text(config)
        # скрипты общие, переменные подставляются здесь (nfpm их не раскрывает)
        scripts = out / '.packaging' / 'takt'
        shutil.rmtree(scripts, ignore_errors=True)
        shutil.copytree(PACKAGING / 'takt', scripts)
        legacy = scripts / 'legacy'
        legacy.mkdir()
        for unit in (vars_ or {}).get('LEGACY', '').split():
            (legacy / unit).write_text(legacy_unit((PACKAGING / 'takt' / unit).read_text(), vars_['USER']))
        for f in scripts.glob('*.sh'):
            text = f.read_text()
            for key, value in (vars_ or {}).items():
                text = text.replace('${' + key + '}', value)
            f.write_text(text)
        for packager in ('deb', 'rpm'):
            p = subprocess.run(nfpm_command() + ['package', '--config', str(rendered), '--packager', packager, '--target', str(out)],
                               env=env, capture_output=True, text=True, timeout=600)
            if p.returncode != 0:
                sys.stderr.write(p.stdout + p.stderr)
                raise SystemExit(f'nfpm {kind} {packager}: код {p.returncode}')
        rendered.unlink()
    shutil.rmtree(src)
    shutil.rmtree(out / '.packaging')
    sums = [f'{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}' for f in sorted(out.iterdir()) if f.is_file() and f.name != 'SHA256SUMS']
    (out / 'SHA256SUMS').write_text('\n'.join(sums) + '\n')
    print('\n'.join(sums))


def epoch():
    if os.environ.get('SOURCE_DATE_EPOCH'):
        return int(os.environ['SOURCE_DATE_EPOCH'])
    p = subprocess.run(['git', 'log', '-1', '--format=%ct'], cwd=ROOT, capture_output=True, text=True)
    return int(p.stdout.strip()) if p.returncode == 0 and p.stdout.strip() else 0


# C56.01: последняя версия упаковки с прежними именами surveyscan-* — только для проверок замены пакетов в CI
LEGACY_PACKAGING_REV = '4e241b3'


def legacy_packaging(dest):
    """packaging/linux прежнего выпуска (surveyscan-agent, surveyscan-collector) из git в dest; packaging/windows — рядом."""
    dest.mkdir(parents=True, exist_ok=True)
    tar = subprocess.run(['git', 'archive', LEGACY_PACKAGING_REV, 'packaging/linux/agent', 'packaging/linux/collector', 'packaging/windows'],
                         cwd=ROOT, capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        t.extractall(dest, filter='data')
    return dest / 'packaging/linux'


def tarball(kind, binary, version, out, mtime, packaging=PACKAGING, name=None):
    """tar.gz для установки без менеджера пакетов: бинарник, setup, unit-файлы, пример register.env."""
    files = [(binary, f'bin/{name}', 0o755), (packaging / kind / f'{name}-setup', f'sbin/{name}-setup', 0o755),
             (packaging / kind / f'{name}.service', f'systemd/{name}.service', 0o644),
             (packaging / kind / f'{name}-register.service', f'systemd/{name}-register.service', 0o644),
             (packaging / kind / 'register.env.example', 'register.env.example', 0o644)]
    target = out / f'{name}_{version}_linux_amd64.tar.gz'
    prefix = f'{name}-{version}'
    with tarfile.open(target, 'w:gz', format=tarfile.PAX_FORMAT) as t:
        for src, dst, mode in files:
            data = Path(src).read_bytes()
            info = tarfile.TarInfo(f'{prefix}/{dst}')
            info.size, info.mode, info.mtime, info.uname, info.gname = len(data), mode, mtime, 'root', 'root'
            t.addfile(info, io.BytesIO(data))
    return target


def build(version, dist, out, with_windows=True, only_windows=False, packaging=PACKAGING):
    # прежняя упаковка (legacy_packaging) — и прежние MSI: packaging/windows рядом, файлы surveyscan-*
    legacy = {} if packaging == PACKAGING else {'wxs': packaging.parent / 'windows'}
    pv = package_version(version)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.iterdir():
        if old.is_file():
            old.unlink()
    mtime = epoch()
    produced = []
    for kind, rel in COMPONENTS.items():
        if only_windows:
            windows(kind, dist, version, out, **legacy, name=f'surveyscan-{kind}' if legacy else None)
            continue
        binary = (dist / rel).resolve()
        if not binary.is_file():
            raise SystemExit(f'нет бинарника {binary} (сначала make build / make rust)')
        require_version(binary, version)
        env = dict(os.environ, SOURCE_DATE_EPOCH=str(mtime))
        # подстановка ${…} — здесь: nfpm раскрывает переменные не во всех полях (contents.src — нет)
        config = (packaging / kind / 'nfpm.yaml').read_text()
        for key, value in {'VERSION': pv, 'ARCH': 'amd64', 'BINARY': str(binary), 'PACKAGING': str(packaging)}.items():
            config = config.replace('${' + key + '}', value)
        rendered = out / f'.nfpm-{kind}.yaml'
        rendered.write_text(config)
        for packager in ('deb', 'rpm'):
            p = subprocess.run(nfpm_command() + ['package', '--config', str(rendered), '--packager', packager, '--target', str(out)],
                               env=env, capture_output=True, text=True, timeout=600)
            if p.returncode != 0:
                sys.stderr.write(p.stdout + p.stderr)
                raise SystemExit(f'nfpm {kind} {packager}: код {p.returncode}')
        rendered.unlink()
        produced.append(tarball(kind, binary, version, out, mtime, packaging, re.search(r'^name: (\S+)$', config, re.M).group(1)))
        if with_windows:
            windows(kind, dist, version, out, **legacy, name=f'surveyscan-{kind}' if legacy else None)
    # Rust-portable — один файл без установки (C52.03): кладётся рядом с пакетами для раздачи из Web
    for rel, target in (('rust/linux/surveyscan-portable', f'surveyscan-portable_{version}_linux_amd64'),
                        ('rust/windows/surveyscan-portable.exe', f'surveyscan-portable_{version}_windows_x64.exe')):
        src = dist / rel
        if with_windows or not only_windows and not rel.endswith('.exe'):
            if src.is_file():
                require_version(src, version)
                shutil.copyfile(src, out / target)
            else:
                print(f'нет {src}: portable не войдёт в набор', file=sys.stderr)
    sums = []
    for f in sorted(out.iterdir()):
        if f.is_file() and f.name != 'SHA256SUMS':
            sums.append(f'{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}')
    (out / 'SHA256SUMS').write_text('\n'.join(sums) + '\n')
    print('\n'.join(sums))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('--version', required=True)
    a.add_argument('--dist', type=Path, default=ROOT / '.dist')
    a.add_argument('--output', type=Path)
    a.add_argument('--no-windows', action='store_true', help='без MSI и zip')
    a.add_argument('--only-windows', action='store_true', help='только MSI и zip (сборка без Linux-бинарников)')
    a.add_argument('--any-binary-version', action='store_true',
                   help='только для тестовых сборок CI: не сверять версию бинарников с --version (№190)')
    a.add_argument('--legacy', action='store_true', help='C56.01, только для CI: пакеты прежнего выпуска surveyscan-* (упаковка из git)')
    a.add_argument('--center', action='store_true', help='C56.01: пакеты центра takt-* (вместо агента и collector)')
    a.add_argument('--web', type=Path, default=ROOT / 'web/dist', help='для --center: собранный Web')
    a.add_argument('--thirdparty', type=Path, default=ROOT / '.dist/thirdparty', help='для --center: bao и victoria-metrics-prod')
    o = a.parse_args()
    global SKIP_VERSION_CHECK
    SKIP_VERSION_CHECK = o.any_binary_version
    if o.center:
        return center(o.version, o.dist, o.web, o.thirdparty, o.output or o.dist / 'center-packages')
    out = o.output or o.dist / 'packages'
    packaging = legacy_packaging(out.parent / '.legacy-packaging') if o.legacy else PACKAGING
    build(o.version, o.dist, out, not o.no_windows, o.only_windows, packaging)


if __name__ == '__main__':
    main()
